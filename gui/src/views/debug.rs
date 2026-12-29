// theme-lint: 0
//! The Debug view: connect to a live process through the engine's debugger
//! tools, control it, set breakpoints and read observed state.
//!
//! Everything this view paints from a process reply is *observed* and is
//! coloured with [`palette().observed`](crate::theme::palette::Palette::observed);
//! zword's mapping of the program counter back to the stored binary is
//! *inferred* and is coloured with the inferred colour and labelled as such.
//! The view returns a [`DebugAction`]; the tab (never the view) calls the
//! engine.

use egui::Ui;

use crate::debug::{DebugPlan, DebugSession, PlannedBreakpoint};
use crate::mcp::debug::BreakpointRow;
use crate::theme::{palette, text, tokens, widgets};
use crate::worker::debug::BreakpointAt;

/// The configured debug profiles and the master switch, published into egui
/// memory by the app each frame (the tab does not hold `Settings`).
#[derive(Debug, Clone, Default)]
pub struct DebugSettings {
    pub enabled: bool,
    /// Names of the configured profiles (`--debug-profile` names only).
    pub profiles: Vec<String>,
}

fn settings_id() -> egui::Id {
    egui::Id::unique("zword.debug.settings")
}

/// Publish the Settings the Debug view needs to start a profile.
pub fn publish_settings(ctx: &egui::Context, settings: &crate::model::Settings) {
    let profiles = settings
        .debug_profiles
        .iter()
        .filter(|profile| profile.validate().is_ok())
        .map(|profile| profile.name.clone())
        .collect();
    ctx.data_mut(|data| {
        data.insert_temp(
            settings_id(),
            DebugSettings {
                enabled: settings.debug_enabled,
                profiles,
            },
        );
    });
}

fn settings(ctx: &egui::Context) -> DebugSettings {
    ctx.data(|data| data.get_temp::<DebugSettings>(settings_id()))
        .unwrap_or_default()
}

/// The Debug view's inputs, kept across frames in `Details`.
#[derive(Debug, Clone)]
pub struct DebugViewState {
    /// The selected profile name (one of the configured ones).
    pub profile: String,
    /// A socket file name (Unix hosts); takes over the profile when not empty.
    pub socket: String,
    /// The run-time address of the binary's lowest segment, for servers that
    /// report no load address (0x…, optional).
    pub load_address: String,
    /// Advance to the module entry after connecting.
    pub advance: bool,
    /// The breakpoint location the user types: a function name or an address.
    pub breakpoint: String,
    /// Hardware breakpoint instead of a software one.
    pub hardware: bool,
    /// A condition for the next breakpoint set (`rax == 0x1234`); empty sets
    /// the breakpoint unconditionally.
    pub condition: String,
    /// Watch expressions evaluated against the observed registers.
    pub watch_exprs: Vec<String>,
    pub watch_input: String,
    /// Breakpoints set through this view, kept so the binary's saved plan
    /// can set them again when a session opens (and shown before that).
    pub planned: Vec<PlannedBreakpoint>,
    /// A data watchpoint: address, kind (write/read/access) and byte length.
    pub watch_address: String,
    pub watch_kind: String,
    pub watch_length: String,
    pub memory_address: String,
    pub memory_length: String,
    pub write_address: String,
    pub write_hex: String,
    pub register_name: String,
    pub register_value: String,
    /// Function name or address for an emulation run.
    pub emulate_function: String,
    /// Its arguments, split on whitespace (`str:`, `wstr:`, `hex:`, `buf:`, integers).
    pub emulate_args: String,
    /// Stop at this static address (`emulate_until`); empty runs to return.
    pub emulate_until: String,
    /// Which hit of the until address to stop at.
    pub emulate_hit: String,
    /// Views `ADDR:LEN` read at the until stop.
    pub emulate_show: String,
    /// The rows scroll to the last fit.
    pub scroll_memory: bool,
}

impl Default for DebugViewState {
    fn default() -> Self {
        Self {
            profile: String::new(),
            socket: String::new(),
            load_address: String::new(),
            advance: false,
            breakpoint: String::new(),
            hardware: false,
            condition: String::new(),
            watch_exprs: Vec::new(),
            watch_input: String::new(),
            planned: Vec::new(),
            watch_address: String::new(),
            watch_kind: "write".into(),
            watch_length: "8".into(),
            memory_address: String::new(),
            memory_length: "64".into(),
            write_address: String::new(),
            write_hex: String::new(),
            register_name: String::new(),
            register_value: String::new(),
            emulate_function: String::new(),
            emulate_args: String::new(),
            emulate_until: String::new(),
            emulate_hit: "1".into(),
            emulate_show: String::new(),
            scroll_memory: false,
        }
    }
}

impl DebugViewState {
    /// The memory read length typed, clamped to what the engine accepts.
    fn memory_length(&self) -> usize {
        self.memory_length
            .trim()
            .parse::<usize>()
            .unwrap_or(64)
            .clamp(1, MAX_MEMORY_READ)
    }

    /// The watchpoint length typed, one of the engine's sizes (1, 2, 4, 8).
    pub fn watch_length(&self) -> u64 {
        match self.watch_length.trim().parse::<u64>() {
            Ok(1) => 1,
            Ok(2) => 2,
            Ok(4) => 4,
            _ => 8,
        }
    }

    /// The persistent plan this view holds (saved with the tab's workspace).
    pub fn plan(&self) -> DebugPlan {
        DebugPlan {
            profile: self.profile.clone(),
            socket: self.socket.clone(),
            load_address: self.load_address.clone(),
            advance: self.advance,
            hardware: self.hardware,
            watch_kind: self.watch_kind.clone(),
            watch_length: self.watch_length.clone(),
            breakpoints: self.planned.clone(),
            watches: self.watch_exprs.clone(),
        }
    }

    /// Restore a saved plan into the view's inputs; an empty watch kind or
    /// length keeps the defaults.
    pub fn apply_plan(&mut self, plan: &DebugPlan) {
        self.profile = plan.profile.clone();
        self.socket = plan.socket.clone();
        self.load_address = plan.load_address.clone();
        self.advance = plan.advance;
        self.hardware = plan.hardware;
        if !plan.watch_kind.trim().is_empty() {
            self.watch_kind = plan.watch_kind.clone();
        }
        if !plan.watch_length.trim().is_empty() {
            self.watch_length = plan.watch_length.clone();
        }
        self.planned = plan.breakpoints.clone();
        self.watch_exprs = plan.watches.clone();
    }

    /// Record a planned breakpoint, replacing one at the same kind, length
    /// and normalized location.
    pub fn plan_breakpoint(
        &mut self,
        kind: &str,
        at: &BreakpointAt,
        length: Option<u64>,
        condition: &str,
    ) {
        let key = crate::debug::location_key(at);
        self.planned.retain(|entry| {
            !(entry.kind == kind
                && entry.length == length
                && crate::debug::location_key(&entry.at) == key)
        });
        if !crate::debug::at_text(at).trim().is_empty() {
            self.planned.push(PlannedBreakpoint {
                kind: kind.to_owned(),
                at: at.clone(),
                length,
                condition: condition.trim().to_owned(),
            });
        }
    }

    /// Remove the planned breakpoint at this kind, length and normalized
    /// location.
    pub fn unplan_breakpoint(&mut self, kind: &str, at: &BreakpointAt, length: Option<u64>) {
        let key = crate::debug::location_key(at);
        self.planned.retain(|entry| {
            !(entry.kind == kind
                && entry.length == length
                && crate::debug::location_key(&entry.at) == key)
        });
    }
}

/// The engine's largest memory read (matches `MAX_MEMORY_READ` in the engine).
pub const MAX_MEMORY_READ: usize = 4096;

/// What the view asks the tab to do.
#[derive(Debug, Clone, PartialEq)]
pub enum DebugAction {
    Open {
        profile: Option<String>,
        socket: Option<String>,
        load_address: Option<String>,
        advance: bool,
    },
    Close {
        kill: bool,
    },
    Run {
        action: String,
    },
    /// Read stop, registers, threads, breakpoints and state again.
    Refresh,
    SetBreakpoint {
        kind: String,
        at: BreakpointAt,
        length: Option<u64>,
        condition: String,
    },
    ClearBreakpoint {
        kind: String,
        at: BreakpointAt,
        length: Option<u64>,
    },
    /// Forget a planned breakpoint while no session is open.
    RemovePlanned {
        index: usize,
    },
    /// Move the code views back to the stop at this history index.
    FollowStop {
        index: usize,
    },
    /// Move the code views to the inferred mapping of this stack frame.
    FollowFrame {
        index: usize,
    },
    ReadMemory {
        address: String,
        length: usize,
    },
    WriteMemory {
        address: String,
        hex: String,
    },
    WriteRegister {
        name: String,
        value: String,
    },
    /// Run `emulate_function` or `emulate_until` for the typed function.
    Emulate {
        function: String,
        args: Vec<String>,
        until: Option<String>,
        hit: u64,
        show: Vec<String>,
    },
    /// Move the code views to a static address of the emulation report.
    FollowEmulate {
        address: u64,
    },
}

/// Parse a typed location into a breakpoint target: `0x…` or hex digits are
/// a static address, anything else a function name.
pub fn breakpoint_target(input: &str) -> Option<BreakpointAt> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(address) = parse_hex(trimmed) {
        return Some(BreakpointAt::Static(format!("0x{address:x}")));
    }
    Some(BreakpointAt::Function(trimmed.to_owned()))
}

/// Parse a typed watchpoint address: `0x…` or bare hex digits, a static
/// address in the stored binary.
pub fn watchpoint_target(input: &str) -> Option<BreakpointAt> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return None;
    }
    parse_hex(trimmed).map(|address| BreakpointAt::Static(format!("0x{address:x}")))
}

/// Clear a listed breakpoint by the form the engine listed it in.
fn row_target(row: &BreakpointRow) -> Option<BreakpointAt> {
    if let Some(function) = &row.function
        && !function.is_empty()
    {
        return Some(BreakpointAt::Function(function.clone()));
    }
    if let Some(address) = row.static_address {
        return Some(BreakpointAt::Static(format!("0x{address:x}")));
    }
    row.address
        .map(|address| BreakpointAt::Address(format!("0x{address:x}")))
}

/// Accept `0x…` hex or a bare all-digit address (e.g. `140001230`).
/// Bare strings with letters are left to function-name resolution.
fn parse_hex(input: &str) -> Option<u64> {
    if let Some(digits) = input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
    {
        return u64::from_str_radix(digits, 16).ok();
    }
    if !input.is_empty() && input.bytes().all(|byte| byte.is_ascii_digit()) {
        return u64::from_str_radix(input, 16).ok();
    }
    None
}

/// Draw the Debug view and return what the user asked for.
pub fn show(
    ui: &mut Ui,
    session: &DebugSession,
    view: &mut DebugViewState,
    binary_loaded: bool,
) -> Option<DebugAction> {
    let settings = settings(ui.ctx());
    let mut action = None;

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            status_line(ui, session);
            if !settings.enabled {
                crate::overview::warning_line(
                    ui,
                    "Dynamic debugging is off. Turn on Settings > Debug \
                     (starts zword-mcp with --enable-debugger), then reopen this tab.",
                );
            }
            if let Some(error) = &session.error {
                crate::overview::error_line(ui, error);
            }
            if let Some(notice) = &session.notice {
                ui.label(text::ui(notice));
            }
            if let Some(ended) = &session.ended {
                ui.label(text::caption(ended));
            }

            ui.add_space(tokens::S3);
            if session.open() {
                controls(ui, session, &mut action);
            } else {
                connect(ui, session, view, &settings, &mut action);
            }
            ui.add_space(tokens::S3);
            mapping_section(ui, session);
            ui.add_space(tokens::S3);
            frames_section(ui, session, &mut action);
            ui.add_space(tokens::S3);
            history_section(ui, session, &mut action);
            ui.add_space(tokens::S3);
            breakpoints_section(ui, session, view, &mut action);
            ui.add_space(tokens::S3);
            watch_section(ui, session, view);
            ui.add_space(tokens::S3);
            observed_section(ui, session, view, &mut action);
            ui.add_space(tokens::S3);
            emulate_section(ui, session, view, binary_loaded, &mut action);
            ui.add_space(tokens::S3);
            console_section(ui, session);
        });
    action
}

fn status_line(ui: &mut Ui, session: &DebugSession) {
    ui.horizontal(|ui| {
        ui.label(text::subheader("Debug"));
        if let Some(call) = session.pending {
            ui.spinner();
            ui.label(text::caption(format!("{}…", call.label())));
        }
        if let Some(connection) = &session.connection {
            ui.label(text::caption(format!(
                "{} · {} · {}",
                connection.state, connection.transport, connection.architecture
            )));
            if let Some(slide) = &connection.slide {
                ui.label(text::caption(format!("slide {slide}")));
            }
        } else if !session.open() {
            ui.label(text::caption("not connected"));
        }
    });
}

fn connect(
    ui: &mut Ui,
    session: &DebugSession,
    view: &mut DebugViewState,
    settings: &DebugSettings,
    action: &mut Option<DebugAction>,
) {
    ui.label(text::caption(
        "Connect a process through a configured GDB RSP server",
    ));
    ui.horizontal(|ui| {
        ui.label(text::caption("Profile"));
        egui::ComboBox::from_id_salt("zword-debug-profile")
            .selected_text(if view.profile.is_empty() {
                "—".to_owned()
            } else {
                view.profile.clone()
            })
            .show_ui(ui, |ui| {
                for profile in &settings.profiles {
                    ui.selectable_value(&mut view.profile, profile.clone(), profile);
                }
            });
        if settings.profiles.is_empty() {
            ui.label(text::caption("none in Settings > Debug"));
        }
    });
    ui.horizontal_wrapped(|ui| {
        ui.label(text::caption("Socket file"));
        ui.add(
            egui::TextEdit::singleline(&mut view.socket)
                .hint_text(text::caption("optional, Unix hosts"))
                .desired_width(200.0),
        );
        ui.checkbox(&mut view.advance, text::caption("advance to module entry"));
    });
    ui.horizontal(|ui| {
        ui.label(text::caption("Load address"));
        ui.add(
            egui::TextEdit::singleline(&mut view.load_address)
                .hint_text(text::caption("optional, 0x… lowest segment"))
                .desired_width(200.0),
        )
        .on_hover_text(
            "Run-time address of the binary's lowest segment, for a server \
             that reports no load address (e.g. a PE target)",
        );
    });
    let ready = view.socket.trim().is_empty() && settings.profiles.contains(&view.profile)
        || !view.socket.trim().is_empty();
    let can_open = settings.enabled && ready && !session.busy();
    if ui
        .add_enabled(can_open, widgets::primary("Open"))
        .on_disabled_hover_text(
            "Enable Settings > Debug, pick a configured profile, and wait for a reply",
        )
        .clicked()
    {
        let socket = (!view.socket.trim().is_empty()).then(|| view.socket.trim().to_owned());
        let load_address =
            (!view.load_address.trim().is_empty()).then(|| view.load_address.trim().to_owned());
        *action = Some(DebugAction::Open {
            profile: if socket.is_none() {
                Some(view.profile.clone())
            } else {
                None
            },
            socket,
            load_address,
            advance: view.advance,
        });
    }
}

fn controls(ui: &mut Ui, session: &DebugSession, action: &mut Option<DebugAction>) {
    let busy = session.busy();
    let running = session.running();
    ui.horizontal(|ui| {
        if ui
            .add_enabled(!busy && !running, widgets::action("Continue"))
            .clicked()
        {
            *action = Some(DebugAction::Run {
                action: "continue".into(),
            });
        }
        if ui
            .add_enabled(!busy && !running, widgets::action("Step"))
            .clicked()
        {
            *action = Some(DebugAction::Run {
                action: "step".into(),
            });
        }
        if ui
            .add_enabled(running, widgets::action("Interrupt"))
            .clicked()
        {
            *action = Some(DebugAction::Run {
                action: "interrupt".into(),
            });
        }
        if ui.add_enabled(!busy, widgets::action("Refresh")).clicked() {
            *action = Some(DebugAction::Refresh);
        }
        if ui
            .add_enabled(!busy, widgets::action("Detach"))
            .on_hover_text("Leave the process running with no debugger attached")
            .clicked()
        {
            *action = Some(DebugAction::Close { kill: false });
        }
        if ui
            .add_enabled(!busy, widgets::action("Kill"))
            .on_hover_text("Kill the attached process")
            .clicked()
        {
            *action = Some(DebugAction::Close { kill: true });
        }
    });
    if let Some(stops) = session.connection.as_ref().and_then(|c| c.stops) {
        ui.label(text::caption(format!("{stops} stops")));
    }
}

fn mapping_section(ui: &mut Ui, session: &DebugSession) {
    let Some(stop) = &session.stop else {
        return;
    };
    ui.label(text::subheader("Program counter"));
    let palette = palette();
    ui.horizontal_wrapped(|ui| {
        if let Some(pc) = stop.pc {
            ui.label(text::code(format!("pc 0x{pc:x}")).color(palette.observed));
        }
        if !stop.stop_reason.is_empty() {
            ui.label(text::caption(stop.stop_reason.clone()));
        }
        if !stop.thread.is_empty() {
            ui.label(text::caption(format!("thread {}", stop.thread)));
        }
        if let Some(decoded) = &stop.decoded {
            ui.label(text::code(decoded));
        }
    });
    let Some(mapping) = &stop.mapping else {
        return;
    };
    let inferred = palette.inferred;
    ui.label(text::caption(format!("inferred mapping: {}", mapping.status)).color(inferred));
    if mapping.stored_bytes_match == Some(false) {
        crate::overview::warning_line(
            ui,
            "The stored bytes differ from the live memory at this address; the mapping is inferred only.",
        );
    }
    if let Some(function) = &mapping.function {
        let name = function.name.as_deref().unwrap_or("?");
        let place = match (function.address, function.offset) {
            (Some(address), Some(offset)) => format!(" ({name} at 0x{address:x}+0x{offset:x})"),
            _ => format!(" ({name})"),
        };
        ui.label(text::caption(format!("function{place}")).color(inferred));
    }
    if let Some(line) = &mapping.line {
        let index = line
            .index
            .map(|i| format!(" line {}", i + 1))
            .unwrap_or_default();
        let body = line.text.as_deref().unwrap_or("").trim();
        ui.label(
            text::caption(format!("pseudocode{index} [{}]: {body}", line.status)).color(inferred),
        );
    }
    if let Some(reason) = &mapping.reason {
        ui.label(text::caption(format!("reason: {reason}")).color(inferred));
    }
    if let Some(slide) = &mapping.slide {
        ui.label(text::caption(format!("slide {slide}")).color(inferred));
    }
}

/// The mapped static address of the current program counter, when it maps
/// into the stored binary (the inferred colour, never a run-time address).
fn mapped_static_address(session: &DebugSession) -> Option<u64> {
    session
        .stop
        .as_ref()
        .and_then(|stop| stop.mapping.as_ref())
        .filter(|mapping| mapping.status == "mapped")
        .and_then(|mapping| mapping.static_address)
}

fn frames_section(ui: &mut Ui, session: &DebugSession, action: &mut Option<DebugAction>) {
    if session.frames.frames.is_empty() {
        return;
    }
    let palette = palette();
    ui.collapsing(
        text::subheader(format!("Call stack ({})", session.frames.frames.len())),
        |ui| {
            ui.label(
                text::caption(
                    "Approximate: frame pointer chain and stack scan, not CFI unwinding. \
                     Return addresses are observed; mappings are inferred.",
                )
                .color(palette.inferred),
            );
            for (index, frame) in session.frames.frames.iter().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(widgets::small_action("Go"))
                        .on_hover_text("Move the code views to this frame's inferred mapping")
                        .clicked()
                    {
                        *action = Some(DebugAction::FollowFrame { index });
                    }
                    ui.label(text::caption(format!("#{index}")));
                    if let Some(pc) = frame.pc {
                        ui.label(text::code(format!("0x{pc:x}")).color(palette.observed));
                    } else {
                        ui.label(text::code("?").color(palette.observed));
                    }
                    let via = match frame.via.as_str() {
                        "stop" => "stop",
                        "frame_chain" => "frame pointer",
                        "stack_scan" => "stack scan",
                        other => other,
                    };
                    ui.label(text::caption(via).color(palette.observed));
                    if let Some(function) = frame.function_text() {
                        let line = frame
                            .mapping
                            .as_ref()
                            .and_then(|mapping| mapping.line.as_ref())
                            .and_then(|line| line.index)
                            .map(|line| format!(" line {}", line + 1))
                            .unwrap_or_default();
                        let status = frame
                            .mapping
                            .as_ref()
                            .map(|mapping| mapping.status.as_str())
                            .unwrap_or("unmapped");
                        ui.label(
                            text::caption(format!("{function}{line} [{status}]"))
                                .color(palette.inferred),
                        );
                    }
                });
            }
            if !session.frames.partial_reasons.is_empty() {
                for reason in &session.frames.partial_reasons {
                    ui.label(text::caption(reason).color(palette.inferred));
                }
            }
        },
    );
}

fn history_section(ui: &mut Ui, session: &DebugSession, action: &mut Option<DebugAction>) {
    if session.history.is_empty() {
        return;
    }
    let palette = palette();
    ui.collapsing(
        text::subheader(format!("Stops ({})", session.history.len())),
        |ui| {
            for (index, entry) in session.history.iter().enumerate().rev() {
                ui.horizontal(|ui| {
                    if ui
                        .add(widgets::small_action("Go"))
                        .on_hover_text("Move the code views to this stop")
                        .clicked()
                    {
                        *action = Some(DebugAction::FollowStop { index });
                    }
                    if let Some(sequence) = entry.sequence {
                        ui.label(text::caption(format!("#{sequence}")));
                    }
                    let pc = match entry.pc {
                        Some(pc) => format!("0x{pc:x}"),
                        None => "?".into(),
                    };
                    ui.label(text::code(pc).color(palette.observed));
                    ui.label(text::caption(entry.reason.clone()));
                    if let Some(function) = &entry.function {
                        let line = entry
                            .line_index
                            .map(|line| format!(" line {}", line + 1))
                            .unwrap_or_default();
                        ui.label(
                            text::caption(format!("{function}{line} [{}]", entry.mapping_status))
                                .color(palette.inferred),
                        );
                    } else if !entry.mapping_status.is_empty() {
                        ui.label(
                            text::caption(format!("[{}]", entry.mapping_status))
                                .color(palette.inferred),
                        );
                    }
                });
            }
        },
    );
}

fn breakpoints_section(
    ui: &mut Ui,
    session: &DebugSession,
    view: &mut DebugViewState,
    action: &mut Option<DebugAction>,
) {
    let listed = session.breakpoints.breakpoints.len() + session.breakpoints.watchpoints.len();
    let planned = if session.open() {
        0
    } else {
        view.planned.len()
    };
    ui.label(text::subheader(format!(
        "Breakpoints ({})",
        listed + planned
    )));
    let open = session.open() && !session.busy();
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut view.breakpoint)
                .hint_text(text::caption("function or 0xaddress"))
                .desired_width(180.0),
        );
        ui.checkbox(&mut view.hardware, text::caption("hardware"));
        let target = breakpoint_target(&view.breakpoint);
        let kind = if view.hardware {
            "hardware"
        } else {
            "software"
        };
        if ui
            .add_enabled(open && target.is_some(), widgets::small_action("Set"))
            .clicked()
            && let Some(at) = target.clone()
        {
            *action = Some(DebugAction::SetBreakpoint {
                kind: kind.into(),
                at,
                length: None,
                condition: view.condition.trim().to_owned(),
            });
        }
        if ui
            .add_enabled(open && target.is_some(), widgets::small_action("Clear"))
            .clicked()
            && let Some(at) = target
        {
            *action = Some(DebugAction::ClearBreakpoint {
                kind: kind.into(),
                at,
                length: None,
            });
        }
        if let Some(address) = mapped_static_address(session)
            && ui
                .add(widgets::small_action("Use PC"))
                .on_hover_text("Put the mapped static address of the program counter here")
                .clicked()
        {
            view.breakpoint = format!("0x{address:x}");
        }
    });
    ui.horizontal_wrapped(|ui| {
        ui.label(text::caption("Condition"));
        ui.add(
            egui::TextEdit::singleline(&mut view.condition)
                .hint_text(text::caption("optional, e.g. rax == 0x1234"))
                .desired_width(220.0),
        )
        .on_hover_text(
            "A breakpoint set with a condition stops only when the expression \
             is true over the stop's registers; otherwise the target continues",
        );
    });
    ui.horizontal_wrapped(|ui| {
        ui.label(text::caption("Watchpoint"));
        ui.add(
            egui::TextEdit::singleline(&mut view.watch_address)
                .hint_text(text::caption("0xaddress"))
                .desired_width(110.0),
        );
        egui::ComboBox::from_id_salt("zword-debug-watch-kind")
            .selected_text(view.watch_kind.clone())
            .show_ui(ui, |ui| {
                for kind in ["write", "read", "access"] {
                    ui.selectable_value(&mut view.watch_kind, kind.to_owned(), kind);
                }
            });
        let length = view.watch_length();
        egui::ComboBox::from_id_salt("zword-debug-watch-length")
            .selected_text(format!("{length} bytes"))
            .show_ui(ui, |ui| {
                for n in [1u64, 2, 4, 8] {
                    ui.selectable_value(
                        &mut view.watch_length,
                        n.to_string(),
                        format!("{n} bytes"),
                    );
                }
            });
        let target = watchpoint_target(&view.watch_address);
        if ui
            .add_enabled(open && target.is_some(), widgets::small_action("Set"))
            .on_hover_text("Set a data watchpoint at this static address")
            .clicked()
            && let Some(at) = target.clone()
        {
            *action = Some(DebugAction::SetBreakpoint {
                kind: view.watch_kind.clone(),
                at,
                length: Some(length),
                condition: view.condition.trim().to_owned(),
            });
        }
        if ui
            .add_enabled(open && target.is_some(), widgets::small_action("Clear"))
            .clicked()
            && let Some(at) = target
        {
            *action = Some(DebugAction::ClearBreakpoint {
                kind: view.watch_kind.clone(),
                at,
                length: Some(length),
            });
        }
        if let Some(address) = mapped_static_address(session)
            && ui
                .add(widgets::small_action("Use PC"))
                .on_hover_text("Put the mapped static address of the program counter here")
                .clicked()
        {
            view.watch_address = format!("0x{address:x}");
        }
    });
    if let Some(reason) = session
        .partial_reasons
        .iter()
        .find(|reason| reason.contains("breakpoint"))
    {
        ui.label(text::caption(format!("partial: {reason}")));
    }
    for row in &session.breakpoints.breakpoints {
        breakpoint_row(ui, session, row, open, action);
    }
    for row in &session.breakpoints.watchpoints {
        breakpoint_row(ui, session, row, open, action);
    }
    for row in &session.breakpoints.pending {
        ui.label(text::caption(format!(
            "pending {}",
            row.function.as_deref().unwrap_or("?")
        )));
    }
    if !session.open() && !view.planned.is_empty() {
        ui.label(text::caption("planned (set again when a session opens)"));
        let mut remove = None;
        for (index, entry) in view.planned.iter().enumerate() {
            ui.horizontal_wrapped(|ui| {
                ui.label(text::code(entry.place()));
                if !entry.kind.trim().is_empty() {
                    ui.label(text::caption(entry.kind.clone()));
                }
                if let Some(length) = entry.length {
                    ui.label(text::caption(format!("{length} bytes")));
                }
                if !entry.condition.trim().is_empty() {
                    ui.label(text::caption(format!("if {}", entry.condition.trim())));
                }
                if ui
                    .add(widgets::small_action("×"))
                    .on_hover_text("Forget this planned breakpoint")
                    .clicked()
                {
                    remove = Some(index);
                }
            });
        }
        if let Some(index) = remove {
            *action = Some(DebugAction::RemovePlanned { index });
        }
    }
}

fn breakpoint_row(
    ui: &mut Ui,
    session: &DebugSession,
    row: &BreakpointRow,
    open: bool,
    action: &mut Option<DebugAction>,
) {
    ui.horizontal_wrapped(|ui| {
        let place = match (row.function.as_deref(), row.address.or(row.static_address)) {
            (Some(function), Some(address)) => format!("{function} @ 0x{address:x}"),
            (Some(function), None) => function.to_owned(),
            (None, Some(address)) => format!("0x{address:x}"),
            (None, None) => "?".into(),
        };
        ui.label(text::code(place));
        ui.label(text::caption(row.kind.clone()));
        if let Some(length) = row.length {
            ui.label(text::caption(format!("{length} bytes")));
        }
        if let Some(condition) = session.condition_for_row(row) {
            ui.label(text::caption(format!("if {condition}")));
        }
        if ui
            .add_enabled(open, widgets::small_action("×"))
            .on_hover_text("Clear this breakpoint")
            .clicked()
            && let Some(at) = row_target(row)
        {
            *action = Some(DebugAction::ClearBreakpoint {
                kind: if row.kind.is_empty() {
                    "software".into()
                } else {
                    row.kind.clone()
                },
                at,
                length: row.length,
            });
        }
    });
}

fn watch_section(ui: &mut Ui, session: &DebugSession, view: &mut DebugViewState) {
    ui.label(text::subheader("Watch"));
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut view.watch_input)
                .hint_text(text::caption("register or expression, e.g. rax + 1"))
                .desired_width(200.0),
        );
        let ready = !view.watch_input.trim().is_empty()
            && crate::debug_expr::check(view.watch_input.trim()).is_ok();
        if ui
            .add_enabled(ready, widgets::small_action("Add"))
            .on_hover_text("Evaluate this expression over the observed registers at each stop")
            .clicked()
        {
            let expr = view.watch_input.trim().to_owned();
            if !view.watch_exprs.contains(&expr) {
                view.watch_exprs.push(expr);
            }
            view.watch_input.clear();
        }
    });
    if view.watch_exprs.is_empty() {
        return;
    }
    let stop_registers = session
        .stop
        .as_ref()
        .map(|stop| stop.registers.as_slice())
        .unwrap_or(&[]);
    let registers: &[(String, String)] = if stop_registers.is_empty() {
        &session.registers
    } else {
        stop_registers
    };
    let palette = palette();
    let mut remove = None;
    for (index, expr) in view.watch_exprs.iter().enumerate() {
        ui.horizontal_wrapped(|ui| {
            if ui
                .add(widgets::small_action("×"))
                .on_hover_text("Remove this watch")
                .clicked()
            {
                remove = Some(index);
            }
            ui.label(text::code(expr.clone()));
            if registers.is_empty() {
                ui.label(text::caption("— (no registers observed yet)"));
                return;
            }
            match crate::debug_expr::evaluate(expr, registers) {
                Ok(value) => {
                    ui.label(
                        text::code(crate::debug_expr::formatted(value)).color(palette.observed),
                    );
                }
                Err(error) => {
                    ui.label(text::caption(error));
                }
            }
        });
    }
    if let Some(index) = remove {
        view.watch_exprs.remove(index);
    }
}

fn observed_section(
    ui: &mut Ui,
    session: &DebugSession,
    view: &mut DebugViewState,
    action: &mut Option<DebugAction>,
) {
    let palette = palette();
    let open = session.open() && !session.busy();

    let registers = if session.registers.is_empty() {
        session
            .stop
            .as_ref()
            .map(|stop| stop.registers.clone())
            .unwrap_or_default()
    } else {
        session.registers.clone()
    };
    if !registers.is_empty() {
        ui.collapsing(
            text::subheader(format!("Registers ({})", registers.len())),
            |ui| {
                egui::Grid::new("zword-debug-registers")
                    .num_columns(3)
                    .spacing([tokens::S5, tokens::S1])
                    .show(ui, |ui| {
                        for (name, value) in registers.iter().take(64) {
                            ui.label(text::code(name.clone()));
                            ui.label(text::code(value.clone()).color(palette.observed));
                            if ui
                                .add(widgets::small_action("Use"))
                                .on_hover_text("Put this register in the write fields")
                                .clicked()
                            {
                                view.register_name = name.clone();
                                view.register_value = value.clone();
                            }
                            ui.end_row();
                        }
                    });
            },
        );
    }
    ui.horizontal(|ui| {
        ui.label(text::caption("Write register"));
        ui.add(
            egui::TextEdit::singleline(&mut view.register_name)
                .hint_text(text::caption("name"))
                .desired_width(70.0),
        );
        ui.add(
            egui::TextEdit::singleline(&mut view.register_value)
                .hint_text(text::caption("value"))
                .desired_width(110.0),
        );
        let ready =
            open && !view.register_name.trim().is_empty() && !view.register_value.trim().is_empty();
        if ui
            .add_enabled(ready, widgets::small_action("Write"))
            .clicked()
        {
            *action = Some(DebugAction::WriteRegister {
                name: view.register_name.trim().to_owned(),
                value: view.register_value.trim().to_owned(),
            });
        }
    });

    ui.add_space(tokens::S2);
    ui.horizontal(|ui| {
        ui.label(text::subheader("Memory"));
        ui.add(
            egui::TextEdit::singleline(&mut view.memory_address)
                .hint_text(text::caption("0xaddress"))
                .desired_width(120.0),
        );
        ui.add(
            egui::TextEdit::singleline(&mut view.memory_length)
                .hint_text(text::caption("bytes"))
                .desired_width(50.0),
        );
        if ui
            .add_enabled(
                open && !view.memory_address.trim().is_empty(),
                widgets::small_action("Read"),
            )
            .clicked()
        {
            *action = Some(DebugAction::ReadMemory {
                address: view.memory_address.trim().to_owned(),
                length: view.memory_length(),
            });
        }
        if let Some(pc) = session.stop.as_ref().and_then(|stop| stop.pc)
            && ui.add(widgets::small_action("Use PC")).clicked()
        {
            view.memory_address = format!("0x{pc:x}");
        }
    });
    if let Some(memory) = &session.memory {
        ui.label(text::caption(format!(
            "0x{:x} ({} of {} bytes)",
            memory.address.unwrap_or_default(),
            memory.length,
            memory.requested
        )));
        ui.label(text::code(memory.hex.clone()).color(palette.observed));
        if !memory.ascii.is_empty() {
            ui.label(text::code(memory.ascii.clone()).color(palette.observed));
        }
    }
    ui.horizontal(|ui| {
        ui.label(text::caption("Write memory"));
        ui.add(
            egui::TextEdit::singleline(&mut view.write_address)
                .hint_text(text::caption("0xaddress"))
                .desired_width(110.0),
        );
        ui.add(
            egui::TextEdit::singleline(&mut view.write_hex)
                .hint_text(text::caption("90 90 …"))
                .desired_width(150.0),
        );
        let ready =
            open && !view.write_address.trim().is_empty() && !view.write_hex.trim().is_empty();
        if ui
            .add_enabled(ready, widgets::small_action("Write"))
            .clicked()
        {
            *action = Some(DebugAction::WriteMemory {
                address: view.write_address.trim().to_owned(),
                hex: view.write_hex.trim().to_owned(),
            });
        }
    });
    if let Some(change) = &session.caller_change {
        ui.label(text::caption(change).color(palette.observed));
    }

    if session.threads.total > 0 || !session.threads.threads.is_empty() {
        ui.add_space(tokens::S2);
        ui.collapsing(
            text::subheader(format!("Threads ({})", session.threads.total)),
            |ui| {
                for row in &session.threads.threads {
                    ui.horizontal(|ui| {
                        ui.label(text::code(row.id.clone()).color(palette.observed));
                        if row.stop_thread {
                            ui.label(text::caption("stopped"));
                        }
                        if let Some(pc) = row.pc {
                            ui.label(text::code(format!("0x{pc:x}")));
                        }
                    });
                }
            },
        );
    }
}

/// Whitespace-separated arguments, keeping quoted runs together.
fn split_arguments(text: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    for ch in text.chars() {
        match (quote, ch) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => current.push(c),
            (None, '"' | '\'') => quote = Some(ch),
            (None, c) if c.is_whitespace() => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            (None, c) => current.push(c),
        }
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

fn emulate_section(
    ui: &mut Ui,
    session: &DebugSession,
    view: &mut DebugViewState,
    binary_loaded: bool,
    action: &mut Option<DebugAction>,
) {
    let palette = palette();
    ui.collapsing(text::subheader("Simulation"), |ui| {
        ui.label(
            text::caption(
                "Run a function in zword's lifted emulator. Every value is inferred from the \
                 model of the code, not observed from a process.",
            )
            .color(palette.inferred),
        );
        ui.horizontal(|ui| {
            ui.label(text::caption("Function"));
            ui.add(
                egui::TextEdit::singleline(&mut view.emulate_function)
                    .hint_text(text::caption("name or 0xaddress"))
                    .desired_width(160.0),
            );
        });
        ui.horizontal(|ui| {
            ui.label(text::caption("Args"));
            ui.add(
                egui::TextEdit::singleline(&mut view.emulate_args)
                    .hint_text(text::caption("42 str:text buf:16"))
                    .desired_width(220.0),
            );
        });
        ui.horizontal(|ui| {
            ui.label(text::caption("Until"));
            ui.add(
                egui::TextEdit::singleline(&mut view.emulate_until)
                    .hint_text(text::caption("0xaddress"))
                    .desired_width(120.0),
            );
            ui.label(text::caption("Hit"));
            ui.add(egui::TextEdit::singleline(&mut view.emulate_hit).desired_width(36.0));
            ui.label(text::caption("Show"));
            ui.add(
                egui::TextEdit::singleline(&mut view.emulate_show)
                    .hint_text(text::caption("arg:0:16 reg:rax:8"))
                    .desired_width(140.0),
            );
        });
        let function = view.emulate_function.trim().to_owned();
        let until = view.emulate_until.trim().to_owned();
        let until = (!until.is_empty()).then_some(until);
        let ready = binary_loaded && !function.is_empty() && !session.busy();
        ui.horizontal(|ui| {
            if ui
                .add_enabled(ready, widgets::small_action("Run"))
                .on_hover_text("emulate_function: run until it returns")
                .clicked()
            {
                *action = Some(DebugAction::Emulate {
                    function: function.clone(),
                    args: split_arguments(&view.emulate_args),
                    until: None,
                    hit: 1,
                    show: Vec::new(),
                });
            }
            if ui
                .add_enabled(ready && until.is_some(), widgets::small_action("Run to"))
                .on_hover_text("emulate_until: stop at the Until address")
                .clicked()
            {
                *action = Some(DebugAction::Emulate {
                    function,
                    args: split_arguments(&view.emulate_args),
                    until,
                    hit: view.emulate_hit.trim().parse().unwrap_or(1),
                    show: split_arguments(&view.emulate_show),
                });
            }
        });
        let Some(report) = &session.emulate else {
            return;
        };
        widgets::rule(ui);
        let place = match (report.function_address, report.function_name.as_str()) {
            (Some(address), name) if !name.is_empty() => format!("{name} at 0x{address:x}"),
            (Some(address), _) => format!("0x{address:x}"),
            (None, name) if !name.is_empty() => name.to_owned(),
            _ => "?".into(),
        };
        ui.label(
            text::code(format!(
                "stop {} · {} instructions · {place}",
                report.stop_reason, report.instructions
            ))
            .color(palette.inferred),
        );
        if let Some(at) = report.stop_at {
            ui.label(text::code(format!("at 0x{at:x}")).color(palette.inferred));
        }
        if !report.stop_detail.is_empty() {
            ui.label(text::caption(report.stop_detail.clone()).color(palette.inferred));
        }
        if let Some(returned) = report.returned {
            let printed = report
                .returned_text
                .as_deref()
                .map(|printed| format!(" \"{printed}\""))
                .unwrap_or_default();
            ui.label(
                text::code(format!(
                    "return 0x{returned:x} ({}){printed}",
                    returned as i64
                ))
                .color(palette.inferred),
            );
        }
        if !report.message.is_empty() {
            crate::overview::warning_line(ui, &report.message);
        }
        for reason in &report.partial_reasons {
            ui.label(text::caption(format!("partial: {reason}")).color(palette.inferred));
        }
        if !report.calls.is_empty() {
            ui.collapsing(
                text::subheader(format!("Calls ({})", report.calls_total)),
                |ui| {
                    for call in report.calls.iter().take(64) {
                        ui.horizontal_wrapped(|ui| {
                            if let Some(address) = call.at.or(call.target)
                                && ui
                                    .add(widgets::small_action("Go"))
                                    .on_hover_text("Open this address in the code views")
                                    .clicked()
                            {
                                *action = Some(DebugAction::FollowEmulate { address });
                            }
                            ui.label(text::caption(format!("d{}", call.depth)));
                            ui.label(text::code(call.label()).color(palette.inferred));
                            if let Some(at) = call.at {
                                ui.label(text::caption(format!("from 0x{at:x}")));
                            }
                            if !call.kind.is_empty() {
                                ui.label(text::caption(call.kind.clone()));
                            }
                            if let Some(returned) = call.returned {
                                ui.label(
                                    text::caption(format!("→ 0x{returned:x}"))
                                        .color(palette.inferred),
                                );
                            }
                        });
                    }
                },
            );
        }
        if !report.memory.is_empty() {
            ui.collapsing(
                text::subheader(format!(
                    "Memory written ({} ranges, {} bytes)",
                    report.memory_total, report.memory_bytes_written
                )),
                |ui| {
                    for row in report.memory.iter().take(32) {
                        let at = row
                            .address
                            .map(|address| format!("0x{address:x}"))
                            .unwrap_or_else(|| "?".into());
                        let text = row.text.as_deref().unwrap_or("");
                        let region = if row.region.is_empty() {
                            String::new()
                        } else {
                            format!(" · {}", row.region)
                        };
                        ui.label(
                            text::code(format!(
                                "{at} · {} bytes{region} · {} {text}",
                                row.length, row.bytes
                            ))
                            .color(palette.inferred),
                        );
                    }
                },
            );
        }
        if !report.registers.is_empty() {
            ui.collapsing(
                text::subheader(format!("Registers ({})", report.registers.len())),
                |ui| {
                    egui::Grid::new("zword-emulate-registers")
                        .num_columns(2)
                        .spacing([tokens::S5, tokens::S1])
                        .show(ui, |ui| {
                            for (name, value) in report.registers.iter().take(64) {
                                ui.label(text::code(name.clone()));
                                ui.label(text::code(value.clone()).color(palette.inferred));
                                ui.end_row();
                            }
                        });
                },
            );
        }
    });
}

fn console_section(ui: &mut Ui, session: &DebugSession) {
    if session.console.is_empty() {
        return;
    }
    ui.label(text::subheader("Console output"));
    ui.label(text::code(session.console.clone()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emulate_arguments_keep_quoted_runs_together() {
        assert_eq!(
            split_arguments("42 str:abc buf:16"),
            ["42", "str:abc", "buf:16"]
        );
        assert_eq!(
            split_arguments(r#"str:"hello world" 0x10"#),
            ["str:hello world", "0x10"]
        );
        assert!(split_arguments("   ").is_empty());
    }

    #[test]
    fn typed_breakpoint_locations_are_static_addresses_or_function_names() {
        assert_eq!(
            breakpoint_target(" 0x140001230 "),
            Some(BreakpointAt::Static("0x140001230".into()))
        );
        assert_eq!(
            breakpoint_target("140001230"),
            Some(BreakpointAt::Static("0x140001230".into()))
        );
        assert_eq!(
            breakpoint_target("decode_header"),
            Some(BreakpointAt::Function("decode_header".into()))
        );
        assert_eq!(breakpoint_target("  "), None);
    }

    #[test]
    fn watchpoint_targets_are_static_addresses_only() {
        assert_eq!(
            watchpoint_target(" 0x140002000 "),
            Some(BreakpointAt::Static("0x140002000".into()))
        );
        assert_eq!(
            watchpoint_target("140002000"),
            Some(BreakpointAt::Static("0x140002000".into()))
        );
        assert_eq!(watchpoint_target("counter"), None);
        assert_eq!(watchpoint_target("  "), None);
        assert_eq!(watchpoint_target("0x1234 0x5678"), None);
    }

    #[test]
    fn watchpoint_length_accepts_the_engine_sizes() {
        let mut view = DebugViewState::default();
        assert_eq!(view.watch_length(), 8);
        view.watch_length = "1".into();
        assert_eq!(view.watch_length(), 1);
        view.watch_length = "2".into();
        assert_eq!(view.watch_length(), 2);
        view.watch_length = "4".into();
        assert_eq!(view.watch_length(), 4);
        view.watch_length = "3".into();
        assert_eq!(view.watch_length(), 8);
        view.watch_length = "junk".into();
        assert_eq!(view.watch_length(), 8);
    }

    #[test]
    fn memory_length_is_clamped_to_the_engine_limit() {
        let mut view = DebugViewState::default();
        assert_eq!(view.memory_length(), 64);
        view.memory_length = "0".into();
        assert_eq!(view.memory_length(), 1);
        view.memory_length = "99999".into();
        assert_eq!(view.memory_length(), MAX_MEMORY_READ);
        view.memory_length = "junk".into();
        assert_eq!(view.memory_length(), 64);
    }

    #[test]
    fn listed_rows_clear_by_the_location_the_engine_listed() {
        let function_row = BreakpointRow {
            address: Some(0x401000),
            static_address: Some(0x401000),
            kind: "software".into(),
            function: Some("main".into()),
            length: None,
        };
        assert_eq!(
            row_target(&function_row),
            Some(BreakpointAt::Function("main".into()))
        );
        let static_row = BreakpointRow {
            address: Some(0x7f1000),
            static_address: Some(0x401000),
            kind: "hardware".into(),
            function: None,
            length: None,
        };
        assert_eq!(
            row_target(&static_row),
            Some(BreakpointAt::Static("0x401000".into()))
        );
        let runtime_row = BreakpointRow {
            address: Some(0x7f1000),
            static_address: None,
            kind: "software".into(),
            function: None,
            length: None,
        };
        assert_eq!(
            row_target(&runtime_row),
            Some(BreakpointAt::Address("0x7f1000".into()))
        );
    }

    #[test]
    fn a_plan_round_trips_the_inputs_breakpoints_and_watches() {
        let mut view = DebugViewState {
            profile: "gdb".into(),
            load_address: "0x140001000".into(),
            advance: true,
            watch_kind: "read".into(),
            watch_length: "4".into(),
            watch_exprs: vec!["rcx + rdx".into()],
            ..DebugViewState::default()
        };
        view.plan_breakpoint(
            "software",
            &BreakpointAt::Static("0x1400014a4".into()),
            None,
            "rcx == 3",
        );
        view.plan_breakpoint(
            "write",
            &BreakpointAt::Static("0x14000c030".into()),
            Some(4),
            "",
        );
        let plan = view.plan();
        assert_eq!(plan.breakpoints.len(), 2);
        assert_eq!(plan.breakpoints[0].condition, "rcx == 3");
        let json = serde_json::to_string(&plan).unwrap();
        let back: DebugPlan = serde_json::from_str(&json).unwrap();
        assert_eq!(back, plan);
        let mut again = DebugViewState::default();
        again.apply_plan(&back);
        assert_eq!(again.profile, "gdb");
        assert_eq!(again.load_address, "0x140001000");
        assert!(again.advance);
        assert_eq!(again.watch_kind, "read");
        assert_eq!(again.watch_length, "4");
        assert_eq!(again.watch_exprs, vec!["rcx + rdx".to_owned()]);
        assert_eq!(again.planned, plan.breakpoints);
        // An empty plan keeps the view's defaults for the watch inputs.
        let mut fresh = DebugViewState::default();
        fresh.apply_plan(&DebugPlan::default());
        assert_eq!(fresh.watch_kind, "write");
        assert_eq!(fresh.watch_length, "8");
    }

    #[test]
    fn planning_replaces_the_same_place_and_unplanning_removes_it() {
        let mut view = DebugViewState::default();
        view.plan_breakpoint(
            "software",
            &BreakpointAt::Static("0x1400014a4".into()),
            None,
            "rax == 1",
        );
        // The same place written differently replaces the old plan entry.
        view.plan_breakpoint(
            "software",
            &BreakpointAt::Static("0X1400014A4".into()),
            None,
            "rax == 2",
        );
        assert_eq!(view.planned.len(), 1);
        assert_eq!(view.planned[0].condition, "rax == 2");
        // A watchpoint at the same address is its own plan entry.
        view.plan_breakpoint(
            "write",
            &BreakpointAt::Static("0x1400014a4".into()),
            Some(4),
            "",
        );
        assert_eq!(view.planned.len(), 2);
        view.unplan_breakpoint(
            "software",
            &BreakpointAt::Static("0x1400014a4".into()),
            None,
        );
        assert_eq!(view.planned.len(), 1);
        assert_eq!(view.planned[0].kind, "write");
        // An empty location is never planned.
        view.plan_breakpoint("software", &BreakpointAt::Function("  ".into()), None, "");
        assert_eq!(view.planned.len(), 1);
        // Function names compare trimmed.
        view.plan_breakpoint("software", &BreakpointAt::Function("main".into()), None, "");
        view.unplan_breakpoint("software", &BreakpointAt::Function(" main ".into()), None);
        assert_eq!(view.planned.len(), 1);
    }
}
