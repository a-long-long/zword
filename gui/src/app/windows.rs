// theme-lint: 0
//! Detached windows: the Agents sidebar, the Log and the graph, each in its
//! own OS window (Window > Agents, Log or Graph in Separate Window).
//!
//! Each is an egui deferred viewport: it repaints on its own, without
//! redrawing the main window. It draws from a copy the main window hands it
//! each frame (shared, not cloned, where the data is large) and hands its
//! clicks back through the same channel; the main window carries them out on
//! its next frame.
//!
//! Where each window was is kept per monitor, in logical points (so a zoom
//! does not move it), in egui's persisted memory. A window opens where it
//! last was on a monitor that is still connected; one whose monitors are all
//! gone comes back centred on the primary monitor at its saved size, and a
//! window (the main one included) left unreachable when a display goes away
//! while the app runs is brought back the same way.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use egui::{Rect, Vec2, ViewportBuilder, ViewportCommand, ViewportId, pos2, vec2};

use super::*;
use crate::mcp::inspection::GraphDocument;
use crate::model::Activity;
use crate::theme::{palette, tokens, widgets};
use crate::views::graph;

/// A pane that can have its own window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Detachable {
    Agents,
    Log,
    Graph,
}

impl Detachable {
    pub(super) const ALL: [Detachable; 3] =
        [Detachable::Agents, Detachable::Log, Detachable::Graph];

    fn index(self) -> usize {
        self as usize
    }

    /// The window's title, and the name its QA shots carry.
    pub(super) fn title(self) -> &'static str {
        match self {
            Detachable::Agents => "Agents",
            Detachable::Log => "Log",
            Detachable::Graph => "Graph",
        }
    }

    pub(super) fn viewport_id(self) -> ViewportId {
        ViewportId::from_hash_of(("zword.window", self.title()))
    }

    /// Content size of a window opened for the first time.
    fn default_size(self) -> Vec2 {
        match self {
            Detachable::Agents => vec2(340.0, 640.0),
            Detachable::Log => vec2(760.0, 360.0),
            Detachable::Graph => vec2(760.0, 600.0),
        }
    }

    fn min_size(self) -> Vec2 {
        match self {
            Detachable::Agents => vec2(240.0, 200.0),
            Detachable::Log | Detachable::Graph => vec2(320.0, 200.0),
        }
    }
}

/// Where a window is: its outer top-left and its content size, in logical
/// points, and the frame around the content (title bar), for keeping the
/// whole window on a monitor.
#[derive(Clone, Copy, Debug, PartialEq, Deserialize, Serialize)]
pub(super) struct Bounds {
    pub(super) x: f32,
    pub(super) y: f32,
    pub(super) width: f32,
    pub(super) height: f32,
    #[serde(default)]
    pub(super) chrome: [f32; 2],
}

impl Bounds {
    /// The window's outer rect.
    pub(super) fn outer(self) -> Rect {
        Rect::from_min_size(
            pos2(self.x, self.y),
            vec2(self.width + self.chrome[0], self.height + self.chrome[1]),
        )
    }

    fn finite(self) -> bool {
        [self.x, self.y, self.width, self.height]
            .iter()
            .chain(&self.chrome)
            .all(|value| value.is_finite())
            && self.width > 0.0
            && self.height > 0.0
    }
}

/// A connected monitor: a stable key, and its rect in logical points.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Monitor {
    pub(super) key: String,
    pub(super) rect: Rect,
    pub(super) primary: bool,
}

/// How much of a window's top edge must be on a monitor for the user to
/// reach it (its title bar, to drag it).
const GRAB: Vec2 = vec2(48.0, 24.0);

/// Room kept between a new window and the main one.
const GAP: f32 = tokens::S4;

/// How far each detachable window's first place steps from the last's.
const CASCADE: f32 = 2.0 * tokens::S6;

/// `bounds` moved and, if need be, shrunk so the whole window is inside
/// `area`.
pub(super) fn clamp_into(bounds: Bounds, area: Rect) -> Bounds {
    let chrome = [
        bounds.chrome[0].clamp(0.0, area.width()),
        bounds.chrome[1].clamp(0.0, area.height()),
    ];
    let width = bounds.width.min(area.width() - chrome[0]).max(1.0);
    let height = bounds.height.min(area.height() - chrome[1]).max(1.0);
    let outer = vec2(width + chrome[0], height + chrome[1]);
    Bounds {
        x: bounds
            .x
            .clamp(area.left(), (area.right() - outer.x).max(area.left())),
        y: bounds
            .y
            .clamp(area.top(), (area.bottom() - outer.y).max(area.top())),
        width,
        height,
        chrome,
    }
}

/// The monitor that shows most of `rect`; none when no monitor shows any.
pub(super) fn monitor_of(rect: Rect, monitors: &[Monitor]) -> Option<&Monitor> {
    monitors
        .iter()
        .map(|monitor| (monitor, monitor.rect.intersect(rect)))
        .filter(|(_, shared)| shared.is_positive())
        .max_by(|a, b| a.1.area().total_cmp(&b.1.area()))
        .map(|(monitor, _)| monitor)
}

/// Whether enough of the window's top edge is on a monitor to grab it.
pub(super) fn reachable(outer: Rect, monitors: &[Monitor]) -> bool {
    let strip = Rect::from_min_size(outer.min, vec2(outer.width(), GRAB.y));
    monitors.iter().any(|monitor| {
        let shared = monitor.rect.intersect(strip);
        shared.width() >= GRAB.x.min(outer.width()) && shared.height() >= GRAB.y / 2.0
    })
}

/// The monitor a window goes to when its own are gone.
fn home(monitors: &[Monitor]) -> Option<&Monitor> {
    monitors
        .iter()
        .find(|monitor| monitor.primary)
        .or_else(|| monitors.first())
}

/// `bounds` centred on `area`, clamped to it.
fn centred(bounds: Bounds, area: Rect) -> Bounds {
    let outer = bounds.outer().size();
    clamp_into(
        Bounds {
            x: area.center().x - outer.x / 2.0,
            y: area.center().y - outer.y / 2.0,
            ..bounds
        },
        area,
    )
}

/// Bounds that bring an unreachable window back: centred on the primary
/// monitor at its size (shrunk to fit). `None` while it is reachable or
/// there is no monitor to bring it to.
pub(super) fn rescue(bounds: Bounds, monitors: &[Monitor]) -> Option<Bounds> {
    if reachable(bounds.outer(), monitors) {
        return None;
    }
    Some(centred(bounds, home(monitors)?.rect))
}

/// Where a window opened for the first time goes: beside the main window
/// (right, else left) on the main window's monitor, else centred on it.
pub(super) fn beside(main: Rect, size: Vec2, monitors: &[Monitor]) -> Option<Bounds> {
    let area = monitor_of(main, monitors).or_else(|| home(monitors))?.rect;
    let bounds = Bounds {
        x: main.right() + GAP,
        y: main.top(),
        width: size.x,
        height: size.y,
        chrome: [0.0, 0.0],
    };
    if area.contains_rect(bounds.outer()) {
        return Some(bounds);
    }
    let left = Bounds {
        x: main.left() - GAP - size.x,
        ..bounds
    };
    if area.contains_rect(left.outer()) {
        return Some(left);
    }
    Some(centred(bounds, main.intersect(area)))
}

/// Where one detachable window lives, kept across launches.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct Placement {
    /// It has its own window (when shown; the Graph window is shown while
    /// this is set).
    pub(super) detached: bool,
    /// The monitor it was last on.
    pub(super) monitor: Option<String>,
    /// Where it was on each monitor it has been on.
    pub(super) bounds: BTreeMap<String, Bounds>,
}

impl Placement {
    /// Note that the window is at `bounds`, on the monitor that shows most
    /// of it. A window on no monitor is not recorded.
    pub(super) fn record(&mut self, bounds: Bounds, monitors: &[Monitor]) {
        if !bounds.finite() {
            return;
        }
        let Some(monitor) = monitor_of(bounds.outer(), monitors) else {
            return;
        };
        self.monitor = Some(monitor.key.clone());
        self.bounds.insert(monitor.key.clone(), bounds);
    }

    /// Where the window opens: where it last was on its monitor; else where
    /// it was on another monitor still connected; else at its last size on
    /// the primary monitor; else `fresh`. Always inside one monitor.
    pub(super) fn place(&self, monitors: &[Monitor], fresh: Option<Bounds>) -> Option<Bounds> {
        let connected = |key: &String| monitors.iter().find(|monitor| &monitor.key == key);
        let last = self
            .monitor
            .as_ref()
            .and_then(|key| Some((connected(key)?, self.bounds.get(key)?)));
        let other = || {
            monitors
                .iter()
                .find_map(|monitor| Some((monitor, self.bounds.get(&monitor.key)?)))
        };
        if let Some((monitor, bounds)) = last.or_else(other) {
            return Some(clamp_into(*bounds, monitor.rect));
        }
        let saved = self
            .monitor
            .as_ref()
            .and_then(|key| self.bounds.get(key))
            .or_else(|| self.bounds.values().next());
        match (saved, home(monitors)) {
            (Some(bounds), Some(monitor)) => Some(centred(*bounds, monitor.rect)),
            _ => fresh.map(|bounds| match monitor_of(bounds.outer(), monitors) {
                Some(monitor) => clamp_into(bounds, monitor.rect),
                None => bounds,
            }),
        }
    }
}

/// Every detachable window's placement.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct Placements {
    pub(super) agents: Placement,
    pub(super) log: Placement,
    pub(super) graph: Placement,
}

impl Placements {
    pub(super) fn get(&self, window: Detachable) -> &Placement {
        match window {
            Detachable::Agents => &self.agents,
            Detachable::Log => &self.log,
            Detachable::Graph => &self.graph,
        }
    }

    pub(super) fn get_mut(&mut self, window: Detachable) -> &mut Placement {
        match window {
            Detachable::Agents => &mut self.agents,
            Detachable::Log => &mut self.log,
            Detachable::Graph => &mut self.graph,
        }
    }
}

fn placements_id() -> egui::Id {
    egui::Id::unique("zword.windows.placements")
}

/// The placements, from egui's persisted memory.
pub(super) fn placements(ctx: &egui::Context) -> Placements {
    ctx.data_mut(|data| data.get_persisted::<Placements>(placements_id()))
        .unwrap_or_default()
}

fn store_placements(ctx: &egui::Context, placements: Placements) {
    ctx.data_mut(|data| data.insert_persisted(placements_id(), placements));
}

/// What passes between the main window and one detached window.
struct Channel<S, A> {
    /// What the window draws, set by the main window.
    shown: S,
    /// What the user did in it, for the main window.
    actions: Vec<A>,
    /// The user closed the window.
    closed: bool,
    /// Where it is now, from its own frames.
    bounds: Option<Bounds>,
}

impl<S: Default, A> Default for Channel<S, A> {
    fn default() -> Self {
        Self {
            shown: S::default(),
            actions: Vec::new(),
            closed: false,
            bounds: None,
        }
    }
}

type Shared<S, A> = Arc<Mutex<Channel<S, A>>>;

fn lock<S, A>(shared: &Shared<S, A>) -> std::sync::MutexGuard<'_, Channel<S, A>> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
struct AgentsShown {
    sessions: Arc<Vec<AgentSession>>,
    /// The tabs the list was built for: an action that names a tab by its
    /// place is dropped once the tabs changed.
    tabs: u64,
    error: Option<String>,
    refreshed: Option<u64>,
    aged: u64,
}

#[derive(Default)]
struct LogShown {
    activity: Arc<Activity>,
    /// Which log the copy is of: its length and newest line's time.
    key: (usize, Option<std::time::SystemTime>),
}

struct GraphShown {
    graph: Result<(Arc<GraphDocument>, Option<u64>, String), String>,
    viewport: graph::GraphViewport,
    /// The graph the viewport was placed for.
    placed: Option<usize>,
}

impl Default for GraphShown {
    fn default() -> Self {
        Self {
            graph: Err(String::new()),
            viewport: graph::GraphViewport::default(),
            placed: None,
        }
    }
}

/// The detached windows' state for this run (not saved).
#[derive(Default)]
struct Runtime {
    agents: Shared<AgentsShown, (u64, AgentsAction)>,
    log: Shared<LogShown, ()>,
    /// Picks carry the graph they were made in.
    graph: Shared<GraphShown, (usize, u64)>,
    /// The builder each open window was opened with, kept while it is open
    /// so a later frame (a zoom, a move) does not move it again.
    open: [Option<ViewportBuilder>; 3],
    monitors: Vec<Monitor>,
    monitors_at: Option<Instant>,
    /// A QA run's move of a detached window was sent.
    #[cfg(feature = "qa")]
    qa_moved: bool,
}

fn runtime(ctx: &egui::Context) -> Arc<Mutex<Runtime>> {
    ctx.data_mut(|data| {
        data.get_temp_mut_or_default::<Arc<Mutex<Runtime>>>(egui::Id::unique("zword.windows"))
            .clone()
    })
}

/// How often the monitor list is read again.
const MONITORS_EVERY: Duration = Duration::from_secs(2);

/// The connected monitors as winit lists them, in logical points.
fn read_monitors(frame: &eframe::Frame) -> Option<Vec<Monitor>> {
    let window = frame.winit_window()?;
    let primary = window.primary_monitor();
    let primary_name = primary.as_ref().and_then(|monitor| monitor.name());
    let primary_at = primary.as_ref().map(|monitor| monitor.position());
    let mut monitors: Vec<Monitor> = window
        .available_monitors()
        .map(|monitor| {
            let scale = monitor.scale_factor();
            let position = monitor.position().to_logical::<f64>(scale);
            let size = monitor.size().to_logical::<f64>(scale);
            let name = monitor.name().unwrap_or_else(|| "Display".to_owned());
            Monitor {
                key: format!("{name} {:.0}x{:.0}", size.width, size.height),
                rect: Rect::from_min_size(
                    pos2(position.x as f32, position.y as f32),
                    vec2(size.width as f32, size.height as f32),
                ),
                primary: primary_at == Some(monitor.position()) && primary_name == monitor.name(),
            }
        })
        .collect();
    // Two of the same display: tell them apart by order.
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for monitor in &mut monitors {
        let count = seen.entry(monitor.key.clone()).or_default();
        *count += 1;
        if *count > 1 {
            monitor.key = format!("{} #{count}", monitor.key);
        }
    }
    Some(monitors)
}

/// A window's bounds as its own frame sees them, in logical points.
fn current_bounds(ui: &Ui) -> Option<Bounds> {
    let zoom = ui.ctx().zoom_factor();
    ui.input(|input| {
        let viewport = input.viewport();
        if viewport.minimized == Some(true)
            || viewport.maximized == Some(true)
            || viewport.fullscreen == Some(true)
        {
            return None;
        }
        let outer = viewport.outer_rect? * zoom;
        let inner = viewport.inner_rect? * zoom;
        Some(Bounds {
            x: outer.left(),
            y: outer.top(),
            width: inner.width(),
            height: inner.height(),
            chrome: [
                (outer.width() - inner.width()).max(0.0),
                (outer.height() - inner.height()).max(0.0),
            ],
        })
    })
}

/// The start of every detached window's frame: a close is noted, and where
/// it is now. The main window is asked for a frame when either changed.
fn window_frame<S, A>(ui: &Ui, channel: &mut Channel<S, A>) {
    let mut changed = false;
    if ui.input(|input| input.viewport().close_requested()) {
        channel.closed = true;
        changed = true;
    }
    let bounds = current_bounds(ui);
    if bounds.is_some() && bounds != channel.bounds {
        channel.bounds = bounds;
        changed = true;
    }
    if changed {
        ui.ctx().request_repaint_of(ViewportId::ROOT);
    }
}

/// A detached window's surface: the panel colour, with the inset its
/// docked form has.
fn window_panel(ui: &mut Ui, inset: bool, contents: impl FnOnce(&mut Ui)) {
    let margin = if inset { tokens::S4 as i8 } else { 0 };
    egui::CentralPanel::default()
        .frame(
            egui::Frame::NONE
                .fill(palette().bg_panel)
                .inner_margin(egui::Margin::same(margin)),
        )
        .show(ui, contents);
}

impl ZwordApp {
    /// Whether `window` is in its own window now.
    pub(super) fn window_shown(&self, window: Detachable) -> bool {
        let placement = placements(&self.ctx);
        match window {
            Detachable::Agents => self.layout.agents && placement.agents.detached,
            Detachable::Log => self.show_log && placement.log.detached,
            Detachable::Graph => placement.graph.detached && !self.tabs.is_empty(),
        }
    }

    /// Whether `window` has its own window when shown.
    pub(super) fn window_detached(&self, window: Detachable) -> bool {
        placements(&self.ctx).get(window).detached
    }

    /// The window menu's checks for the detached windows, the split
    /// inspector and the pinned pseudocode.
    pub(super) fn fill_window_menu_state(&self, state: &mut MenuState) {
        let placement = placements(&self.ctx);
        state.agents_window = placement.agents.detached;
        state.log_window = placement.log.detached;
        state.graph_window = placement.graph.detached;
        if let Some(tab) = self.tabs.get(self.active) {
            state.split_inspector = tab.inspector_split();
            state.pinned_pseudocode = tab.pinned_pseudocode();
        }
    }

    /// The commands for detached windows and split views. False for any
    /// other command.
    pub(super) fn window_command(&mut self, ctx: &egui::Context, command: Command) -> bool {
        let window = match command {
            Command::AgentsWindow => Detachable::Agents,
            Command::LogWindow => Detachable::Log,
            Command::GraphWindow => Detachable::Graph,
            Command::SplitInspector => {
                if let Some(tab) = self.tabs.get_mut(self.active) {
                    tab.toggle_split_inspector();
                    if tab.inspector_split() {
                        crate::rails::set(ctx, crate::rails::Rail::Inspector, true);
                    }
                }
                return true;
            }
            Command::PinPseudocode => {
                if let Some(tab) = self.tabs.get_mut(self.active)
                    && !tab.toggle_pinned_pseudocode()
                {
                    widgets::flash(ctx, "Nothing to pin until the pseudocode is in");
                }
                return true;
            }
            _ => return false,
        };
        self.set_detached(window, !self.window_detached(window));
        true
    }

    /// Give `window` its own window (and show it), or dock it again.
    pub(super) fn set_detached(&mut self, window: Detachable, detached: bool) {
        let mut placement = placements(&self.ctx);
        placement.get_mut(window).detached = detached;
        store_placements(&self.ctx, placement);
        if detached {
            match window {
                Detachable::Agents => self.layout.agents = true,
                Detachable::Log => self.show_log = true,
                Detachable::Graph => {}
            }
        }
    }

    /// The main graph's Window action asks for the Graph window.
    pub(super) fn take_window_requests(&mut self) {
        if self
            .tabs
            .get_mut(self.active)
            .is_some_and(Tab::take_graph_window_request)
        {
            self.set_detached(Detachable::Graph, true);
        }
    }

    /// One main-window frame of the detached windows: carry out what the
    /// user did in them, note where they are, bring back any a lost display
    /// left out of reach, and show the ones that are open.
    pub(super) fn detached_windows(&mut self, ctx: &egui::Context, frame: &eframe::Frame) {
        let runtime = runtime(ctx);
        let mut runtime = runtime.lock().unwrap_or_else(PoisonError::into_inner);
        let stale = runtime
            .monitors_at
            .is_none_or(|at| at.elapsed() >= MONITORS_EVERY);
        if stale && let Some(monitors) = read_monitors(frame) {
            runtime.monitors_at = Some(Instant::now());
            if monitors != runtime.monitors {
                let changed = !runtime.monitors.is_empty();
                runtime.monitors = monitors;
                if changed {
                    self.rescue_windows(ctx, &runtime);
                }
            }
        }
        self.windows_frame(ctx, &mut runtime);
    }

    /// After the monitors changed: bring every window that is now out of
    /// reach back onto the primary monitor.
    fn rescue_windows(&self, ctx: &egui::Context, runtime: &Runtime) {
        let zoom = ctx.zoom_factor();
        let monitors = &runtime.monitors;
        let main = ctx.input(|input| {
            let viewport = input.viewport();
            Some(Bounds {
                x: viewport.outer_rect?.left() * zoom,
                y: viewport.outer_rect?.top() * zoom,
                width: viewport.inner_rect?.width() * zoom,
                height: viewport.inner_rect?.height() * zoom,
                chrome: [0.0, 0.0],
            })
        });
        if let Some(main) = main
            && let Some(to) = rescue(main, monitors)
        {
            ctx.send_viewport_cmd_to(
                ViewportId::ROOT,
                ViewportCommand::OuterPosition(pos2(to.x, to.y) / zoom),
            );
        }
        let bounds = [
            lock(&runtime.agents).bounds,
            lock(&runtime.log).bounds,
            lock(&runtime.graph).bounds,
        ];
        for window in Detachable::ALL {
            if runtime.open[window.index()].is_some()
                && let Some(at) = bounds[window.index()]
                && let Some(to) = rescue(at, monitors)
            {
                ctx.send_viewport_cmd_to(
                    window.viewport_id(),
                    ViewportCommand::OuterPosition(pos2(to.x, to.y) / zoom),
                );
            }
        }
    }

    fn windows_frame(&mut self, ctx: &egui::Context, runtime: &mut Runtime) {
        let mut placement = placements(ctx);
        let before = placement.clone();
        let monitors = runtime.monitors.clone();
        // What the user did in each window since the last frame.
        let agents = std::mem::take(&mut lock(&runtime.agents).actions);
        let picks = std::mem::take(&mut lock(&runtime.graph).actions);
        for window in Detachable::ALL {
            let (closed, bounds) = match window {
                Detachable::Agents => take_frame(&runtime.agents),
                Detachable::Log => take_frame(&runtime.log),
                Detachable::Graph => take_frame(&runtime.graph),
            };
            if let Some(bounds) = bounds {
                placement.get_mut(window).record(bounds, &monitors);
            }
            if closed {
                // Closing the window hides the pane; it opens in its own
                // window again next time.
                match window {
                    Detachable::Agents => self.layout.agents = false,
                    Detachable::Log => self.show_log = false,
                    Detachable::Graph => placement.graph.detached = false,
                }
            }
        }
        if placement != before {
            store_placements(ctx, placement.clone());
        }
        self.agents_window_actions(agents);
        if let Some(tab) = self.tabs.get_mut(self.active) {
            for (graph, address) in picks {
                tab.graph_window_pick(graph, address);
            }
        }
        #[cfg(feature = "qa")]
        qa_move(ctx, runtime);
        let main = ctx.input(|input| input.viewport().outer_rect);
        for window in Detachable::ALL {
            if !self.window_shown(window) {
                runtime.open[window.index()] = None;
                continue;
            }
            let builder = runtime.open[window.index()].get_or_insert_with(|| {
                opening_builder(ctx, window, placement.get(window), &monitors, main)
            });
            let mut builder = builder.clone();
            match window {
                Detachable::Agents => {
                    self.share_agents(&runtime.agents);
                    show_agents(ctx, builder, runtime.agents.clone());
                }
                Detachable::Log => {
                    self.share_log(ctx, &runtime.log);
                    show_log(ctx, builder, runtime.log.clone());
                }
                Detachable::Graph => {
                    let name = self.share_graph(ctx, &runtime.graph);
                    if let Some(name) = name {
                        builder = builder.with_title(format!("Graph — {name}"));
                    }
                    show_graph(ctx, builder, runtime.graph.clone());
                }
            }
        }
    }

    /// The Agents window's clicks, as the sidebar's. One that names a tab
    /// by its place is dropped when the tabs changed after the window drew.
    fn agents_window_actions(&mut self, actions: Vec<(u64, AgentsAction)>) {
        for (tabs, action) in actions {
            if matches!(action, AgentsAction::Activate(_) | AgentsAction::Detach(_))
                && tabs != self.tabs_key()
            {
                continue;
            }
            match action {
                AgentsAction::Activate(index) => self.activate(index),
                AgentsAction::Attach(id) => self.attach(id),
                AgentsAction::Open { session, binary } => self.open_session_binary(session, binary),
                AgentsAction::Detach(index) => self.close(index),
                AgentsAction::Refresh => {
                    self.discovered_at = Some(Instant::now());
                    self.discovery.discover_sessions();
                }
            }
        }
    }

    fn share_agents(&self, shared: &Shared<AgentsShown, (u64, AgentsAction)>) {
        let (sessions, aged) = self.listed_agent_sessions();
        let mut channel = lock(shared);
        let changed = !Arc::ptr_eq(&channel.shown.sessions, &sessions)
            || channel.shown.error.as_deref() != self.discovery_error.as_deref();
        channel.shown = AgentsShown {
            sessions,
            tabs: self.tabs_key(),
            error: self.discovery_error.clone(),
            refreshed: self.discovered_at.map(|at| at.elapsed().as_secs()),
            aged,
        };
        if changed {
            self.ctx
                .request_repaint_of(Detachable::Agents.viewport_id());
        }
    }

    fn share_log(&self, ctx: &egui::Context, shared: &Shared<LogShown, ()>) {
        let activity = match self.tabs.get(self.active) {
            Some(tab) => &tab.state.activity,
            None => &self.home.activity,
        };
        let key = (activity.log.len(), activity.log_times.last().copied());
        let mut channel = lock(shared);
        if channel.shown.key == key && !channel.shown.activity.log.is_empty() {
            return;
        }
        channel.shown = LogShown {
            activity: Arc::new(Activity {
                task: activity.task.clone(),
                last_error: activity.last_error.clone(),
                log: activity.log.clone(),
                log_times: activity.log_times.clone(),
            }),
            key,
        };
        ctx.request_repaint_of(Detachable::Log.viewport_id());
    }

    /// Hand the Graph window the active tab's graph. Returns the function's
    /// name for the title.
    fn share_graph(
        &mut self,
        ctx: &egui::Context,
        shared: &Shared<GraphShown, (usize, u64)>,
    ) -> Option<String> {
        let graph = match self.tabs.get_mut(self.active) {
            Some(tab) => tab.graph_window_view(),
            None => Err("No file is open.".to_owned()),
        };
        let mut channel = lock(shared);
        let same = match (&channel.shown.graph, &graph) {
            (Ok((old, old_selected, _)), Ok((new, selected, _))) => {
                Arc::ptr_eq(old, new) && old_selected == selected
            }
            (Err(old), Err(new)) => old == new,
            _ => false,
        };
        let name = graph.as_ref().ok().map(|(_, _, name)| name.clone());
        if !same {
            channel.shown.graph = graph;
            ctx.request_repaint_of(Detachable::Graph.viewport_id());
        }
        name
    }

    /// Where the detached windows are now, for a QA run's shots.
    #[cfg(feature = "qa")]
    pub(super) fn open_windows(&self) -> Vec<Detachable> {
        Detachable::ALL
            .into_iter()
            .filter(|window| self.window_shown(*window))
            .collect()
    }
}

/// `ZWORD_GUI_QA_MOVE_WINDOW=Agents=X,Y`: once that window has opened, move
/// it to X,Y (logical points) through the window system, as a drag of its
/// title bar would, so a QA run can check that the place is kept.
#[cfg(feature = "qa")]
fn qa_move(ctx: &egui::Context, runtime: &mut Runtime) {
    if runtime.qa_moved {
        return;
    }
    let Some(value) = std::env::var_os("ZWORD_GUI_QA_MOVE_WINDOW") else {
        return;
    };
    let value = value.to_string_lossy();
    let parsed = value.split_once('=').and_then(|(title, at)| {
        let (x, y) = at.split_once(',')?;
        let window = Detachable::ALL
            .into_iter()
            .find(|window| window.title() == title)?;
        Some((window, pos2(x.trim().parse().ok()?, y.trim().parse().ok()?)))
    });
    let Some((window, at)) = parsed else {
        return;
    };
    let shared_bounds = match window {
        Detachable::Agents => lock(&runtime.agents).bounds,
        Detachable::Log => lock(&runtime.log).bounds,
        Detachable::Graph => lock(&runtime.graph).bounds,
    };
    if runtime.open[window.index()].is_some() && shared_bounds.is_some() {
        runtime.qa_moved = true;
        eprintln!("QA moving window {} to {},{}", window.title(), at.x, at.y);
        ctx.send_viewport_cmd_to(
            window.viewport_id(),
            ViewportCommand::OuterPosition(at / ctx.zoom_factor()),
        );
    }
}

/// A window's close and its latest bounds, taken for the main window.
fn take_frame<S, A>(shared: &Shared<S, A>) -> (bool, Option<Bounds>) {
    let mut channel = lock(shared);
    (std::mem::take(&mut channel.closed), channel.bounds)
}

/// The builder a window opens with: its title and minimum size, at its
/// saved place (or beside the main window), in this zoom's points.
fn opening_builder(
    ctx: &egui::Context,
    window: Detachable,
    placement: &Placement,
    monitors: &[Monitor],
    main: Option<Rect>,
) -> ViewportBuilder {
    let zoom = ctx.zoom_factor();
    // Windows opened together step down and right, rather than cover one
    // another.
    let step = CASCADE * window.index() as f32;
    let fresh = main
        .and_then(|main| beside(main * zoom, window.default_size(), monitors))
        .map(|bounds| Bounds {
            x: bounds.x + step,
            y: bounds.y + step,
            ..bounds
        });
    let mut builder = ViewportBuilder::default()
        .with_title(window.title())
        .with_min_inner_size(window.min_size())
        .with_inner_size(window.default_size() / zoom);
    if let Some(bounds) = placement.place(monitors, fresh) {
        #[cfg(feature = "qa")]
        eprintln!(
            "QA opening window {} at {:.0},{:.0} ({})",
            window.title(),
            bounds.x,
            bounds.y,
            match &placement.monitor {
                Some(monitor) if !placement.bounds.is_empty() => format!("saved on {monitor}"),
                _ => "beside the main window".to_owned(),
            }
        );
        builder = builder
            .with_position(pos2(bounds.x, bounds.y) / zoom)
            .with_inner_size(vec2(bounds.width, bounds.height) / zoom);
    }
    builder
}

fn show_agents(
    ctx: &egui::Context,
    builder: ViewportBuilder,
    shared: Shared<AgentsShown, (u64, AgentsAction)>,
) {
    ctx.show_viewport_deferred(Detachable::Agents.viewport_id(), builder, move |ui, _| {
        let mut channel = lock(&shared);
        window_frame(ui, &mut channel);
        let mut actions = Vec::new();
        window_panel(ui, true, |ui| {
            let shown = &channel.shown;
            actions = agents_panel::show(
                ui,
                &shown.sessions,
                shown.error.as_deref(),
                shown.refreshed,
                shown.aged,
            );
        });
        if !actions.is_empty() {
            let tabs = channel.shown.tabs;
            channel
                .actions
                .extend(actions.into_iter().map(|action| (tabs, action)));
            ui.ctx().request_repaint_of(ViewportId::ROOT);
        }
    });
}

fn show_log(ctx: &egui::Context, builder: ViewportBuilder, shared: Shared<LogShown, ()>) {
    ctx.show_viewport_deferred(Detachable::Log.viewport_id(), builder, move |ui, _| {
        let mut channel = lock(&shared);
        window_frame(ui, &mut channel);
        let activity = channel.shown.activity.clone();
        drop(channel);
        let clicked = ui.input(|input| input.pointer.any_click());
        window_panel(ui, true, |ui| status_bar::log_body(ui, &activity));
        // Clear is carried out by the main window's status bar.
        if clicked {
            ui.ctx().request_repaint_of(ViewportId::ROOT);
        }
    });
}

fn show_graph(
    ctx: &egui::Context,
    builder: ViewportBuilder,
    shared: Shared<GraphShown, (usize, u64)>,
) {
    ctx.show_viewport_deferred(Detachable::Graph.viewport_id(), builder, move |ui, _| {
        let mut channel = lock(&shared);
        window_frame(ui, &mut channel);
        let mut picked = None;
        window_panel(ui, true, |ui| {
            let shown = &mut channel.shown;
            match &shown.graph {
                Ok((graph, selected, _)) => {
                    // A new function starts fitted, as the inspector's does.
                    let key = Arc::as_ptr(graph) as usize;
                    if shown.placed != Some(key) {
                        shown.viewport = graph::GraphViewport::default();
                        shown.placed = Some(key);
                    }
                    picked = graph::show(ui, graph, &mut shown.viewport, *selected)
                        .map(|address| (key, address));
                }
                Err(message) => {
                    widgets::empty_state(ui, message, None);
                }
            }
        });
        if let Some(address) = picked {
            channel.actions.push(address);
            ui.ctx().request_repaint_of(ViewportId::ROOT);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn monitor(key: &str, x: f32, y: f32, w: f32, h: f32, primary: bool) -> Monitor {
        Monitor {
            key: key.into(),
            rect: Rect::from_min_size(pos2(x, y), vec2(w, h)),
            primary,
        }
    }

    fn bounds(x: f32, y: f32, width: f32, height: f32) -> Bounds {
        Bounds {
            x,
            y,
            width,
            height,
            chrome: [0.0, 28.0],
        }
    }

    /// A laptop (primary) with a big display to its right.
    fn desk() -> Vec<Monitor> {
        vec![
            monitor("Built-in 1512x982", 0.0, 0.0, 1512.0, 982.0, true),
            monitor("DELL 2560x1440", 1512.0, -200.0, 2560.0, 1440.0, false),
        ]
    }

    #[test]
    fn clamping_keeps_the_whole_window_on_the_monitor() {
        let area = Rect::from_min_size(pos2(0.0, 0.0), vec2(1512.0, 982.0));
        // Inside: unchanged.
        let inside = bounds(100.0, 100.0, 400.0, 300.0);
        assert_eq!(clamp_into(inside, area), inside);
        // Hanging off the right and bottom: moved back in, same size.
        let off = clamp_into(bounds(1400.0, 900.0, 400.0, 300.0), area);
        assert_eq!(
            (off.x, off.y, off.width, off.height),
            (1112.0, 654.0, 400.0, 300.0)
        );
        // Off the top left: moved back in.
        let off = clamp_into(bounds(-500.0, -40.0, 400.0, 300.0), area);
        assert_eq!((off.x, off.y), (0.0, 0.0));
        // Bigger than the monitor: shrunk to fit with its title bar.
        let big = clamp_into(bounds(10.0, 10.0, 3000.0, 2000.0), area);
        assert_eq!(
            (big.x, big.y, big.width, big.height),
            (0.0, 0.0, 1512.0, 954.0)
        );
        assert!(area.contains_rect(big.outer()));
    }

    #[test]
    fn bounds_are_saved_per_monitor_and_restored_there() {
        let monitors = desk();
        let mut placement = Placement::default();
        placement.record(bounds(2000.0, 100.0, 340.0, 640.0), &monitors);
        placement.record(bounds(50.0, 60.0, 300.0, 500.0), &monitors);
        assert_eq!(placement.bounds.len(), 2);
        assert_eq!(placement.monitor.as_deref(), Some("Built-in 1512x982"));
        // Back on the laptop, where it was last.
        assert_eq!(
            placement.place(&monitors, None),
            Some(bounds(50.0, 60.0, 300.0, 500.0))
        );
        // Last on the display: back there.
        placement.record(bounds(2000.0, 100.0, 340.0, 640.0), &monitors);
        assert_eq!(
            placement.place(&monitors, None),
            Some(bounds(2000.0, 100.0, 340.0, 640.0))
        );
        // The display is gone: where it was on the laptop.
        let laptop = vec![monitors[0].clone()];
        assert_eq!(
            placement.place(&laptop, None),
            Some(bounds(50.0, 60.0, 300.0, 500.0))
        );
        // A window off every monitor is not recorded.
        placement.record(bounds(-9000.0, -9000.0, 300.0, 300.0), &monitors);
        assert_eq!(placement.bounds.len(), 2);
    }

    #[test]
    fn a_window_whose_monitors_are_gone_comes_back_on_the_primary() {
        let mut placement = Placement::default();
        placement.record(bounds(2000.0, 100.0, 340.0, 640.0), &desk());
        // Only another display now: centred on it, at its saved size.
        let other = vec![monitor("Projector 1280x720", 0.0, 0.0, 1280.0, 720.0, true)];
        let placed = placement.place(&other, None).unwrap();
        assert_eq!((placed.width, placed.height), (340.0, 640.0));
        assert!(other[0].rect.contains_rect(placed.outer()));
        assert_eq!(placed.x, (1280.0 - 340.0) / 2.0);
        // Never seen: the fresh place, kept on its monitor.
        let fresh = bounds(1300.0, 100.0, 340.0, 640.0);
        let placed = Placement::default().place(&desk(), Some(fresh)).unwrap();
        assert!(desk()[0].rect.contains_rect(placed.outer()));
        assert_eq!(Placement::default().place(&[], None), None);
    }

    #[test]
    fn unreachable_windows_are_rescued_and_reachable_ones_left() {
        let monitors = desk();
        // A title bar on screen is enough, even with the rest off it.
        let partly = bounds(1300.0, 900.0, 600.0, 400.0);
        assert!(reachable(partly.outer(), &monitors));
        assert_eq!(rescue(partly, &monitors), None);
        // On the display that went away.
        let lost = bounds(3000.0, 300.0, 600.0, 400.0);
        let laptop = vec![monitors[0].clone()];
        let to = rescue(lost, &laptop).unwrap();
        assert!(laptop[0].rect.contains_rect(to.outer()));
        assert_eq!((to.width, to.height), (600.0, 400.0));
        // Only a sliver of the title bar: out of reach.
        let sliver = bounds(1500.0, 100.0, 600.0, 400.0);
        assert!(!reachable(sliver.outer(), &laptop));
        // No monitor at all: nothing to do.
        assert_eq!(rescue(lost, &[]), None);
    }

    #[test]
    fn new_windows_open_beside_the_main_window() {
        let monitors = desk();
        // Room on the right of the main window on its monitor.
        let main = Rect::from_min_size(pos2(1600.0, 0.0), vec2(1200.0, 800.0));
        let placed = beside(main, vec2(340.0, 640.0), &monitors).unwrap();
        assert_eq!((placed.x, placed.y), (main.right() + GAP, 0.0));
        // A full-width main window: centred over it instead.
        let main = Rect::from_min_size(pos2(0.0, 0.0), vec2(1512.0, 982.0));
        let placed = beside(main, vec2(340.0, 640.0), &monitors).unwrap();
        assert!(monitors[0].rect.contains_rect(placed.outer()));
        assert_eq!(placed.x, (1512.0 - 340.0) / 2.0);
    }

    #[test]
    fn placements_survive_a_save_and_load() {
        let mut placements = Placements::default();
        placements.agents.detached = true;
        placements
            .agents
            .record(bounds(2000.0, 100.0, 340.0, 640.0), &desk());
        let ron = serde_json::to_string(&placements).unwrap();
        let back: Placements = serde_json::from_str(&ron).unwrap();
        assert_eq!(back, placements);
        // An older save without the chrome still loads.
        let old: Bounds = serde_json::from_str(r#"{"x":1,"y":2,"width":3,"height":4}"#).unwrap();
        assert_eq!(old.chrome, [0.0, 0.0]);
    }

    fn app() -> (egui::Context, ZwordApp) {
        let ctx = egui::Context::default();
        let app = ZwordApp::with_context(&ctx, Settings::default(), LaunchOptions::default());
        (ctx, app)
    }

    fn checked(app: &ZwordApp, command: Command) -> Option<bool> {
        let mut state = app.menu_state();
        app.fill_window_menu_state(&mut state);
        menu::items(&menu::build(&state))
            .into_iter()
            .find(|item| item.command == command)
            .and_then(|item| item.checked)
    }

    #[test]
    fn the_window_menu_detaches_and_docks_each_pane() {
        let (ctx, mut app) = app();
        assert!(!app.layout.agents);
        assert_eq!(checked(&app, Command::AgentsWindow), Some(false));
        assert!(app.window_command(&ctx, Command::AgentsWindow));
        // Its own window, shown at once.
        assert!(app.layout.agents);
        assert!(app.window_shown(Detachable::Agents));
        assert_eq!(checked(&app, Command::AgentsWindow), Some(true));
        // The Log in its own window opens it.
        app.window_command(&ctx, Command::LogWindow);
        assert!(app.show_log && app.window_shown(Detachable::Log));
        // Docked again: the sidebar, not a window.
        app.window_command(&ctx, Command::AgentsWindow);
        assert!(app.layout.agents);
        assert!(!app.window_shown(Detachable::Agents));
        // The choice is kept with the placements.
        assert!(placements(&ctx).log.detached);
        assert!(!placements(&ctx).agents.detached);
        // Other commands are not these.
        assert!(!app.window_command(&ctx, Command::ShowLog));
    }

    #[test]
    fn closing_a_detached_window_hides_its_pane_and_keeps_it_detached() {
        let (ctx, mut app) = app();
        app.window_command(&ctx, Command::AgentsWindow);
        let runtime = runtime(&ctx);
        let mut output = ctx.run_ui(Default::default(), |ui| {
            let mut runtime = runtime.lock().unwrap();
            app.windows_frame(ui.ctx(), &mut runtime);
            assert!(runtime.open[Detachable::Agents.index()].is_some());
            lock(&runtime.agents).closed = true;
            // Where it was is noted on the monitor that shows it.
            runtime.monitors = desk();
            lock(&runtime.agents).bounds = Some(bounds(2000.0, 100.0, 340.0, 640.0));
            app.windows_frame(ui.ctx(), &mut runtime);
            assert!(runtime.open[Detachable::Agents.index()].is_none());
        });
        output.textures_delta.clear();
        assert!(!app.layout.agents);
        let placement = placements(&ctx).agents;
        assert!(placement.detached);
        assert_eq!(placement.monitor.as_deref(), Some("DELL 2560x1440"));
    }

    #[test]
    fn an_agents_window_click_on_a_tab_is_dropped_once_the_tabs_changed() {
        let (ctx, mut app) = app();
        for path in ["/nonexistent/a", "/nonexistent/b"] {
            let mut tab = Tab::new(&ctx, LaunchOptions::default());
            tab.state.begin_open(PathBuf::from(path), 1);
            app.tabs.push(tab);
        }
        let drawn = app.tabs_key();
        // A tab closed after the window drew: its "close the tab at 1" is
        // not carried out on whatever tab is at 1 now.
        app.tabs.remove(0);
        app.agents_window_actions(vec![(drawn, AgentsAction::Detach(0))]);
        assert_eq!(app.tabs.len(), 1);
        // Drawn for the tabs as they are: carried out.
        let now = app.tabs_key();
        app.agents_window_actions(vec![(now, AgentsAction::Detach(0))]);
        assert!(app.tabs.is_empty());
    }

    #[test]
    fn split_and_pin_need_a_tab() {
        let (ctx, mut app) = app();
        // No tab: nothing to split or pin, and no panic.
        assert!(app.window_command(&ctx, Command::SplitInspector));
        assert!(app.window_command(&ctx, Command::PinPseudocode));
        assert_eq!(checked(&app, Command::SplitInspector), Some(false));
    }

    #[test]
    fn a_detached_window_does_not_take_the_main_windows_input() {
        use eframe::App as _;
        let (ctx, mut app) = app();
        app.injected.push(egui::Event::Copy);
        let mut child = egui::RawInput {
            viewport_id: Detachable::Log.viewport_id(),
            ..Default::default()
        };
        app.raw_input_hook(&ctx, &mut child);
        assert!(child.events.is_empty());
        let mut root = egui::RawInput::default();
        app.raw_input_hook(&ctx, &mut root);
        assert_eq!(root.events, [egui::Event::Copy]);
        assert!(app.injected.is_empty());
    }
}
