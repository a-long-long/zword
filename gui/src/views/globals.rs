// theme-lint: 0
//! The Globals view: the globals the open function reads, writes or takes
//! the address of (from its saved graph, `read_function_data_references`),
//! and the data symbols of the symbol table with the globals given names
//! by annotations. The selected global shows what the engine says of it
//! (`resolve_data`): section, size, declared type, its value and its
//! references (`xrefs`). Hovering a row shows the same facts once read:
//! the row under a resting pointer is read, one read at a time, and a
//! read for a row the pointer left is cancelled ([`HoverRead`]).
//!
//! The stored bytes, section and symbol facts are observed; that a site
//! refers to the global, the global's kind and what a pointer points to
//! are inferred, and the view says so row by row. Rename goes through the
//! item menu's hook (a global's saved name); Enter shows the global's
//! bytes, X lists its references.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use egui::{Align, Layout, Ui};

use super::inspection::{
    Action, ListColumn, ListCommand, ListContext, ListState, context_keys, count_line,
    function_name, list_digits, list_table, take_pointer,
};
use crate::item_menu::{ItemAction, ItemTarget};
use crate::mcp::classes::{
    DataReferences, GlobalFacts, SymbolScan, UsedGlobal, group_globals, spaced_hex,
};
use crate::mcp::xrefs::{XrefPage, XrefTarget};
use crate::overview::{Col, Measure, cell, error_line};
use crate::remote::Remote;
use crate::theme::{palette, text, tokens, widgets};
use crate::worker::Worker;
use crate::worker::xrefs::read_xrefs;

/// The view's two lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GlobalsMode {
    /// The globals the open function uses.
    #[default]
    Function,
    /// Data symbols and globals with saved names.
    Symbols,
}

impl GlobalsMode {
    pub const ALL: [GlobalsMode; 2] = [GlobalsMode::Function, GlobalsMode::Symbols];

    pub fn label(self) -> &'static str {
        match self {
            GlobalsMode::Function => "Function",
            GlobalsMode::Symbols => "Symbols",
        }
    }
}

/// What the view needs from the tab.
pub struct GlobalsContext<'a> {
    pub list: &'a ListContext<'a>,
    /// The open function and its saved graph, when it has one.
    pub function: Option<(u64, Option<&'a str>)>,
    /// An address inside a known function (code, not a global).
    pub is_code: &'a dyn Fn(u64) -> bool,
    /// Globals named by annotations.
    pub saved: &'a BTreeMap<u64, String>,
}

/// One row of the Symbols list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalRow {
    pub address: u64,
    /// The symbol's name, when a symbol names it.
    pub symbol: Option<String>,
    pub section: Option<String>,
    pub size: Option<u64>,
    /// Named by an annotation, not by the symbol table.
    pub saved: bool,
}

/// Data symbols, then globals with a saved name no symbol has, by address.
pub fn symbol_rows(scan: &SymbolScan, saved: &BTreeMap<u64, String>) -> Vec<GlobalRow> {
    let mut rows: Vec<GlobalRow> = scan
        .symbols
        .iter()
        .map(|symbol| GlobalRow {
            address: symbol.address,
            symbol: Some(symbol.name.clone()),
            section: symbol.section.clone(),
            size: symbol.size,
            saved: false,
        })
        .collect();
    let named: BTreeSet<u64> = rows.iter().map(|row| row.address).collect();
    for &address in saved.keys() {
        if !named.contains(&address) {
            rows.push(GlobalRow {
                address,
                symbol: None,
                section: None,
                size: None,
                saved: true,
            });
        }
    }
    rows.sort_by_key(|row| row.address);
    rows
}

/// A global's facts, read once and kept for the binary.
#[derive(Default)]
struct Facts {
    result: Option<Result<GlobalFacts, String>>,
    remote: Remote<GlobalFacts>,
}

/// A global's references (the first page).
#[derive(Default)]
struct Uses {
    result: Option<Result<XrefPage, String>>,
    remote: Remote<XrefPage>,
}

/// Facts kept at most (the selected global's are never dropped).
const MAX_FACTS: usize = 512;
/// Seconds the pointer rests on a row before its facts are read, so a
/// sweep across the list reads nothing.
const HOVER_REST: f64 = 0.15;

/// Counts a hover job as running from its request until its thread ends
/// (or the job is dropped unstarted).
struct Running(Arc<AtomicUsize>);

impl Running {
    fn new(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(count))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The facts of the row under the pointer: one bounded read at a time.
/// A read starts once the pointer has rested [`HOVER_REST`] on a row whose
/// facts are not known; when the pointer leaves that row first, the read
/// is cancelled (its `current` check turns false and its answer is
/// dropped), and the next one waits until its thread has ended.
pub struct HoverRead<T> {
    /// The row under the pointer and since when (egui time).
    resting: Option<(u64, f64)>,
    /// The row being read for, while its answer is wanted.
    reading: Option<u64>,
    /// Hover jobs whose threads have not ended, cancelled ones included.
    running: Arc<AtomicUsize>,
    remote: Remote<T>,
}

impl<T> Default for HoverRead<T> {
    fn default() -> Self {
        Self {
            resting: None,
            reading: None,
            running: Arc::default(),
            remote: Remote::default(),
        }
    }
}

impl<T: Send + 'static> HoverRead<T> {
    /// This frame's hovered row (`None` off the list) at `now`. Returns
    /// the row to read now, if any; `known` says whose facts are read or
    /// asked for already.
    pub fn next(
        &mut self,
        hovered: Option<u64>,
        now: f64,
        known: &dyn Fn(u64) -> bool,
    ) -> Option<u64> {
        if self.resting.map(|(address, _)| address) != hovered {
            self.resting = hovered.map(|address| (address, now));
        }
        if self.reading.is_some() && self.reading != hovered {
            self.remote.cancel();
            self.reading = None;
        }
        if self.busy() {
            return None;
        }
        let (address, since) = self.resting?;
        (now - since >= HOVER_REST && !known(address)).then_some(address)
    }

    /// Seconds until the resting row is due, to wake the UI then.
    pub fn due_in(&self, now: f64) -> Option<f64> {
        let (_, since) = self.resting?;
        (self.reading.is_none()).then(|| (since + HOVER_REST - now).max(0.0))
    }

    /// A hover job still runs (a cancelled one too).
    pub fn busy(&self) -> bool {
        self.running.load(Ordering::SeqCst) > 0
    }

    /// The row being read for.
    pub fn reading(&self) -> Option<u64> {
        self.reading
    }

    /// Start reading `address` with `job`.
    pub fn start(
        &mut self,
        ctx: &egui::Context,
        worker: &Worker,
        address: u64,
        job: impl FnOnce(&Worker, &dyn Fn() -> bool) -> Result<T, String> + Send + 'static,
    ) {
        let running = Running::new(&self.running);
        self.reading = Some(address);
        self.remote.request(ctx, worker, move |worker, current| {
            let _running = running;
            job(worker, current)
        });
    }

    /// The answer for the row read, once it arrives.
    pub fn poll(&mut self) -> Option<(u64, Result<T, String>)> {
        let result = self.remote.poll()?;
        Some((self.reading.take()?, result))
    }
}

/// The Symbols rows, kept until the symbol table or the saved names
/// change (built once, not on every frame).
#[derive(Default)]
struct SymbolRowsCache {
    /// The symbol answer they were built from.
    revision: u64,
    saved: Vec<u64>,
    rows: Arc<Vec<GlobalRow>>,
    built: bool,
}
/// References listed under the facts.
const SHOWN_USES: usize = 4;

/// The Globals view's state, a field of the tab's inspector.
pub struct GlobalsView {
    binary: Option<(u64, String)>,
    pub mode: GlobalsMode,
    /// The user picked the list.
    picked: bool,
    /// The function and graph the references were asked for.
    refs_for: Option<(u64, String)>,
    refs: Option<Result<DataReferences, String>>,
    refs_remote: Remote<DataReferences>,
    /// The references grouped by global, and how many code targets were
    /// left out.
    used: Vec<UsedGlobal>,
    code_left_out: usize,
    symbols: Option<Result<SymbolScan, String>>,
    symbols_remote: Remote<SymbolScan>,
    /// Bumped with each symbol answer, for [`SymbolRowsCache`].
    symbols_revision: u64,
    symbol_rows: SymbolRowsCache,
    function_list: ListState,
    symbol_list: ListState,
    pub filter: String,
    /// The global the facts show.
    selected: Option<u64>,
    facts: HashMap<u64, Facts>,
    uses: HashMap<u64, Uses>,
    hover: HoverRead<GlobalFacts>,
}

impl Default for GlobalsView {
    fn default() -> Self {
        Self {
            binary: None,
            mode: GlobalsMode::Function,
            picked: false,
            refs_for: None,
            refs: None,
            refs_remote: Remote::default(),
            used: Vec::new(),
            code_left_out: 0,
            symbols: None,
            symbols_remote: Remote::default(),
            symbols_revision: 0,
            symbol_rows: SymbolRowsCache::default(),
            function_list: ListState::default(),
            symbol_list: ListState::default(),
            filter: String::new(),
            selected: None,
            facts: HashMap::new(),
            uses: HashMap::new(),
            hover: HoverRead::default(),
        }
    }
}

impl GlobalsView {
    /// The global whose facts are shown.
    pub fn selected(&self) -> Option<u64> {
        self.selected
    }

    /// Read the facts of `address` again when next shown (its type or
    /// name changed).
    pub fn forget_facts(&mut self, address: u64) {
        self.facts.remove(&address);
    }

    /// The facts read for `address`, if any.
    pub fn facts(&self, address: u64) -> Option<&Result<GlobalFacts, String>> {
        self.facts.get(&address)?.result.as_ref()
    }

    /// The globals of the open function, grouped.
    pub fn used(&self) -> &[UsedGlobal] {
        &self.used
    }

    /// Show the facts of `address` (and select its row when listed).
    pub fn select(&mut self, address: u64) {
        self.selected = Some(address);
        if let Some(index) = self.used.iter().position(|g| g.address == address) {
            self.function_list.selected = Some(index);
            self.function_list.scroll_to = Some(index);
        }
    }

    /// The first answer of the list on show is in, or there is nothing to
    /// ask (no function, no graph).
    pub fn first_reply_ready(&self, function: Option<(u64, Option<&str>)>) -> bool {
        match self.mode {
            GlobalsMode::Function => match function {
                Some((_, Some(_))) => self.refs.is_some(),
                _ => true,
            },
            GlobalsMode::Symbols => self.symbols.is_some(),
        }
    }

    /// The binary changed: everything read goes; answers in flight for the
    /// old one are dropped.
    fn select_binary(&mut self, generation: u64, binary_id: &str) {
        if self
            .binary
            .as_ref()
            .is_some_and(|(g, id)| *g == generation && id == binary_id)
        {
            return;
        }
        self.refs_remote.cancel();
        self.symbols_remote.cancel();
        // A hover read still running keeps the next one waiting.
        let hover = std::mem::take(&mut self.hover);
        let mode = self.mode;
        let picked = self.picked;
        *self = Self {
            binary: Some((generation, binary_id.to_owned())),
            mode,
            picked,
            hover,
            ..Self::default()
        };
        self.hover.reading = None;
        self.hover.remote.cancel();
    }

    /// The Symbols rows for `saved`: rebuilt only when the symbol answer
    /// or the saved addresses changed.
    fn symbol_rows(&mut self, saved: &BTreeMap<u64, String>) -> Arc<Vec<GlobalRow>> {
        let cache = &mut self.symbol_rows;
        if !cache.built
            || cache.revision != self.symbols_revision
            || !cache.saved.iter().eq(saved.keys())
        {
            let empty = SymbolScan::default();
            let scan = match &self.symbols {
                Some(Ok(scan)) => scan,
                _ => &empty,
            };
            cache.rows = Arc::new(symbol_rows(scan, saved));
            cache.saved = saved.keys().copied().collect();
            cache.revision = self.symbols_revision;
            cache.built = true;
        }
        Arc::clone(&cache.rows)
    }

    /// Ask for the open function's references when it (or its graph)
    /// changed.
    fn follow_function(
        &mut self,
        ctx: &egui::Context,
        worker: &Worker,
        binary_id: &str,
        function: Option<(u64, Option<&str>)>,
    ) {
        let wanted = function.and_then(|(address, graph)| Some((address, graph?.to_owned())));
        if wanted == self.refs_for {
            return;
        }
        self.refs_remote.cancel();
        self.refs = None;
        self.used.clear();
        self.code_left_out = 0;
        self.function_list = ListState::default();
        self.refs_for = wanted.clone();
        if let Some((address, graph)) = wanted {
            let id = binary_id.to_owned();
            self.refs_remote
                .request(ctx, worker, move |worker, current| {
                    worker.read_function_globals(&id, &graph, address, current)
                });
        }
    }

    /// Take the answers that arrived.
    fn poll(&mut self, is_code: &dyn Fn(u64) -> bool) {
        if let Some(result) = self.refs_remote.poll() {
            self.take_refs(result, is_code);
        }
        if let Some(result) = self.symbols_remote.poll() {
            self.symbols = Some(result);
            self.symbols_revision += 1;
        }
        if let Some((address, result)) = self.hover.poll() {
            self.keep_room_for(address);
            let facts = self.facts.entry(address).or_default();
            if facts.result.is_none() {
                facts.result = Some(result);
                facts.remote.cancel();
            }
        }
        for facts in self.facts.values_mut() {
            if let Some(result) = facts.remote.poll() {
                facts.result = Some(result);
            }
        }
        for uses in self.uses.values_mut() {
            if let Some(result) = uses.remote.poll() {
                uses.result = Some(result);
            }
        }
    }

    /// The references arrived: group them by global. An answer for a
    /// function no longer open is dropped.
    fn take_refs(&mut self, result: Result<DataReferences, String>, is_code: &dyn Fn(u64) -> bool) {
        if let Ok(read) = &result
            && self.refs_for.as_ref().map(|(function, _)| *function) != Some(read.function)
        {
            return;
        }
        if let Ok(read) = &result {
            let (used, code) = group_globals(&read.refs, is_code);
            self.used = used;
            self.code_left_out = code;
        }
        self.refs = Some(result);
    }

    /// Ask for what the engine says of `address` (once per binary).
    fn want_facts(&mut self, ctx: &egui::Context, worker: &Worker, binary_id: &str, address: u64) {
        self.keep_room_for(address);
        let hovered = self.hover.reading() == Some(address);
        let facts = self.facts.entry(address).or_default();
        if facts.result.is_some() || facts.remote.pending() || hovered {
            return;
        }
        let id = binary_id.to_owned();
        facts.remote.request(ctx, worker, move |worker, current| {
            worker.read_global(&id, address, current)
        });
    }

    /// Drop the kept facts (but the selected global's) when they are full
    /// and `address` is new.
    fn keep_room_for(&mut self, address: u64) {
        if self.facts.len() >= MAX_FACTS && !self.facts.contains_key(&address) {
            let keep = self.selected;
            self.facts.retain(|known, _| Some(*known) == keep);
        }
    }

    /// The hovered row's facts, so its tooltip can show them: read once
    /// the pointer rests on it, one read at a time ([`HoverRead`]).
    fn want_hover_facts(
        &mut self,
        ctx: &egui::Context,
        worker: &Worker,
        binary_id: &str,
        hovered: Option<u64>,
    ) {
        let now = ctx.input(|input| input.time);
        let facts = &self.facts;
        let known = |address: u64| {
            facts
                .get(&address)
                .is_some_and(|facts| facts.result.is_some() || facts.remote.pending())
        };
        if let Some(address) = self.hover.next(hovered, now, &known) {
            let id = binary_id.to_owned();
            self.hover
                .start(ctx, worker, address, move |worker, current| {
                    worker.read_global(&id, address, current)
                });
        } else if let Some(wait) = self.hover.due_in(now)
            && hovered.is_some_and(|address| !known(address))
        {
            ctx.request_repaint_after(std::time::Duration::from_secs_f64(wait));
        }
    }

    fn want_uses(&mut self, ctx: &egui::Context, worker: &Worker, binary_id: &str, address: u64) {
        let uses = self.uses.entry(address).or_default();
        if uses.result.is_some() || uses.remote.pending() {
            return;
        }
        let id = binary_id.to_owned();
        uses.remote.request(ctx, worker, move |worker, current| {
            read_xrefs(worker, &id, &XrefTarget::Address(address), 0, current)
        });
    }

    /// A global's name: the tab's (a saved name), the symbol's, else
    /// `g_<address>` as the pseudocode names it.
    fn name(&self, cx: &ListContext<'_>, address: u64, symbol: Option<&str>) -> String {
        (cx.names)(address)
            .or_else(|| symbol.map(str::to_owned))
            .or_else(|| {
                self.facts(address)
                    .and_then(|facts| facts.as_ref().ok()?.symbol_name())
            })
            .unwrap_or_else(|| format!("g_{address:x}"))
    }

    /// The Globals view.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        worker: &Worker,
        binary: Option<(u64, &str)>,
        gx: &GlobalsContext<'_>,
    ) -> Option<Action> {
        let Some((generation, binary_id)) = binary else {
            empty_line(ui, "Open a binary to see its globals.");
            return None;
        };
        let ctx = ui.ctx().clone();
        self.select_binary(generation, binary_id);
        self.poll(gx.is_code);
        self.follow_function(&ctx, worker, binary_id, gx.function);
        if !self.picked && gx.function.is_none() {
            self.mode = GlobalsMode::Symbols;
        }
        if self.mode == GlobalsMode::Symbols
            && self.symbols.is_none()
            && !self.symbols_remote.pending()
        {
            let id = binary_id.to_owned();
            self.symbols_remote
                .request(&ctx, worker, move |worker, current| {
                    worker.read_data_symbols(&id, current)
                });
        }
        self.header(ui, gx);
        let (list_height, _) = list_and_facts(ui.available_height());
        let width = ui.available_width();
        let mut action = ui
            .allocate_ui_with_layout(
                egui::vec2(width, list_height),
                Layout::top_down(Align::Min),
                |ui| {
                    ui.set_max_height(list_height);
                    match self.mode {
                        GlobalsMode::Function => self.function_table(ui, gx),
                        GlobalsMode::Symbols => self.symbol_table(ui, gx),
                    }
                },
            )
            .inner;
        if let Some(address) = self.selected {
            self.want_facts(&ctx, worker, binary_id, address);
            self.want_uses(&ctx, worker, binary_id, address);
        }
        // Facts for a hovered row, so its tooltip can show them.
        let hovered = ctx.data(|data| data.get_temp::<u64>(hover_id()));
        if hovered.is_some() {
            ctx.data_mut(|data| data.remove::<u64>(hover_id()));
        }
        self.want_hover_facts(&ctx, worker, binary_id, hovered);
        widgets::rule(ui);
        // The facts scroll when a short pane (a split half) cannot show
        // them whole.
        let picked = egui::ScrollArea::vertical()
            .id_salt("globals_facts")
            .auto_shrink([false, true])
            .max_height(ui.available_height())
            .show(ui, |ui| self.facts_panel(ui, gx))
            .inner;
        if let Some(picked) = picked {
            action = Some(picked);
        }
        action
    }

    fn header(&mut self, ui: &mut Ui, gx: &GlobalsContext<'_>) {
        let mut pick = None;
        ui.horizontal(|ui| {
            for mode in GlobalsMode::ALL {
                let count = match mode {
                    GlobalsMode::Function => {
                        matches!(self.refs, Some(Ok(_))).then_some(self.used.len())
                    }
                    GlobalsMode::Symbols => match &self.symbols {
                        Some(Ok(_)) => Some(self.symbol_rows(gx.saved).len()),
                        _ => None,
                    },
                };
                let label = match count {
                    Some(count) => format!("{} {}", mode.label(), text::grouped(count as u64)),
                    None => mode.label().to_owned(),
                };
                let tip = match mode {
                    GlobalsMode::Function => {
                        "Globals the open function reads, writes or takes the address of"
                    }
                    GlobalsMode::Symbols => {
                        "Data symbols of the symbol table, and globals with saved names"
                    }
                };
                if widgets::sub_tab(ui, self.mode == mode, &label)
                    .on_hover_text(tip)
                    .clicked()
                {
                    pick = Some(mode);
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(text::caption("Partly inferred").color(palette().inferred))
                    .on_hover_text(
                        "Bytes, sections and symbols are read from the image. That a site \
                         refers to a global, its kind and what a pointer points to are inferred.",
                    );
                if self.refs_remote.pending() || self.symbols_remote.pending() {
                    ui.spinner();
                }
            });
        });
        if let Some(mode) = pick {
            self.mode = mode;
            self.picked = true;
        }
    }

    fn function_table(&mut self, ui: &mut Ui, gx: &GlobalsContext<'_>) -> Option<Action> {
        let cx = gx.list;
        let Some((function, graph)) = gx.function else {
            empty_line(ui, "Select a function to see the globals it uses.");
            return None;
        };
        if graph.is_none() {
            empty_line(
                ui,
                "No saved graph for this function yet: its globals show once it is decompiled.",
            );
            return None;
        }
        ui.horizontal(|ui| {
            ui.label(text::caption("Used by").color(palette().text_muted));
            ui.label(text::code(function_name(cx, function, None)).color(palette().code_text));
            if matches!(self.refs, Some(Ok(_))) {
                let mut line = text::counted(self.used.len(), "global", "globals");
                let mut tip = String::from("From the function's saved graph (inferred)");
                if self.code_left_out > 0 {
                    line.push_str(&format!(
                        " · {} not shown",
                        text::counted(self.code_left_out, "code address", "code addresses")
                    ));
                    tip.push_str("\nAddresses inside functions are code, not globals");
                }
                ui.label(text::caption(line)).on_hover_text(tip);
                if matches!(&self.refs, Some(Ok(read)) if read.cut) {
                    ui.label(
                        text::caption(format!("{} Cut", text::WARN_GLYPH)).color(palette().warn),
                    )
                    .on_hover_text("The function has more blocks than were read");
                }
            }
        });
        match &self.refs {
            None => {
                ui.spinner();
                return None;
            }
            Some(Err(message)) => {
                error_line(ui, message);
                return None;
            }
            Some(Ok(_)) if self.used.is_empty() => {
                empty_line(
                    ui,
                    "No global found. The engine reads static addresses only, so this is not evidence that the function uses none.",
                );
                return None;
            }
            Some(Ok(_)) => {}
        }
        let keys = context_keys(ui, cx);
        let command = self.function_list.apply(&keys, self.used.len());
        let measure = Measure::new(ui);
        let digits = list_digits(cx.addr_width, self.used.iter().map(|g| g.address).max());
        let names: Vec<String> = self
            .used
            .iter()
            .map(|global| self.name(cx, global.address, None))
            .collect();
        let accesses: Vec<String> = self.used.iter().map(UsedGlobal::accesses).collect();
        let widest = names.iter().map(|n| n.chars().count()).max().unwrap_or(8);
        let columns = [
            ListColumn::new(
                "Address",
                Col::fixed(measure.mono(digits).max(measure.caption(ui, "Address"))),
            ),
            ListColumn::new("Name", Col::flex(measure.mono(widest), measure.mono(10))),
            ListColumn::new(
                "Uses",
                Col::fixed(
                    measure
                        .caption_widest(ui, accesses.iter().map(String::as_str))
                        .max(measure.caption(ui, "Uses")),
                )
                .optional(1),
            ),
        ];
        let used = &self.used;
        let facts = &self.facts;
        let out = list_table(
            ui,
            "globals_function",
            &columns,
            used.len(),
            &mut self.function_list,
            None,
            |_| true,
            |index| {
                Some(ItemTarget::Name {
                    address: Some(used[index].address),
                    name: names[index].clone(),
                })
            },
            |ui, index, column| {
                let global = &used[index];
                let tip = row_tip(&names[index], global.address, facts);
                let response = match column {
                    0 => cell(
                        ui,
                        text::code(text::addr_col(global.address, digits))
                            .color(palette().observed),
                        Some(&tip),
                    ),
                    1 => cell(
                        ui,
                        text::code(&names[index]).color(palette().code_text),
                        Some(&tip),
                    ),
                    _ => {
                        let sites: Vec<String> = global
                            .sites
                            .iter()
                            .map(|(site, access)| {
                                format!("{} {}", access.label(), text::addr(*site))
                            })
                            .collect();
                        cell(
                            ui,
                            text::caption(&accesses[index]),
                            Some(&format!(
                                "{}\nSites are observed; that they refer to it is inferred",
                                sites.join("\n")
                            )),
                        )
                    }
                };
                if response.hovered() {
                    note_hover(ui.ctx(), global.address);
                }
            },
        );
        self.rows_done(
            out,
            command,
            &self.used.iter().map(|g| g.address).collect::<Vec<_>>(),
            &names,
            GlobalsMode::Function,
        )
    }

    fn symbol_table(&mut self, ui: &mut Ui, gx: &GlobalsContext<'_>) -> Option<Action> {
        let cx = gx.list;
        match &self.symbols {
            None => {
                ui.spinner();
                return None;
            }
            // Without a symbol table, the saved names are still listed.
            Some(Err(message)) => {
                error_line(ui, message);
            }
            Some(Ok(_)) => {}
        }
        let rows = self.symbol_rows(gx.saved);
        let mut filter_changed = false;
        ui.horizontal(|ui| {
            let output = egui::TextEdit::singleline(&mut self.filter)
                .id(ui.make_persistent_id("globals_filter"))
                .hint_text(text::caption("Filter globals"))
                .font(egui::TextStyle::Monospace)
                .desired_width(ui.available_width())
                .show(ui);
            filter_changed = output.response.changed();
        });
        if filter_changed {
            self.symbol_list = ListState::default();
        }
        let needle = self.filter.trim().to_lowercase();
        let names_all: Vec<String> = rows
            .iter()
            .map(|row| self.name(cx, row.address, row.symbol.as_deref()))
            .collect();
        let shown: Vec<usize> = (0..rows.len())
            .filter(|&index| {
                needle.is_empty()
                    || names_all[index].to_lowercase().contains(&needle)
                    || rows[index]
                        .symbol
                        .as_ref()
                        .is_some_and(|symbol| symbol.to_lowercase().contains(&needle))
                    || format!("{:x}", rows[index].address)
                        .contains(needle.trim_start_matches("0x"))
            })
            .collect();
        let cut = matches!(&self.symbols, Some(Ok(scan)) if scan.cut);
        ui.horizontal(|ui| {
            let line = count_line(shown.len(), Some(rows.len()), ("global", "globals"));
            let response = ui.label(text::caption(line));
            if cut {
                ui.label(text::caption(format!("{} Cut", text::WARN_GLYPH)).color(palette().warn))
                    .on_hover_text("The symbol table has more pages than were read");
            }
            response.on_hover_text("Data symbols are observed; saved names are annotations");
        });
        if shown.is_empty() {
            let message = empty_symbols(self.filter.trim());
            empty_line(ui, &message);
            return None;
        }
        let keys = context_keys(ui, cx);
        let command = self.symbol_list.apply(&keys, shown.len());
        let measure = Measure::new(ui);
        let digits = list_digits(cx.addr_width, shown.iter().map(|&i| rows[i].address).max());
        let names: Vec<String> = shown.iter().map(|&i| names_all[i].clone()).collect();
        let widest = names.iter().map(|n| n.chars().count()).max().unwrap_or(8);
        let sections: Vec<String> = shown
            .iter()
            .map(|&i| match (&rows[i].section, rows[i].saved) {
                (Some(section), _) => section.clone(),
                (None, true) => "saved name".to_owned(),
                (None, false) => String::new(),
            })
            .collect();
        let columns = [
            ListColumn::new(
                "Address",
                Col::fixed(measure.mono(digits).max(measure.caption(ui, "Address"))),
            ),
            ListColumn::new("Name", Col::flex(measure.mono(widest), measure.mono(10))),
            ListColumn::new(
                "Section",
                Col::fixed(
                    measure
                        .caption_widest(ui, sections.iter().map(String::as_str))
                        .max(measure.caption(ui, "Section")),
                )
                .optional(2),
            ),
            ListColumn::new(
                "Size",
                Col::fixed(measure.mono(6).max(measure.caption(ui, "Size"))).optional(1),
            )
            .numeric(),
        ];
        let facts = &self.facts;
        let out = list_table(
            ui,
            "globals_symbols",
            &columns,
            shown.len(),
            &mut self.symbol_list,
            None,
            |_| true,
            |index| {
                Some(ItemTarget::Name {
                    address: Some(rows[shown[index]].address),
                    name: names[index].clone(),
                })
            },
            |ui, index, column| {
                let row = &rows[shown[index]];
                let tip = row_tip(&names[index], row.address, facts);
                let response = match column {
                    0 => cell(
                        ui,
                        text::code(text::addr_col(row.address, digits)).color(palette().observed),
                        Some(&tip),
                    ),
                    1 => {
                        let color = if row.saved {
                            palette().comment
                        } else {
                            palette().code_text
                        };
                        cell(ui, text::code(&names[index]).color(color), Some(&tip))
                    }
                    2 => cell(ui, text::caption(&sections[index]), None),
                    _ => match row.size {
                        Some(size) => crate::overview::right_cell(
                            ui,
                            text::code(size.to_string()).color(palette().observed),
                            Some("From the symbol table"),
                        ),
                        None => cell(ui, text::caption(""), None),
                    },
                };
                if response.hovered() {
                    note_hover(ui.ctx(), row.address);
                }
            },
        );
        let addresses: Vec<u64> = shown.iter().map(|&i| rows[i].address).collect();
        self.rows_done(out, command, &addresses, &names, GlobalsMode::Symbols)
    }

    /// After a list is drawn: the selection, Enter, X and the item menu.
    fn rows_done(
        &mut self,
        out: super::inspection::ListOutput,
        command: Option<ListCommand>,
        addresses: &[u64],
        names: &[String],
        mode: GlobalsMode,
    ) -> Option<Action> {
        let list = match mode {
            GlobalsMode::Function => &mut self.function_list,
            GlobalsMode::Symbols => &mut self.symbol_list,
        };
        let mut action = None;
        let follow = |index: usize| -> Option<Action> {
            Some(Action::GoTo {
                address: *addresses.get(index)?,
                function: None,
            })
        };
        if let Some(index) = take_pointer(list, &out) {
            action = follow(index);
        }
        match command {
            Some(ListCommand::Follow(index)) => action = follow(index).or(action),
            Some(ListCommand::Xrefs(index)) => {
                if let Some(&address) = addresses.get(index) {
                    action = Some(Action::Xrefs(
                        XrefTarget::Address(address),
                        names.get(index).cloned(),
                    ));
                }
            }
            None => {}
        }
        if let Some((picked, target, index)) = out.picked {
            list.selected = Some(index);
            match picked {
                ItemAction::Select => {}
                _ => action = Some(Action::Item(picked, target)),
            }
        }
        if let Some(&address) = list.selected.and_then(|index| addresses.get(index)) {
            self.selected = Some(address);
        }
        action
    }

    /// What the engine says of the selected global, its references and
    /// its actions.
    fn facts_panel(&mut self, ui: &mut Ui, gx: &GlobalsContext<'_>) -> Option<Action> {
        let cx = gx.list;
        let Some(address) = self.selected else {
            ui.add_space(tokens::S2);
            ui.label(
                text::caption("Select a global to see its section, size, type and value.")
                    .color(palette().text_muted),
            );
            return None;
        };
        let name = self.name(cx, address, None);
        let target = ItemTarget::Name {
            address: Some(address),
            name: name.clone(),
        };
        let mut action = None;
        // The actions follow the name and wrap under it in a narrow pane.
        ui.horizontal_wrapped(|ui| {
            ui.label(text::code_bold(&name).color(palette().code_text));
            ui.label(text::code_meta(text::addr(address)).color(palette().observed));
            ui.add_space(tokens::S2);
            if ui
                .add(widgets::small_action("Rename…"))
                .on_hover_text(hinted("Save a name for this global", ItemAction::Rename))
                .clicked()
            {
                action = Some(Action::Item(ItemAction::Rename, target.clone()));
            }
            if ui
                .add(widgets::small_action("Set Type…"))
                .on_hover_text(hinted(
                    "Store a C type for this global",
                    ItemAction::SetType,
                ))
                .clicked()
            {
                action = Some(Action::Item(ItemAction::SetType, target.clone()));
            }
            if ui
                .add(widgets::small_action("Xrefs"))
                .on_hover_text(hinted("List its references", ItemAction::Xrefs))
                .clicked()
            {
                action = Some(Action::Xrefs(
                    XrefTarget::Address(address),
                    Some(name.clone()),
                ));
            }
            if ui
                .add(widgets::small_action("Open in Hex"))
                .on_hover_text("Show its bytes in the Hex view")
                .clicked()
            {
                action = Some(Action::Item(ItemAction::OpenInHex, target.clone()));
            }
        });
        let facts = match self.facts(address) {
            None => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(text::caption(format!(
                        "Resolving the global{}",
                        text::ELLIPSIS
                    )));
                });
                return action;
            }
            Some(Err(message)) => {
                error_line(ui, message);
                return action;
            }
            Some(Ok(facts)) => facts.clone(),
        };
        let rows = fact_rows(&facts);
        let labels = rows
            .iter()
            .map(|row| Measure::new(ui).caption(ui, row.label))
            .fold(0.0, f32::max);
        let basis = Measure::new(ui).caption(ui, "Observed");
        let value_width =
            (ui.available_width() - labels - basis - 2.0 * tokens::S5).max(tokens::S6 * 4.0);
        egui::Grid::new("globals_facts")
            .num_columns(3)
            .spacing([tokens::S5, tokens::S0])
            .show(ui, |ui| {
                for row in &rows {
                    ui.label(text::caption(row.label).color(palette().text_muted));
                    ui.scope(|ui| {
                        ui.set_max_width(value_width);
                        let value = if row.code {
                            text::code(&row.value)
                        } else {
                            text::ui(&row.value)
                        };
                        let shown = ui.add(egui::Label::new(value.color(row.color)).truncate());
                        if let Some(tip) = &row.tip {
                            shown.on_hover_text(tip);
                        }
                    });
                    match row.basis {
                        Some(Basis::Observed) => {
                            ui.label(text::caption("Observed").color(palette().observed))
                        }
                        Some(Basis::Inferred) => {
                            ui.label(text::caption("Inferred").color(palette().inferred))
                        }
                        None => ui.label(""),
                    };
                    ui.end_row();
                }
                // References, read from the reference index.
                ui.label(text::caption("Xrefs").color(palette().text_muted));
                let picked = self.uses_cell(ui, address, cx, value_width);
                ui.label(text::caption("Inferred").color(palette().inferred));
                ui.end_row();
                if picked.is_some() {
                    action = picked;
                }
            });
        if facts.status == crate::mcp::tools::Status::Partial {
            ui.label(
                text::caption(format!(
                    "{} Partial index: a missing name or reference is not evidence of none.",
                    text::WARN_GLYPH
                ))
                .color(palette().warn),
            );
        }
        action
    }

    /// The Xrefs cell: the count and the first sites, each a link.
    fn uses_cell(
        &self,
        ui: &mut Ui,
        address: u64,
        cx: &ListContext<'_>,
        width: f32,
    ) -> Option<Action> {
        let mut action = None;
        ui.scope(|ui| {
            ui.set_max_width(width);
            match self
                .uses
                .get(&address)
                .and_then(|uses| uses.result.as_ref())
            {
                None => {
                    ui.spinner();
                }
                Some(Err(message)) => {
                    error_line(ui, message);
                }
                Some(Ok(page)) if page.rows.is_empty() => {
                    let note = page
                        .message
                        .clone()
                        .or_else(|| page.note.clone())
                        .unwrap_or_else(|| {
                            "None found; the index reads direct references only".into()
                        });
                    ui.add(egui::Label::new(text::caption(note)).truncate());
                }
                Some(Ok(page)) => {
                    ui.horizontal_wrapped(|ui| {
                        let total = page.total.unwrap_or(page.rows.len());
                        ui.label(text::ui(text::counted(total, "reference", "references")));
                        for row in page.rows.iter().take(SHOWN_USES) {
                            let Some(site) = row.site else {
                                continue;
                            };
                            let place = match row.function {
                                Some(function) => {
                                    function_name(cx, function, row.function_name.as_deref())
                                }
                                None => text::addr(site),
                            };
                            let label = format!("{} in {place}", row.kind.label());
                            if ui
                                .add(widgets::small_action(&label))
                                .on_hover_text(format!("{}\nGo to the site", text::addr(site)))
                                .clicked()
                            {
                                action = Some(Action::GoTo {
                                    address: site,
                                    function: row.function,
                                });
                            }
                        }
                        if total > SHOWN_USES && ui.add(widgets::small_action("All…")).clicked() {
                            action = Some(Action::Xrefs(XrefTarget::Address(address), None));
                        }
                    });
                }
            }
        });
        action
    }
}

/// The facts' height when shown whole.
const FACTS_HEIGHT: f32 = tokens::ROW * 11.0;

/// Rows the list keeps before the facts get any room beyond their least.
const LIST_ROWS: f32 = 10.0;
/// The list's lines above its rows: the filter or "Used by" line, the
/// count line and the column header.
const LIST_CHROME: f32 = tokens::ROW * 3.0;
/// The least the facts get: the global's name and its actions, with the
/// facts scrolling under them.
const FACTS_MIN: f32 = tokens::ROW * 2.0;

/// How `available` points split between the list and the facts under it:
/// the facts whole while the list keeps [`LIST_ROWS`] rows; in a short
/// pane (a split half) the list keeps its rows and the facts share what
/// is left, down to their name and actions, and scroll.
fn list_and_facts(available: f32) -> (f32, f32) {
    let available = available.max(0.0);
    let list_keeps = LIST_CHROME + tokens::ROW * LIST_ROWS;
    let facts = (available - list_keeps).clamp(FACTS_MIN, FACTS_HEIGHT);
    let list = (available - facts).max(tokens::ROW * 4.0);
    (list, facts)
}

/// Provenance of a fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Basis {
    Observed,
    Inferred,
}

/// One row of the facts.
#[derive(Clone, Debug, PartialEq)]
pub struct FactRow {
    pub label: &'static str,
    pub value: String,
    pub color: egui::Color32,
    pub basis: Option<Basis>,
    pub tip: Option<String>,
    /// An address, bytes, a name or a type (CODE); else words (UI).
    pub code: bool,
}

fn fact(label: &'static str, value: impl Into<String>, basis: Option<Basis>) -> FactRow {
    FactRow {
        label,
        value: value.into(),
        color: palette().code_text,
        basis,
        tip: None,
        code: true,
    }
}

/// A fact in words ("None declared", "8 bytes"), not code.
fn prose(mut row: FactRow) -> FactRow {
    row.code = false;
    row
}

/// The facts as labelled rows: section, size, declared type, value, bytes,
/// symbol and kind, each observed or inferred.
pub fn fact_rows(facts: &GlobalFacts) -> Vec<FactRow> {
    let mut rows = Vec::new();
    match facts.place() {
        Some(place) => {
            let mut row = fact("Section", place, Some(Basis::Observed));
            let mut tip = Vec::new();
            if let (Some(segment), Some(_)) = (&facts.segment, &facts.section) {
                tip.push(format!("Segment {segment}"));
            }
            match facts.writable {
                Some(true) => tip.push("Writable".into()),
                Some(false) => tip.push("Read-only".into()),
                None => {}
            }
            row.tip = (!tip.is_empty()).then(|| tip.join(" · "));
            rows.push(row);
        }
        None if facts.mapped == Some(false) => {
            let mut row = prose(fact("Section", "Not mapped by any segment", None));
            row.color = palette().text_muted;
            rows.push(row);
        }
        None => {}
    }
    let (size, why) = facts.size();
    let mut row = prose(fact(
        "Size",
        size,
        Some(if why.starts_with("Inferred") {
            Basis::Inferred
        } else {
            Basis::Observed
        }),
    ));
    if why.starts_with("No ") {
        row.basis = None;
        row.color = palette().text_muted;
    } else if why.starts_with("Declared") {
        // A stored type's size is stated, neither observed nor inferred.
        row.basis = None;
    }
    row.tip = Some(why.to_owned());
    rows.push(row);
    match &facts.declared {
        Some(declared) => {
            // Read from debug information it is observed; a type someone
            // stored (Set Type…) is a declaration, neither observed nor
            // inferred.
            let basis = declared
                .source
                .as_deref()
                .is_some_and(|source| source.contains("debug"))
                .then_some(Basis::Observed);
            let mut row = fact("Type", &declared.c, basis);
            row.color = palette().inferred_type;
            row.tip = Some(match declared.source.as_deref() {
                Some("declared") | None => {
                    "A stored type (Set Type…), not read from the file".to_owned()
                }
                Some(source) => format!("Declared by {source}"),
            });
            rows.push(row);
        }
        None => {
            let mut row = prose(fact("Type", "None declared", None));
            row.color = palette().text_muted;
            row.tip = Some("No saved type or debug information gives its type".into());
            rows.push(row);
        }
    }
    if let Some(value) = &facts.value {
        let mut row = fact("Value", value, Some(Basis::Inferred));
        row.tip = Some(match &facts.value_basis {
            Some(basis) => {
                format!("The bytes are read from the file; how they read is inferred: {basis}")
            }
            None => "The bytes are read from the file; how they read is inferred".to_owned(),
        });
        rows.push(row);
    }
    if let Some(bytes) = &facts.bytes {
        let mut row = fact("Bytes", spaced_hex(bytes), Some(Basis::Observed));
        row.color = palette().observed_bytes;
        row.tip = facts
            .file_offset
            .map(|offset| format!("At file offset 0x{offset:x}"));
        rows.push(row);
    }
    if let Some(symbol) = facts.symbol_name() {
        let mut row = fact("Symbol", symbol, Some(Basis::Observed));
        if let Some(library) = facts.symbol.as_ref().and_then(|s| s.library.clone()) {
            row.tip = Some(library);
        }
        rows.push(row);
    }
    if let Some(kind) = &facts.kind {
        rows.push(prose(fact(
            "Kind",
            text::sentence_case(&kind.replace('_', " ")),
            Some(Basis::Inferred),
        )));
    }
    rows
}

/// The tooltip of a list row: the facts card as text
/// ([`super::global_card::text`], shared with the code views' hover card).
fn row_tip(name: &str, address: u64, facts: &HashMap<u64, Facts>) -> String {
    let read = facts.get(&address).and_then(|facts| facts.result.as_ref());
    super::global_card::text(name, address, read, None, super::global_card::LIST_HINT)
}

/// A tooltip with the entry's key: "List its references (X)".
fn hinted(tip: &str, action: ItemAction) -> String {
    match action.shortcut() {
        Some(shortcut) => format!("{tip} ({})", text::key_hint(shortcut)),
        None => tip.to_owned(),
    }
}

/// An empty or waiting list's line: CAPTION, wrapped at the pane's
/// width (a long line must not widen a narrow inspector).
fn empty_symbols(filter: &str) -> String {
    if filter.is_empty() {
        "No data symbols or saved global names in the available results. Check the Function list for addresses used by code.".into()
    } else {
        format!("No globals in the available results match \u{201c}{filter}\u{201d}.")
    }
}

fn empty_line(ui: &mut Ui, message: &str) {
    ui.add(egui::Label::new(text::caption(message)).wrap());
}

fn hover_id() -> egui::Id {
    egui::Id::unique("zword.globals.hovered")
}

/// A row was hovered: its facts are read next frame.
fn note_hover(ctx: &egui::Context, address: u64) {
    ctx.data_mut(|data| data.insert_temp(hover_id(), address));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::classes::{Access, DataSymbol};
    use crate::mcp::tools::Status;

    #[test]
    fn empty_global_messages_are_scoped_even_when_the_symbol_scan_failed() {
        assert!(empty_symbols("").contains("available results"));
        let filtered = empty_symbols("global_key");
        assert!(filtered.contains("available results") && filtered.contains("global_key"));
    }

    fn ls_global() -> GlobalFacts {
        GlobalFacts::parse(
            &serde_json::json!({"status": "partial", "address": "0x10000c0d8", "mapped": true,
                "section": "__DATA,__bss", "segment": "__DATA", "writable": true,
                "kind": "unnamed", "symbol": null,
                "bytes": {"file_offset": 114904, "hex": "0000000000000000"},
                "pointee": {"kind": "number", "hex": "0x0", "value": 0}}),
            0x1_0000_c0d8,
        )
        .unwrap()
    }

    #[test]
    fn the_facts_show_section_size_type_and_value_with_their_basis() {
        let rows = fact_rows(&ls_global());
        let labels: Vec<&str> = rows.iter().map(|row| row.label).collect();
        assert_eq!(
            labels,
            ["Section", "Size", "Type", "Value", "Bytes", "Kind"]
        );
        assert_eq!(rows[0].value, "__DATA,__bss");
        assert_eq!(rows[0].basis, Some(Basis::Observed));
        assert_eq!(rows[0].tip.as_deref(), Some("Segment __DATA · Writable"));
        assert_eq!(rows[1].value, "Not recorded (8 bytes read)");
        assert_eq!(rows[1].basis, None, "no source gives its size");
        assert_eq!(rows[2].value, "None declared");
        assert_eq!(rows[3].value, "0x0");
        assert_eq!(rows[3].basis, Some(Basis::Inferred));
        assert_eq!(rows[4].value, "00 00 00 00 00 00 00 00");
        assert_eq!(rows[4].tip.as_deref(), Some("At file offset 0x1c0d8"));
        assert_eq!(rows[5].value, "Unnamed");
        assert_eq!(rows[5].basis, Some(Basis::Inferred));
        // Section, value and bytes are code; size, type and kind here are
        // words, in the UI font.
        let code: Vec<bool> = rows.iter().map(|row| row.code).collect();
        assert_eq!(code, [true, false, false, true, true, false]);
    }

    #[test]
    fn a_stored_type_is_declared_and_debug_information_observed() {
        let declared = |source: &str| {
            GlobalFacts::parse(
                &serde_json::json!({"status": "complete", "address": "0x10000c118",
                    "mapped": true, "section": "__DATA,__bss",
                    "declared_type": {"c": "uint8_t", "size": 1, "source": source}}),
                0x1_0000_c118,
            )
            .unwrap()
        };
        let row = |facts: &GlobalFacts| {
            fact_rows(facts)
                .into_iter()
                .find(|row| row.label == "Type")
                .unwrap()
        };
        let stored = row(&declared("declared"));
        assert_eq!((stored.value.as_str(), stored.basis), ("uint8_t", None));
        // Its size is stated too, not observed.
        let size = |facts: &GlobalFacts| {
            fact_rows(facts)
                .into_iter()
                .find(|row| row.label == "Size")
                .unwrap()
        };
        let stored_size = size(&declared("declared"));
        assert_eq!(
            (stored_size.value.as_str(), stored_size.basis),
            ("1 byte", None)
        );
        assert_eq!(size(&declared("debug_info")).basis, Some(Basis::Observed));
        assert_eq!(
            stored.tip.as_deref(),
            Some("A stored type (Set Type…), not read from the file")
        );
        assert_eq!(row(&declared("debug_info")).basis, Some(Basis::Observed));
    }

    #[test]
    fn a_short_pane_shares_its_height_between_the_list_and_the_facts() {
        // Room enough: the facts whole, the list the rest.
        assert_eq!(
            list_and_facts(1000.0),
            (1000.0 - FACTS_HEIGHT, FACTS_HEIGHT)
        );
        // A split half: the facts give way (and scroll), the list keeps
        // ten rows under its filter, count and header lines.
        for half in [270.0, 290.0, 311.0, 360.0] {
            let (list, facts) = list_and_facts(half);
            assert!(facts < FACTS_HEIGHT && list > facts, "{list} {facts}");
            assert!(list - LIST_CHROME >= tokens::ROW * 10.0, "{half}: {list}");
            assert!(facts >= FACTS_MIN, "{half}: {facts}");
            assert_eq!(list + facts, half);
        }
        // Tiny: the list keeps four rows, the facts their name line.
        let (list, facts) = list_and_facts(100.0);
        assert!(list >= tokens::ROW * 4.0 && facts >= FACTS_MIN);
        assert_eq!(list_and_facts(f32::NAN).0, tokens::ROW * 4.0);
    }

    #[test]
    fn symbols_and_saved_names_make_one_list() {
        let scan = SymbolScan {
            symbols: vec![DataSymbol {
                address: 0x6000,
                name: "_ZL7zw_used".into(),
                section: Some(".bss".into()),
                size: Some(8),
            }],
            cut: false,
        };
        let saved = BTreeMap::from([(0x6000, "used".to_owned()), (0x5000, "flags".to_owned())]);
        let rows = symbol_rows(&scan, &saved);
        assert_eq!(
            rows.len(),
            2,
            "a saved name for a symbol's address is one row"
        );
        assert_eq!(rows[0].address, 0x5000);
        assert!(rows[0].saved);
        assert_eq!(rows[1].symbol.as_deref(), Some("_ZL7zw_used"));
    }

    #[test]
    fn references_for_another_function_are_dropped() {
        let mut view = GlobalsView {
            refs_for: Some((0x1000, "g".into())),
            ..GlobalsView::default()
        };
        let read = |function| DataReferences {
            function,
            refs: vec![
                (0x1010, 0x9000, Access::Read),
                (0x1014, 0x1200, Access::Address),
            ],
            cut: false,
        };
        view.take_refs(Ok(read(0x2000)), &|_| false);
        assert!(
            view.refs.is_none(),
            "an answer for a function no longer open"
        );
        view.take_refs(Ok(read(0x1000)), &|address| {
            (0x1000..0x2000).contains(&address)
        });
        assert_eq!(view.used.len(), 1);
        assert_eq!(view.used[0].address, 0x9000);
        assert_eq!(view.code_left_out, 1);
        assert!(view.first_reply_ready(Some((0x1000, Some("g")))));
    }

    #[test]
    fn a_new_binary_forgets_what_was_read() {
        let mut view = GlobalsView {
            binary: Some((1, "a".into())),
            selected: Some(0x9000),
            mode: GlobalsMode::Symbols,
            picked: true,
            ..GlobalsView::default()
        };
        view.facts.insert(
            0x9000,
            Facts {
                result: Some(Ok(ls_global())),
                remote: Remote::default(),
            },
        );
        view.select_binary(1, "a");
        assert!(view.facts(0x9000).is_some(), "the same binary keeps them");
        view.select_binary(2, "a");
        assert!(view.facts(0x9000).is_none());
        assert_eq!(view.selected(), None);
        assert_eq!(view.mode, GlobalsMode::Symbols, "the list picked stays");
    }

    /// Waits until `hover` has no job running.
    fn settle<T: Send + 'static>(hover: &HoverRead<T>) {
        for _ in 0..400 {
            if !hover.busy() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        panic!("the hover job never ended");
    }

    #[test]
    fn hover_starts_at_most_one_read_at_a_time() {
        let ctx = egui::Context::default();
        let (worker, _) = Worker::new(|| {});
        let mut hover = HoverRead::<u64>::default();
        let live = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let started = std::cell::RefCell::new(Vec::new());
        let (release, gate) = std::sync::mpsc::channel::<()>();
        let gate = Arc::new(std::sync::Mutex::new(gate));
        let known = |_: u64| false;
        // A fast sweep over 40 rows, a row per 16 ms frame: nothing rests
        // long enough to be read.
        let mut now = 0.0;
        for row in 0..40u64 {
            assert_eq!(hover.next(Some(0x9000 + row), now, &known), None);
            now += 0.016;
        }
        // The pointer rests on a row: one read.
        let frame = |hover: &mut HoverRead<u64>, row: u64, now: f64| {
            if let Some(address) = hover.next(Some(row), now, &known) {
                started.borrow_mut().push(address);
                let (live, most, gate) = (live.clone(), most.clone(), gate.clone());
                hover.start(&ctx, &worker, address, move |_, current| {
                    let now = live.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    let _ = gate.lock().unwrap().recv();
                    live.fetch_sub(1, Ordering::SeqCst);
                    if current() {
                        Ok(address)
                    } else {
                        Err("cancelled".into())
                    }
                });
            }
        };
        frame(&mut hover, 0xa000, now);
        frame(&mut hover, 0xa000, now + 0.2);
        assert_eq!(*started.borrow(), [0xa000]);
        assert_eq!(hover.reading(), Some(0xa000));
        // It moves on and rests elsewhere while the first read runs: that
        // read is cancelled, and no second one starts until it ends.
        for step in 0..20 {
            frame(&mut hover, 0xb000, now + 0.3 + f64::from(step) * 0.1);
        }
        assert_eq!(*started.borrow(), [0xa000]);
        assert_eq!(hover.reading(), None, "the first read was cancelled");
        release.send(()).unwrap();
        settle(&hover);
        assert_eq!(hover.poll(), None, "a cancelled answer is dropped");
        frame(&mut hover, 0xb000, now + 3.0);
        assert_eq!(*started.borrow(), [0xa000, 0xb000]);
        release.send(()).unwrap();
        settle(&hover);
        let mut answer = None;
        for _ in 0..200 {
            answer = hover.poll();
            if answer.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(answer, Some((0xb000, Ok(0xb000))));
        assert_eq!(most.load(Ordering::SeqCst), 1, "never two reads at once");
        // A row whose facts are known is not read again.
        assert_eq!(hover.next(Some(0xb000), now + 4.0, &|_| true), None);
        assert_eq!(hover.next(Some(0xb000), now + 9.0, &|_| true), None);
    }

    #[test]
    fn the_symbol_rows_are_built_once_until_something_changes() {
        let mut view = GlobalsView {
            symbols: Some(Ok(SymbolScan {
                symbols: vec![DataSymbol {
                    address: 0x6000,
                    name: "zw_used".into(),
                    section: None,
                    size: None,
                }],
                cut: false,
            })),
            ..GlobalsView::default()
        };
        let mut saved = BTreeMap::from([(0x5000, "flags".to_owned())]);
        let first = view.symbol_rows(&saved);
        assert_eq!(first.len(), 2);
        // The header and the table ask each frame: the same rows.
        assert!(Arc::ptr_eq(&first, &view.symbol_rows(&saved)));
        // A renamed global (same address) changes nothing in the rows.
        saved.insert(0x5000, "flags2".to_owned());
        assert!(Arc::ptr_eq(&first, &view.symbol_rows(&saved)));
        // A new saved global, or a new symbol answer, rebuilds them.
        saved.insert(0x7000, "more".to_owned());
        let second = view.symbol_rows(&saved);
        assert_eq!(second.len(), 3);
        view.symbols_revision += 1;
        assert!(!Arc::ptr_eq(&second, &view.symbol_rows(&saved)));
    }

    #[test]
    fn a_row_tip_shows_the_facts_once_read() {
        let mut facts = HashMap::new();
        let tip = row_tip("g_10000c0d8", 0x1_0000_c0d8, &facts);
        assert!(tip.contains("Reading what the engine knows"));
        facts.insert(
            0x1_0000_c0d8,
            Facts {
                result: Some(Ok(ls_global())),
                remote: Remote::default(),
            },
        );
        let tip = row_tip("g_10000c0d8", 0x1_0000_c0d8, &facts);
        assert!(tip.contains("Section: __DATA,__bss"), "{tip}");
        assert!(tip.contains("Value: 0x0 (inferred)"), "{tip}");
        assert!(tip.contains("Size: Not recorded (8 bytes read)"), "{tip}");
        let _ = Status::Complete;
    }
}
