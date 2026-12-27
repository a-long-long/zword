// theme-lint: 0
//! The Changes view: the binary's annotations by their newest change, an
//! audit trail of what agents and users named, commented and noted.
//!
//! - One row per entry, newest first: time, author (the agent's name, or
//!   User), kind, "old → new" and the function it belongs to. The old value
//!   is read from the entry's history as rows come into view.
//! - Filter by author; Revert on a row takes back that one change; Revert
//!   All by an author takes back every entry that author set last, each to
//!   its value before the author's run of edits. A revert is one batch
//!   written against the revision the feed was read at, and only while
//!   every entry still holds the value shown: when one changed since,
//!   nothing is written and the reason names who changed it (as Undo does).
//! - Annotations are statements by a user or an agent, not observed or
//!   inferred by Zword. The engine keeps no binary-wide log, so an entry
//!   removed since is not listed.
//!
//! The tab builds the revert's edits ([`Payload`]) and acts on what a
//! revert did ([`FeedEvent`]): the function list, the pseudocode and the
//! bookmarks are read again.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use egui::{Align, Layout, Ui};
use serde_json::Value;

use crate::item_menu::{ItemAction, ItemTarget};
use crate::mcp::tools::{
    ADDRESS_COMMENT, FUNCTION_COMMENT, FUNCTION_NAME, GLOBAL_NAME, VARIABLE_NAME,
};
use crate::mcp::xrefs::XrefTarget;
use crate::overview::{Col, Measure, error_line, warning_line};
use crate::remote::Remote;
use crate::theme::widgets::DialogButton;
use crate::theme::{palette, fonts, text, tokens, widgets};
use crate::views::inspection::{
    Action, ListColumn, ListCommand, ListContext, ListState, context_keys, list_table_with,
    take_pointer,
};
use crate::worker::Worker;
use crate::worker::annotate::{
    Author, ChangedEntry, ChangesRead, EditBase, FUNCTION_DEFINITION, NOTE, RevertScope, Reverted,
    TAG, earlier_value, revertible_kind, value_text,
};

/// Seconds between checks for a newer revision while the view shows.
const PROBE_SECS: f64 = 2.0;
/// Rows whose earlier values one read asks for.
const OLDS_BATCH: usize = 24;
/// Longest text a cell quotes. The tooltip has a longer bounded preview.
const QUOTED: usize = 160;

/// The edits that revert `planned` (each entry with the value it goes back
/// to; `None` removes it) in the `annotate` tool's form, and the values
/// the entries must hold for them to apply. Built by the tab, which keeps
/// the undo history's form of a change.
pub type Payload =
    fn(&str, &[(ChangedEntry, Option<Value>)], Option<u64>) -> (Vec<Value>, Vec<EditBase>);

/// The value a row's change replaced.
#[derive(Clone, Debug, PartialEq)]
pub enum Earlier {
    /// `None`: there was no entry.
    Known(Option<Value>),
    /// Why it is not known (nor revertible).
    Unknown(String),
}

/// A row's identity across reads: an entry at one revision.
type RowKey = (String, String, u64);

fn row_key(entry: &ChangedEntry) -> RowKey {
    (entry.kind.clone(), entry.key.clone(), entry.revision)
}

/// A revert the user asked for.
#[derive(Clone, Debug, PartialEq)]
pub struct RevertAsk {
    pub entries: Vec<ChangedEntry>,
    /// Every change by this author (else the one change of each entry).
    pub author: Option<Author>,
    /// What it reverts, for notices: "birch's 10 changes".
    pub label: String,
}

impl RevertAsk {
    pub fn one(entry: &ChangedEntry) -> Self {
        RevertAsk {
            entries: vec![entry.clone()],
            author: None,
            label: change_label(entry),
        }
    }

    pub fn by(author: &Author, entries: Vec<ChangedEntry>) -> Self {
        let label = format!(
            "{} by {}",
            text::counted(entries.len(), "change", "changes"),
            author.label()
        );
        RevertAsk {
            entries,
            author: Some(author.clone()),
            label,
        }
    }
}

/// What a revert did.
#[derive(Clone, Debug, PartialEq)]
pub struct RevertDone {
    /// `None`: nothing could be reverted, so nothing was sent.
    pub outcome: Option<Reverted>,
    /// The entries sent, each with the value it was set back to.
    pub written: Vec<(ChangedEntry, Option<Value>)>,
    /// The entries left out, with why.
    pub skipped: Vec<(ChangedEntry, String)>,
}

/// What the tab acts on after a revert.
#[derive(Clone, Debug, PartialEq)]
pub enum FeedEvent {
    /// Entries were written back.
    Reverted {
        notice: String,
        log: String,
        /// Functions whose name changed, with the name they have now.
        names: Vec<(u64, Option<String>)>,
        /// A note or an address comment changed (the bookmarks show them).
        notes: bool,
    },
    /// Nothing was written.
    Refused { notice: String, log: String },
}

/// The Changes view's state, kept per tab.
pub struct ChangesFeed {
    binary: Option<(u64, String)>,
    read: Option<Result<Arc<ChangesRead>, String>>,
    load: Remote<ChangesRead>,
    /// Read again when next shown.
    stale: bool,
    probe: Remote<u64>,
    probed_at: Option<f64>,
    olds: HashMap<RowKey, Earlier>,
    olds_load: Remote<Vec<(RowKey, Earlier)>>,
    /// The earlier values could not be read (shown once, not retried until
    /// the next read of the feed).
    olds_error: Option<String>,
    /// Only this author's changes.
    pub filter: Option<Author>,
    pub sort: widgets::Sort,
    list: ListState,
    /// Rows in display order (indices into the read), and what they were
    /// built for.
    order: Vec<usize>,
    order_key: Option<(u64, usize, Option<Author>, widgets::Sort)>,
    /// A Revert All waiting for the user's word.
    confirm: Option<RevertAsk>,
    /// Enter was pressed for the confirmation (the tab's keys).
    confirm_key: bool,
    revert: Remote<RevertDone>,
    reverting: Option<RevertAsk>,
    /// The last revert's outcome: (is an error, text).
    message: Option<(bool, String)>,
    events: Vec<FeedEvent>,
}

impl Default for ChangesFeed {
    fn default() -> Self {
        Self {
            binary: None,
            read: None,
            load: Remote::default(),
            stale: false,
            probe: Remote::default(),
            probed_at: None,
            olds: HashMap::new(),
            olds_load: Remote::default(),
            olds_error: None,
            filter: None,
            sort: NEWEST_FIRST,
            list: ListState::default(),
            order: Vec::new(),
            order_key: None,
            confirm: None,
            confirm_key: false,
            revert: Remote::default(),
            reverting: None,
            message: None,
            events: Vec::new(),
        }
    }
}

/// Newest first: the Time column, descending.
pub const NEWEST_FIRST: widgets::Sort = widgets::Sort {
    column: 0,
    descending: true,
};

/// What the view needs from the tab.
pub struct FeedContext<'a> {
    pub list: &'a ListContext<'a>,
    /// The entry of the function that holds an address.
    pub function_of: &'a dyn Fn(u64) -> Option<u64>,
    /// A function's name without its annotation (the file's, or `sub_…`).
    pub engine_name: &'a dyn Fn(u64) -> Option<String>,
    /// The newest annotation revision the tab heard of (an agent's
    /// notification), to read the feed again without waiting.
    pub known_revision: Option<u64>,
    pub payload: Payload,
}

impl ChangesFeed {
    fn select_binary(&mut self, generation: u64, binary_id: &str) {
        if self
            .binary
            .as_ref()
            .is_some_and(|(g, id)| *g == generation && id == binary_id)
        {
            return;
        }
        // What a revert did is still acted on when the same file was
        // opened again; another file's function list must not take it.
        let same_file = self.binary.as_ref().is_some_and(|(_, id)| id == binary_id);
        let events = if same_file {
            std::mem::take(&mut self.events)
        } else {
            Vec::new()
        };
        *self = ChangesFeed {
            binary: Some((generation, binary_id.to_owned())),
            events,
            ..ChangesFeed::default()
        };
    }

    /// Follow the tab's binary while the view is hidden too: a feed, its
    /// revert in flight and its pending events are dropped once the tab
    /// shows another file (or none).
    pub fn follow(&mut self, binary: Option<(u64, &str)>) {
        match binary {
            Some((generation, binary_id)) => self.select_binary(generation, binary_id),
            None if self.binary.is_some() => *self = ChangesFeed::default(),
            None => {}
        }
    }

    /// Close a Revert All waiting for the user's word (Escape). False when
    /// none was open.
    pub fn cancel_confirm(&mut self) -> bool {
        self.confirm.take().is_some()
    }

    /// Enter in the focused view: answer a Revert All waiting there with
    /// its primary action. False when none was open (Enter then follows
    /// the selected row).
    pub fn press_confirm(&mut self) -> bool {
        self.confirm_key = self.confirm.is_some();
        self.confirm_key
    }

    /// Open an empty Revert All confirmation (tests of the keys).
    #[cfg(test)]
    pub fn ask_to_confirm_for_test(&mut self) {
        self.confirm = Some(RevertAsk {
            entries: Vec::new(),
            author: None,
            label: String::new(),
        });
    }

    /// Read the feed again when it is next shown (the rows stay until then).
    pub fn invalidate(&mut self) {
        self.stale = true;
    }

    /// The feed as last read.
    pub fn read(&self) -> Option<&ChangesRead> {
        self.read.as_ref().and_then(|read| read.as_deref().ok())
    }

    /// A revert is being written.
    pub fn reverting(&self) -> bool {
        self.revert.pending()
    }

    /// Take the answers that arrived (also while the view is hidden).
    pub fn poll(&mut self) {
        if let Some(result) = self.load.poll() {
            if result.is_ok() {
                self.olds_error = None;
            }
            self.read = Some(result.map(Arc::new));
            self.order_key = None;
        }
        if let Some(Ok(revision)) = self.probe.poll()
            && self.read().is_some_and(|read| read.revision != revision)
        {
            self.stale = true;
        }
        if let Some(result) = self.olds_load.poll() {
            match result {
                Ok(olds) => self.olds.extend(olds),
                Err(message) => self.olds_error = Some(message),
            }
        }
        if let Some(result) = self.revert.poll() {
            let ask = self.reverting.take();
            let event = match (ask, result) {
                (Some(ask), Ok(done)) => done_event(&ask, done),
                (ask, Err(message)) => failed_event(ask.as_ref(), &message),
                (None, Ok(_)) => return,
            };
            self.message = Some(match &event {
                FeedEvent::Reverted { notice, .. } => (false, notice.clone()),
                FeedEvent::Refused { notice, .. } => (true, notice.clone()),
            });
            self.events.push(event);
            self.stale = true;
        }
    }

    /// What reverts did since the last call.
    pub fn take_events(&mut self) -> Vec<FeedEvent> {
        std::mem::take(&mut self.events)
    }

    fn request_read(&mut self, ctx: &egui::Context, worker: &Worker, binary_id: &str) {
        let id = binary_id.to_owned();
        self.stale = false;
        self.probed_at = Some(ctx.input(|input| input.time));
        self.probe.cancel();
        self.load.request(ctx, worker, move |worker, current| {
            worker.read_changes(&id, current)
        });
    }

    /// Every couple of seconds while shown, ask for the revision alone; a
    /// newer one reads the feed again.
    fn probe(&mut self, ctx: &egui::Context, worker: &Worker, binary_id: &str) {
        let now = ctx.input(|input| input.time);
        if self.load.pending() || self.probe.pending() || self.revert.pending() {
            return;
        }
        let due = self.probed_at.map_or(0.0, |at| at + PROBE_SECS);
        if now < due {
            ctx.request_repaint_after(Duration::from_secs_f64(due - now));
            return;
        }
        self.probed_at = Some(now);
        let id = binary_id.to_owned();
        self.probe.request(ctx, worker, move |worker, current| {
            let reply = worker.call(
                "annotations",
                serde_json::json!({"binary_id": id, "limit": 1}),
                current,
            )?;
            reply["revision"]
                .as_u64()
                .ok_or_else(|| "annotations reply has no revision".to_owned())
        });
        ctx.request_repaint_after(Duration::from_secs_f64(PROBE_SECS));
    }

    /// Start a revert of `ask`.
    fn start_revert(
        &mut self,
        ctx: &egui::Context,
        worker: &Worker,
        binary_id: &str,
        ask: RevertAsk,
        payload: Payload,
    ) {
        if self.revert.pending() || ask.entries.is_empty() {
            return;
        }
        let id = binary_id.to_owned();
        let revision = self.read().map(|read| read.revision);
        let entries = ask.entries.clone();
        let author = ask.author.clone();
        self.message = None;
        self.reverting = Some(ask);
        self.revert.request(ctx, worker, move |worker, current| {
            let scope = match &author {
                Some(author) => RevertScope::Author(author),
                None => RevertScope::One,
            };
            let plans = worker.plan_revert(&id, &entries, scope, current)?;
            let mut done = RevertDone {
                outcome: None,
                written: Vec::new(),
                skipped: Vec::new(),
            };
            for (entry, plan) in entries.into_iter().zip(plans) {
                match plan {
                    Ok(value) => done.written.push((entry, value)),
                    Err(reason) => done.skipped.push((entry, reason)),
                }
            }
            if !done.written.is_empty() {
                let (edits, base) = payload(&id, &done.written, revision);
                done.outcome = Some(worker.revert_edits(&id, &edits, revision, &base)?);
            }
            Ok(done)
        });
    }

    /// Ask for the earlier values of the rows on show that lack one.
    fn want_olds(
        &mut self,
        ctx: &egui::Context,
        worker: &Worker,
        binary_id: &str,
        shown: &[ChangedEntry],
    ) {
        if self.olds_load.pending() || self.olds_error.is_some() {
            return;
        }
        let wanted: Vec<ChangedEntry> = shown
            .iter()
            .filter(|entry| !self.olds.contains_key(&row_key(entry)))
            .take(OLDS_BATCH)
            .cloned()
            .collect();
        if wanted.is_empty() {
            return;
        }
        let id = binary_id.to_owned();
        self.olds_load.request(ctx, worker, move |worker, current| {
            wanted
                .iter()
                .map(|entry| {
                    let earlier = if revertible_kind(&entry.kind).is_none() {
                        Earlier::Unknown(
                            earlier_value(entry, &Default::default(), RevertScope::One)
                                .err()
                                .unwrap_or_default(),
                        )
                    } else {
                        let history =
                            worker.entry_history(&id, entry, RevertScope::One, current)?;
                        match earlier_value(entry, &history, RevertScope::One) {
                            Ok(value) => Earlier::Known(value),
                            Err(reason) => Earlier::Unknown(reason),
                        }
                    };
                    Ok((row_key(entry), earlier))
                })
                .collect()
        });
    }

    /// The rows in display order: the filter's author only, sorted.
    fn refresh_order(&mut self) {
        let Some(read) = self.read() else {
            self.order.clear();
            return;
        };
        let key = (
            read.revision,
            read.entries.len(),
            self.filter.clone(),
            self.sort,
        );
        if self.order_key.as_ref() == Some(&key) {
            return;
        }
        let order = display_order(&read.entries, self.filter.as_ref(), self.sort);
        self.order = order;
        self.order_key = Some(key);
        self.list.selected = self.list.selected.filter(|&row| row < self.order.len());
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        worker: &Worker,
        binary: Option<(u64, &str)>,
        cx: &FeedContext<'_>,
    ) -> Option<Action> {
        let Some((generation, binary_id)) = binary else {
            widgets::pane_header(ui, "Changes", "");
            widgets::empty_state(
                ui,
                "Open a binary to see who changed its annotations.",
                None,
            );
            return None;
        };
        self.select_binary(generation, binary_id);
        self.poll();
        let ctx = ui.ctx().clone();
        if cx
            .known_revision
            .is_some_and(|known| self.read().is_some_and(|read| known > read.revision))
        {
            self.stale = true;
        }
        let reload = (self.read.is_none() || self.stale) && !self.load.pending();
        if reload && !self.revert.pending() {
            self.request_read(&ctx, worker, binary_id);
        } else {
            self.probe(&ctx, worker, binary_id);
        }
        self.refresh_order();

        let mut refresh = false;
        let meta = self.meta();
        widgets::pane_header_with(ui, "Changes", &meta, cx.list.focused, |ui| {
            if widgets::icon_button(ui, "↻", "Read the changes again").clicked() {
                refresh = true;
            }
            if self.load.pending() || self.revert.pending() || self.olds_load.pending() {
                ui.spinner();
            }
        })
        .0
        .on_hover_text(
            "Each annotation by its newest change. Annotations are stated by a user or an \
             agent, not observed or inferred by Zword. An entry removed since is not listed.",
        );
        if refresh {
            self.request_read(&ctx, worker, binary_id);
        }
        let read = match &self.read {
            Some(Ok(read)) => Arc::clone(read),
            Some(Err(error)) => {
                error_line(ui, error);
                if ui.add(widgets::small_action("Retry")).clicked() {
                    self.request_read(&ctx, worker, binary_id);
                }
                return None;
            }
            None => return None,
        };
        let mut action = None;
        if let Some(ask) = self.author_row(ui, &read) {
            self.confirm = Some(ask);
        }
        let key = std::mem::take(&mut self.confirm_key);
        if let Some(ask) = self.confirm.clone() {
            let pressed = confirm_strip(ui, &ask, self.revert.pending(), cx.list.focused)
                .or((key && !self.revert.pending()).then_some(DialogButton::Primary));
            match pressed {
                Some(DialogButton::Primary) => {
                    self.confirm = None;
                    self.start_revert(&ctx, worker, binary_id, ask, cx.payload);
                }
                Some(DialogButton::Cancel) => self.confirm = None,
                None => {}
            }
        }
        if let Some(ask) = &self.reverting {
            ui.label(text::caption(format!("Reverting {}…", ask.label)));
        }
        match &self.message {
            Some((false, notice)) => {
                ui.label(text::caption(notice).color(palette().ok));
            }
            Some((true, notice)) => {
                warning_line(ui, notice);
            }
            None => {}
        }
        if read.cut {
            ui.label(
                text::caption(format!(
                    "{} Only the newest {} of {} are listed.",
                    text::WARN_GLYPH,
                    text::grouped(read.entries.len() as u64),
                    text::counted(read.total, "entry", "entries")
                ))
                .color(palette().warn),
            );
        }
        if let Some(error) = &self.olds_error {
            warning_line(ui, "Earlier values could not be read.").on_hover_text(error);
        }
        if read.entries.is_empty() {
            widgets::empty_state(
                ui,
                "No annotations yet. Renames, comments and notes by you and by agents show here.",
                None,
            );
            return None;
        }
        if self.order.is_empty() {
            let who = self.filter.as_ref().map_or("this author", Author::label);
            if widgets::empty_state(
                ui,
                &format!("No entries were last changed by {who}."),
                Some("Show All"),
            ) {
                self.filter = None;
            }
            return None;
        }

        let picked = self.table(ui, &read, cx);
        let shown: Vec<ChangedEntry> = picked
            .shown
            .iter()
            .filter_map(|&row| self.order.get(row).map(|&i| read.entries[i].clone()))
            .collect();
        self.want_olds(&ctx, worker, binary_id, &shown);
        if let Some(ask) = picked.revert {
            if ask.author.is_some() {
                self.confirm = Some(ask);
            } else {
                self.start_revert(&ctx, worker, binary_id, ask, cx.payload);
            }
        }
        if let Some(author) = picked.filter {
            self.filter = Some(author);
        }
        let entry_at = |row: usize| self.order.get(row).map(|&i| &read.entries[i]);
        if let Some(row) = picked.follow
            && let Some(entry) = entry_at(row)
        {
            action = go_to(entry, cx);
        }
        if let Some((item, target)) = picked.item {
            action = match item {
                ItemAction::Follow => target.address().map(|address| Action::GoTo {
                    address,
                    function: None,
                }),
                _ => Some(Action::Item(item, target)),
            };
        }
        if let Some(row) = picked.xrefs
            && let Some(address) = entry_at(row).and_then(ChangedEntry::address)
        {
            action = Some(Action::Xrefs(XrefTarget::Address(address), None));
        }
        action
    }

    /// "10 changes · 3 authors", or "4 of 10 changes" while filtered.
    fn meta(&self) -> String {
        let Some(read) = self.read() else {
            return String::new();
        };
        let total = read.entries.len();
        let authors = authors(&read.entries).len();
        match &self.filter {
            Some(_) => format!(
                "{} of {}",
                text::grouped(self.order.len() as u64),
                text::counted(total, "change", "changes")
            ),
            None => format!(
                "{} · {}",
                text::counted(total, "change", "changes"),
                text::counted(authors, "author", "authors")
            ),
        }
    }

    /// The author filter and Revert All by the author picked. Returns the
    /// revert to confirm.
    fn author_row(&mut self, ui: &mut Ui, read: &ChangesRead) -> Option<RevertAsk> {
        let counts = authors(&read.entries);
        let mut ask = None;
        ui.horizontal(|ui| {
            ui.label(text::caption("Author").color(palette().text_muted));
            let shown = match &self.filter {
                Some(author) => author_choice(author, counts.get(author).copied().unwrap_or(0)),
                None => "All authors".to_owned(),
            };
            egui::ComboBox::from_id_salt("changes_author")
                .selected_text(text::ui(shown))
                .show_ui(ui, |ui| {
                    if ui
                        .selectable_label(self.filter.is_none(), text::ui("All authors"))
                        .clicked()
                    {
                        self.filter = None;
                    }
                    for (author, count) in &counts {
                        let label =
                            text::ui(author_choice(author, *count)).color(author_color(author));
                        if ui
                            .selectable_label(self.filter.as_ref() == Some(author), label)
                            .on_hover_text(author.describe())
                            .clicked()
                        {
                            self.filter = Some(author.clone());
                        }
                    }
                });
            let entries = self
                .filter
                .as_ref()
                .map(|author| by_author(&read.entries, author))
                .unwrap_or_default();
            let reason = match &self.filter {
                None => Some("Pick an author first"),
                Some(_) if entries.is_empty() => {
                    Some("No entries were last changed by this author")
                }
                Some(_) if self.revert.pending() => Some("A revert is being written"),
                Some(_) => None,
            };
            let label = match &self.filter {
                Some(author) => format!("Revert All by {}…", author.label()),
                None => "Revert All by Author…".to_owned(),
            };
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::action_with_hint(ui, &label, None, reason).clicked()
                    && let Some(author) = &self.filter
                {
                    ask = Some(RevertAsk::by(author, entries));
                }
            });
        });
        ask
    }

    /// The table of changes.
    fn table(&mut self, ui: &mut Ui, read: &ChangesRead, cx: &FeedContext<'_>) -> Picked {
        let keys = context_keys(ui, cx.list);
        let command = self.list.apply(&keys, self.order.len());
        let measure = Measure::new(ui);
        let entries = &read.entries;
        let order = &self.order;
        let author_width = measure
            .caption_widest(ui, entries.iter().map(|entry| entry.author.label()))
            .max(measure.caption(ui, "Author ▼"));
        let kind_width = measure
            .caption_widest(ui, entries.iter().map(|entry| kind_label(entry)))
            .max(measure.caption(ui, "Kind ▼"));
        let revert_width = measure.caption(ui, "Revert") + 2.0 * ui.spacing().button_padding.x;
        let columns = [
            ListColumn::new(
                "Time",
                Col::fixed(
                    measure
                        .caption(ui, "00:00:00")
                        .max(measure.caption(ui, "Time ▼")),
                )
                .optional(3),
            )
            .sortable(),
            ListColumn::new(
                "Author",
                Col::flex(author_width, measure.caption(ui, "Auth…")),
            )
            .sortable(),
            ListColumn::new("Kind", Col::fixed(kind_width).optional(2)).sortable(),
            // "old → new" keeps room for two names; the function (often the
            // same name) leaves first.
            ListColumn::new("Change", Col::flex(measure.mono(48), measure.mono(22))),
            ListColumn::new(
                "Function",
                Col::flex(measure.mono(20), measure.mono(14))
                    .optional(1)
                    .yielding(),
            ),
            ListColumn::new("", Col::fixed(revert_width)),
        ];
        let mut sort = self.sort;
        let reverting = self.revert.pending();
        let olds = &self.olds;
        let mut picked = Picked::default();
        let mut revert_row = None;
        let mut menu_pick: Option<(usize, bool)> = None;
        let entry_of = |row: usize| &entries[order[row]];
        let mut own_menu = |ui: &mut Ui, row: usize| {
            let entry = entry_of(row);
            let reason = revert_blocked(entry, olds.get(&row_key(entry)), reverting);
            let one = ui
                .add_enabled(
                    reason.is_none(),
                    egui::Button::new(text::ui("Revert This Change")),
                )
                .on_disabled_hover_text(reason.unwrap_or_default());
            if one.clicked() {
                menu_pick = Some((row, false));
                ui.close();
            }
            let all = ui.add_enabled(
                !reverting,
                egui::Button::new(text::ui(format!("Revert All by {}…", entry.author.label()))),
            );
            if all.clicked() {
                menu_pick = Some((row, true));
                ui.close();
            }
            if ui
                .add(egui::Button::new(text::ui(format!(
                    "Show Only {}",
                    entry.author.label()
                ))))
                .clicked()
            {
                picked.filter = Some(entry.author.clone());
                ui.close();
            }
        };
        let menu_width = entries
            .iter()
            .map(|entry| measure.caption_estimate(entry.author.label()))
            .fold(0.0, f32::max)
            * 1.2
            + measure.caption(ui, "Revert All by …") * 1.2
            + tokens::S6;
        let out = list_table_with(
            ui,
            "changes_table",
            &columns,
            order.len(),
            &mut self.list,
            Some(&mut sort),
            |_| true,
            |row| Some(item_target(entry_of(row), cx)),
            |ui, row, column| {
                let entry = entry_of(row);
                match column {
                    0 => time_cell(ui, entry),
                    1 => {
                        crate::overview::cell(
                            ui,
                            text::caption(entry.author.label()).color(author_color(&entry.author)),
                            Some(&entry.author.describe()),
                        );
                    }
                    2 => {
                        crate::overview::cell(
                            ui,
                            text::caption(kind_label(entry)).color(palette().text_muted),
                            None,
                        );
                    }
                    3 => change_cell(ui, entry, olds.get(&row_key(entry)), cx),
                    4 => function_cell(ui, entry, cx),
                    _ => {
                        let reason = revert_blocked(entry, olds.get(&row_key(entry)), reverting);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let response = ui
                                .add_enabled(reason.is_none(), widgets::small_action("Revert"))
                                .on_hover_text(format!(
                                    "Revert this change: {}",
                                    revert_hint(entry, olds.get(&row_key(entry)), cx)
                                ));
                            let response = match reason {
                                Some(reason) => response.on_disabled_hover_text(reason),
                                None => response,
                            };
                            if response.clicked() {
                                revert_row = Some(row);
                            }
                        });
                    }
                }
            },
            Some((&mut own_menu, menu_width)),
        );
        if sort != self.sort {
            self.sort = sort;
        }
        if let (Some(first), Some(last)) = (out.first, out.last) {
            picked.shown = (first..=last).collect();
        }
        picked.follow = take_pointer(&mut self.list, &out);
        match command {
            Some(ListCommand::Follow(row)) => picked.follow = Some(row),
            Some(ListCommand::Xrefs(row)) => picked.xrefs = Some(row),
            None => {}
        }
        if let Some((item, target, _)) = out.picked
            && item != ItemAction::Select
        {
            picked.item = Some((item, target));
        }
        let ask = |row: usize, all: bool| {
            let entry = entry_of(row);
            if all {
                RevertAsk::by(&entry.author, by_author(entries, &entry.author))
            } else {
                RevertAsk::one(entry)
            }
        };
        if let Some(row) = revert_row {
            picked.revert = Some(ask(row, false));
        }
        if let Some((row, all)) = menu_pick {
            picked.revert = Some(ask(row, all));
        }
        picked
    }
}

/// What the table's rows asked for.
#[derive(Default)]
struct Picked {
    /// Rows drawn.
    shown: Vec<usize>,
    follow: Option<usize>,
    xrefs: Option<usize>,
    item: Option<(ItemAction, ItemTarget)>,
    revert: Option<RevertAsk>,
    filter: Option<Author>,
}

/// The confirmation under the author row for a Revert All. Enter answers
/// it only while the Changes view has the keys
/// ([`ChangesFeed::press_confirm`]); Escape there cancels it
/// ([`ChangesFeed::cancel_confirm`]).
fn confirm_strip(ui: &mut Ui, ask: &RevertAsk, busy: bool, keys: bool) -> Option<DialogButton> {
    let who = ask.author.as_ref().map_or("the author", Author::label);
    ui.add_space(tokens::S2);
    ui.label(text::ui(format!(
        "Revert {}? Each entry goes back to its value before {who} set it. If one changed \
         since, nothing is written.",
        ask.label
    )));
    let primary = format!(
        "Revert {}",
        text::counted(ask.entries.len(), "Change", "Changes")
    );
    let height = 3.0 * tokens::S2 + tokens::HAIRLINE + tokens::ROW;
    let pressed = ui
        .allocate_ui(egui::vec2(ui.available_width(), height), |ui| {
            widgets::confirm_buttons(ui, "Cancel", &primary, !busy, keys)
        })
        .inner;
    widgets::rule(ui);
    pressed
}

/// "birch · 10".
fn author_choice(author: &Author, count: usize) -> String {
    format!("{} · {}", author.label(), text::grouped(count as u64))
}

/// Agents' names in one colour, users' in the comment colour (as the
/// function list marks them).
pub fn author_color(author: &Author) -> egui::Color32 {
    if author.agent {
        palette().inferred_type
    } else {
        palette().comment
    }
}

/// Each author with the entries it changed last, agents first by name.
pub fn authors(entries: &[ChangedEntry]) -> BTreeMap<Author, usize> {
    let mut counts = BTreeMap::new();
    for entry in entries {
        *counts.entry(entry.author.clone()).or_insert(0) += 1;
    }
    counts
}

/// The entries `author` changed last, in feed order.
pub fn by_author(entries: &[ChangedEntry], author: &Author) -> Vec<ChangedEntry> {
    entries
        .iter()
        .filter(|entry| entry.author == *author)
        .cloned()
        .collect()
}

/// Indices of `entries` by `filter`, sorted by `sort` (Time, Author or
/// Kind; ties newest first).
pub fn display_order(
    entries: &[ChangedEntry],
    filter: Option<&Author>,
    sort: widgets::Sort,
) -> Vec<usize> {
    let mut order: Vec<usize> = (0..entries.len())
        .filter(|&i| filter.is_none_or(|author| entries[i].author == *author))
        .collect();
    let newest =
        |a: &ChangedEntry, b: &ChangedEntry| (b.revision, b.time_ms).cmp(&(a.revision, a.time_ms));
    order.sort_by(|&a, &b| {
        let (a, b) = (&entries[a], &entries[b]);
        let by = match sort.column {
            1 => a.author.label().cmp(b.author.label()),
            2 => kind_label(a).cmp(kind_label(b)),
            _ => (a.time_ms, a.revision).cmp(&(b.time_ms, b.revision)),
        };
        let by = if sort.descending { by.reverse() } else { by };
        by.then_with(|| newest(a, b))
    });
    order
}

/// The kind as the Kind column says it.
pub fn kind_label(entry: &ChangedEntry) -> &'static str {
    match entry.kind.as_str() {
        FUNCTION_NAME => "Function name",
        FUNCTION_COMMENT => "Function comment",
        ADDRESS_COMMENT => "Comment",
        GLOBAL_NAME => "Global name",
        VARIABLE_NAME => "Variable name",
        NOTE if entry.address().is_some() => "Bookmark",
        NOTE => "Note",
        TAG => "Tag",
        FUNCTION_DEFINITION => "Function start",
        _ => "Other",
    }
}

/// Whether the kind's values are names (shown as code).
fn is_name(kind: &str) -> bool {
    matches!(kind, FUNCTION_NAME | GLOBAL_NAME | VARIABLE_NAME)
}

/// A value as a cell shows it: its first line, cut to [`QUOTED`].
pub fn shown_value(kind: &str, value: &Value) -> String {
    let full = match kind {
        TAG => "tagged".to_owned(),
        FUNCTION_DEFINITION => match value["arm_mode"].as_str() {
            Some(mode) => format!("defined ({mode})"),
            None => "defined".to_owned(),
        },
        _ if value.is_string() || value["name"].is_string() => value_text(value),
        _ => value.to_string(),
    };
    let line = full.lines().next().unwrap_or_default();
    let mut shown: String = line.chars().take(QUOTED).collect();
    if shown.len() < full.trim_end().len() {
        shown.push('…');
    }
    text::display_label(&shown)
}

/// What a change replaced, as the cell shows it: the earlier value, or
/// for an entry that did not exist before, the name the engine gives
/// (`sub_…`, a variable's identifier) or "none".
fn shown_earlier(entry: &ChangedEntry, earlier: Option<&Earlier>, cx: &FeedContext<'_>) -> String {
    match earlier {
        Some(Earlier::Known(Some(value))) => shown_value(&entry.kind, value),
        Some(Earlier::Known(None)) => match entry.kind.as_str() {
            FUNCTION_NAME => entry
                .address()
                .and_then(cx.engine_name)
                .unwrap_or_else(|| "none".into()),
            VARIABLE_NAME => text::display_label(entry.variable().unwrap_or("none")),
            GLOBAL_NAME => entry
                .address()
                .map_or_else(|| "none".into(), |address| format!("dat_{address:x}")),
            _ => "none".into(),
        },
        Some(Earlier::Unknown(_)) => "?".into(),
        None => text::ELLIPSIS.into(),
    }
}

/// One line for a change: "rename", "the comment at 0x…".
fn change_label(entry: &ChangedEntry) -> String {
    let what = kind_label(entry).to_lowercase();
    let value = shown_value(&entry.kind, &entry.value);
    match entry.address() {
        Some(address) => format!("{what} “{value}” at {}", text::addr(address)),
        None => format!("{what} {} “{value}”", text::display_label(&entry.key)),
    }
}

/// Why a row cannot be reverted now, if it cannot.
fn revert_blocked<'a>(
    entry: &ChangedEntry,
    earlier: Option<&'a Earlier>,
    reverting: bool,
) -> Option<&'a str> {
    if reverting {
        return Some("A revert is being written");
    }
    if revertible_kind(&entry.kind).is_none() {
        return Some(match entry.kind.as_str() {
            FUNCTION_DEFINITION => "Function starts are changed with Define Function",
            _ => "Zword cannot revert this kind of entry",
        });
    }
    match earlier {
        Some(Earlier::Unknown(reason)) => Some(reason.as_str()),
        _ => None,
    }
}

/// What a row's revert writes: "back to “sub_100000f00”".
fn revert_hint(entry: &ChangedEntry, earlier: Option<&Earlier>, cx: &FeedContext<'_>) -> String {
    match earlier {
        Some(Earlier::Known(Some(_))) => format!("back to “{}”", shown_earlier(entry, earlier, cx)),
        Some(Earlier::Known(None)) => "it had no entry before; the entry is removed".into(),
        Some(Earlier::Unknown(reason)) => reason.clone(),
        None => "its earlier value is being read".into(),
    }
}

/// The function a row belongs to: a name's or variable's own function,
/// else the one holding its address.
fn function_entry(entry: &ChangedEntry, cx: &FeedContext<'_>) -> Option<u64> {
    let address = entry.address()?;
    match entry.kind.as_str() {
        FUNCTION_NAME | FUNCTION_COMMENT | VARIABLE_NAME | FUNCTION_DEFINITION => Some(address),
        _ => (cx.function_of)(address),
    }
}

/// Where Enter or a double-click goes: the entry's address in its function.
fn go_to(entry: &ChangedEntry, cx: &FeedContext<'_>) -> Option<Action> {
    let address = entry.address()?;
    Some(Action::GoTo {
        address,
        function: function_entry(entry, cx),
    })
}

/// The row's item menu target.
fn item_target(entry: &ChangedEntry, cx: &FeedContext<'_>) -> ItemTarget {
    let Some(address) = entry.address() else {
        return ItemTarget::Line {
            address: None,
            text: value_text(&entry.value),
        };
    };
    match entry.kind.as_str() {
        FUNCTION_NAME => ItemTarget::Function {
            address,
            name: (cx.list.names)(address).unwrap_or_else(|| value_text(&entry.value)),
        },
        GLOBAL_NAME => ItemTarget::Name {
            address: Some(address),
            name: value_text(&entry.value),
        },
        _ => ItemTarget::Address(address),
    }
}

fn time_cell(ui: &mut Ui, entry: &ChangedEntry) {
    let at = UNIX_EPOCH + Duration::from_millis(entry.time_ms);
    let clock = crate::views::status_bar::clock(at);
    let ago = std::time::SystemTime::now()
        .duration_since(at)
        .map_or(0, |since| since.as_secs());
    // A clock alone reads as today: an older change says how old it is.
    let shown = if ago >= 86_400 {
        crate::views::agents_panel::ago(ago)
    } else {
        clock.clone()
    };
    crate::overview::cell(
        ui,
        text::caption(&shown).color(palette().text_muted),
        Some(&format!(
            "{clock} · {} · revision {}",
            crate::views::agents_panel::ago(ago),
            entry.revision
        )),
    );
}

/// "old → new", names in code and comments in caption.
fn change_cell(ui: &mut Ui, entry: &ChangedEntry, earlier: Option<&Earlier>, cx: &FeedContext<'_>) {
    let old = shown_earlier(entry, earlier, cx);
    let new = shown_value(&entry.kind, &entry.value);
    let (font, color) = if is_name(&entry.kind) {
        (text::code_font(ui.style()), author_color(&entry.author))
    } else {
        (fonts::caption(), palette().comment)
    };
    let arrow = " → ";
    let job = text::baseline_job(&[
        (&old, font.clone(), palette().text_muted),
        (arrow, fonts::caption(), palette().text_weak),
        (&new, font, color),
    ]);
    let mut hover = format!("Now: {}", full_value(&entry.kind, &entry.value));
    match earlier {
        Some(Earlier::Known(Some(value))) => {
            hover.push_str(&format!("\nWas: {}", full_value(&entry.kind, value)));
        }
        Some(Earlier::Known(None)) => {
            hover.push_str(&format!("\nWas: no entry ({old})"));
        }
        Some(Earlier::Unknown(reason)) => hover.push_str(&format!(
            "\nWas: not known. {}",
            text::display_label(reason)
        )),
        None => hover.push_str("\nWas: reading…"),
    }
    crate::overview::cell(ui, job, Some(&hover));
}

/// Keep the tooltip bounded without changing the original used for revert.
fn full_value(kind: &str, value: &Value) -> String {
    match kind {
        TAG | FUNCTION_DEFINITION => shown_value(kind, value),
        _ => match value.as_str().or_else(|| value["name"].as_str()) {
            Some(s) => text::display_label(s),
            None => text::display_label(&value.to_string()),
        },
    }
}

#[test]
fn change_tooltips_bound_the_escaped_value_and_preserve_revert_data() {
    let original = "one\n\u{202e}two".repeat(800);
    let value = serde_json::json!({ "name": original });
    let preview = full_value(VARIABLE_NAME, &value);
    assert!(preview.starts_with(r"one\u{a}\u{202e}two"));
    assert!(preview.ends_with('…') && preview.chars().count() <= 513);
    assert_eq!(value_text(&value), original);
}

fn function_cell(ui: &mut Ui, entry: &ChangedEntry, cx: &FeedContext<'_>) {
    let Some(function) = function_entry(entry, cx) else {
        return;
    };
    let name = (cx.list.names)(function).unwrap_or_else(|| format!("sub_{function:x}"));
    crate::overview::cell(
        ui,
        text::code(&name).color(palette().text),
        Some(&format!("{name} at {}", text::addr(function))),
    );
}

/// The notice and Log line for what a revert did.
pub fn done_event(ask: &RevertAsk, done: RevertDone) -> FeedEvent {
    let skipped_log = done
        .skipped
        .iter()
        .map(|(entry, reason)| format!("\n  {}: {reason}", change_label(entry)))
        .collect::<String>();
    match done.outcome {
        Some(Reverted::Saved(_)) => {
            let names = done
                .written
                .iter()
                .filter(|(entry, _)| entry.kind == FUNCTION_NAME)
                .filter_map(|(entry, value)| {
                    Some((
                        entry.address()?,
                        value
                            .as_ref()
                            .map(value_text)
                            .filter(|name| !name.is_empty()),
                    ))
                })
                .collect();
            let notes = done
                .written
                .iter()
                .any(|(entry, _)| matches!(entry.kind.as_str(), NOTE | ADDRESS_COMMENT));
            let what = if ask.author.is_some() {
                let who = ask.author.as_ref().map_or("", Author::label);
                format!(
                    "{} by {who}",
                    text::counted(done.written.len(), "change", "changes")
                )
            } else {
                ask.label.clone()
            };
            let mut notice = format!("Reverted {what}");
            if !done.skipped.is_empty() {
                notice.push_str(&format!(
                    "; {} could not be (see the Log)",
                    text::grouped(done.skipped.len() as u64)
                ));
            }
            FeedEvent::Reverted {
                log: format!("{notice}.{skipped_log}"),
                notice,
                names,
                notes,
            }
        }
        Some(Reverted::Conflict(reason)) => FeedEvent::Refused {
            notice: format!("Cannot revert: {reason}"),
            log: format!(
                "Cannot revert {} ({reason}). Nothing was changed.",
                ask.label
            ),
        },
        None => {
            let reason = done
                .skipped
                .first()
                .map_or("nothing to revert", |(_, reason)| reason.as_str());
            FeedEvent::Refused {
                notice: format!("Cannot revert: {reason}"),
                log: format!(
                    "Cannot revert {}. Nothing was changed.{skipped_log}",
                    ask.label
                ),
            }
        }
    }
}

/// The notice and Log line for a revert that failed.
fn failed_event(ask: Option<&RevertAsk>, message: &str) -> FeedEvent {
    let label = ask.map_or("the change", |ask| ask.label.as_str());
    FeedEvent::Refused {
        notice: format!("Revert failed: {}", text::error_text(message).message),
        log: format!("Revert of {label} failed: {message}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry(
        kind: &str,
        key: &str,
        value: Value,
        by: &str,
        author: Option<&str>,
        revision: u64,
    ) -> ChangedEntry {
        let mut row = json!({"kind": kind, "key": key, "value": value, "by": by,
            "time_ms": 1_700_000_000_000u64 + revision * 1000, "revision": revision});
        if let Some(author) = author {
            row["author"] = json!(author);
        }
        ChangedEntry::parse(&row).unwrap()
    }

    fn birch() -> Author {
        Author::of(Some("agent"), Some("birch"))
    }

    #[test]
    fn authors_are_counted_and_filtered() {
        let entries = vec![
            entry(
                FUNCTION_NAME,
                "0x1000",
                json!("parse"),
                "agent",
                Some("birch"),
                9,
            ),
            entry(FUNCTION_NAME, "0x2000", json!("mine"), "user", None, 8),
            entry(
                ADDRESS_COMMENT,
                "0x2004",
                json!("loop"),
                "agent",
                Some("birch"),
                7,
            ),
            entry(GLOBAL_NAME, "0x3000", json!("table"), "agent", None, 6),
        ];
        let counts = authors(&entries);
        assert_eq!(counts.len(), 3);
        assert_eq!(counts[&birch()], 2);
        assert_eq!(by_author(&entries, &birch()).len(), 2);
        let order = display_order(&entries, Some(&birch()), NEWEST_FIRST);
        assert_eq!(order, vec![0, 2]);
        let all = display_order(&entries, None, NEWEST_FIRST);
        assert_eq!(all, vec![0, 1, 2, 3]);
        let oldest = display_order(
            &entries,
            None,
            widgets::Sort {
                column: 0,
                descending: false,
            },
        );
        assert_eq!(oldest, vec![3, 2, 1, 0]);
        let by_name = display_order(
            &entries,
            None,
            widgets::Sort {
                column: 1,
                descending: false,
            },
        );
        // "Agent" < "User" < "birch" (byte order), ties newest first.
        assert_eq!(by_name, vec![3, 1, 0, 2]);
        assert_eq!(entries[3].author.label(), "Agent");
        assert_eq!(entries[1].author.label(), "User");
        assert_eq!(author_color(&entries[0].author), palette().inferred_type);
        assert_eq!(author_color(&entries[1].author), palette().comment);
    }

    #[test]
    fn kinds_and_values_read_as_the_cells_show_them() {
        let bookmark = entry(NOTE, "bookmark.0x1000", json!("start"), "user", None, 1);
        assert_eq!(kind_label(&bookmark), "Bookmark");
        assert_eq!(bookmark.address(), Some(0x1000));
        let note = entry(NOTE, "todo", json!("look here"), "agent", None, 2);
        assert_eq!(kind_label(&note), "Note");
        assert_eq!(note.address(), None);
        let variable = entry(
            VARIABLE_NAME,
            "0x1000/v3",
            json!({"name": "count", "pin": "a"}),
            "agent",
            None,
            3,
        );
        assert_eq!(shown_value(&variable.kind, &variable.value), "count");
        assert_eq!(variable.variable(), Some("v3"));
        assert_eq!(variable.address(), Some(0x1000));
        let tag = entry(TAG, "crypto", json!(true), "agent", None, 4);
        assert_eq!(shown_value(&tag.kind, &tag.value), "tagged");
        assert_eq!(tag.base().unwrap().value.as_deref(), Some(""));
        let long = format!("first\n{}", "x".repeat(10));
        assert_eq!(shown_value(ADDRESS_COMMENT, &json!(long)), "first…");
        assert_eq!(
            shown_value(FUNCTION_DEFINITION, &json!({"arm_mode": "thumb"})),
            "defined (thumb)"
        );
        assert_eq!(
            change_label(&entry(
                FUNCTION_NAME,
                "0x1000",
                json!("parse"),
                "agent",
                None,
                5
            )),
            "function name “parse” at 0x1000"
        );
    }

    #[test]
    fn a_revert_by_author_names_the_functions_it_renamed() {
        let renamed = entry(
            FUNCTION_NAME,
            "0x1000",
            json!("agent_a"),
            "agent",
            Some("birch"),
            9,
        );
        let restored = entry(
            FUNCTION_NAME,
            "0x2000",
            json!("agent_b"),
            "agent",
            Some("birch"),
            8,
        );
        let comment = entry(
            ADDRESS_COMMENT,
            "0x1004",
            json!("x"),
            "agent",
            Some("birch"),
            7,
        );
        let ask = RevertAsk::by(
            &birch(),
            vec![renamed.clone(), restored.clone(), comment.clone()],
        );
        assert_eq!(ask.label, "3 changes by birch");
        let done = RevertDone {
            outcome: Some(Reverted::Saved(Some(12))),
            written: vec![(renamed, None), (restored, Some(json!("user_b")))],
            skipped: vec![(
                comment,
                "Its earlier value is older than the history Zword reads.".into(),
            )],
        };
        let FeedEvent::Reverted {
            notice,
            log,
            names,
            notes,
        } = done_event(&ask, done)
        else {
            panic!("reverted");
        };
        assert_eq!(
            notice,
            "Reverted 2 changes by birch; 1 could not be (see the Log)"
        );
        assert!(
            log.contains("comment “x” at 0x1004: Its earlier value"),
            "{log}"
        );
        assert_eq!(names, vec![(0x1000, None), (0x2000, Some("user_b".into()))]);
        assert!(!notes, "the comment was not written");
    }

    #[test]
    fn a_conflict_or_nothing_to_write_changes_nothing() {
        let renamed = entry(
            FUNCTION_NAME,
            "0x1000",
            json!("agent_a"),
            "agent",
            Some("birch"),
            9,
        );
        let ask = RevertAsk::one(&renamed);
        let conflict = done_event(
            &ask,
            RevertDone {
                outcome: Some(Reverted::Conflict(
                    "alpine-edit changed this name to “x” since".into(),
                )),
                written: vec![(renamed.clone(), None)],
                skipped: Vec::new(),
            },
        );
        assert_eq!(
            conflict,
            FeedEvent::Refused {
                notice: "Cannot revert: alpine-edit changed this name to “x” since".into(),
                log: "Cannot revert function name “agent_a” at 0x1000 (alpine-edit changed this \
                      name to “x” since). Nothing was changed."
                    .into(),
            }
        );
        let none = done_event(
            &ask,
            RevertDone {
                outcome: None,
                written: Vec::new(),
                skipped: vec![(renamed, "Its history does not show this change.".into())],
            },
        );
        assert!(matches!(none, FeedEvent::Refused { notice, .. }
            if notice == "Cannot revert: Its history does not show this change."));
        let failed = failed_event(Some(&ask), "annotate: zword-mcp is not running");
        assert!(matches!(failed, FeedEvent::Refused { log, .. } if log.contains("failed")));
    }

    #[test]
    fn rows_that_cannot_be_reverted_say_why() {
        let definition = entry(FUNCTION_DEFINITION, "0x1000", json!({}), "user", None, 3);
        assert!(
            revert_blocked(&definition, None, false)
                .is_some_and(|reason| reason.contains("Define Function"))
        );
        let name = entry(FUNCTION_NAME, "0x1000", json!("a"), "agent", None, 3);
        assert_eq!(
            revert_blocked(&name, None, false),
            None,
            "reads at revert time"
        );
        assert!(revert_blocked(&name, None, true).is_some());
        let unknown = Earlier::Unknown("too old".into());
        assert_eq!(
            revert_blocked(&name, Some(&unknown), false),
            Some("too old")
        );
    }

    #[test]
    fn a_reverts_event_stays_with_its_file() {
        let reverted = || FeedEvent::Reverted {
            notice: "Reverted 1 change by birch".into(),
            log: "Reverted 1 change by birch.".into(),
            names: vec![(0x1000, None)],
            notes: false,
        };
        let mut feed = ChangesFeed::default();
        feed.follow(Some((1, "a")));
        feed.events.push(reverted());
        feed.follow(Some((2, "a")));
        assert_eq!(
            feed.take_events(),
            [reverted()],
            "the same file opened again"
        );
        feed.events.push(reverted());
        feed.follow(Some((2, "b")));
        assert!(feed.take_events().is_empty(), "not applied to another file");
        feed.events.push(reverted());
        feed.follow(None);
        assert!(feed.take_events().is_empty());
        assert!(feed.binary.is_none());
    }

    #[test]
    fn an_empty_feed_and_a_filter_follow_the_binary() {
        let mut feed = ChangesFeed {
            filter: Some(birch()),
            ..ChangesFeed::default()
        };
        feed.select_binary(1, "a");
        assert_eq!(feed.filter, None, "a new binary starts unfiltered");
        feed.filter = Some(birch());
        feed.select_binary(1, "a");
        assert_eq!(feed.filter, Some(birch()), "the same binary keeps it");
        feed.read = Some(Ok(Arc::new(ChangesRead {
            revision: 4,
            entries: vec![entry(
                FUNCTION_NAME,
                "0x1000",
                json!("a"),
                "agent",
                Some("birch"),
                4,
            )],
            total: 1,
            cut: false,
        })));
        feed.refresh_order();
        assert_eq!(feed.order, vec![0]);
        assert_eq!(feed.meta(), "1 of 1 change");
        feed.filter = None;
        feed.refresh_order();
        assert_eq!(feed.meta(), "1 change · 1 author");
    }
}
