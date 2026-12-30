// theme-lint: 0
//! The Diff view: this tab's build compared with another open tab's
//! (`diff_binaries`).
//!
//! Tab > Compare With… (or View > Diff) asks which open tab to compare
//! with; this tab's build is the old one until Swap. The view then shows
//! the counts, a table of the changed, identical, added, removed or
//! ambiguous functions (changed pairs least similar first; every column
//! but Basis sorts), and, for a pair opened with Enter or a double-click,
//! its blocks, calls, strings and constants that differ and the two
//! pseudocode texts side by side (or unified), removed lines in `bad` and
//! added ones in `ok`. Open Old and Open New go to either side's function:
//! this tab's in place, the other's in its own tab.
//!
//! Every match, its similarity and basis, the classification and the
//! pseudocode are inferred, and labelled so. A diff is dropped when either
//! tab closes or opens another file, and every answer is checked against
//! the two builds it was asked for.

mod pair_view;
use pair_view::*;

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};

use egui::{Rect, Sense, Ui, pos2, vec2};

use super::inspection::{
    Action, ListColumn, ListCommand, ListContext, ListState, context_keys, count_line,
    function_name, list_digits, list_table_with, take_pointer,
};
use crate::item_menu::{ItemAction, ItemTarget};
use crate::mcp::diff::{
    DiffList, DiffMeta, DiffPreparing, DiffRow, FunctionRef, HunkLine, LineKind, ListReply,
    PairDetail, PairReply, PairRow, SideLine, SideRow, Which, side_by_side, unified,
};
use crate::mcp::tools::Status;
use crate::mcp::xrefs::XrefTarget;
use crate::model::BinaryState;
use crate::overview::{Col, Measure, cell, error_line, status_badge, warning_line};
use crate::remote::Remote;
use crate::theme::{fonts, palette, text, tokens, widgets};
use crate::worker::Worker;

/// Another open tab, as the app lists it each frame.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiffPeer {
    /// The tab's ID for the life of the window.
    pub uid: u64,
    pub label: String,
    /// Its binary, once known (a released tab keeps it).
    pub binary_id: Option<String>,
    /// The tab could not open its file.
    pub failed: bool,
    /// Its path, or the session it follows, for a tooltip.
    pub tip: String,
    /// Its function names as it shows them (its renames, demangled
    /// symbols): the names of its build in a diff another tab shows.
    pub names: PeerNames,
}

/// A tab's shown function names by address, shared cheaply: the app
/// lists every tab each frame, so a tab's table is built again only when
/// its names change (see [`PeerNames::of`]).
#[derive(Clone, Default)]
pub struct PeerNames(Option<Arc<NameTable>>);

/// The names of one tab's function list at one state of it.
struct NameTable {
    key: NamesKey,
    names: HashMap<u64, String>,
}

/// What a table was built from: the tab, its open file and the list's
/// revision and length.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NamesKey {
    tab: u64,
    binary: Option<String>,
    generation: u64,
    revision: u64,
    rows: usize,
}

/// The tables built so far, one per tab (a closed tab's goes once more
/// than [`NAME_TABLES`] tabs were listed).
static NAME_TABLES: Mutex<Vec<Arc<NameTable>>> = Mutex::new(Vec::new());
/// Most tabs whose name tables are kept.
const NAME_TABLE_CAP: usize = 64;

impl PeerNames {
    /// The shown names of tab `tab`'s function list. Built once per state
    /// of the list; while the list still loads, a table of its file kept
    /// from earlier serves until the list is complete.
    pub fn of(tab: u64, binary: Option<&BinaryState>) -> Self {
        let Some(binary) = binary else {
            return Self(None);
        };
        let key = NamesKey {
            tab,
            binary: binary.binary_id.clone(),
            generation: binary.generation,
            revision: binary.revision(),
            rows: binary.functions.len(),
        };
        let mut tables = NAME_TABLES
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let kept = tables.iter().position(|table| table.key.tab == tab);
        if let Some(index) = kept {
            let table = &tables[index];
            let same_file =
                table.key.binary == key.binary && table.key.generation == key.generation;
            if table.key == key || (binary.loading && same_file) {
                return Self(Some(Arc::clone(table)));
            }
            tables.remove(index);
        }
        let names = binary
            .functions
            .iter()
            .enumerate()
            .map(|(index, row)| {
                let shown = binary.shown_name(index);
                let name = if shown.is_empty() {
                    row.display_name()
                } else {
                    shown.to_owned()
                };
                (row.address, name)
            })
            .collect();
        let table = Arc::new(NameTable { key, names });
        if tables.len() >= NAME_TABLE_CAP {
            tables.remove(0);
        }
        tables.push(Arc::clone(&table));
        Self(Some(table))
    }

    /// Names from a list of (address, name), for tests.
    #[cfg(test)]
    pub fn from_names(names: &[(u64, &str)]) -> Self {
        Self(Some(Arc::new(NameTable {
            key: NamesKey {
                tab: 0,
                binary: None,
                generation: 0,
                revision: 0,
                rows: names.len(),
            },
            names: names
                .iter()
                .map(|(address, name)| (*address, (*name).to_owned()))
                .collect(),
        })))
    }

    /// The name the tab shows for the function at `address`.
    pub fn get(&self, address: u64) -> Option<&str> {
        self.0.as_ref()?.names.get(&address).map(String::as_str)
    }
}

impl std::fmt::Debug for PeerNames {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(table) => write!(f, "PeerNames({} names)", table.names.len()),
            None => f.write_str("PeerNames(none)"),
        }
    }
}

impl PartialEq for PeerNames {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b) || a.key == b.key && a.names == b.names,
            (None, None) => true,
            _ => false,
        }
    }
}

/// The tab compared with, and the binary it showed then.
#[derive(Clone, Debug, PartialEq)]
struct Partner {
    uid: u64,
    label: String,
    binary_id: String,
}

/// What the tab carries out for the Diff view.
pub enum DiffAction {
    /// Open this tab's function at the address (the Diff view stays).
    OpenHere(u64),
    /// A list action: Xrefs, an item menu entry.
    Inspect(Action),
}

/// How a pair's pseudocode is laid out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PairLayout {
    #[default]
    SideBySide,
    Unified,
}

/// The old and new binary IDs a request was made for.
type Builds = (String, String);
type Reply<T> = (Builds, usize, Result<T, String>);

/// The pages of one list.
#[derive(Default)]
struct Pages {
    rows: Vec<DiffRow>,
    answered: bool,
    total: Option<usize>,
    next: Option<usize>,
    skipped: usize,
    pending: Option<usize>,
    error: Option<(usize, String)>,
    remote: Remote<Reply<ListReply>>,
}

impl Pages {
    fn reset(&mut self) {
        self.remote.cancel();
        *self = Self::default();
    }
}

/// An opened pair: its detail and the hunk lines read so far.
struct PairPane {
    row: PairRow,
    detail: Option<PairDetail>,
    /// The function has no pair after all (added, removed, ambiguous).
    unpaired: Option<String>,
    lines: Vec<HunkLine>,
    total: Option<usize>,
    next: Option<usize>,
    pending: Option<usize>,
    error: Option<(usize, String)>,
    remote: Remote<Reply<PairReply>>,
    layout: PairLayout,
    /// The row the keys move.
    cursor: ListState,
    /// The scroll offset and the height shown, last frame.
    scroll: (f32, f32),
    /// The height of a line, last frame.
    row_height: f32,
    /// The sideways scroll offset of the code (the gutters stay), last
    /// frame.
    scroll_x: f32,
    /// The longest line read so far, in characters, and how many lines it
    /// was taken over.
    widest: (usize, usize),
}

impl PairPane {
    fn new(row: PairRow, layout: PairLayout) -> Self {
        Self {
            row,
            detail: None,
            unpaired: None,
            lines: Vec::new(),
            total: None,
            next: None,
            pending: None,
            error: None,
            remote: Remote::default(),
            layout,
            cursor: ListState::default(),
            scroll: (0.0, 0.0),
            row_height: tokens::ROW,
            scroll_x: 0.0,
            widest: (0, 0),
        }
    }

    /// The longest line's characters (tabs as four spaces), over the lines
    /// read so far.
    fn widest_line(&mut self) -> usize {
        if self.widest.1 != self.lines.len() {
            let chars = self.lines.iter().map(hunk_line_chars).max().unwrap_or(0);
            self.widest = (chars, self.lines.len());
        }
        self.widest.0
    }

    fn answered(&self) -> bool {
        self.detail.is_some() || self.unpaired.is_some() || self.error.is_some()
    }
}

/// The Diff view's state, a field of the tab's inspector.
pub struct DiffPane {
    /// This tab's binary.
    binary: Option<String>,
    own_label: String,
    partner: Option<Partner>,
    /// The other tab's shown names, from the app's last list of tabs.
    partner_names: PeerNames,
    /// Which build this tab's binary is.
    this_side: Which,
    /// The picker of tabs is shown (Compare With…).
    picking: bool,
    /// A tab picked before its file was open: compared once it is.
    opening: Option<u64>,
    peers: Vec<DiffPeer>,
    picker: ListState,
    /// Why the last diff went away.
    notice: Option<String>,
    meta: Option<DiffMeta>,
    unsupported: Option<String>,
    progress: Arc<Mutex<Option<DiffPreparing>>>,
    shown: DiffList,
    pages: [Pages; 5],
    pub list: ListState,
    sort: [widgets::Sort; 5],
    order: Vec<usize>,
    /// What `order` was computed from: the list, its sort and its rows'
    /// shown names (a rename in either tab sorts again).
    order_key: Option<u64>,
    pair: Option<PairPane>,
    layout: PairLayout,
    /// For the app: open the other tab's function there (tab ID, address).
    jump: Option<(u64, u64)>,
    /// For the app: load this tab, picked before it was opened.
    load: Option<u64>,
    /// A function to open once this tab has its binary (a jump here from
    /// the other tab's diff).
    pending_open: Option<u64>,
}

/// The sort a list starts with: pairs by similarity (least similar first,
/// the engine's order for changed pairs), functions by address.
fn initial_sort(list: DiffList) -> widgets::Sort {
    widgets::Sort {
        column: match list {
            DiffList::Changed | DiffList::Identical => PAIR_SIMILARITY,
            _ => 0,
        },
        descending: false,
    }
}

/// Characters of a name a pair keeps before optional columns show: a
/// whole `sub_<address>` of a 64-bit build.
const NAME_MIN: usize = 13;

const PAIR_OLD: usize = 0;
const PAIR_OLD_NAME: usize = 1;
const PAIR_NEW: usize = 2;
const PAIR_NEW_NAME: usize = 3;
const PAIR_SIMILARITY: usize = 4;

/// Most rows a list sorted apart from the engine's order loads by itself
/// (sixteen pages); past them it says the order covers only those.
const SORT_ROW_CAP: usize = 4096;

/// Characters the pair's code moves for one Left or Right.
const SIDEWAYS_STEP: f32 = 8.0;

impl Default for DiffPane {
    fn default() -> Self {
        Self {
            binary: None,
            own_label: "This tab".into(),
            partner: None,
            partner_names: PeerNames::default(),
            this_side: Which::Old,
            picking: false,
            opening: None,
            peers: Vec::new(),
            picker: ListState::default(),
            notice: None,
            meta: None,
            unsupported: None,
            progress: Arc::default(),
            shown: DiffList::Changed,
            pages: Default::default(),
            list: ListState::default(),
            sort: DiffList::ALL.map(initial_sort),
            order: Vec::new(),
            order_key: None,
            pair: None,
            layout: PairLayout::SideBySide,
            jump: None,
            load: None,
            pending_open: None,
        }
    }
}

impl DiffPane {
    // ---- The two tabs ---------------------------------------------------------

    /// Ask which tab to compare with (Tab > Compare With…).
    pub fn start_picking(&mut self) {
        self.picking = true;
        self.picker = ListState::default();
    }

    /// The app needs to list the tabs for this view this frame.
    pub fn needs_peers(&self) -> bool {
        self.picking
            || self.partner.is_some()
            || self.opening.is_some()
            || self.pending_open.is_some()
    }

    /// The tabs open now (`own` is this tab's ID and `binary` its binary).
    /// A diff goes when this tab opens another file, or when the other tab
    /// closes or opens another file; one waiting for a tab to open starts
    /// when it has.
    pub fn sync(&mut self, own: u64, binary: Option<&str>, peers: &[DiffPeer]) {
        if let Some(me) = peers.iter().find(|peer| peer.uid == own) {
            self.own_label.clone_from(&me.label);
        }
        self.peers = peers
            .iter()
            .filter(|peer| peer.uid != own)
            .cloned()
            .collect();
        if let Some(binary) = binary {
            self.note_binary(binary);
        }
        if let Some(partner) = self.partner.clone() {
            match self.peers.iter().find(|peer| peer.uid == partner.uid) {
                None => self.drop_diff(format!(
                    "\u{201c}{}\u{201d} was closed, so the diff was closed.",
                    partner.label
                )),
                Some(peer) => match &peer.binary_id {
                    Some(id) if *id != partner.binary_id => self.drop_diff(format!(
                        "\u{201c}{}\u{201d} opened another file, so the diff was closed.",
                        partner.label
                    )),
                    _ => {
                        if let Some(partner) = &mut self.partner {
                            partner.label.clone_from(&peer.label);
                        }
                        self.partner_names = peer.names.clone();
                    }
                },
            }
        }
        if let Some(uid) = self.opening {
            match self.peers.iter().find(|peer| peer.uid == uid).cloned() {
                None => {
                    self.opening = None;
                    self.notice = Some("The tab picked was closed before it opened.".into());
                }
                Some(peer) if peer.binary_id.is_some() => self.pick(&peer),
                Some(peer) if peer.failed => {
                    self.opening = None;
                    self.notice = Some(format!(
                        "\u{201c}{}\u{201d} could not open its file.",
                        peer.label
                    ));
                }
                Some(_) => {}
            }
        }
    }

    /// This tab's binary: another one drops the diff.
    fn note_binary(&mut self, binary: &str) {
        if self.binary.as_deref() == Some(binary) {
            return;
        }
        if self.binary.is_some() && (self.partner.is_some() || self.opening.is_some()) {
            self.drop_diff("This tab opened another file, so the diff was closed.".into());
        }
        self.binary = Some(binary.to_owned());
    }

    /// Compare with the listed tab `uid`, as a pick in the list does.
    pub fn choose(&mut self, uid: u64) -> bool {
        match self.peers.iter().find(|peer| peer.uid == uid).cloned() {
            Some(peer) => {
                self.pick(&peer);
                true
            }
            None => false,
        }
    }

    /// Compare with `peer`: at once when its binary is known, else once
    /// it has opened (the app loads it).
    fn pick(&mut self, peer: &DiffPeer) {
        self.notice = None;
        self.picking = false;
        match &peer.binary_id {
            Some(id) => {
                self.reset_results();
                self.opening = None;
                self.partner_names = peer.names.clone();
                self.partner = Some(Partner {
                    uid: peer.uid,
                    label: peer.label.clone(),
                    binary_id: id.clone(),
                });
            }
            None => {
                self.opening = Some(peer.uid);
                self.load = Some(peer.uid);
            }
        }
    }

    /// Forget the diff, saying why.
    fn drop_diff(&mut self, notice: String) {
        self.reset_results();
        self.partner = None;
        self.partner_names = PeerNames::default();
        self.opening = None;
        self.load = None;
        self.notice = Some(notice);
    }

    /// Close the diff (Close Diff).
    pub fn close(&mut self) {
        self.reset_results();
        self.partner = None;
        self.partner_names = PeerNames::default();
        self.opening = None;
        self.picking = false;
        self.notice = None;
    }

    /// Swap the old and new builds.
    pub fn swap(&mut self) {
        self.this_side = self.this_side.other();
        self.reset_results();
    }

    /// Everything read goes, and every answer in flight is dropped.
    fn reset_results(&mut self) {
        for pages in &mut self.pages {
            pages.reset();
        }
        if let Some(pair) = &mut self.pair {
            pair.remote.cancel();
        }
        self.pair = None;
        self.meta = None;
        self.unsupported = None;
        self.list = ListState::default();
        self.order_key = None;
        if let Ok(mut progress) = self.progress.lock() {
            *progress = None;
        }
    }

    /// The old and new binary IDs, once both tabs are known.
    fn builds(&self) -> Option<Builds> {
        let this = self.binary.clone()?;
        let other = self.partner.as_ref()?.binary_id.clone();
        Some(match self.this_side {
            Which::Old => (this, other),
            Which::New => (other, this),
        })
    }

    /// The tab label of each build.
    fn labels(&self) -> (String, String) {
        let other = self
            .partner
            .as_ref()
            .map_or_else(String::new, |partner| partner.label.clone());
        match self.this_side {
            Which::Old => (self.own_label.clone(), other),
            Which::New => (other, self.own_label.clone()),
        }
    }

    /// How a function of either build is named: this tab's build by this
    /// tab's names, the other by the other tab's (its renames), each
    /// falling back to the engine's name, then `sub_<address>`.
    fn namer<'a>(&self, cx: &'a ListContext<'a>) -> impl Fn(Which, &FunctionRef) -> String + 'a {
        let this_side = self.this_side;
        let other = self.partner_names.clone();
        move |which: Which, function: &FunctionRef| -> String {
            if which == this_side {
                function_name(cx, function.address, function.name.as_deref())
            } else {
                other
                    .get(function.address)
                    .map_or_else(|| function.display(), str::to_owned)
            }
        }
    }

    /// Which build this tab shows.
    pub fn this_side(&self) -> Which {
        self.this_side
    }

    /// The tab compared with, by ID.
    pub fn partner(&self) -> Option<u64> {
        self.partner.as_ref().map(|partner| partner.uid)
    }

    /// For the app: the other tab's function to open there.
    pub fn take_jump(&mut self) -> Option<(u64, u64)> {
        self.jump.take()
    }

    /// For the app: the picked tab to load.
    pub fn take_load(&mut self) -> Option<u64> {
        self.load.take()
    }

    /// Open this tab's function at `address` once its binary is open.
    pub fn open_later(&mut self, address: u64) {
        self.pending_open = Some(address);
    }

    /// The function waiting for this tab's binary.
    pub fn take_pending_open(&mut self) -> Option<u64> {
        self.pending_open.take()
    }

    /// Go to a side's function: this tab's in place, the other's in its tab.
    fn open_function(&mut self, which: Which, address: u64) -> Option<DiffAction> {
        if which == self.this_side {
            return Some(DiffAction::OpenHere(address));
        }
        if let Some(partner) = &self.partner {
            self.jump = Some((partner.uid, address));
        }
        None
    }

    /// The first answer is in (or failed), or nothing is asked.
    pub fn first_reply_ready(&self) -> bool {
        if self.partner.is_none() {
            return self.opening.is_none();
        }
        if self.unsupported.is_some() {
            return true;
        }
        match &self.pair {
            Some(pair) => pair.answered(),
            None => {
                let pages = &self.pages[self.shown.index()];
                pages.answered || pages.error.is_some()
            }
        }
    }

    /// The pair view is open.
    pub fn pair_open(&self) -> bool {
        self.pair.is_some()
    }

    /// What picking a tab does: which build this tab is, after any Swap.
    fn picker_explainer(&self) -> String {
        let (this, picked) = match self.this_side {
            Which::Old => ("old", "new"),
            Which::New => ("new", "old"),
        };
        format!(
            "\u{201c}{}\u{201d} is the {this} build; the tab picked is the {picked} one.",
            self.own_label
        )
    }

    /// Escape: back from a pair to its list, or from the tab picker to the
    /// diff it would replace. False when neither was open.
    pub fn close_pair(&mut self) -> bool {
        if self.picking && self.partner.is_some() {
            self.picking = false;
            return true;
        }
        match self.pair.take() {
            Some(mut pair) => {
                pair.remote.cancel();
                true
            }
            None => false,
        }
    }

    /// The rows of the list on show.
    pub fn rows(&self) -> &[DiffRow] {
        &self.pages[self.shown.index()].rows
    }

    // ---- Answers ---------------------------------------------------------------

    fn request_page(
        &mut self,
        ctx: &egui::Context,
        worker: &Worker,
        list: DiffList,
        offset: usize,
    ) {
        let Some(builds) = self.builds() else {
            return;
        };
        let pages = &mut self.pages[list.index()];
        if pages.pending.is_some() {
            return;
        }
        pages.pending = Some(offset);
        pages.error = None;
        let progress = Arc::clone(&self.progress);
        pages.remote.request(ctx, worker, move |worker, current| {
            let report = |preparing: Option<DiffPreparing>| {
                if let Ok(mut slot) = progress.lock() {
                    *slot = preparing;
                }
            };
            let (old, new) = &builds;
            let result = worker.read_diff_list(old, new, list, offset, &report, current);
            Ok((builds.clone(), offset, result))
        });
    }

    fn request_pair(&mut self, ctx: &egui::Context, worker: &Worker, offset: usize) {
        let Some(builds) = self.builds() else {
            return;
        };
        let Some(pair) = &mut self.pair else {
            return;
        };
        if pair.pending.is_some() {
            return;
        }
        pair.pending = Some(offset);
        pair.error = None;
        let function = pair.row.old.address;
        let progress = Arc::clone(&self.progress);
        pair.remote.request(ctx, worker, move |worker, current| {
            let report = |preparing: Option<DiffPreparing>| {
                if let Ok(mut slot) = progress.lock() {
                    *slot = preparing;
                }
            };
            let (old, new) = &builds;
            let result =
                worker.read_diff_pair(old, new, function, Which::Old, offset, &report, current);
            Ok((builds.clone(), offset, result))
        });
    }

    /// Take the answers that arrived.
    fn poll(&mut self) {
        for list in DiffList::ALL {
            match self.pages[list.index()].remote.poll() {
                Some(Ok((asked, offset, result))) => {
                    self.receive_list(list, &asked, offset, result)
                }
                // The read never answered (its thread could not start or
                // stopped): the page waiting fails and offers Retry.
                Some(Err(message)) => {
                    let pages = &mut self.pages[list.index()];
                    if let Some(offset) = pages.pending.take() {
                        pages.error = Some((offset, message));
                    }
                }
                None => {}
            }
        }
        let polled = self.pair.as_mut().and_then(|pair| pair.remote.poll());
        match polled {
            Some(Ok((asked, offset, result))) => self.receive_pair(&asked, offset, result),
            Some(Err(message)) => {
                if let Some(pair) = &mut self.pair
                    && let Some(offset) = pair.pending.take()
                {
                    pair.error = Some((offset, message));
                }
            }
            None => {}
        }
    }

    /// A list page for the builds `asked`; dropped unless they are still
    /// the two compared and the page is the one waited for.
    fn receive_list(
        &mut self,
        list: DiffList,
        asked: &Builds,
        offset: usize,
        result: Result<ListReply, String>,
    ) {
        if self.builds().as_ref() != Some(asked) {
            return;
        }
        let pages = &mut self.pages[list.index()];
        if pages.pending != Some(offset) {
            return;
        }
        pages.pending = None;
        match result {
            Ok(ListReply::Page(page)) => {
                if offset == 0 {
                    pages.rows.clear();
                    pages.skipped = 0;
                }
                pages.rows.extend(page.rows);
                pages.skipped += page.skipped;
                pages.total = page.total.or(pages.total);
                pages.next = page.next_offset.filter(|&next| next > offset);
                pages.answered = true;
                self.meta = Some(page.meta);
                self.order_key = None;
            }
            Ok(ListReply::Unsupported(message)) => {
                pages.answered = true;
                self.unsupported = Some(message);
            }
            Err(message) => pages.error = Some((offset, message)),
        }
    }

    fn receive_pair(&mut self, asked: &Builds, offset: usize, result: Result<PairReply, String>) {
        if self.builds().as_ref() != Some(asked) {
            return;
        }
        let Some(pair) = &mut self.pair else {
            return;
        };
        if pair.pending != Some(offset) {
            return;
        }
        pair.pending = None;
        match result {
            Ok(PairReply::Pair(mut detail)) => {
                let page = std::mem::take(&mut detail.lines.lines);
                if offset == 0 {
                    pair.lines.clear();
                }
                pair.lines.extend(page);
                pair.total = detail.lines.total.or(pair.total);
                pair.next = detail.lines.next_offset.filter(|&next| next > offset);
                if offset == 0 || pair.detail.is_none() {
                    pair.row = detail.pair.clone();
                    pair.detail = Some(*detail);
                }
            }
            Ok(PairReply::Unpaired { message, .. }) => pair.unpaired = Some(message),
            Ok(PairReply::Unsupported(message)) => self.unsupported = Some(message),
            Err(message) => pair.error = Some((offset, message)),
        }
    }

    // ---- The view ----------------------------------------------------------------

    /// The Diff view. `binary` is this tab's binary ID.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        worker: &Worker,
        binary: Option<&str>,
        cx: &ListContext<'_>,
    ) -> Option<DiffAction> {
        let Some(binary) = binary else {
            widgets::empty_state(ui, "Open a binary to compare it with another build.", None);
            return None;
        };
        self.note_binary(binary);
        self.poll();
        // Shown with nothing compared (View > Diff): ask which tab. The
        // app lists the tabs from the next frame.
        if self.partner.is_none() && self.opening.is_none() && !self.picking {
            self.start_picking();
            ui.ctx().request_repaint();
        }
        if self.partner.is_none() || self.picking {
            self.picker(ui, cx);
            return None;
        }
        let ctx = ui.ctx().clone();
        self.header(ui);
        if let Some(message) = self.unsupported.clone() {
            widgets::empty_state(ui, &message, None);
            return None;
        }
        if self.pair.is_some() {
            return self.pair_view(ui, &ctx, worker, cx);
        }
        let shown = self.shown;
        {
            let pages = &self.pages[shown.index()];
            if !pages.answered && pages.pending.is_none() && pages.error.is_none() {
                self.request_page(&ctx, worker, shown, 0);
            }
        }
        self.list_tabs(ui);
        if self.preparing_line(ui, &ctx) {
            return None;
        }
        let pages = &self.pages[shown.index()];
        if let Some((offset, message)) = pages.error.clone() {
            let mut retry = false;
            ui.horizontal(|ui| {
                error_line(ui, &message);
                retry = ui.add(widgets::small_action("Retry")).clicked();
            });
            if retry {
                self.request_page(&ctx, worker, shown, offset);
            }
        }
        let pages = &self.pages[shown.index()];
        if pages.skipped > 0 {
            warning_line(
                ui,
                &crate::mcp::tools::malformed_rows(pages.skipped, "diff"),
            );
            if pages.rows.is_empty() {
                if let Some(next) = pages.next
                    && pages.pending.is_none()
                    && pages.error.is_none()
                    && ui.add(widgets::small_action("Load next page")).clicked()
                {
                    self.request_page(&ctx, worker, shown, next);
                }
                return None;
            }
        }
        if pages.rows.is_empty() {
            if pages.answered && pages.error.is_none() {
                let mut message = shown.empty().to_owned();
                if self
                    .meta
                    .as_ref()
                    .is_some_and(|meta| !meta.partial.is_empty())
                {
                    message.push_str(" The diff is partial, so this is not proof of none.");
                }
                widgets::empty_state(ui, &message, None);
            }
            return None;
        }
        self.table(ui, &ctx, worker, cx)
    }

    /// The tabs to compare with, as a list: Enter or a double-click picks.
    fn picker(&mut self, ui: &mut Ui, cx: &ListContext<'_>) {
        ui.horizontal(|ui| {
            widgets::subheader(ui, "Compare With");
            if self.partner.is_some()
                && ui
                    .with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add(widgets::small_action("Cancel"))
                            .on_hover_text("Keep the diff shown (Esc)")
                            .clicked()
                    })
                    .inner
            {
                self.picking = false;
            }
        });
        // Wrapped: a narrow inspector keeps the whole sentence.
        ui.add(egui::Label::new(text::caption(self.picker_explainer())).wrap());
        if let Some(notice) = &self.notice {
            warning_line(ui, notice);
        }
        if let Some(uid) = self.opening {
            let label = self
                .peers
                .iter()
                .find(|peer| peer.uid == uid)
                .map_or("the tab", |peer| peer.label.as_str());
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(text::caption(format!(
                    "Opening \u{201c}{label}\u{201d} to compare with it{}",
                    text::ELLIPSIS
                )));
            });
            return;
        }
        if self.peers.is_empty() {
            widgets::empty_state(
                ui,
                "Open another build of this program in a tab to compare with it.",
                None,
            );
            return;
        }
        let keys = context_keys(ui, cx);
        let command = self.picker.apply(&keys, self.peers.len());
        let measure = Measure::new(ui);
        let state_width = measure
            .caption(ui, "Not opened yet")
            .max(measure.caption(ui, "State"));
        let widest = self
            .peers
            .iter()
            .map(|peer| peer.label.chars().count())
            .max()
            .unwrap_or(8);
        let columns = [
            ListColumn::new("Tab", Col::flex(measure.mono(widest), measure.mono(10))),
            ListColumn::new("Build", Col::fixed(measure.mono(16)).optional(2)),
            ListColumn::new("State", Col::fixed(state_width).optional(1)),
        ];
        let peers = &self.peers;
        let out = list_table_with(
            ui,
            "diff_picker",
            &columns,
            peers.len(),
            &mut self.picker,
            None,
            |_| true,
            |_| None,
            |ui, index, column| {
                let peer = &peers[index];
                match column {
                    0 => {
                        cell(
                            ui,
                            text::code(&peer.label).color(palette().code_text),
                            Some(&peer.tip),
                        );
                    }
                    1 => {
                        if let Some(id) = &peer.binary_id {
                            cell(
                                ui,
                                text::code_meta(id.get(..16).unwrap_or(id))
                                    .color(palette().observed),
                                Some(&format!("Binary {id}")),
                            );
                        }
                    }
                    _ => {
                        let (state, color) = if peer.failed {
                            ("Failed", palette().bad)
                        } else if peer.binary_id.is_none() {
                            ("Not opened yet", palette().text_muted)
                        } else {
                            ("Open", palette().text_muted)
                        };
                        cell(ui, text::caption(state).color(color), None);
                    }
                }
            },
            None,
        );
        let mut picked = take_pointer(&mut self.picker, &out);
        if let Some(ListCommand::Follow(index)) = command {
            picked = Some(index);
        }
        if let Some(peer) = picked.and_then(|index| self.peers.get(index)).cloned() {
            self.pick(&peer);
        }
    }

    /// The diff's provenance marks, right-aligned in the row `ui` is: its
    /// status badge (when not complete) and Inferred.
    fn marks(&self, ui: &mut Ui) {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let provenance = self
                .meta
                .as_ref()
                .map_or_else(|| DiffMeta::default().provenance(), DiffMeta::provenance);
            ui.label(text::caption("Inferred").color(palette().inferred))
                .on_hover_text(provenance);
            if let Some(meta) = &self.meta
                && meta.status != Status::Complete
            {
                status_badge(ui, &meta.status, &meta.causes().join("\n"));
            }
        });
    }

    /// How wide [`DiffPane::marks`] draws.
    fn marks_width(&self, ui: &Ui) -> f32 {
        let measure = Measure::new(ui);
        let spacing = ui.spacing().item_spacing.x;
        let mut width = measure.caption(ui, "Inferred") + spacing;
        if let Some(meta) = &self.meta
            && meta.status != Status::Complete
        {
            let mut badge = text::sentence_case(meta.status.label());
            if crate::theme::status_warns(&meta.status) {
                badge = format!("{} {badge}", text::WARN_GLYPH);
            }
            width += measure.caption(ui, &badge) + spacing;
        }
        width
    }

    /// The two builds, the actions and the provenance mark.
    fn header(&mut self, ui: &mut Ui) {
        let (old, new) = self.labels();
        let mut swap = false;
        let mut change = false;
        let mut close = false;
        ui.horizontal(|ui| {
            widgets::subheader(ui, "Old");
            widgets::elided(ui, text::code(&old).color(palette().code_text));
            ui.label(text::caption("→").color(palette().text_muted));
            widgets::subheader(ui, "New");
            widgets::elided(ui, text::code(&new).color(palette().code_text));
        });
        // The provenance marks sit at the right of the actions; a narrow
        // inspector puts them on a line of their own rather than over
        // Close Diff.
        let marks_width = self.marks_width(ui);
        let mut marks_fit = true;
        ui.horizontal(|ui| {
            swap = ui
                .add(widgets::small_action("Swap"))
                .on_hover_text("Make the old build the new one and the new one the old")
                .clicked();
            change = ui.add(widgets::small_action("Compare With…")).clicked();
            close = ui.add(widgets::small_action("Close Diff")).clicked();
            marks_fit = ui.available_width() >= marks_width;
            if marks_fit {
                self.marks(ui);
            }
        });
        if !marks_fit {
            ui.horizontal(|ui| self.marks(ui));
        }
        widgets::rule(ui);
        if swap {
            self.swap();
        }
        if change {
            self.start_picking();
        }
        if close {
            self.close();
        }
    }

    /// The lists as sub tabs with their counts.
    fn list_tabs(&mut self, ui: &mut Ui) {
        let mut pick = None;
        // Wrapped, so a narrow inspector keeps the table inside it.
        ui.horizontal_wrapped(|ui| {
            for list in DiffList::ALL {
                let label = match self.meta.as_ref().and_then(|meta| meta.counts.as_ref()) {
                    Some(counts) => format!(
                        "{} {}",
                        list.label(),
                        text::grouped(list.count(counts) as u64)
                    ),
                    None => list.label().to_owned(),
                };
                let response = widgets::sub_tab(ui, self.shown == list, &label);
                if response.clicked() {
                    pick = Some(list);
                }
            }
            if let Some(counts) = self.meta.as_ref().and_then(|meta| meta.counts.as_ref()) {
                ui.label(text::caption(format!(
                    "{} matched",
                    text::grouped(counts.matched as u64)
                )))
                .on_hover_text(format!("Matched: {}", counts.basis_line()));
            }
        });
        if let Some(list) = pick
            && list != self.shown
        {
            self.shown = list;
            self.list = ListState::default();
            self.order_key = None;
        }
    }

    /// While the diff prepares: what it is doing. True while nothing has
    /// arrived yet.
    fn preparing_line(&self, ui: &mut Ui, ctx: &egui::Context) -> bool {
        let pending = self.pages.iter().any(|pages| pages.pending.is_some())
            || self
                .pair
                .as_ref()
                .is_some_and(|pair| pair.pending.is_some());
        if !pending {
            return false;
        }
        let preparing = self.progress.lock().ok().and_then(|slot| slot.clone());
        ui.horizontal(|ui| {
            ui.spinner();
            let line = match &preparing {
                Some(preparing) => preparing.describe(),
                None => format!("Comparing{}", text::ELLIPSIS),
            };
            ui.label(text::caption(line)).on_hover_text(
                "Function indexes, features and the match are saved as they are made, so another \
                 comparison of these builds starts from them.",
            );
        });
        ctx.request_repaint_after(std::time::Duration::from_millis(250));
        !self.pages[self.shown.index()].answered && self.pair.is_none()
    }

    /// The shown order of the loaded rows, whose shown names (in engine
    /// order) are `names`.
    fn refresh_order(&mut self, names: &[[String; 2]]) {
        let list = self.shown;
        let sort = self.sort[list.index()];
        let rows = &self.pages[list.index()].rows;
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        (list, sort.column, sort.descending, rows.len(), names).hash(&mut hasher);
        let key = hasher.finish();
        if self.order_key == Some(key) {
            return;
        }
        self.order = diff_order(rows, list, sort, names);
        self.order_key = Some(key);
    }

    /// The list is sorted apart from the engine's order, so every row must
    /// be in for the order to hold (up to [`SORT_ROW_CAP`]).
    fn sorted_apart(&self, list: DiffList) -> bool {
        list != DiffList::Unmatched && self.sort[list.index()] != initial_sort(list)
    }

    fn table(
        &mut self,
        ui: &mut Ui,
        ctx: &egui::Context,
        worker: &Worker,
        cx: &ListContext<'_>,
    ) -> Option<DiffAction> {
        let list = self.shown;
        let this_side = self.this_side;
        // A function's name: each tab's own names (renames) for its build.
        let name = self.namer(cx);
        let all_names: Vec<[String; 2]> = self.pages[list.index()]
            .rows
            .iter()
            .map(|row| match row {
                DiffRow::Pair(pair) => [name(Which::Old, &pair.old), name(Which::New, &pair.new)],
                DiffRow::Function(function) => {
                    let which = list.side().unwrap_or(Which::Old);
                    [name(which, function), String::new()]
                }
                DiffRow::Group(group) => [
                    group_names(group, Which::Old, &name),
                    group_names(group, Which::New, &name),
                ],
            })
            .collect();
        self.refresh_order(&all_names);
        let keys = context_keys(ui, cx);
        let command = self.list.apply(&keys, self.order.len());
        let pages = &self.pages[list.index()];
        let rows: Vec<&DiffRow> = self.order.iter().map(|&index| &pages.rows[index]).collect();
        let names: Vec<[String; 2]> = self
            .order
            .iter()
            .map(|&index| all_names[index].clone())
            .collect();
        let measure = Measure::new(ui);
        let largest = rows
            .iter()
            .flat_map(|row| match row {
                DiffRow::Pair(pair) => vec![pair.old.address, pair.new.address],
                DiffRow::Function(function) => vec![function.address],
                DiffRow::Group(group) => group
                    .old
                    .iter()
                    .chain(&group.new)
                    .map(|function| function.address)
                    .collect(),
            })
            .max();
        let digits = list_digits(cx.addr_width, largest);
        let address_width = measure.mono(digits).max(measure.caption(ui, "Address"));
        // An ambiguous group's addresses on each side as the cells show
        // them, and each function by address and name for the tooltips.
        let groups: Vec<GroupCells> = rows
            .iter()
            .map(|row| match row {
                DiffRow::Group(group) => GroupCells::of(group, &name, digits),
                _ => GroupCells::default(),
            })
            .collect();
        let widest = |side: usize| {
            names
                .iter()
                .map(|pair| pair[side].chars().count())
                .max()
                .unwrap_or(8)
        };
        let columns: Vec<ListColumn> = match list {
            DiffList::Changed | DiffList::Identical => vec![
                ListColumn::new("Old", Col::fixed(address_width)).sortable(),
                ListColumn::new(
                    "Old Name",
                    Col::flex(
                        measure.mono(widest(0)),
                        measure.mono(widest(0).min(NAME_MIN)),
                    ),
                )
                .sortable(),
                ListColumn::new("New", Col::fixed(address_width).optional(3)).sortable(),
                ListColumn::new(
                    "New Name",
                    Col::flex(
                        measure.mono(widest(1)),
                        measure.mono(widest(1).min(NAME_MIN)),
                    ),
                )
                .sortable(),
                ListColumn::new(
                    "Similarity",
                    Col::fixed(measure.caption(ui, "Similarity ▲").max(measure.mono(6))),
                )
                .numeric()
                .sortable(),
                ListColumn::new(
                    "Basis",
                    Col::fixed(measure.caption(ui, "Import thunk")).optional(2),
                ),
                ListColumn::new(
                    "Differs In",
                    Col::flex(
                        measure.caption(ui, "instructions, call targets"),
                        measure.caption(ui, "size"),
                    )
                    .optional(1),
                ),
            ],
            DiffList::Added | DiffList::Removed => vec![
                ListColumn::new("Address", Col::fixed(address_width)).sortable(),
                ListColumn::new("Name", Col::flex(measure.mono(widest(0)), measure.mono(10)))
                    .sortable(),
            ],
            DiffList::Unmatched => {
                let widest_addresses = |side: usize| {
                    groups
                        .iter()
                        .map(|cells| cells.addresses[side].chars().count())
                        .max()
                        .unwrap_or(digits)
                };
                let addresses = |side: usize| {
                    Col::flex(
                        measure.mono(widest_addresses(side)).max(address_width),
                        address_width,
                    )
                };
                vec![
                    ListColumn::new("Old", addresses(0)),
                    ListColumn::new(
                        "Old Name",
                        Col::flex(measure.mono(widest(0)), measure.mono(10)),
                    ),
                    ListColumn::new("New", addresses(1).optional(1)),
                    ListColumn::new(
                        "New Name",
                        Col::flex(measure.mono(widest(1)), measure.mono(10)),
                    ),
                ]
            }
        };
        let target = |index: usize| -> Option<ItemTarget> {
            let function = rows.get(index)?.function(this_side, list)?;
            let side = match rows[index] {
                DiffRow::Function(_) => 0,
                _ => match this_side {
                    Which::Old => 0,
                    Which::New => 1,
                },
            };
            Some(ItemTarget::Function {
                address: function.address,
                name: names[index][side].clone(),
            })
        };
        let own_width = measure.caption(ui, "Open New Function") + tokens::S6;
        let mut own: Option<(usize, Own)> = None;
        let mut own_menu = |ui: &mut Ui, index: usize| {
            if let Some(entry) = own_entries(ui, rows.get(index).copied(), list) {
                own = Some((index, entry));
            }
        };
        // A list sorted apart from the engine's order says while it loads
        // every row, and when the order covers only the rows loaded.
        if self.sorted_apart(list) && pages.next.is_some() {
            let loaded = rows.len();
            let whole = pages.total.map_or_else(String::new, |total| {
                format!(" of {}", text::grouped(total as u64))
            });
            if loaded < SORT_ROW_CAP && pages.error.is_none() {
                ui.label(
                    text::caption(format!(
                        "Loading every {} to sort them: {}{whole}{}",
                        list.noun().0,
                        text::grouped(loaded as u64),
                        text::ELLIPSIS
                    ))
                    .color(palette().text_muted),
                );
            } else {
                warning_line(
                    ui,
                    &format!(
                        "Sorted among the first {}{whole} {} only; scroll on to load and sort \
                         more",
                        text::grouped(loaded as u64),
                        list.noun().1
                    ),
                );
            }
        }
        let mut sort = self.sort[list.index()];
        let out = list_table_with(
            ui,
            ("diff", list.view()),
            &columns,
            rows.len(),
            &mut self.list,
            Some(&mut sort),
            |_| true,
            target,
            |ui, index, column| {
                let cells = Cells {
                    names: &names[index],
                    group: &groups[index],
                    digits,
                };
                draw_cell(ui, rows[index], &cells, column);
            },
            Some((&mut own_menu, own_width)),
        );
        let mut picked: Option<(usize, Own)> = own;
        if let Some(index) = take_pointer(&mut self.list, &out) {
            picked = Some((index, Own::Activate));
        }
        match command {
            Some(ListCommand::Follow(index)) => picked = Some((index, Own::Activate)),
            Some(ListCommand::Xrefs(index)) => picked = Some((index, Own::Xrefs)),
            None => {}
        }
        let mut action = None;
        if let Some((item, target, index)) = out.picked {
            match item {
                ItemAction::Select => self.list.selected = Some(index),
                ItemAction::Follow => picked = Some((index, Own::Activate)),
                _ => action = Some(DiffAction::Inspect(Action::Item(item, target))),
            }
        }
        let chosen = picked.and_then(|(index, entry)| {
            Some((entry, rows.get(index).map(|row| (*row).clone())?, index))
        });
        let xrefs_name = chosen.as_ref().map(|(_, _, index)| names[*index].clone());
        let last = out.last;
        let total = self.pages[list.index()].total;
        let loaded = rows.len();
        drop(rows);
        if sort != self.sort[list.index()] {
            self.sort[list.index()] = sort;
            self.order_key = None;
        }
        if let Some((entry, row, _)) = chosen {
            action = self.row_entry(entry, &row, xrefs_name).or(action);
        }
        // Pages come by themselves near the end of the rows loaded; a list
        // sorted apart from the engine's order loads every page first (up
        // to SORT_ROW_CAP rows), so the order covers the whole list.
        let sorted_apart = self.sorted_apart(list);
        let pages = &self.pages[list.index()];
        let free = pages.pending.is_none() && pages.error.is_none();
        let near_end = last.is_some_and(|last| widgets::wants_more(last, loaded, total));
        if let Some(next) = pages.next
            && free
            && (near_end || sorted_apart && loaded < SORT_ROW_CAP)
        {
            self.request_page(ctx, worker, list, next);
        }
        ui.label(text::caption(count_line(loaded, total, list.noun())));
        action
    }

    /// Carry out a row's entry: open the pair, a side's function, or its
    /// cross-references.
    fn row_entry(
        &mut self,
        entry: Own,
        row: &DiffRow,
        names: Option<[String; 2]>,
    ) -> Option<DiffAction> {
        let list = self.shown;
        match (entry, row) {
            (Own::Activate | Own::ShowDiff, DiffRow::Pair(pair)) => {
                self.open_pair(pair.clone());
                None
            }
            (Own::Activate | Own::OpenOld | Own::OpenNew, DiffRow::Function(function)) => {
                let which = list.side().unwrap_or(Which::Old);
                self.open_function(which, function.address)
            }
            (Own::OpenOld, DiffRow::Pair(pair)) => self.open_function(Which::Old, pair.old.address),
            (Own::OpenNew, DiffRow::Pair(pair)) => self.open_function(Which::New, pair.new.address),
            (Own::OpenOld | Own::OpenNew, DiffRow::Group(group)) => {
                let which = if entry == Own::OpenOld {
                    Which::Old
                } else {
                    Which::New
                };
                let address = group.side(which).first()?.address;
                self.open_function(which, address)
            }
            (Own::Xrefs, row) => {
                let function = row.function(self.this_side, list)?;
                let side = match (row, self.this_side) {
                    (DiffRow::Function(_), _) | (_, Which::Old) => 0,
                    (_, Which::New) => 1,
                };
                let name = names.map(|names| names[side].clone());
                Some(DiffAction::Inspect(Action::Xrefs(
                    XrefTarget::Address(function.address),
                    name,
                )))
            }
            _ => None,
        }
    }

    /// Open a pair's detail.
    fn open_pair(&mut self, row: PairRow) {
        if let Some(pair) = &mut self.pair {
            pair.remote.cancel();
        }
        self.pair = Some(PairPane::new(row, self.layout));
    }

    // ---- A pair ----------------------------------------------------------------

    fn pair_view(
        &mut self,
        ui: &mut Ui,
        ctx: &egui::Context,
        worker: &Worker,
        cx: &ListContext<'_>,
    ) -> Option<DiffAction> {
        if let Some(pair) = &self.pair
            && !pair.answered()
            && pair.pending.is_none()
        {
            self.request_pair(ctx, worker, 0);
        }
        let list = self.shown;
        let name = self.namer(cx);
        let Some(pair) = &mut self.pair else {
            return None;
        };
        let (old_name, new_name) = (
            name(Which::Old, &pair.row.old),
            name(Which::New, &pair.row.new),
        );
        let mut back = false;
        let mut open = None;
        ui.horizontal(|ui| {
            back = ui
                .add(widgets::small_action(&format!("‹ {}", list.label())))
                .on_hover_text("Back to the list (Esc)")
                .clicked();
            widgets::elided(ui, text::code(&old_name).color(palette().code_text)).on_hover_text(
                format!("Old: {old_name} at {}", text::addr(pair.row.old.address)),
            );
            ui.label(text::caption("↔").color(palette().text_muted));
            widgets::elided(ui, text::code(&new_name).color(palette().code_text)).on_hover_text(
                format!("New: {new_name} at {}", text::addr(pair.row.new.address)),
            );
        });
        ui.horizontal(|ui| {
            if ui
                .add(widgets::small_action("Open Old"))
                .on_hover_text(format!(
                    "{old_name} at {}",
                    text::addr(pair.row.old.address)
                ))
                .clicked()
            {
                open = Some((Which::Old, pair.row.old.address));
            }
            if ui
                .add(widgets::small_action("Open New"))
                .on_hover_text(format!(
                    "{new_name} at {}",
                    text::addr(pair.row.new.address)
                ))
                .clicked()
            {
                open = Some((Which::New, pair.row.new.address));
            }
            ui.add_space(tokens::S4);
            for (layout, label) in [
                (PairLayout::SideBySide, "Side by Side"),
                (PairLayout::Unified, "Unified"),
            ] {
                if widgets::sub_tab(ui, pair.layout == layout, label).clicked() {
                    pair.layout = layout;
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let label = if pair.row.identical {
                    format!("Identical · {}", pair.row.basis_label())
                } else {
                    format!(
                        "{} · {}",
                        pair.row.similarity_text(),
                        pair.row.basis_label()
                    )
                };
                ui.label(text::caption(label).color(palette().inferred))
                    .on_hover_text(pair.row.tip());
            });
        });
        let layout = pair.layout;
        self.layout = layout;
        let preparing = self.preparing_line(ui, ctx);
        let Some(pair) = &mut self.pair else {
            return None;
        };
        if let Some((offset, message)) = pair.error.clone() {
            let mut retry = false;
            ui.horizontal(|ui| {
                error_line(ui, &message);
                retry = ui.add(widgets::small_action("Retry")).clicked();
            });
            if retry {
                self.request_pair(ctx, worker, offset);
                return None;
            }
        }
        let Some(pair) = &mut self.pair else {
            return None;
        };
        if let Some(message) = &pair.unpaired {
            widgets::empty_state(ui, message, None);
        } else if let Some(detail) = &pair.detail {
            code_facts(ui, detail);
            pseudocode_heading(ui, detail);
            if let Some(message) = &detail.lines.message {
                widgets::empty_state(ui, &message.replace("...", text::ELLIPSIS), None);
            } else if detail.lines.equal {
                widgets::empty_state(
                    ui,
                    "The two pseudocode texts are the same once addresses are normalized.",
                    None,
                );
            } else {
                let keys = context_keys(ui, cx);
                let jump = diff_lines(ui, pair, &keys, cx.focused, (&old_name, &new_name));
                if let Some(which) = jump {
                    let address = pair.row.side(which).address;
                    open = Some((which, address));
                }
                let wants = pair
                    .next
                    .filter(|_| pair.pending.is_none() && pair.error.is_none());
                if let Some(next) = wants
                    && pair_wants_more(pair)
                {
                    self.request_pair(ctx, worker, next);
                }
            }
        } else if !preparing && pair.error.is_none() {
            ui.spinner();
        }
        if back {
            self.close_pair();
            return None;
        }
        let (which, address) = open?;
        self.open_function(which, address)
    }
}

/// The names of a group's functions in one build, joined.
fn group_names(
    group: &crate::mcp::diff::Group,
    which: Which,
    name: &dyn Fn(Which, &FunctionRef) -> String,
) -> String {
    group
        .side(which)
        .iter()
        .map(|function| name(which, function))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A row's own menu entries (above the item menu).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Own {
    /// Enter or a double-click: a pair's diff, a function's place.
    Activate,
    ShowDiff,
    OpenOld,
    OpenNew,
    Xrefs,
}

fn own_entries(ui: &mut Ui, row: Option<&DiffRow>, list: DiffList) -> Option<Own> {
    let row = row?;
    let mut picked = None;
    let mut entry = |ui: &mut Ui, label: &str, own: Own| {
        if ui
            .add(widgets::action(label).frame_when_inactive(false))
            .clicked()
        {
            picked = Some(own);
            ui.close();
        }
    };
    match row {
        DiffRow::Pair(_) => {
            entry(ui, "Show Diff", Own::ShowDiff);
            entry(ui, "Open Old Function", Own::OpenOld);
            entry(ui, "Open New Function", Own::OpenNew);
        }
        DiffRow::Function(_) => match list.side() {
            Some(Which::Old) => entry(ui, "Open Old Function", Own::OpenOld),
            _ => entry(ui, "Open New Function", Own::OpenNew),
        },
        DiffRow::Group(group) => {
            if !group.old.is_empty() {
                entry(ui, "Open Old Function", Own::OpenOld);
            }
            if !group.new.is_empty() {
                entry(ui, "Open New Function", Own::OpenNew);
            }
        }
    }
    picked
}

/// What a row's cells show besides the row: shown names (old, new) and
/// an ambiguous group's texts.
struct Cells<'a> {
    names: &'a [String; 2],
    group: &'a GroupCells,
    digits: usize,
}

/// An ambiguous group's cells, one per build: its addresses padded and
/// joined, and a tooltip listing each function by address and name.
#[derive(Default)]
struct GroupCells {
    addresses: [String; 2],
    tips: [String; 2],
}

impl GroupCells {
    fn of(
        group: &crate::mcp::diff::Group,
        name: &dyn Fn(Which, &FunctionRef) -> String,
        digits: usize,
    ) -> Self {
        let side = |which: Which| {
            let functions = group.side(which);
            let addresses = functions
                .iter()
                .map(|function| text::addr_col(function.address, digits))
                .collect::<Vec<_>>()
                .join(", ");
            let mut tip = functions
                .iter()
                .map(|function| {
                    format!("{} {}", text::addr(function.address), name(which, function))
                })
                .collect::<Vec<_>>()
                .join("\n");
            if !tip.is_empty() {
                tip.push('\n');
            }
            tip.push_str("Several equally good candidates: never paired");
            (addresses, tip)
        };
        let (old_addresses, old_tip) = side(Which::Old);
        let (new_addresses, new_tip) = side(Which::New);
        Self {
            addresses: [old_addresses, new_addresses],
            tips: [old_tip, new_tip],
        }
    }
}

/// One cell of the diff table.
fn draw_cell(ui: &mut Ui, row: &DiffRow, cells: &Cells<'_>, column: usize) {
    let (names, digits) = (cells.names, cells.digits);
    let address = |ui: &mut Ui, function: &FunctionRef| {
        cell(
            ui,
            text::code(text::addr_col(function.address, digits)).color(palette().observed),
            Some(&text::addr(function.address)),
        );
    };
    let name = |ui: &mut Ui, function: &FunctionRef, shown: &str| {
        let mut tip = shown.to_owned();
        if let Some(engine) = function.name.as_deref().filter(|engine| *engine != shown) {
            tip.push_str(&format!("\nEngine name {engine}"));
        }
        if function.name_inferred {
            tip.push_str("\nThe name is inferred");
        }
        if function.import_thunk {
            tip.push_str("\nAn import thunk");
        }
        cell(ui, text::code(shown).color(palette().code_text), Some(&tip));
    };
    match row {
        DiffRow::Pair(pair) => match column {
            PAIR_OLD => address(ui, &pair.old),
            PAIR_OLD_NAME => name(ui, &pair.old, &names[0]),
            PAIR_NEW => address(ui, &pair.new),
            PAIR_NEW_NAME => name(ui, &pair.new, &names[1]),
            PAIR_SIMILARITY => {
                let tip = pair.tip();
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    cell(
                        ui,
                        text::code(pair.similarity_text()).color(palette().inferred),
                        Some(&tip),
                    );
                });
            }
            5 => {
                cell(
                    ui,
                    text::caption(pair.basis_label()).color(palette().inferred),
                    Some(&pair.tip()),
                );
            }
            _ => {
                let changes = pair.changes_text();
                cell(
                    ui,
                    text::caption(&changes).color(palette().text_muted),
                    Some(&changes),
                );
            }
        },
        DiffRow::Function(function) => match column {
            0 => address(ui, function),
            _ => name(ui, function, &names[0]),
        },
        DiffRow::Group(_) => {
            // Old, Old Name, New, New Name.
            let side = usize::from(column >= 2);
            let tip = &cells.group.tips[side];
            if column == 0 || column == 2 {
                cell(
                    ui,
                    text::code(&cells.group.addresses[side]).color(palette().observed),
                    Some(tip),
                );
            } else {
                cell(
                    ui,
                    text::code(&names[side]).color(palette().code_text),
                    Some(tip),
                );
            }
        }
    }
}

/// The shown order of a list's rows under `sort`; ties keep the engine's
/// order. `names` are the rows' shown names (old, new), which the name
/// columns sort by.
pub fn diff_order(
    rows: &[DiffRow],
    list: DiffList,
    sort: widgets::Sort,
    names: &[[String; 2]],
) -> Vec<usize> {
    let mut order: Vec<usize> = (0..rows.len()).collect();
    if list == DiffList::Unmatched || sort == initial_sort(list) && list == DiffList::Changed {
        return order;
    }
    let name = |index: usize, side: usize| -> String {
        names
            .get(index)
            .map(|names| names[side].clone())
            .unwrap_or_default()
    };
    let key = |index: usize| -> (u64, String) {
        match &rows[index] {
            DiffRow::Pair(pair) => match sort.column {
                PAIR_OLD => (pair.old.address, String::new()),
                PAIR_OLD_NAME => (0, name(index, 0)),
                PAIR_NEW => (pair.new.address, String::new()),
                PAIR_NEW_NAME => (0, name(index, 1)),
                _ => (u64::from(pair.similarity), String::new()),
            },
            DiffRow::Function(function) => match sort.column {
                0 => (function.address, String::new()),
                _ => (0, name(index, 0)),
            },
            DiffRow::Group(_) => (0, String::new()),
        }
    };
    let keys: Vec<(u64, String)> = order.iter().map(|&index| key(index)).collect();
    order.sort_by(|&a, &b| {
        let ordering = keys[a].cmp(&keys[b]);
        if sort.descending {
            ordering.reverse()
        } else {
            ordering
        }
    });
    order
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::diff::{Counts, ListPage};

    fn peer(uid: u64, label: &str, binary: Option<&str>) -> DiffPeer {
        DiffPeer {
            uid,
            label: label.into(),
            binary_id: binary.map(str::to_owned),
            ..DiffPeer::default()
        }
    }

    fn pair(old: u64, new: u64, similarity: u16) -> PairRow {
        PairRow {
            old: FunctionRef {
                address: old,
                name: Some(format!("f{old:x}")),
                ..FunctionRef::default()
            },
            new: FunctionRef {
                address: new,
                name: Some(format!("g{new:x}")),
                ..FunctionRef::default()
            },
            similarity,
            ..PairRow::default()
        }
    }

    fn compared() -> DiffPane {
        let mut pane = DiffPane::default();
        let peers = [peer(1, "gcc", Some("aa")), peer(2, "clang", Some("bb"))];
        pane.sync(1, Some("aa"), &peers);
        pane.start_picking();
        pane.pick(&peers[1]);
        pane
    }

    fn page(rows: Vec<DiffRow>, next: Option<usize>) -> ListReply {
        ListReply::Page(Box::new(ListPage {
            meta: DiffMeta {
                status: Status::Complete,
                counts: Some(Counts {
                    changed: 3,
                    ..Counts::default()
                }),
                ..DiffMeta::default()
            },
            total: Some(3),
            next_offset: next,
            rows,
            ..ListPage::default()
        }))
    }

    #[test]
    fn this_tab_is_the_old_build_until_swapped() {
        let mut pane = compared();
        assert_eq!(pane.builds(), Some(("aa".into(), "bb".into())));
        assert_eq!(pane.labels(), ("gcc".into(), "clang".into()));
        assert!(!pane.picking);
        pane.swap();
        assert_eq!(pane.this_side(), Which::New);
        assert_eq!(pane.builds(), Some(("bb".into(), "aa".into())));
        assert_eq!(pane.labels(), ("clang".into(), "gcc".into()));
    }

    #[test]
    fn the_diff_goes_when_either_tab_closes_or_opens_another_file() {
        // The other tab closes.
        let mut pane = compared();
        pane.sync(1, Some("aa"), &[peer(1, "gcc", Some("aa"))]);
        assert_eq!(pane.partner(), None);
        assert!(
            pane.notice
                .as_deref()
                .unwrap()
                .contains("“clang” was closed")
        );
        // The other tab opens another file.
        let mut pane = compared();
        pane.sync(
            1,
            Some("aa"),
            &[peer(1, "gcc", Some("aa")), peer(2, "clang", Some("cc"))],
        );
        assert_eq!(pane.partner(), None);
        assert!(
            pane.notice
                .as_deref()
                .unwrap()
                .contains("opened another file")
        );
        // This tab opens another file.
        let mut pane = compared();
        pane.sync(
            1,
            Some("dd"),
            &[peer(1, "gcc", Some("dd")), peer(2, "clang", Some("bb"))],
        );
        assert_eq!(pane.partner(), None);
        assert_eq!(pane.builds(), None);
        // A released tab (binary not known for now) keeps the diff, and a
        // renamed one keeps it under its new name.
        let mut pane = compared();
        pane.sync(1, None, &[peer(1, "gcc", None), peer(2, "clang 2", None)]);
        assert_eq!(pane.partner(), Some(2));
        assert_eq!(pane.labels().1, "clang 2");
    }

    #[test]
    fn a_tab_not_opened_yet_is_loaded_and_compared_once_open() {
        let mut pane = DiffPane::default();
        let waiting = [peer(1, "gcc", Some("aa")), peer(2, "clang", None)];
        pane.sync(1, Some("aa"), &waiting);
        pane.start_picking();
        pane.pick(&waiting[1]);
        assert_eq!(pane.take_load(), Some(2));
        assert_eq!(pane.take_load(), None, "asked once");
        assert_eq!(pane.partner(), None);
        assert!(pane.needs_peers());
        assert!(!pane.first_reply_ready(), "waits for the tab");
        pane.sync(1, Some("aa"), &waiting);
        assert_eq!(pane.partner(), None);
        pane.sync(
            1,
            Some("aa"),
            &[peer(1, "gcc", Some("aa")), peer(2, "clang", Some("bb"))],
        );
        assert_eq!(pane.partner(), Some(2));
        assert_eq!(pane.builds(), Some(("aa".into(), "bb".into())));
        // One that fails to open says so.
        let mut pane = DiffPane::default();
        pane.sync(1, Some("aa"), &waiting);
        pane.pick(&waiting[1]);
        let failed = DiffPeer {
            failed: true,
            ..waiting[1].clone()
        };
        pane.sync(1, Some("aa"), &[waiting[0].clone(), failed]);
        assert!(pane.notice.as_deref().unwrap().contains("could not open"));
        assert!(pane.first_reply_ready());
    }

    #[test]
    fn answers_for_other_builds_or_pages_are_dropped() {
        let mut pane = compared();
        pane.pages[0].pending = Some(0);
        let rows = vec![DiffRow::Pair(pair(0x10, 0x20, 400))];
        // For the builds before a swap: dropped.
        pane.receive_list(
            DiffList::Changed,
            &("bb".into(), "aa".into()),
            0,
            Ok(page(rows.clone(), None)),
        );
        assert!(pane.rows().is_empty());
        assert_eq!(pane.pages[0].pending, Some(0));
        // A page not waited for: dropped.
        pane.receive_list(
            DiffList::Changed,
            &("aa".into(), "bb".into()),
            32,
            Ok(page(rows.clone(), None)),
        );
        assert!(pane.rows().is_empty());
        // The one waited for.
        pane.receive_list(
            DiffList::Changed,
            &("aa".into(), "bb".into()),
            0,
            Ok(page(rows, Some(1))),
        );
        assert_eq!(pane.rows().len(), 1);
        assert_eq!(pane.pages[0].next, Some(1));
        assert!(pane.first_reply_ready());
        assert_eq!(
            pane.meta.as_ref().unwrap().counts.as_ref().unwrap().changed,
            3
        );
        // An unsupported pair of builds says why.
        pane.pages[1].pending = Some(0);
        pane.receive_list(
            DiffList::Identical,
            &("aa".into(), "bb".into()),
            0,
            Ok(ListReply::Unsupported("other architectures".into())),
        );
        assert_eq!(pane.unsupported.as_deref(), Some("other architectures"));
    }

    #[test]
    fn a_read_that_never_answers_fails_its_page_with_retry() {
        let ctx = egui::Context::default();
        let (worker, _) = Worker::new(|| {});
        let mut pane = compared();
        // No server: the read fails at once, and the page offers Retry.
        pane.request_page(&ctx, &worker, DiffList::Changed, 0);
        for _ in 0..200 {
            pane.poll();
            if pane.pages[0].error.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(
            pane.pages[0].error,
            Some((0, "zword-mcp is not running".into()))
        );
        assert_eq!(pane.pages[0].pending, None);
        assert!(pane.first_reply_ready());
    }

    #[test]
    fn opening_the_other_side_asks_the_app() {
        let mut pane = compared();
        assert!(matches!(
            pane.open_function(Which::Old, 0x10),
            Some(DiffAction::OpenHere(0x10))
        ));
        assert!(pane.open_function(Which::New, 0x20).is_none());
        assert_eq!(pane.take_jump(), Some((2, 0x20)));
        assert_eq!(pane.take_jump(), None);
        pane.swap();
        assert!(matches!(
            pane.open_function(Which::New, 0x20),
            Some(DiffAction::OpenHere(0x20))
        ));
        // Enter on a pair opens its diff; Escape goes back to the list.
        let row = DiffRow::Pair(pair(0x10, 0x20, 400));
        assert!(pane.row_entry(Own::Activate, &row, None).is_none());
        assert!(pane.pair_open());
        assert!(!pane.first_reply_ready(), "the pair is not in yet");
        assert!(pane.close_pair());
        assert!(!pane.close_pair());
        // X on a pair asks for this side's cross-references.
        let names = Some(["f10".to_owned(), "g20".to_owned()]);
        let Some(DiffAction::Inspect(Action::Xrefs(XrefTarget::Address(address), name))) =
            pane.row_entry(Own::Xrefs, &row, names)
        else {
            panic!()
        };
        assert_eq!((address, name.as_deref()), (0x20, Some("g20")));
    }

    #[test]
    fn pairs_sort_by_similarity_and_by_column() {
        let rows = vec![
            DiffRow::Pair(pair(0x30, 0x10, 900)),
            DiffRow::Pair(pair(0x10, 0x30, 100)),
            DiffRow::Pair(pair(0x20, 0x20, 500)),
        ];
        let names: Vec<[String; 2]> = rows
            .iter()
            .map(|row| match row {
                DiffRow::Pair(pair) => [pair.old.display(), pair.new.display()],
                _ => Default::default(),
            })
            .collect();
        let order = |list, sort| diff_order(&rows, list, sort, &names);
        let sort = |column, descending| widgets::Sort { column, descending };
        // Changed pairs keep the engine's order (least similar first).
        assert_eq!(
            order(DiffList::Changed, initial_sort(DiffList::Changed)),
            [0, 1, 2]
        );
        assert_eq!(
            order(DiffList::Identical, sort(PAIR_SIMILARITY, false)),
            [1, 2, 0]
        );
        assert_eq!(
            order(DiffList::Changed, sort(PAIR_SIMILARITY, true)),
            [0, 2, 1]
        );
        assert_eq!(order(DiffList::Changed, sort(PAIR_OLD, false)), [1, 2, 0]);
        assert_eq!(order(DiffList::Changed, sort(PAIR_NEW, false)), [0, 2, 1]);
        assert_eq!(
            order(DiffList::Changed, sort(PAIR_NEW_NAME, true)),
            [1, 2, 0]
        );
        // Names sort as shown: a rename moves its row.
        let mut renamed = names.clone();
        renamed[0][1] = "zz_renamed".into();
        assert_eq!(
            diff_order(
                &rows,
                DiffList::Changed,
                sort(PAIR_NEW_NAME, true),
                &renamed
            ),
            [0, 1, 2]
        );
    }

    #[test]
    fn the_other_build_is_named_as_its_tab_names_it() {
        let mut pane = DiffPane::default();
        let gcc = peer(1, "gcc", Some("aa"));
        let clang = DiffPeer {
            names: PeerNames::from_names(&[(0x20, "renamed_in_clang")]),
            ..peer(2, "clang", Some("bb"))
        };
        pane.sync(1, Some("aa"), &[gcc.clone(), clang.clone()]);
        pane.pick(&clang);
        let own = |address: u64| (address == 0x10).then(|| "renamed_in_gcc".to_owned());
        let cx = ListContext {
            names: &own,
            addr_width: 8,
            focused: false,
            queued: &[],
        };
        let row = pair(0x10, 0x20, 400);
        let unnamed = pair(0x11, 0x21, 400);
        {
            let name = pane.namer(&cx);
            assert_eq!(name(Which::Old, &row.old), "renamed_in_gcc");
            assert_eq!(name(Which::New, &row.new), "renamed_in_clang");
            // Without a name in either tab: the engine's.
            assert_eq!(name(Which::New, &unnamed.new), "g21");
        }
        // A rename there arrives with the next list of tabs.
        let renamed = DiffPeer {
            names: PeerNames::from_names(&[(0x20, "second_name")]),
            ..clang
        };
        pane.sync(1, Some("aa"), &[gcc, renamed]);
        let name = pane.namer(&cx);
        assert_eq!(name(Which::New, &row.new), "second_name");
        // After Swap this tab is the new build: its names apply there.
        drop(name);
        pane.swap();
        let name = pane.namer(&cx);
        assert_eq!(name(Which::Old, &row.old), "f10");
        assert_eq!(name(Which::New, &unnamed.new), "g21");
    }

    #[test]
    fn a_tab_names_table_is_built_again_only_when_its_names_change() {
        let mut state = crate::model::AppState::default();
        state.begin_open(std::path::PathBuf::from("/nonexistent/clang"), 7);
        let binary = state.binary.as_mut().unwrap();
        binary.binary_id = Some("bb".into());
        binary.loading = false;
        let rows = vec![
            crate::mcp::tools::FunctionRow {
                address: 0x20,
                name: Some("g20".into()),
                ..Default::default()
            },
            crate::mcp::tools::FunctionRow {
                address: 0x30,
                ..Default::default()
            },
        ];
        binary.replace_functions(rows, Some(2));
        let tab = 0xD1FF_0001;
        let first = PeerNames::of(tab, state.binary.as_ref());
        assert_eq!(first.get(0x20), Some("g20"));
        assert_eq!(first.get(0x30), Some("sub_30"));
        let again = PeerNames::of(tab, state.binary.as_ref());
        assert!(Arc::ptr_eq(
            first.0.as_ref().unwrap(),
            again.0.as_ref().unwrap()
        ));
        state.update_function_annotation(0x20, Some("renamed".into()));
        let renamed = PeerNames::of(tab, state.binary.as_ref());
        assert_eq!(renamed.get(0x20), Some("renamed"));
        assert_ne!(first, renamed);
        assert_eq!(PeerNames::of(tab, None).get(0x20), None);
    }

    #[test]
    fn ambiguous_groups_show_their_addresses_in_columns() {
        let group = crate::mcp::diff::Group {
            old: vec![FunctionRef {
                address: 0x1400_01b00,
                ..FunctionRef::default()
            }],
            new: vec![
                FunctionRef {
                    address: 0x1400_015b0,
                    ..FunctionRef::default()
                },
                FunctionRef {
                    address: 0x1400_01600,
                    name: Some("helper".into()),
                    ..FunctionRef::default()
                },
            ],
        };
        let name = |_: Which, function: &FunctionRef| function.display();
        let cells = GroupCells::of(&group, &name, 9);
        assert_eq!(cells.addresses[0], "140001b00");
        assert_eq!(cells.addresses[1], "1400015b0, 140001600");
        assert!(cells.tips[1].starts_with("0x1400015b0 sub_1400015b0\n0x140001600 helper\n"));
        assert!(cells.tips[0].ends_with("never paired"));
    }

    /// The texts one frame of the pane draws.
    fn shown_texts(ctx: &egui::Context, pane: &mut DiffPane, worker: &Worker) -> Vec<String> {
        let names = |_: u64| None;
        let cx = ListContext {
            names: &names,
            addr_width: 8,
            focused: false,
            queued: &[],
        };
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(900.0, 700.0))),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            pane.show(ui, worker, Some("aa"), &cx);
        });
        output.textures_delta.clear();
        output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_list_sorted_apart_loads_every_page_up_to_the_cap() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let (worker, _) = Worker::new(|| {});
        let rows = |from: u64, count: u64| -> Vec<DiffRow> {
            (from..from + count)
                .map(|i| DiffRow::Pair(pair(0x1000 + i, 0x2000 + i, 400)))
                .collect()
        };
        let builds: Builds = ("aa".into(), "bb".into());
        let mut pane = compared();
        pane.pages[0].pending = Some(0);
        pane.receive_list(DiffList::Changed, &builds, 0, Ok(page(rows(0, 3), Some(3))));
        // In the engine's order, the next page waits for the scroll.
        shown_texts(&ctx, &mut pane, &worker);
        assert_eq!(pane.pages[0].pending, None);
        assert!(!pane.sorted_apart(DiffList::Changed));
        // Sorted by a name: every page is asked for, and the view says so.
        pane.sort[0] = widgets::Sort {
            column: PAIR_OLD_NAME,
            descending: false,
        };
        assert!(pane.sorted_apart(DiffList::Changed));
        assert!(!pane.sorted_apart(DiffList::Unmatched));
        let texts = shown_texts(&ctx, &mut pane, &worker);
        assert_eq!(pane.pages[0].pending, Some(3));
        assert!(
            texts
                .iter()
                .any(|text| text.starts_with("Loading every changed pair to sort them: 3 of 3")),
            "{texts:?}"
        );
        // Past the cap it stops and says the order covers those rows only.
        pane.receive_list(
            DiffList::Changed,
            &builds,
            3,
            Ok(page(rows(3, SORT_ROW_CAP as u64), Some(9000))),
        );
        let texts = shown_texts(&ctx, &mut pane, &worker);
        assert_eq!(pane.pages[0].pending, None);
        assert!(
            texts
                .iter()
                .any(|text| text.contains("Sorted among the first 4,099")),
            "{texts:?}"
        );
    }

    #[test]
    fn a_narrow_pane_puts_the_marks_under_the_actions() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let (worker, _) = Worker::new(|| {});
        let mut pane = compared();
        pane.meta = Some(DiffMeta {
            status: Status::Partial,
            ..DiffMeta::default()
        });
        let names = |_: u64| None;
        let cx = ListContext {
            names: &names,
            addr_width: 8,
            focused: false,
            queued: &[],
        };
        let drawn = |width: f32, pane: &mut DiffPane| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(900.0, 500.0))),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                ui.allocate_ui(vec2(width, 500.0), |ui| {
                    ui.set_max_width(width);
                    pane.show(ui, &worker, Some("aa"), &cx);
                });
            });
            output.textures_delta.clear();
            let rect = |wanted: &str| {
                output
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Text(text) if text.galley.text().ends_with(wanted) => {
                            Some(text.galley.rect.translate(text.pos.to_vec2()))
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| panic!("{wanted} not drawn"))
            };
            (rect("Close Diff"), rect("Partial"), rect("Inferred"))
        };
        // Wide: one row, the marks right of the actions.
        let (close, partial, inferred) = drawn(600.0, &mut pane);
        assert!((close.center().y - inferred.center().y).abs() < 1.0);
        assert!(partial.left() > close.right());
        // Narrow: the marks drop to a line of their own, over nothing.
        let (close, partial, inferred) = drawn(270.0, &mut pane);
        assert!(inferred.top() >= close.bottom(), "{close:?} {inferred:?}");
        assert!(!partial.intersects(close) && !inferred.intersects(close));
        assert!(inferred.right() <= 270.0 + 1.0);
    }

    /// One frame of a pair's lines in a 600 pt pane with the keys, and the
    /// texts drawn with where.
    fn pair_frame(
        ctx: &egui::Context,
        pane: &mut PairPane,
        events: Vec<egui::Event>,
    ) -> Vec<(String, egui::Pos2)> {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(600.0, 300.0))),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            diff_lines(ui, pane, &[], true, ("old_f", "new_f"));
        });
        output.textures_delta.clear();
        output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) => Some((text.galley.text().to_owned(), text.pos)),
                _ => None,
            })
            .collect()
    }

    fn right_key() -> egui::Event {
        egui::Event::Key {
            key: egui::Key::ArrowRight,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }
    }

    #[test]
    fn long_lines_scroll_sideways_and_the_gutter_stays() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let long = format!("x = {};", "very_long_name + ".repeat(20));
        let mut pane = PairPane::new(pair(0x10, 0x20, 400), PairLayout::SideBySide);
        pane.lines = vec![
            HunkLine::Hunk {
                old_line: Some(7),
                new_line: Some(7),
            },
            HunkLine::Removed(long.clone()),
            HunkLine::Added(format!("{long} // new")),
        ];
        let at = |texts: &[(String, egui::Pos2)], wanted: &str| {
            texts
                .iter()
                .find(|(text, _)| text == wanted)
                .map(|(_, pos)| *pos)
                .unwrap_or_else(|| panic!("{wanted:?} not drawn: {texts:?}"))
        };
        let mut before = Vec::new();
        for _ in 0..3 {
            before = pair_frame(&ctx, &mut pane, Vec::new());
        }
        assert_eq!(pane.scroll_x, 0.0);
        // Right moves the code left; the line numbers stay where they were.
        pair_frame(&ctx, &mut pane, vec![right_key(), right_key()]);
        let mut after = Vec::new();
        for _ in 0..3 {
            after = pair_frame(&ctx, &mut pane, Vec::new());
        }
        assert!(pane.scroll_x > 0.0, "{}", pane.scroll_x);
        assert!(at(&after, &long).x < at(&before, &long).x);
        assert_eq!(at(&after, "7").x, at(&before, "7").x);
        assert_eq!(at(&after, "−").x, at(&before, "−").x);
        // The scroll stops at the longest line's end.
        for _ in 0..40 {
            pair_frame(&ctx, &mut pane, vec![right_key(); 4]);
        }
        let end = pane.scroll_x;
        pair_frame(&ctx, &mut pane, vec![right_key(); 4]);
        pair_frame(&ctx, &mut pane, Vec::new());
        assert_eq!(pane.scroll_x, end);
        assert!(end > 0.0);
        // Lines that fit do not scroll.
        let mut short = PairPane::new(pair(0x10, 0x20, 400), PairLayout::Unified);
        short.lines = vec![HunkLine::Same("return 0;".into())];
        for _ in 0..3 {
            pair_frame(&ctx, &mut short, vec![right_key()]);
        }
        assert_eq!(short.scroll_x, 0.0);
    }

    #[test]
    fn closing_forgets_everything_and_no_peers_are_needed() {
        let mut pane = compared();
        assert!(pane.needs_peers());
        pane.close();
        assert!(!pane.needs_peers());
        assert_eq!(pane.partner(), None);
        assert!(pane.first_reply_ready());
    }

    #[test]
    fn the_picker_says_which_build_this_tab_is_and_escape_keeps_the_diff() {
        let mut pane = compared();
        assert_eq!(
            pane.picker_explainer(),
            "\u{201c}gcc\u{201d} is the old build; the tab picked is the new one."
        );
        pane.swap();
        // Compare With… again after Swap: this tab stays the new build.
        pane.start_picking();
        assert_eq!(
            pane.picker_explainer(),
            "\u{201c}gcc\u{201d} is the new build; the tab picked is the old one."
        );
        // Escape leaves the picker for the diff it would have replaced.
        assert!(pane.close_pair());
        assert!(!pane.picking);
        assert_eq!(pane.partner(), Some(2));
        assert!(!pane.close_pair());
        // With nothing compared, the picker is all there is: Escape goes on.
        pane.close();
        pane.start_picking();
        assert!(!pane.close_pair());
    }
}
