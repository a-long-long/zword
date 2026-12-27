// theme-lint: 0
//! The References view's Calls: a call tree rooted at the open function,
//! Outgoing (what it calls, then what those call) or Incoming (its callers,
//! then theirs), as one dense table with disclosure glyphs.
//!
//! A node's children are read only when the node is opened, one level
//! (one page of `callees` or `callers`) at a time ([`Levels`]). A function
//! that is already open above a row is not opened again: the row is cut
//! with ↺. A level the engine calls partial (a bounded index) marks its
//! node. Like the other inspector lists, the arrows move the row (Right
//! opens a node or steps into it, Left closes it or steps out), Enter or a
//! double-click follows it, X shows its cross-references and a right-click
//! opens the item menu. Following a row keeps the tree's root, so the tree
//! stays while its functions are read; Open Function roots it again at the
//! open function.
//!
//! The functions on the other end of a call are inferred from decoded
//! direct transfers; the call sites are observed instructions.

use std::collections::HashSet;

use egui::{Align2, Key, Modifiers, Sense, Ui};

use super::inspection::{
    Action, ListColumn, ListCommand, ListContext, ListState, context_keys, function_name,
    keys_free, list_digits, list_table, reference_name, take_pointer,
};
use crate::item_menu::{ItemAction, ItemTarget};
use crate::mcp::calls::CallDirection;
use crate::mcp::tools::{ReferenceRow, Status};
use crate::mcp::xrefs::XrefTarget;
use crate::overview::{Col, Measure, cell};
use crate::theme::{palette, fonts, text, tokens, widgets};
use crate::worker::Worker;
use crate::worker::calls::{Level, Levels};

/// Indent of one level of the tree.
pub const INDENT: f32 = tokens::S5;
/// The disclosure glyph's cell.
pub const GLYPH_W: f32 = tokens::S5;
/// Levels a tree opens at most.
pub const MAX_DEPTH: usize = 48;
/// The mark of a function already open above its row.
pub const CYCLE_GLYPH: &str = "↺";

/// A row's place in its tree: the child index at each level from the
/// root (the root's path is empty). A row that is not a function (loading,
/// more, failed, empty) has its parent's path and `meta`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RowId {
    pub path: Vec<u32>,
    pub meta: bool,
}

/// What a row of the tree is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RowKind {
    /// A function or an import slot. `child` is its index in its parent's
    /// level (none for the root); `address` is a function to open (none
    /// for a slot); `cycle` is a function already open above it.
    Node {
        address: Option<u64>,
        child: Option<usize>,
        expandable: bool,
        expanded: bool,
        cycle: bool,
    },
    /// The level is being read.
    Loading,
    /// The level has no rows.
    Empty,
    /// A page of the level could not be read.
    Failed(String),
    /// The engine has this many more rows (unknown when `None`).
    More(Option<usize>),
}

/// One row of the flattened tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeRow {
    pub id: RowId,
    pub depth: usize,
    /// The function whose level holds the row (none for the root).
    pub parent: Option<u64>,
    pub kind: RowKind,
}

impl TreeRow {
    fn is_child_of(&self, parent: &TreeRow) -> bool {
        self.depth == parent.depth + 1 && self.id.path.starts_with(&parent.id.path)
    }
}

/// One direction's tree: what is open, the selected row and the levels.
pub struct Tree {
    pub levels: Levels,
    expanded: HashSet<Vec<u32>>,
    selected: Option<RowId>,
    pub list: ListState,
}

impl Tree {
    pub fn new(direction: CallDirection) -> Self {
        Self::with_levels(Levels::new(direction))
    }

    pub fn with_levels(levels: Levels) -> Self {
        Self {
            levels,
            expanded: HashSet::from([Vec::new()]),
            selected: Some(RowId::default()),
            list: ListState::default(),
        }
    }

    /// Start again at a new root: only the root open, the root selected.
    fn restart(&mut self) {
        self.expanded = HashSet::from([Vec::new()]);
        self.selected = Some(RowId::default());
        self.list = ListState::default();
    }

    pub fn is_expanded(&self, path: &[u32]) -> bool {
        self.expanded.contains(path)
    }

    /// Open or close the node at `path`. A selection inside a node that
    /// closes moves to the node.
    pub fn toggle(&mut self, path: &[u32]) {
        if self.expanded.remove(path) {
            if self.selected.as_ref().is_some_and(|id| {
                id.path.starts_with(path) && (id.meta || id.path.len() > path.len())
            }) {
                self.selected = Some(RowId {
                    path: path.to_vec(),
                    meta: false,
                });
            }
        } else {
            self.expanded.insert(path.to_vec());
        }
    }

    pub fn selected(&self) -> Option<&RowId> {
        self.selected.as_ref()
    }

    pub fn select(&mut self, id: RowId) {
        self.selected = Some(id);
    }

    /// The rows on show under `root`, and the functions whose level an
    /// open node needs and nobody has asked for: one level each, only for
    /// the nodes open.
    pub fn rows(&self, root: u64) -> (Vec<TreeRow>, Vec<u64>) {
        let mut rows = Vec::new();
        let mut wanted = Vec::new();
        let open = self.expanded.contains(&Vec::new());
        rows.push(TreeRow {
            id: RowId::default(),
            depth: 0,
            parent: None,
            kind: RowKind::Node {
                address: Some(root),
                child: None,
                expandable: true,
                expanded: open,
                cycle: false,
            },
        });
        if open {
            let mut path = Vec::new();
            let mut ancestors = vec![root];
            self.children(root, &mut path, &mut ancestors, &mut rows, &mut wanted);
        }
        (rows, wanted)
    }

    fn children(
        &self,
        function: u64,
        path: &mut Vec<u32>,
        ancestors: &mut Vec<u64>,
        rows: &mut Vec<TreeRow>,
        wanted: &mut Vec<u64>,
    ) {
        let depth = path.len() + 1;
        let meta = |kind| TreeRow {
            id: RowId {
                path: path.clone(),
                meta: true,
            },
            depth,
            parent: Some(function),
            kind,
        };
        let Some(level) = self.levels.get(function) else {
            wanted.push(function);
            rows.push(meta(RowKind::Loading));
            return;
        };
        let after = if let Some((_, message)) = &level.error {
            Some(RowKind::Failed(message.clone()))
        } else if level.pending.is_some() {
            Some(RowKind::Loading)
        } else if level.next.is_some() {
            Some(RowKind::More(level.remaining()))
        } else if level.rows.is_empty() {
            Some(RowKind::Empty)
        } else {
            None
        };
        let after = after.map(meta);
        for (index, row) in level.rows.iter().enumerate() {
            let address = row.address.filter(|_| row.navigable);
            let cycle = address.is_some_and(|address| ancestors.contains(&address));
            let expandable = address.is_some() && !cycle && depth < MAX_DEPTH;
            path.push(index as u32);
            let expanded = expandable && self.expanded.contains(path.as_slice());
            rows.push(TreeRow {
                id: RowId {
                    path: path.clone(),
                    meta: false,
                },
                depth,
                parent: Some(function),
                kind: RowKind::Node {
                    address,
                    child: Some(index),
                    expandable,
                    expanded,
                    cycle,
                },
            });
            if expanded && let Some(address) = address {
                ancestors.push(address);
                self.children(address, path, ancestors, rows, wanted);
                ancestors.pop();
            }
            path.pop();
        }
        rows.extend(after);
    }

    /// Right or Left on the selected row: open, step in, close or step
    /// out. Returns whether a node opened or closed.
    pub fn arrow(&mut self, arrow: Arrow, rows: &[TreeRow]) -> bool {
        let Some(index) = self
            .selected
            .as_ref()
            .and_then(|id| rows.iter().position(|row| row.id == *id))
        else {
            if let Some(first) = rows.first() {
                self.selected = Some(first.id.clone());
            }
            return false;
        };
        let row = &rows[index];
        let (expandable, expanded) = match row.kind {
            RowKind::Node {
                expandable,
                expanded,
                ..
            } => (expandable, expanded),
            _ => (false, false),
        };
        match arrow {
            Arrow::Right if expandable && !expanded => {
                self.toggle(&row.id.path);
                true
            }
            Arrow::Right => {
                if let Some(child) = rows.get(index + 1).filter(|next| next.is_child_of(row)) {
                    self.selected = Some(child.id.clone());
                }
                false
            }
            Arrow::Left if expanded => {
                self.toggle(&row.id.path);
                true
            }
            Arrow::Left => {
                if let Some(parent) = rows[..index]
                    .iter()
                    .rev()
                    .find(|parent| row.is_child_of(parent) && !parent.id.meta)
                {
                    self.selected = Some(parent.id.clone());
                }
                false
            }
        }
    }
}

/// Left and Right in a tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arrow {
    Left,
    Right,
}

/// This frame's Left and Right for a tree, taken from egui, under the same
/// conditions as the list keys.
pub fn tree_keys(ui: &Ui, focused: bool) -> Vec<Arrow> {
    let ctx = ui.ctx();
    if !focused || !keys_free(ctx) {
        return Vec::new();
    }
    ctx.input_mut(|input| {
        let mut keys = Vec::new();
        for (key, arrow) in [
            (Key::ArrowLeft, Arrow::Left),
            (Key::ArrowRight, Arrow::Right),
        ] {
            while input.consume_key(Modifiers::NONE, key) {
                keys.push(arrow);
            }
        }
        keys
    })
}

/// The Calls sub tab: a tree each way from one root.
pub struct CallTrees {
    binary: Option<(u64, String)>,
    root: Option<u64>,
    /// The root follows the open function (until a row is followed).
    implicit: bool,
    pub direction: CallDirection,
    outgoing: Tree,
    incoming: Tree,
}

impl Default for CallTrees {
    fn default() -> Self {
        Self {
            binary: None,
            root: None,
            implicit: true,
            direction: CallDirection::Outgoing,
            outgoing: Tree::new(CallDirection::Outgoing),
            incoming: Tree::new(CallDirection::Incoming),
        }
    }
}

impl CallTrees {
    pub fn root(&self) -> Option<u64> {
        self.root
    }

    /// The root follows the open function.
    pub fn implicit(&self) -> bool {
        self.implicit
    }

    pub fn tree(&self) -> &Tree {
        match self.direction {
            CallDirection::Outgoing => &self.outgoing,
            CallDirection::Incoming => &self.incoming,
        }
    }

    pub fn tree_mut(&mut self) -> &mut Tree {
        match self.direction {
            CallDirection::Outgoing => &mut self.outgoing,
            CallDirection::Incoming => &mut self.incoming,
        }
    }

    /// The root's level is in (or failed), or there is no root.
    pub fn first_reply_ready(&self) -> bool {
        self.root.is_none_or(|root| {
            self.tree()
                .levels
                .get(root)
                .is_some_and(|level| level.answered() || level.error.is_some())
        })
    }

    /// Root both trees at `root`, closed but for the root.
    pub fn set_root(&mut self, root: Option<u64>) {
        if self.root == root {
            return;
        }
        self.root = root;
        for tree in [&mut self.outgoing, &mut self.incoming] {
            tree.restart();
            tree.levels.forget_partial();
        }
    }

    fn select_binary(&mut self, generation: u64, binary_id: &str) {
        if self
            .binary
            .as_ref()
            .is_some_and(|(g, id)| *g == generation && id == binary_id)
        {
            return;
        }
        self.binary = Some((generation, binary_id.to_owned()));
        for tree in [&mut self.outgoing, &mut self.incoming] {
            tree.levels.reset();
            tree.restart();
        }
        self.root = None;
        self.implicit = true;
    }

    /// The Calls view: Outgoing and Incoming, then the tree. `function` is
    /// the open function, the root until a row is followed.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        worker: &Worker,
        binary: Option<(u64, &str)>,
        function: Option<u64>,
        cx: &ListContext<'_>,
    ) -> Option<Action> {
        let Some((generation, binary_id)) = binary else {
            widgets::empty_state(ui, "Open a binary to see its call trees.", None);
            return None;
        };
        let ctx = ui.ctx().clone();
        self.select_binary(generation, binary_id);
        if self.implicit || self.root.is_none() {
            self.implicit = true;
            self.set_root(function);
        }
        // Take the levels that arrived before the rows are built.
        self.tree_mut().levels.pump(&ctx, worker, binary_id);
        let mut open_function = false;
        ui.horizontal(|ui| {
            for direction in CallDirection::ALL {
                if widgets::sub_tab(ui, self.direction == direction, direction.label())
                    .on_hover_text(match direction {
                        CallDirection::Outgoing => "The functions it calls, and theirs",
                        CallDirection::Incoming => "The functions that call it, and theirs",
                    })
                    .clicked()
                {
                    self.direction = direction;
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                open_function = !self.implicit
                    && function.is_some()
                    && function != self.root
                    && ui
                        .add(widgets::small_action("Open Function"))
                        .on_hover_text("Root the tree at the open function")
                        .clicked();
                // The root's row carries its level's status.
                if self.tree().levels.busy() {
                    ui.spinner();
                }
            });
        });
        if open_function {
            self.implicit = true;
            self.set_root(function);
        }
        let Some(root) = self.root else {
            widgets::empty_state(ui, "Select a function to see its call tree.", None);
            return None;
        };
        let direction = self.direction;
        let tree = self.tree_mut();
        let (mut rows, mut wanted) = tree.rows(root);
        // Left and Right open and close before the rows are drawn.
        let mut changed = false;
        for arrow in tree_keys(ui, cx.focused) {
            changed |= tree.arrow(arrow, &rows);
        }
        if changed {
            (rows, wanted) = tree.rows(root);
        }
        for function in wanted {
            tree.levels.want(function);
        }
        tree.levels.pump(&ctx, worker, binary_id);
        tree.list.selected = tree
            .selected
            .as_ref()
            .and_then(|id| rows.iter().position(|row| row.id == *id));
        if tree.list.selected.is_some() && tree.list.scroll_to.is_none() && changed {
            tree.list.scroll_to = tree.list.selected;
        }
        let keys = context_keys(ui, cx);
        let command = tree.list.apply(&keys, rows.len());
        let view = TreeView {
            rows: &rows,
            levels: &tree.levels,
            direction,
            root,
            cx,
        };
        let names: Vec<(String, Option<String>)> =
            (0..rows.len()).map(|index| view.name(index)).collect();
        let measure = Measure::new(ui);
        let digits = list_digits(
            cx.addr_width,
            (0..rows.len())
                .filter_map(|index| view.address(index))
                .max(),
        );
        let widest = rows
            .iter()
            .zip(&names)
            .map(|(row, (name, kind))| {
                row.depth as f32 * INDENT
                    + GLYPH_W
                    + measure.mono(name.chars().count() + kind.as_ref().map_or(0, |k| k.len() + 3))
            })
            .fold(0.0, f32::max);
        let columns = [
            ListColumn::new(
                "Function",
                Col::flex(widest + tokens::S6, GLYPH_W + measure.mono(10)),
            ),
            ListColumn::new(
                "Address",
                Col::fixed(measure.mono(digits).max(measure.caption(ui, "Address"))).optional(1),
            ),
        ];
        let mut toggled = None;
        let mut meta_pick = None;
        let out = list_table(
            ui,
            ("calls", direction.label()),
            &columns,
            rows.len(),
            &mut tree.list,
            None,
            |_| true,
            |index| view.target(index, &names[index].0),
            |ui, index, column| match column {
                0 => match view.function_cell(ui, index, &names[index]) {
                    Some(CellPick::Toggle) => toggled = Some(index),
                    Some(CellPick::Meta) => meta_pick = Some(index),
                    None => {}
                },
                _ => view.address_cell(ui, index, digits),
            },
        );
        // What the pointer and the keys asked for; the levels and the open
        // nodes change once the rows are drawn.
        let mut action = None;
        let mut ops = Vec::new();
        let activate = |index: usize, action: &mut Option<Action>, ops: &mut Vec<Op>| {
            let Some(row) = rows.get(index) else {
                return;
            };
            match (&row.kind, row.parent) {
                (RowKind::More(_), Some(parent)) => ops.push(Op::More(parent)),
                (RowKind::Failed(_), Some(parent)) => ops.push(Op::Retry(parent)),
                (RowKind::Node { .. }, _) => {
                    if let Some(follow) = view.follow(index) {
                        if row.parent.is_some() {
                            ops.push(Op::Pin);
                        }
                        *action = Some(follow);
                    }
                }
                _ => {}
            }
        };
        if let Some(index) = take_pointer(&mut tree.list, &out) {
            activate(index, &mut action, &mut ops);
        }
        if let Some(index) = meta_pick {
            tree.list.selected = Some(index);
            activate(index, &mut action, &mut ops);
        }
        match command {
            Some(ListCommand::Follow(index)) => activate(index, &mut action, &mut ops),
            Some(ListCommand::Xrefs(index)) => {
                if let Some(address) = view.address(index).filter(|_| !rows[index].id.meta) {
                    action = Some(Action::Xrefs(
                        XrefTarget::Address(address),
                        Some(names[index].0.clone()),
                    ));
                }
            }
            None => {}
        }
        if let Some((picked, target, index)) = out.picked {
            match picked {
                ItemAction::Select => {}
                ItemAction::Follow => activate(index, &mut action, &mut ops),
                _ => action = Some(Action::Item(picked, target)),
            }
        }
        // The selection keeps its row as rows open and close above it.
        if let Some(row) = tree.list.selected.and_then(|index| rows.get(index)) {
            tree.selected = Some(row.id.clone());
        }
        if let Some(index) = toggled {
            tree.selected = Some(rows[index].id.clone());
            tree.toggle(&rows[index].id.path);
        }
        let mut pin = false;
        for op in ops {
            match op {
                Op::More(parent) => tree.levels.more(parent),
                Op::Retry(parent) => tree.levels.retry(parent),
                Op::Pin => pin = true,
            }
        }
        tree.levels.pump(&ctx, worker, binary_id);
        // Following a row keeps the root, so the tree stays.
        if pin {
            self.implicit = false;
        }
        action
    }
}

/// A change to the tree a row asked for.
enum Op {
    More(u64),
    Retry(u64),
    /// A row was followed: the root stays.
    Pin,
}

/// What a click in the Function cell asked for.
enum CellPick {
    Toggle,
    Meta,
}

/// One frame's rows with what drawing them needs.
struct TreeView<'a> {
    rows: &'a [TreeRow],
    levels: &'a Levels,
    direction: CallDirection,
    root: u64,
    cx: &'a ListContext<'a>,
}

impl TreeView<'_> {
    /// The engine's row behind a node (none for the root).
    fn entry(&self, index: usize) -> Option<&ReferenceRow> {
        let row = self.rows.get(index)?;
        let RowKind::Node {
            child: Some(child), ..
        } = row.kind
        else {
            return None;
        };
        self.levels.get(row.parent?)?.rows.get(child)
    }

    /// A node's address: the function, or the import slot.
    fn address(&self, index: usize) -> Option<u64> {
        let row = self.rows.get(index)?;
        match row.kind {
            RowKind::Node { child: None, .. } => Some(self.root),
            RowKind::Node { .. } => self.entry(index)?.address,
            _ => None,
        }
    }

    /// The level read under a node (its children).
    fn level(&self, index: usize) -> Option<&Level> {
        match self.rows.get(index)?.kind {
            RowKind::Node {
                address: Some(address),
                ..
            } => self.levels.get(address),
            _ => None,
        }
    }

    /// A node's name and transfer kind; a meta row's text.
    fn name(&self, index: usize) -> (String, Option<String>) {
        let row = &self.rows[index];
        let (one, many) = self.direction.noun();
        match &row.kind {
            RowKind::Node { child: None, .. } => (function_name(self.cx, self.root, None), None),
            RowKind::Node { .. } => match self.entry(index) {
                Some(entry) => reference_name(self.cx, entry),
                None => (String::new(), None),
            },
            RowKind::Loading => (format!("Reading {many}{}", text::ELLIPSIS), None),
            RowKind::Empty => {
                let level = row.parent.and_then(|parent| self.levels.get(parent));
                let text = match level.and_then(|level| level.status.as_ref()) {
                    Some(Status::Complete) => format!("No {many}."),
                    Some(Status::Partial) | None => format!(
                        "No {many} found. The index is partial, so this is not evidence of none."
                    ),
                    Some(other) => format!("No {many}: {}.", other.label()),
                };
                (text, None)
            }
            RowKind::Failed(message) => (text::error_text(message).message, None),
            RowKind::More(Some(left)) => {
                (format!("{} more", text::counted(*left, one, many)), None)
            }
            RowKind::More(None) => (format!("More {many}"), None),
        }
    }

    fn target(&self, index: usize, name: &str) -> Option<ItemTarget> {
        let row = self.rows.get(index)?;
        if row.id.meta {
            return None;
        }
        let address = self.address(index)?;
        let navigable = match row.kind {
            RowKind::Node { child: None, .. } => true,
            _ => self.entry(index)?.navigable,
        };
        Some(if navigable {
            ItemTarget::Function {
                address,
                name: name.to_owned(),
            }
        } else {
            ItemTarget::Name {
                address: Some(address),
                name: name.to_owned(),
            }
        })
    }

    /// Where Enter or a double-click on a node goes: the root's entry; a
    /// callee's entry (a slot shows its bytes); a caller's first call
    /// site, else its entry.
    fn follow(&self, index: usize) -> Option<Action> {
        let row = self.rows.get(index)?;
        if row.parent.is_none() {
            return Some(Action::GoTo {
                address: self.root,
                function: Some(self.root),
            });
        }
        let entry = self.entry(index)?;
        let function = entry.address.filter(|_| entry.navigable);
        Some(match self.direction {
            CallDirection::Outgoing => Action::GoTo {
                address: entry.address?,
                function,
            },
            CallDirection::Incoming => Action::GoTo {
                address: entry.call_sites.first().copied().or(entry.address)?,
                function,
            },
        })
    }

    fn function_cell(
        &self,
        ui: &mut Ui,
        index: usize,
        (name, kind): &(String, Option<String>),
    ) -> Option<CellPick> {
        let row = &self.rows[index];
        ui.add_space(row.depth as f32 * INDENT);
        let mut pick = None;
        match &row.kind {
            RowKind::Node {
                expandable,
                expanded,
                cycle,
                ..
            } => {
                let sense = if *expandable {
                    Sense::click()
                } else {
                    Sense::hover()
                };
                let (rect, response) =
                    ui.allocate_exact_size(egui::vec2(GLYPH_W, tokens::ROW), sense);
                let glyph = match (expandable, expanded, cycle) {
                    (_, _, true) => Some((CYCLE_GLYPH, palette().inferred)),
                    (true, true, _) => Some(("▼", palette().text_muted)),
                    (true, false, _) => Some(("▶", palette().text_muted)),
                    _ => None,
                };
                if let Some((glyph, color)) = glyph {
                    let color = if response.hovered() && *expandable {
                        palette().text_strong
                    } else {
                        color
                    };
                    ui.painter().text(
                        rect.center(),
                        Align2::CENTER_CENTER,
                        glyph,
                        fonts::caption(),
                        color,
                    );
                }
                if *cycle {
                    response
                        .on_hover_text(format!("{name} is already open above: not opened again"));
                } else if *expandable && response.clicked() {
                    pick = Some(CellPick::Toggle);
                }
                let annotated = self
                    .entry(index)
                    .is_some_and(|e| e.annotated_name.is_some());
                let color = if self.address(index).is_some() && !annotated {
                    if row.parent.is_some() && !self.entry(index).is_some_and(|e| e.navigable) {
                        palette().observed_bytes
                    } else {
                        palette().code_text
                    }
                } else if annotated {
                    palette().comment
                } else {
                    palette().code_text
                };
                let code = text::code_font(ui.style());
                let suffix = kind.as_ref().map(|kind| format!(" · {kind}"));
                let level = self.level(index);
                let mark = level.and_then(|level| {
                    if level.error.is_some() {
                        Some((format!("  {} Failed", text::BAD_GLYPH), palette().bad))
                    } else if level.partial() {
                        Some((format!("  {} Partial", text::WARN_GLYPH), palette().warn))
                    } else {
                        None
                    }
                });
                let mut parts = vec![(name.as_str(), code, color)];
                if let Some(suffix) = &suffix {
                    parts.push((suffix.as_str(), fonts::caption(), palette().text_muted));
                }
                if let Some((mark, color)) = &mark {
                    parts.push((mark.as_str(), fonts::caption(), *color));
                }
                cell(
                    ui,
                    text::baseline_job(&parts),
                    Some(&self.tip(index, name, kind.as_deref())),
                );
            }
            RowKind::Loading => {
                ui.add_space(GLYPH_W);
                ui.add(egui::Spinner::new().size(tokens::CAPTION));
                cell(ui, text::caption(name), None);
            }
            RowKind::Empty => {
                ui.add_space(GLYPH_W);
                cell(ui, text::caption(name), None);
            }
            RowKind::Failed(raw) => {
                ui.add_space(GLYPH_W);
                if ui.add(widgets::small_action("Retry")).clicked() {
                    pick = Some(CellPick::Meta);
                }
                cell(ui, text::caption(name).color(palette().bad), Some(raw));
            }
            RowKind::More(_) => {
                ui.add_space(GLYPH_W);
                if ui
                    .add(widgets::small_action(name))
                    .on_hover_text("Read the next page")
                    .clicked()
                {
                    pick = Some(CellPick::Meta);
                }
            }
        }
        pick
    }

    fn address_cell(&self, ui: &mut Ui, index: usize, digits: usize) {
        let Some(address) = self.address(index).filter(|_| !self.rows[index].id.meta) else {
            return;
        };
        let slot = self.entry(index).is_some_and(|entry| !entry.navigable);
        let (color, hover) = if slot {
            (
                palette().observed_bytes,
                format!("{}: an import slot, not code", text::addr(address)),
            )
        } else {
            (palette().observed, text::addr(address))
        };
        cell(
            ui,
            text::code(text::addr_col(address, digits)).color(color),
            Some(&hover),
        );
    }

    /// A node's tooltip: the name, kind, sites and how it is known.
    fn tip(&self, index: usize, name: &str, kind: Option<&str>) -> String {
        let mut tip = name.to_owned();
        if let Some(kind) = kind {
            tip.push_str(&format!(" · {kind}"));
        }
        let Some(entry) = self.entry(index) else {
            tip.push_str("\nRoot of the tree");
            self.level_tip(index, &mut tip);
            return tip;
        };
        if let Some(library) = &entry.library {
            tip.push_str(&format!("\n{library}"));
        }
        let count = entry.call_site_count.max(entry.call_sites.len());
        if count > 0 {
            let sites: Vec<String> = entry.call_sites.iter().map(|&s| text::addr(s)).collect();
            let more = count.saturating_sub(sites.len());
            tip.push_str(&format!(
                "\n{}: {}{}",
                text::counted(count, "call site", "call sites"),
                sites.join(", "),
                if more > 0 {
                    format!(" and {more} more")
                } else {
                    String::new()
                }
            ));
        }
        self.level_tip(index, &mut tip);
        tip.push_str("\nInferred from decoded instructions");
        tip
    }

    fn level_tip(&self, index: usize, tip: &mut String) {
        let Some(level) = self.level(index) else {
            return;
        };
        if let Some(status) = level.status.as_ref().filter(|s| **s != Status::Complete) {
            let (_, many) = self.direction.noun();
            tip.push_str(&format!(
                "\n{} {many}: the engine's index is bounded",
                crate::i18n::tr(&text::sentence_case(status.label())).to_owned()
            ));
        }
        for warning in &level.warnings {
            tip.push_str(&format!("\n{} {warning}", text::WARN_GLYPH));
        }
        if let Some((_, error)) = &level.error {
            tip.push_str(&format!("\n{}", text::error_text(error).message));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tools::ReferencePage;

    fn call(address: u64) -> ReferenceRow {
        ReferenceRow {
            address: Some(address),
            name: None,
            annotated_name: None,
            library: None,
            via: Some("call".into()),
            call_sites: vec![address + 0x1000],
            call_site_count: 1,
            navigable: true,
        }
    }

    fn slot(address: u64) -> ReferenceRow {
        ReferenceRow {
            navigable: false,
            name: Some("_strcoll".into()),
            ..call(address)
        }
    }

    fn page(rows: Vec<ReferenceRow>, status: Status) -> ReferencePage {
        ReferencePage {
            status,
            total: Some(rows.len()),
            rows,
            next_offset: None,
            warnings: Vec::new(),
            limit_hit: None,
        }
    }

    /// Answer every level asked for so far from `graph`.
    fn answer(tree: &mut Tree, root: u64, graph: &dyn Fn(u64) -> ReferencePage) -> Vec<u64> {
        let (_, wanted) = tree.rows(root);
        for &function in &wanted {
            tree.levels.want(function);
            tree.levels.receive(function, 0, Ok(graph(function)));
        }
        wanted
    }

    /// 1 calls 2 and 3 and a slot; 2 calls 4 and 1 (a cycle); 4 calls 5.
    fn graph(function: u64) -> ReferencePage {
        match function {
            1 => page(vec![call(2), call(3), slot(0x900)], Status::Complete),
            2 => page(vec![call(4), call(1)], Status::Partial),
            4 => page(vec![call(5)], Status::Complete),
            _ => page(Vec::new(), Status::Complete),
        }
    }

    fn kinds(rows: &[TreeRow]) -> Vec<(usize, Option<u64>, bool)> {
        rows.iter()
            .map(|row| match row.kind {
                RowKind::Node { address, cycle, .. } => (row.depth, address, cycle),
                _ => (row.depth, None, false),
            })
            .collect()
    }

    #[test]
    fn opening_a_node_reads_one_level_at_a_time() {
        let mut tree = Tree::new(CallDirection::Outgoing);
        let (rows, wanted) = tree.rows(1);
        assert_eq!(wanted, [1], "the open root asks for its own level only");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].kind, RowKind::Loading);
        assert_eq!(answer(&mut tree, 1, &graph), [1]);
        let (rows, wanted) = tree.rows(1);
        assert!(wanted.is_empty(), "closed children are not read");
        assert_eq!(
            kinds(&rows),
            [
                (0, Some(1), false),
                (1, Some(2), false),
                (1, Some(3), false),
                (1, None, false)
            ]
        );
        // Open 2: only its level is asked for.
        tree.toggle(&rows[1].id.path);
        let (rows, wanted) = tree.rows(1);
        assert_eq!(wanted, [2]);
        assert_eq!(rows[2].kind, RowKind::Loading);
        assert_eq!(rows[2].depth, 2);
        answer(&mut tree, 1, &graph);
        // Open 4 under 2: the third level, again one read.
        let (rows, _) = tree.rows(1);
        let four = rows
            .iter()
            .position(|row| {
                matches!(
                    row.kind,
                    RowKind::Node {
                        address: Some(4),
                        ..
                    }
                )
            })
            .unwrap();
        tree.toggle(&rows[four].id.path);
        assert_eq!(answer(&mut tree, 1, &graph), [4]);
        let (rows, wanted) = tree.rows(1);
        assert!(wanted.is_empty());
        assert!(rows.iter().any(|row| row.depth == 3
            && matches!(
                row.kind,
                RowKind::Node {
                    address: Some(5),
                    ..
                }
            )));
        // Closing 2 hides its subtree and keeps its levels.
        tree.toggle(&rows[1].id.path);
        let (rows, wanted) = tree.rows(1);
        assert!(wanted.is_empty());
        assert_eq!(rows.len(), 4);
        tree.toggle(&rows[1].id.path);
        let (rows, wanted) = tree.rows(1);
        assert!(wanted.is_empty(), "a level read once is kept");
        assert!(rows.iter().any(|row| row.depth == 3));
    }

    #[test]
    fn a_function_open_above_is_cut_with_a_cycle_mark() {
        let mut tree = Tree::new(CallDirection::Outgoing);
        answer(&mut tree, 1, &graph);
        let (rows, _) = tree.rows(1);
        tree.toggle(&rows[1].id.path);
        answer(&mut tree, 1, &graph);
        let (rows, _) = tree.rows(1);
        let back = rows
            .iter()
            .find(|row| {
                row.depth == 2
                    && matches!(
                        row.kind,
                        RowKind::Node {
                            address: Some(1),
                            ..
                        }
                    )
            })
            .unwrap();
        let RowKind::Node {
            cycle, expandable, ..
        } = back.kind
        else {
            unreachable!()
        };
        assert!(cycle && !expandable, "1 under 2 under 1 is a cycle");
        // Even marked open, a cycle row asks for nothing and shows nothing.
        tree.expanded.insert(back.id.path.clone());
        let (again, wanted) = tree.rows(1);
        assert!(wanted.is_empty());
        assert_eq!(again.len(), rows.len());
        // The slot is a leaf: not a function to open.
        let slot = rows
            .iter()
            .find(|row| row.depth == 1 && matches!(row.kind, RowKind::Node { address: None, .. }));
        assert!(matches!(
            slot.unwrap().kind,
            RowKind::Node {
                expandable: false,
                cycle: false,
                ..
            }
        ));
    }

    #[test]
    fn partial_failed_more_and_empty_levels_say_so() {
        let mut tree = Tree::new(CallDirection::Incoming);
        tree.levels.want(1);
        tree.levels.receive(
            1,
            0,
            Ok(ReferencePage {
                status: Status::Partial,
                rows: vec![call(2), call(3)],
                total: Some(130),
                next_offset: Some(2),
                warnings: vec!["bounded".into()],
                limit_hit: None,
            }),
        );
        let (rows, _) = tree.rows(1);
        assert!(tree.levels.get(1).unwrap().partial());
        assert_eq!(rows.last().unwrap().kind, RowKind::More(Some(128)));
        assert!(rows.last().unwrap().id.meta);
        tree.levels.more(1);
        let (rows, _) = tree.rows(1);
        assert_eq!(rows.last().unwrap().kind, RowKind::Loading);
        tree.levels.receive(1, 2, Err("callers: timed out".into()));
        let (rows, _) = tree.rows(1);
        assert!(matches!(rows.last().unwrap().kind, RowKind::Failed(_)));
        tree.toggle(&rows[2].id.path);
        tree.levels.want(3);
        tree.levels
            .receive(3, 0, Ok(page(Vec::new(), Status::Complete)));
        let (rows, _) = tree.rows(1);
        assert_eq!(rows[3].kind, RowKind::Empty);
        assert_eq!(rows[3].depth, 2);
    }

    #[test]
    fn right_opens_and_steps_in_left_closes_and_steps_out() {
        let mut tree = Tree::new(CallDirection::Outgoing);
        answer(&mut tree, 1, &graph);
        let (rows, _) = tree.rows(1);
        assert_eq!(
            tree.selected(),
            Some(&RowId::default()),
            "the root starts selected"
        );
        // Right on the open root steps to its first child.
        assert!(!tree.arrow(Arrow::Right, &rows));
        assert_eq!(tree.selected(), Some(&rows[1].id));
        // Right on 2 opens it; again steps in once it has rows.
        assert!(tree.arrow(Arrow::Right, &rows));
        answer(&mut tree, 1, &graph);
        let (rows, _) = tree.rows(1);
        assert!(!tree.arrow(Arrow::Right, &rows));
        assert_eq!(tree.selected(), Some(&rows[2].id));
        // Left on a closed child steps out; Left again closes.
        assert!(!tree.arrow(Arrow::Left, &rows));
        assert_eq!(tree.selected(), Some(&rows[1].id));
        assert!(tree.arrow(Arrow::Left, &rows));
        assert!(!tree.is_expanded(&rows[1].id.path));
        // Closing a node with the selection inside moves it to the node.
        tree.toggle(&rows[1].id.path);
        tree.select(rows[2].id.clone());
        tree.toggle(&rows[1].id.path);
        assert_eq!(tree.selected(), Some(&rows[1].id));
    }

    #[test]
    fn a_new_root_starts_closed_and_rereads_partial_levels() {
        let mut trees = CallTrees::default();
        trees.set_root(Some(1));
        let tree = trees.tree_mut();
        answer(tree, 1, &graph);
        let (rows, _) = tree.rows(1);
        tree.toggle(&rows[1].id.path);
        answer(tree, 1, &graph);
        assert!(trees.first_reply_ready());
        trees.set_root(Some(4));
        let tree = trees.tree();
        assert!(tree.is_expanded(&[]) && !tree.is_expanded(&[0]));
        assert!(tree.levels.get(1).is_some(), "complete levels stay");
        assert!(tree.levels.get(2).is_none(), "partial levels go");
        assert!(!trees.first_reply_ready());
    }

    #[test]
    fn the_cycle_glyph_and_the_disclosure_glyphs_render() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut out = ctx.run_ui(Default::default(), |_| {});
        out.textures_delta.clear();
        ctx.fonts_mut(|fonts| {
            for c in [CYCLE_GLYPH, "▶", "▼"] {
                let c = c.chars().next().unwrap();
                assert!(fonts.has_glyph(&fonts::caption(), c), "{c}");
            }
        });
    }
}
