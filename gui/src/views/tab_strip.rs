// theme-lint: 0
//! The tab strip under the toolbar: square File tabs with a thin group
//! stripe, drag to reorder, middle-click to close, a context menu per tab
//! and per group. With dozens of tabs the row shows whole tabs only, with
//! a chevron and a count of the hidden tabs at each end, and the "N tabs"
//! list finds any tab from the keyboard.

use egui::{
    Align, Color32, Id, Key, Layout, Modifiers, Rect, Response, Role, Sense, Stroke, Ui, UiBuilder,
    Vec2, WidgetInfo, pos2, vec2,
};

use crate::tabset::{TagColor, paint_marker};
use crate::theme::widgets::{self, TabLook, TabVariant};
use crate::theme::{fonts, palette, text, tokens};

/// Marks a tab that follows an agent session. Drawn before the title and
/// never cut.
pub const SESSION_GLYPH: &str = "↗";

/// Where a tab's document is.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum TabState {
    /// Loaded.
    #[default]
    Live,
    /// Not loaded yet: it opens when shown.
    Dormant,
    Loading,
    /// The file or session could not be opened.
    Failed,
    /// A whole-binary analysis runs: the fraction done, when known.
    Analyzing(Option<f32>),
}

impl TabState {
    /// Not loaded, or loading.
    pub fn waiting(self) -> bool {
        matches!(self, TabState::Dormant | TabState::Loading)
    }

    /// The state as one word, or empty when loaded: "loading", "not
    /// loaded", "failed", "analyzing".
    pub fn note(self) -> &'static str {
        match self {
            TabState::Live => "",
            TabState::Dormant => "not loaded",
            TabState::Loading => "loading",
            TabState::Failed => "failed",
            TabState::Analyzing(_) => "analyzing",
        }
    }

    /// The glyph for a state column, and its color.
    pub fn glyph(self) -> (String, Color32) {
        match self {
            TabState::Live => ("●".into(), palette().ok),
            TabState::Dormant => ("○".into(), palette().text_weak),
            TabState::Loading => ("↻".into(), palette().text_muted),
            TabState::Failed => (text::BAD_GLYPH.into(), palette().bad),
            TabState::Analyzing(Some(done)) => (text::percent(done), palette().observed),
            TabState::Analyzing(None) => ("↻".into(), palette().observed),
        }
    }

    /// The state in a few words (tooltips, accessibility).
    pub fn describe(self) -> String {
        match self {
            TabState::Live => "Loaded".into(),
            TabState::Dormant => "Not loaded: opens when shown".into(),
            TabState::Loading => "Loading".into(),
            TabState::Failed => "Could not be opened".into(),
            TabState::Analyzing(Some(done)) => format!("Analyzing, {} done", text::percent(done)),
            TabState::Analyzing(None) => "Analyzing".into(),
        }
    }
}

/// One tab as the strip draws it.
#[derive(Clone, Debug, Default)]
pub struct StripTab {
    pub label: String,
    pub tooltip: String,
    pub active: bool,
    pub pinned: bool,
    pub color: Option<TagColor>,
    pub group: Option<u64>,
    pub state: TabState,
    /// Follows an agent session: marked with [`SESSION_GLYPH`].
    pub session: bool,
    /// Agents working on this file.
    pub agents: usize,
    /// Agent edits since the tab was last shown.
    pub unread: usize,
    /// 1.0 right after an agent edit, fading to 0.
    pub pulse: f32,
}

#[derive(Clone, Debug)]
pub struct StripGroup {
    pub id: u64,
    pub name: String,
    pub color: TagColor,
    pub collapsed: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum StripAction {
    Activate(usize),
    Close(usize),
    CloseOthers(usize),
    /// Compare the tab's build with another open tab's (the Diff view).
    CompareWith(usize),
    /// Move a tab to an index of the current order; `group` is the group it
    /// joins (None leaves its group).
    Move {
        from: usize,
        to: usize,
        group: Option<u64>,
    },
    Pin(usize),
    Color(usize, Option<TagColor>),
    NewGroup(usize),
    AddToGroup(usize, u64),
    Ungroup(usize),
    ToggleGroup(u64),
    RenameGroup(u64, String),
    GroupColor(u64, TagColor),
    UngroupAll(u64),
    CloseGroup(u64),
}

/// What the strip remembers between frames.
#[derive(Default)]
pub struct StripState {
    dragging: Option<usize>,
    /// Where each shown tab was drawn last frame (index, rect).
    cells: Vec<(usize, Rect)>,
    /// The title each shown tab was drawn with, in `cells` order.
    shown_labels: Vec<String>,
    last_active: Option<usize>,
    renaming: Option<(u64, String)>,
    /// The first item (group header or tab) of an overflowing row.
    first: usize,
    /// Tabs hidden (left, right) last frame.
    hidden: (usize, usize),
    /// The x range cells were laid out in last frame (between the
    /// chevrons).
    bounds: (f32, f32),
    /// Wheel movement not yet turned into a step.
    wheel: f32,
    /// When a drag over a chevron last moved the row.
    drag_step_at: f64,
    list: ListState,
}

/// The "N tabs" list.
#[derive(Default)]
struct ListState {
    open: bool,
    filter: String,
    /// The highlighted row, as a position among the filtered rows.
    cursor: usize,
}

const HEIGHT: f32 = tokens::TAB_H;
/// Tabs fit their title between these widths.
const MIN_WIDTH: f32 = 48.0;
const MAX_WIDTH: f32 = 200.0;
/// When the row is full, wide tabs shrink evenly down to this before the
/// row overflows.
const SHRINK_FLOOR: f32 = 84.0;
/// Space after the title (or badge) of a tab without a close button.
const END_PAD: f32 = tokens::S4;
/// The close button: its size, and its center's distance from the tab's
/// right edge.
const CLOSE_SIZE: f32 = 14.0;
const CLOSE_INSET: f32 = 12.0;
/// The close button's share of the active (or hovered) tab, with the gap
/// before it.
const CLOSE_W: f32 = CLOSE_INSET + CLOSE_SIZE / 2.0 + tokens::S1;
/// The shortest end kept by a middle ellipsis (enough for an extension).
const MIN_TAIL: usize = 4;
/// A tag marker and the gap after it.
const MARKER_W: f32 = 14.0;
const MARKER: f32 = 9.0;
/// A pinned tab shows at most this many characters of its title.
const PINNED_CHARS: usize = 10;
/// Wheel movement (points) per step of the row.
const WHEEL_STEP: f32 = 40.0;
/// A tab dragged onto a chevron moves the row one step this often.
const DRAG_STEP_SECS: f64 = 0.35;
const LIST_WIDTH: f32 = 300.0;
const LIST_ROWS: f32 = 22.0;

fn group_of(groups: &[StripGroup], id: Option<u64>) -> Option<&StripGroup> {
    groups.iter().find(|group| Some(group.id) == id)
}

/// One cell of the row.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Item {
    /// A group header (index into the groups).
    Header(usize),
    Tab(usize),
}

/// The row's cells in order: each group's header before its first tab,
/// and every tab except the inactive tabs of a collapsed group.
fn items(tabs: &[StripTab], groups: &[StripGroup]) -> Vec<Item> {
    let mut items = Vec::with_capacity(tabs.len() + groups.len());
    let mut previous = None;
    for (index, tab) in tabs.iter().enumerate() {
        let group = groups.iter().position(|group| Some(group.id) == tab.group);
        if tab.group.is_some()
            && tab.group != previous
            && let Some(group) = group
        {
            items.push(Item::Header(group));
        }
        previous = tab.group;
        if tab.active || !group.is_some_and(|group| groups[group].collapsed) {
            items.push(Item::Tab(index));
        }
    }
    items
}

/// The "N tabs" label: "1 tab", "36 tabs".
pub fn list_label(n: usize) -> String {
    text::counted(n, "tab", "tabs")
}

/// Draw the strip. Returns this frame's actions.
pub fn show(
    ui: &mut Ui,
    tabs: &[StripTab],
    groups: &[StripGroup],
    state: &mut StripState,
) -> Vec<StripAction> {
    let mut actions = Vec::new();
    let active = tabs.iter().position(|tab| tab.active);
    let reveal = active != state.last_active;
    state.last_active = active;
    let base = ui.make_persistent_id("tab_strip");
    let (row, _) = ui.allocate_exact_size(vec2(ui.available_width(), HEIGHT), Sense::hover());
    let painter = ui.painter_at(row);
    painter.hline(
        row.x_range(),
        row.bottom() - 0.5,
        Stroke::new(tokens::HAIRLINE, palette().line),
    );

    // Widths: titles fit, and a full row shrinks the wide tabs evenly
    // before it overflows.
    let items = items(tabs, groups);
    let titles: Vec<String> = tabs.iter().map(base_label).collect();
    let list_text = list_label(tabs.len());
    let list_w = (text_width(ui, &list_text, &fonts::caption()) + 2.0 * tokens::S4).ceil();
    let strip_w = (row.width() - list_w).max(0.0);
    let headers: f32 = items
        .iter()
        .map(|item| match item {
            Item::Header(group) => header_width(ui, &groups[*group], tabs),
            Item::Tab(_) => 0.0,
        })
        .sum();
    let shown_tabs: Vec<usize> = items
        .iter()
        .filter_map(|item| match item {
            Item::Tab(index) => Some(*index),
            Item::Header(_) => None,
        })
        .collect();
    let natural: Vec<f32> = shown_tabs
        .iter()
        .map(|&index| natural_width(ui, &tabs[index], &titles[index]))
        .collect();
    // Pinned tabs keep their width, and so does the active tab: in a
    // crowded row its title (with its badge and close button) would
    // otherwise shrink to a few letters ("hier…" among four "hier" files).
    let fixed: Vec<bool> = shown_tabs
        .iter()
        .map(|&index| tabs[index].pinned || tabs[index].active)
        .collect();
    let tab_widths = fit_widths(&natural, &fixed, strip_w - headers);
    let mut next_tab = tab_widths.iter();
    let widths: Vec<f32> = items
        .iter()
        .map(|item| match item {
            Item::Header(group) => header_width(ui, &groups[*group], tabs),
            Item::Tab(_) => next_tab.next().copied().unwrap_or(MIN_WIDTH),
        })
        .collect();

    // Overflow: whole cells only, a chevron with a count at each end.
    let overflow = widths.iter().sum::<f32>() > strip_w + 0.5;
    let chevron_w = chevron_width(ui, tabs.len());
    let room = if overflow {
        strip_w - 2.0 * chevron_w
    } else {
        strip_w
    };
    if overflow {
        if ui.rect_contains_pointer(row) {
            let delta = ui.input(|input| input.smooth_scroll_delta);
            state.wheel -= delta.x + delta.y;
        }
        while state.wheel >= WHEEL_STEP {
            state.wheel -= WHEEL_STEP;
            state.first = (state.first + 1).min(items.len().saturating_sub(1));
        }
        while state.wheel <= -WHEEL_STEP {
            state.wheel += WHEEL_STEP;
            state.first = state.first.saturating_sub(1);
        }
        let keep = active
            .filter(|_| reveal)
            .and_then(|active| items.iter().position(|item| *item == Item::Tab(active)));
        state.first = settle_first(&widths, state.first, keep, room);
    } else {
        state.first = 0;
        state.wheel = 0.0;
    }
    let end = window_end(&widths, state.first, room);
    let is_tab: Vec<bool> = items
        .iter()
        .map(|item| matches!(item, Item::Tab(_)))
        .collect();
    let hidden = hidden_counts(&is_tab, state.first, end);
    state.hidden = hidden;

    let mut x = row.left();
    let mut chevrons = None;
    if overflow {
        let left = Rect::from_min_size(row.min, vec2(chevron_w, HEIGHT));
        let right = Rect::from_min_size(
            pos2(row.left() + strip_w - chevron_w, row.top()),
            vec2(chevron_w, HEIGHT),
        );
        if chevron(ui, base.with("left"), left, "‹", hidden.0, true).clicked() {
            state.first = page_back(&widths, state.first, room);
        }
        if chevron(ui, base.with("right"), right, "›", hidden.1, false).clicked() {
            state.first = settle_first(&widths, end.min(items.len() - 1), None, room);
        }
        chevrons = Some((left, right));
        x = left.right();
    }
    state.bounds = (x, x + room);
    let mut rects: Vec<(usize, Rect)> = Vec::new();
    let mut shown_labels = Vec::new();
    for (item, width) in items.iter().zip(&widths).take(end).skip(state.first) {
        let rect = Rect::from_min_size(pos2(x, row.top()), vec2(*width, HEIGHT));
        x += width;
        match *item {
            Item::Header(group) => {
                group_header(ui, base, rect, &groups[group], tabs, state, &mut actions);
            }
            Item::Tab(index) => {
                let tab = &tabs[index];
                let group = group_of(groups, tab.group);
                let others: Vec<&str> = titles
                    .iter()
                    .enumerate()
                    .filter(|(other, _)| *other != index)
                    .map(|(_, title)| title.as_str())
                    .collect();
                let cell = Cell {
                    base,
                    rect,
                    index,
                    tab,
                    title: &titles[index],
                    others: &others,
                    group,
                };
                shown_labels.push(tab_cell(ui, cell, groups, state, &mut actions));
                rects.push((index, rect));
            }
        }
    }
    drag_feedback(ui, tabs, &rects, chevrons, state, &mut actions);
    state.cells = rects;
    state.shown_labels = shown_labels;
    let list = Rect::from_min_max(pos2(row.right() - list_w, row.top()), row.max);
    all_tabs(
        ui,
        base,
        list,
        &list_text,
        tabs,
        groups,
        state,
        &mut actions,
    );
    actions
}

/// A tab's title before it is fitted to its cell: a pinned tab keeps
/// [`PINNED_CHARS`], ending in "…" when cut.
fn base_label(tab: &StripTab) -> String {
    if tab.pinned {
        pinned_label(&tab.label)
    } else {
        tab.label.clone()
    }
}

/// A pinned tab's title: at most [`PINNED_CHARS`] characters, the last
/// one "…" when the title is longer.
pub fn pinned_label(label: &str) -> String {
    if label.chars().count() <= PINNED_CHARS {
        label.to_owned()
    } else {
        let mut short: String = label.chars().take(PINNED_CHARS - 1).collect();
        short.push_str(text::ELLIPSIS);
        short
    }
}

fn common_prefix(a: &[char], b: &[char]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

fn common_suffix(a: &[char], b: &[char]) -> usize {
    a.iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count()
}

/// The largest `n` in `0..=max` for which `fits(n)` holds, when `fits` is
/// true up to some point and false after it.
fn largest_fitting(max: usize, fits: impl Fn(usize) -> bool) -> Option<usize> {
    if !fits(0) {
        return None;
    }
    let (mut low, mut high) = (0, max);
    while low < high {
        let mid = (low + high).div_ceil(2);
        if fits(mid) {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    Some(low)
}

/// Fit `label` to its cell. It is cut at the end with "…", unless another
/// tab's title would then look the same: then the ellipsis goes in the
/// middle and the end that tells them apart stays ("libplt-…a64.so" and
/// "libplt-…x64.so", not "libplt-…" twice). `fits` says whether a text
/// fits the cell.
pub fn elide_label(label: &str, others: &[&str], fits: impl Fn(&str) -> bool) -> String {
    if fits(label) {
        return label.to_owned();
    }
    let chars: Vec<char> = label.chars().collect();
    let n = chars.len();
    let head = |h: usize| chars[..h].iter().collect::<String>();
    let end_cut = |h: usize| format!("{}{}", head(h), text::ELLIPSIS);
    let Some(visible) = largest_fitting(n.saturating_sub(1), |h| fits(&end_cut(h))) else {
        return text::ELLIPSIS.to_owned();
    };
    // Titles that look the same once cut at the end.
    let colliding: Vec<Vec<char>> = others
        .iter()
        .filter(|other| **other != label)
        .map(|other| other.chars().collect::<Vec<char>>())
        .filter(|other| common_prefix(&chars, other) >= visible)
        .collect();
    if colliding.is_empty() {
        return end_cut(visible);
    }
    // Keep the end up to and including the first character (from the
    // end) that differs from every colliding title, and at least
    // [`MIN_TAIL`] characters.
    let tail_len = (colliding
        .iter()
        .map(|other| common_suffix(&chars, other))
        .max()
        .unwrap_or(0)
        + 1)
    .max(MIN_TAIL);
    if tail_len >= n {
        return end_cut(visible);
    }
    let tail: String = chars[n - tail_len..].iter().collect();
    let middle_cut = |h: usize| format!("{}{}{tail}", head(h), text::ELLIPSIS);
    match largest_fitting(n - tail_len - 1, |h| fits(&middle_cut(h))) {
        Some(h) => middle_cut(h),
        None => end_cut(visible),
    }
}

/// The width a tab's tag, state, title, agent count and (on the active
/// tab) close button need. Inactive tabs reserve no room for the close
/// button: it shows over the title's end on hover.
fn natural_width(ui: &Ui, tab: &StripTab, title: &str) -> f32 {
    let mut width = TabVariant::File.pad() + prefix_width(ui, tab);
    width += text_width(ui, title, &fonts::ui());
    if tab.agents > 0 {
        width += badge_width(ui, tab.agents) + tokens::S2;
    }
    width += if tab.active && !tab.pinned {
        CLOSE_W
    } else {
        END_PAD
    };
    // A point of slack, so rounding never cuts a title that fits.
    (width + 1.0).ceil()
}

/// What comes before the title: the tag marker, ⚠ and the session glyph.
fn prefix_width(ui: &Ui, tab: &StripTab) -> f32 {
    let mut width = 0.0;
    if tab.color.is_some() {
        width += MARKER_W;
    }
    if tab.state == TabState::Failed {
        width += text_width(ui, text::BAD_GLYPH, &fonts::ui()) + tokens::S1;
    }
    if tab.session {
        width += text_width(ui, SESSION_GLYPH, &fonts::ui()) + tokens::S1;
    }
    width
}

/// The width [`widgets::count_badge`] takes for `n`.
fn badge_width(ui: &Ui, n: usize) -> f32 {
    text_width(ui, &text::grouped(n as u64), &fonts::caption()) + 2.0 * tokens::S2
}

fn text_width(ui: &Ui, text: &str, font: &egui::FontId) -> f32 {
    ui.painter()
        .layout_no_wrap(text.to_owned(), font.clone(), Color32::WHITE)
        .size()
        .x
}

/// Tab widths for a row `available` points wide: each fits its content
/// within [`MIN_WIDTH`]..[`MAX_WIDTH`]; when they do not all fit, the
/// widest unpinned tabs shrink to one shared width (not below
/// [`SHRINK_FLOOR`]), and past that the row overflows. Pinned tabs keep
/// their width.
pub fn fit_widths(natural: &[f32], pinned: &[bool], available: f32) -> Vec<f32> {
    let mut widths: Vec<f32> = natural
        .iter()
        .zip(pinned)
        .map(|(&width, &pinned)| {
            if pinned {
                width.min(MAX_WIDTH)
            } else {
                width.clamp(MIN_WIDTH, MAX_WIDTH)
            }
        })
        .collect();
    if widths.iter().sum::<f32>() <= available {
        return widths;
    }
    let mut flexible: Vec<f32> = widths
        .iter()
        .zip(pinned)
        .filter(|(_, pinned)| !**pinned)
        .map(|(width, _)| *width)
        .collect();
    flexible.sort_by(f32::total_cmp);
    let pinned_total: f32 = widths
        .iter()
        .zip(pinned)
        .filter(|(_, pinned)| **pinned)
        .map(|(width, _)| *width)
        .sum();
    // The share every tab wider than it is cut to.
    let mut remaining = available - pinned_total;
    let mut cap = SHRINK_FLOOR;
    for (taken, width) in flexible.iter().enumerate() {
        let share = remaining / (flexible.len() - taken) as f32;
        if *width > share {
            cap = share;
            break;
        }
        remaining -= width;
    }
    let cap = cap.max(SHRINK_FLOOR);
    for (width, pinned) in widths.iter_mut().zip(pinned) {
        if !pinned {
            *width = width.min(cap);
        }
    }
    widths
}

/// The end (exclusive) of the run of cells from `first` that fits whole
/// in `room`; always at least one cell.
pub fn window_end(widths: &[f32], first: usize, room: f32) -> usize {
    let mut used = 0.0;
    let mut end = first;
    while end < widths.len() && used + widths[end] <= room + 0.5 {
        used += widths[end];
        end += 1;
    }
    end.max((first + 1).min(widths.len()))
}

/// The first cell to show: `first`, moved just enough to bring `keep`
/// into view, and moved back while the cell before it also fits, so the
/// row never ends with unused room while cells hide on the left.
pub fn settle_first(widths: &[f32], first: usize, keep: Option<usize>, room: f32) -> usize {
    let Some(last) = widths.len().checked_sub(1) else {
        return 0;
    };
    let mut first = first.min(last);
    if let Some(keep) = keep.filter(|&keep| keep <= last) {
        if keep < first {
            first = keep;
        }
        while first < keep && keep >= window_end(widths, first, room) {
            first += 1;
        }
    }
    while first > 0 && widths[first - 1..].iter().sum::<f32>() <= room + 0.5 {
        first -= 1;
    }
    first
}

/// One page back: the first cell of the run that ends just before
/// `first`.
pub fn page_back(widths: &[f32], first: usize, room: f32) -> usize {
    let mut start = first.min(widths.len());
    let mut used = 0.0;
    while start > 0 && used + widths[start - 1] <= room + 0.5 {
        used += widths[start - 1];
        start -= 1;
    }
    if start == first {
        first.saturating_sub(1)
    } else {
        start
    }
}

/// The tabs hidden before `first` and from `end` on (`is_tab` marks the
/// cells that are tabs, not group headers).
pub fn hidden_counts(is_tab: &[bool], first: usize, end: usize) -> (usize, usize) {
    let count = |cells: &[bool]| cells.iter().filter(|tab| **tab).count();
    (
        count(&is_tab[..first.min(is_tab.len())]),
        count(&is_tab[end.min(is_tab.len())..]),
    )
}

/// Wide enough for "‹ 999".
fn chevron_width(ui: &Ui, tabs: usize) -> f32 {
    let widest = format!("‹ {}", text::grouped(tabs as u64));
    (text_width(ui, &widest, &fonts::caption()) + 2.0 * tokens::S3).ceil()
}

/// A chevron cell at one end of an overflowing row: the chevron and how
/// many tabs hide on that side. Click to page that way.
fn chevron(ui: &mut Ui, id: Id, rect: Rect, glyph: &str, hidden: usize, left: bool) -> Response {
    let sense = if hidden > 0 {
        Sense::click()
    } else {
        Sense::hover()
    };
    let response = ui.interact(rect, id, sense);
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0.0, palette().bg_panel);
    if hidden > 0 && response.hovered() {
        painter.rect_filled(rect.shrink2(vec2(0.0, 0.5)), 0.0, palette().hover);
    }
    let edge = if left {
        rect.right() - 0.5
    } else {
        rect.left() + 0.5
    };
    painter.vline(
        edge,
        rect.y_range(),
        Stroke::new(tokens::HAIRLINE, palette().line),
    );
    painter.hline(
        rect.x_range(),
        rect.bottom() - 0.5,
        Stroke::new(tokens::HAIRLINE, palette().line),
    );
    let (label, color) = if hidden == 0 {
        (glyph.to_owned(), palette().text_disabled)
    } else if left {
        (
            format!("{glyph} {}", text::grouped(hidden as u64)),
            palette().text,
        )
    } else {
        (
            format!("{} {glyph}", text::grouped(hidden as u64)),
            palette().text,
        )
    };
    let galley = painter.layout_no_wrap(label, fonts::caption(), color);
    painter.galley(
        pos2(
            (rect.center().x - galley.size().x / 2.0).round(),
            (rect.center().y - galley.size().y / 2.0).round(),
        ),
        galley,
        color,
    );
    widgets::focus_ring(ui, &response);
    let name = format!(
        "{} {}",
        text::counted(hidden, "tab", "tabs"),
        if left { "to the left" } else { "to the right" }
    );
    response.widget_info(|| WidgetInfo::labeled(Role::Button, hidden > 0, &name));
    if hidden > 0 {
        response.on_hover_text(name)
    } else {
        response
    }
}

fn header_text(group: &StripGroup, tabs: &[StripTab]) -> String {
    if group.collapsed {
        let count = tabs
            .iter()
            .filter(|tab| tab.group == Some(group.id))
            .count();
        format!("{} ({count})", group.name)
    } else {
        group.name.clone()
    }
}

fn header_width(ui: &Ui, group: &StripGroup, tabs: &[StripTab]) -> f32 {
    (text_width(ui, &header_text(group, tabs), &fonts::header())
        + tokens::S4
        + MARKER_W
        + tokens::S4)
        .ceil()
}

fn group_header(
    ui: &mut Ui,
    base: Id,
    rect: Rect,
    group: &StripGroup,
    tabs: &[StripTab],
    state: &mut StripState,
    actions: &mut Vec<StripAction>,
) {
    let count = tabs
        .iter()
        .filter(|tab| tab.group == Some(group.id))
        .count();
    let response = ui.interact(rect, base.with(("group", group.id)), Sense::click());
    let painter = ui.painter_at(rect);
    let look = TabLook {
        selected: false,
        hovered: response.hovered(),
        focused: response.has_focus(),
        stripe: Some(group.color.color()),
    };
    widgets::paint_tab(&painter, rect, look);
    let mut x = rect.left() + tokens::S4;
    paint_marker(
        &painter,
        Rect::from_center_size(pos2(x + MARKER / 2.0, rect.center().y), Vec2::splat(MARKER)),
        group.color,
    );
    x += MARKER_W;
    let name = header_text(group, tabs);
    let galley = painter.layout_no_wrap(name.clone(), fonts::header(), group.color.color());
    painter.galley(
        pos2(x, (rect.center().y - galley.size().y / 2.0 + 0.5).round()),
        galley,
        group.color.color(),
    );
    response.widget_info(|| WidgetInfo::labeled(Role::Button, true, format!("Group {name}")));
    let response = response.on_hover_ui(|ui| {
        ui.label(text::ui(format!(
            "Group {} · {} · {} · click to {}",
            group.name,
            text::counted(count, "tab", "tabs"),
            group.color.label(),
            if group.collapsed {
                "expand"
            } else {
                "collapse"
            }
        )));
    });
    if response.clicked() {
        actions.push(StripAction::ToggleGroup(group.id));
    }
    response.context_menu(|ui| group_menu(ui, group, state, actions));
}

fn group_menu(
    ui: &mut Ui,
    group: &StripGroup,
    state: &mut StripState,
    actions: &mut Vec<StripAction>,
) {
    let renaming = state
        .renaming
        .get_or_insert_with(|| (group.id, group.name.clone()));
    if renaming.0 != group.id {
        *renaming = (group.id, group.name.clone());
    }
    ui.horizontal(|ui| {
        ui.label(text::ui("Name"));
        let edit = ui.add(egui::TextEdit::singleline(&mut renaming.1).desired_width(140.0));
        if edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            actions.push(StripAction::RenameGroup(
                group.id,
                renaming.1.trim().to_owned(),
            ));
            ui.close();
        }
    });
    if ui.button("Rename").clicked() {
        let name = renaming.1.trim().to_owned();
        actions.push(StripAction::RenameGroup(group.id, name));
        ui.close();
    }
    ui.menu_button("Color", |ui| {
        for color in TagColor::ALL {
            if color_button(ui, color, color == group.color).clicked() {
                actions.push(StripAction::GroupColor(group.id, color));
                ui.close();
            }
        }
    });
    widgets::rule(ui);
    if ui
        .button(if group.collapsed {
            "Expand"
        } else {
            "Collapse"
        })
        .clicked()
    {
        actions.push(StripAction::ToggleGroup(group.id));
        ui.close();
    }
    if ui.button("Ungroup").clicked() {
        actions.push(StripAction::UngroupAll(group.id));
        ui.close();
    }
    if ui.button("Close Group").clicked() {
        actions.push(StripAction::CloseGroup(group.id));
        ui.close();
    }
}

/// One tab cell to draw.
struct Cell<'a> {
    base: Id,
    rect: Rect,
    index: usize,
    tab: &'a StripTab,
    /// Its title before fitting (see [`base_label`]).
    title: &'a str,
    /// The other tabs' titles, to tell it apart from.
    others: &'a [&'a str],
    group: Option<&'a StripGroup>,
}

/// Draw a tab; returns the title as drawn.
fn tab_cell(
    ui: &mut Ui,
    cell: Cell<'_>,
    groups: &[StripGroup],
    state: &mut StripState,
    actions: &mut Vec<StripAction>,
) -> String {
    let Cell {
        base,
        rect,
        index,
        tab,
        title,
        others,
        group,
    } = cell;
    let response = ui.interact(rect, base.with(("tab", index)), Sense::click_and_drag());
    // The close button lies over the tab, so it is hit first.
    let close_rect = Rect::from_center_size(
        pos2(rect.right() - CLOSE_INSET, rect.center().y),
        Vec2::splat(CLOSE_SIZE),
    );
    let close =
        (!tab.pinned).then(|| ui.interact(close_rect, response.id.with("close"), Sense::click()));
    let close_hovered = close.as_ref().is_some_and(Response::hovered);
    let close_focused = close.as_ref().is_some_and(Response::has_focus);
    let hovered = response.hovered() || close_hovered;
    let show_close = close.is_some() && (tab.active || hovered || close_focused);
    let painter = ui.painter_at(rect);
    let look = TabLook {
        selected: tab.active,
        hovered,
        focused: response.has_focus(),
        stripe: group.map(|group| group.color.color()),
    };
    widgets::paint_tab(&painter, rect, look);
    let text_color = TabVariant::File.text_color(look);
    let font = fonts::ui();
    let center_y = |height: f32| (rect.center().y - height / 2.0 + 0.5).round();

    let mut x = rect.left() + TabVariant::File.pad();
    if tab.unread > 0 {
        painter.circle_filled(
            pos2(rect.left() + tokens::S2, rect.top() + 7.0),
            2.5,
            palette().warn,
        );
    }
    if let Some(color) = tab.color {
        paint_marker(
            &painter,
            Rect::from_center_size(pos2(x + MARKER / 2.0, rect.center().y), Vec2::splat(MARKER)),
            color,
        );
        x += MARKER_W;
    }
    for (glyph, color, shown) in [
        (
            text::BAD_GLYPH,
            palette().bad,
            tab.state == TabState::Failed,
        ),
        (SESSION_GLYPH, palette().text_muted, tab.session),
    ] {
        if shown {
            let galley = painter.layout_no_wrap(glyph.to_owned(), font.clone(), color);
            let width = galley.size().x;
            painter.galley(pos2(x, center_y(galley.size().y)), galley, color);
            x += width + tokens::S1;
        }
    }
    let mut right = if show_close {
        close_rect.left() - tokens::S1
    } else {
        rect.right() - END_PAD
    };
    if tab.agents > 0 {
        let width = badge_width(ui, tab.agents);
        let badge = Rect::from_min_max(pos2(right - width, rect.top()), pos2(right, rect.bottom()));
        let pulse = tab.pulse.clamp(0.0, 1.0);
        let color = palette().observed.lerp_to_gamma(palette().warn, pulse);
        let mut child = ui.new_child(
            UiBuilder::new()
                .max_rect(badge)
                .layout(Layout::left_to_right(Align::Center)),
        );
        widgets::count_badge(&mut child, tab.agents, color);
        right -= width + tokens::S2;
    }
    // The title, fitted to what is left (in the middle when another tab
    // would look the same).
    let room = (right - x).max(0.0);
    let shown = elide_label(title, others, |candidate| {
        text_width(ui, candidate, &font) <= room
    });
    let galley = painter.layout_no_wrap(shown.clone(), font.clone(), text_color);
    painter.galley(pos2(x, center_y(galley.size().y)), galley, text_color);

    let mut closed = false;
    if let Some(close) = &close {
        if show_close {
            if close_hovered {
                painter.rect_filled(close_rect, 0.0, palette().line);
            }
            let center = close_rect.center();
            let r = 3.5;
            let stroke = Stroke::new(1.2, palette().text_muted);
            painter.line_segment([center - Vec2::splat(r), center + Vec2::splat(r)], stroke);
            painter.line_segment([center + vec2(-r, r), center + vec2(r, -r)], stroke);
            widgets::focus_ring(ui, close);
        }
        let name = format!("Close {}", tab.label);
        close.widget_info(|| WidgetInfo::labeled(Role::Button, true, &name));
        if close.clicked() {
            actions.push(StripAction::Close(index));
            closed = true;
        }
    }
    let name = if tab.session {
        format!("{} (agent session)", tab.label)
    } else {
        tab.label.clone()
    };
    let selected = tab.active;
    response.widget_info(|| WidgetInfo::selected(Role::Tab, true, selected, &name));
    ui.ctx()
        .accesskit_node_builder(response.id, |node| node.set_selected(selected));
    let response = response.on_hover_ui(|ui| {
        ui.label(text::ui(tooltip(tab, group)));
    });
    if response.drag_started() {
        state.dragging = Some(index);
    }
    if !closed && response.clicked() {
        actions.push(StripAction::Activate(index));
    }
    if response.middle_clicked() {
        actions.push(StripAction::Close(index));
    }
    let menu_tab = MenuTab::of(index, tab);
    response.context_menu(|ui| tab_menu(ui, menu_tab, groups, actions));
    if let Some(close) = close {
        close.context_menu(|ui| tab_menu(ui, menu_tab, groups, actions));
    }
    shown
}

/// A tab's tooltip: its full title or path, then what else is known.
fn tooltip(tab: &StripTab, group: Option<&StripGroup>) -> String {
    let mut tip = tab.tooltip.clone();
    if tab.state != TabState::Live {
        tip.push('\n');
        tip.push_str(&tab.state.describe());
    }
    if tab.agents > 0 {
        tip.push_str(&format!(
            "\n{} on this file",
            text::counted(tab.agents, "agent", "agents")
        ));
    }
    if tab.unread > 0 {
        tip.push_str(&format!(
            "\n{} since you last looked",
            text::counted(tab.unread, "agent edit", "agent edits")
        ));
    }
    if let Some(color) = tab.color {
        tip.push_str(&format!("\nTag: {}", color.label()));
    }
    if let Some(group) = group {
        tip.push_str(&format!("\nGroup: {}", group.name));
    }
    tip
}

/// What the tab menu needs to know about a tab.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MenuTab {
    /// The tab's place in the strip.
    pub index: usize,
    pub pinned: bool,
    pub color: Option<TagColor>,
    pub group: Option<u64>,
}

impl MenuTab {
    pub fn of(index: usize, tab: &StripTab) -> Self {
        Self {
            index,
            pinned: tab.pinned,
            color: tab.color,
            group: tab.group,
        }
    }
}

/// The tab context menu: close, pin, color and group. The strip and the
/// Files sidebar both show it, so a tab offers the same actions wherever
/// it is listed.
pub fn tab_menu(ui: &mut Ui, tab: MenuTab, groups: &[StripGroup], actions: &mut Vec<StripAction>) {
    let index = tab.index;
    if ui.button("Close Tab").clicked() {
        actions.push(StripAction::Close(index));
        ui.close();
    }
    if ui.button("Close Other Tabs").clicked() {
        actions.push(StripAction::CloseOthers(index));
        ui.close();
    }
    if ui.button("Compare With…").clicked() {
        actions.push(StripAction::CompareWith(index));
        ui.close();
    }
    widgets::rule(ui);
    if ui
        .button(if tab.pinned { "Unpin Tab" } else { "Pin Tab" })
        .clicked()
    {
        actions.push(StripAction::Pin(index));
        ui.close();
    }
    ui.menu_button("Color", |ui| {
        if ui
            .add(egui::Button::selectable(tab.color.is_none(), "None"))
            .clicked()
        {
            actions.push(StripAction::Color(index, None));
            ui.close();
        }
        for color in TagColor::ALL {
            if color_button(ui, color, tab.color == Some(color)).clicked() {
                actions.push(StripAction::Color(index, Some(color)));
                ui.close();
            }
        }
    });
    ui.menu_button("Group", |ui| {
        if ui.button("New Group with Tab").clicked() {
            actions.push(StripAction::NewGroup(index));
            ui.close();
        }
        for group in groups {
            if Some(group.id) != tab.group
                && ui.button(format!("Add to “{}”", group.name)).clicked()
            {
                actions.push(StripAction::AddToGroup(index, group.id));
                ui.close();
            }
        }
        if tab.group.is_some() && ui.button("Remove from Group").clicked() {
            actions.push(StripAction::Ungroup(index));
            ui.close();
        }
    });
}

/// A color choice: its shape, then its name.
fn color_button(ui: &mut Ui, color: TagColor, selected: bool) -> Response {
    let response = ui.add(egui::Button::selectable(
        selected,
        format!("     {}", color.label()),
    ));
    let marker = Rect::from_center_size(
        pos2(response.rect.left() + 12.0, response.rect.center().y),
        Vec2::splat(MARKER),
    );
    paint_marker(ui.painter(), marker, color);
    response
}

/// While a tab is dragged, show where it would land (a drag held on a
/// chevron moves the row); on release, move it.
fn drag_feedback(
    ui: &mut Ui,
    tabs: &[StripTab],
    rects: &[(usize, Rect)],
    chevrons: Option<(Rect, Rect)>,
    state: &mut StripState,
    actions: &mut Vec<StripAction>,
) {
    let Some(from) = state.dragging else {
        return;
    };
    // The dragged tab closed meanwhile (a shortcut, an agent's detach).
    if from >= tabs.len() {
        state.dragging = None;
        return;
    }
    let Some(pointer) = ui.ctx().pointer_latest_pos() else {
        return;
    };
    if let Some((left, right)) = chevrons
        && !ui.input(|i| i.pointer.any_released())
    {
        let now = ui.input(|i| i.time);
        let step = if left.contains(pointer) {
            Some(-1)
        } else if right.contains(pointer) {
            Some(1)
        } else {
            None
        };
        if let Some(step) = step {
            if now - state.drag_step_at >= DRAG_STEP_SECS {
                state.drag_step_at = now;
                state.first = state.first.saturating_add_signed(step);
            }
            ui.ctx().request_repaint();
        }
    }
    let target = drop_target(rects, pointer.x);
    if let Some((slot, x)) = target {
        let top = rects.first().map_or(0.0, |(_, rect)| rect.top());
        ui.painter().vline(
            x,
            egui::Rangef::new(top, top + HEIGHT),
            Stroke::new(tokens::ACTIVE_LINE, palette().focus),
        );
        if ui.input(|i| i.pointer.any_released()) {
            state.dragging = None;
            // The group of the tab it lands after (or before, at the start).
            let neighbor = slot
                .checked_sub(1)
                .and_then(|i| rects.get(i))
                .or_else(|| rects.get(slot))
                .map(|(index, _)| *index);
            let group = neighbor.and_then(|i| tabs[i].group);
            let to = rects.get(slot).map_or(tabs.len(), |(index, _)| *index);
            let to = if to > from { to - 1 } else { to };
            if to != from || group != tabs[from].group {
                actions.push(StripAction::Move { from, to, group });
            }
        }
    } else if ui.input(|i| i.pointer.any_released()) {
        state.dragging = None;
    }
}

/// The slot (index into `rects`) a pointer at `x` drops into, and the x of
/// its edge.
pub fn drop_target(rects: &[(usize, Rect)], x: f32) -> Option<(usize, f32)> {
    let last = rects.last()?;
    for (slot, (_, rect)) in rects.iter().enumerate() {
        if x < rect.center().x {
            return Some((slot, rect.left()));
        }
    }
    Some((rects.len(), last.1.right()))
}

/// The tabs the "N tabs" list shows for a filter: those whose title or
/// path contains it, case-insensitively.
fn list_matches(tabs: &[StripTab], filter: &str) -> Vec<usize> {
    let needle = filter.trim().to_lowercase();
    (0..tabs.len())
        .filter(|&index| {
            needle.is_empty()
                || tabs[index].label.to_lowercase().contains(&needle)
                || tabs[index].tooltip.to_lowercase().contains(&needle)
        })
        .collect()
}

/// "N tabs": every tab with its state, for when they do not fit. The
/// filter has focus on open; Up and Down move the highlight, Enter shows
/// the highlighted tab.
#[allow(clippy::too_many_arguments)]
fn all_tabs(
    ui: &mut Ui,
    base: Id,
    rect: Rect,
    label: &str,
    tabs: &[StripTab],
    groups: &[StripGroup],
    state: &mut StripState,
    actions: &mut Vec<StripAction>,
) {
    let response = ui.interact(rect, base.with("all_tabs"), Sense::click());
    let painter = ui.painter_at(rect);
    if response.hovered() {
        painter.rect_filled(rect.shrink2(vec2(0.0, 0.5)), 0.0, palette().hover);
    }
    let color = if response.hovered() {
        palette().text
    } else {
        palette().text_muted
    };
    let galley = painter.layout_no_wrap(label.to_owned(), fonts::caption(), color);
    painter.galley(
        pos2(
            (rect.center().x - galley.size().x / 2.0).round(),
            (rect.center().y - galley.size().y / 2.0).round(),
        ),
        galley,
        color,
    );
    widgets::focus_ring(ui, &response);
    response.widget_info(|| WidgetInfo::labeled(Role::Button, true, label));
    let response = response.on_hover_text("All tabs");
    let mut shown = false;
    egui::Popup::menu(&response).show(|ui| {
        shown = true;
        let opened = !state.list.open;
        list_body(ui, tabs, groups, state, opened, actions);
    });
    state.list.open = shown;
}

fn list_body(
    ui: &mut Ui,
    tabs: &[StripTab],
    groups: &[StripGroup],
    state: &mut StripState,
    opened: bool,
    actions: &mut Vec<StripAction>,
) {
    ui.set_min_width(LIST_WIDTH);
    ui.set_max_width(LIST_WIDTH);
    let list = &mut state.list;
    if opened {
        list.filter.clear();
    }
    // Keys first, so the filter field does not take them.
    let (down, up, enter) = ui.input_mut(|input| {
        (
            input.consume_key(Modifiers::NONE, Key::ArrowDown),
            input.consume_key(Modifiers::NONE, Key::ArrowUp),
            input.consume_key(Modifiers::NONE, Key::Enter),
        )
    });
    let edit = ui.add(
        egui::TextEdit::singleline(&mut list.filter)
            .hint_text("Filter tabs")
            .desired_width(f32::INFINITY),
    );
    if opened {
        edit.request_focus();
    }
    let matches = list_matches(tabs, &list.filter);
    let mut reveal = opened || down || up;
    if opened || edit.changed() {
        list.cursor = matches
            .iter()
            .position(|&index| tabs[index].active)
            .filter(|_| opened)
            .unwrap_or(0);
        reveal = true;
    }
    if down {
        list.cursor = (list.cursor + 1).min(matches.len().saturating_sub(1));
    }
    if up {
        list.cursor = list.cursor.saturating_sub(1);
    }
    list.cursor = list.cursor.min(matches.len().saturating_sub(1));
    if enter && let Some(&index) = matches.get(list.cursor) {
        actions.push(StripAction::Activate(index));
        ui.close();
        return;
    }
    widgets::rule(ui);
    if matches.is_empty() {
        ui.label(text::caption("No tab matches."));
        return;
    }
    let cursor = list.cursor;
    let state_w = text_width(ui, "100%", &fonts::caption()) + tokens::S3;
    let tags = tabs.iter().any(|tab| tab.color.is_some());
    egui::ScrollArea::vertical()
        .max_height(tokens::ROW * LIST_ROWS)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for (position, &index) in matches.iter().enumerate() {
                let tab = &tabs[index];
                let group = group_of(groups, tab.group);
                let response = list_row(ui, tab, group, position == cursor, state_w, tags);
                if position == cursor && reveal {
                    response.scroll_to_me_animation(
                        Some(Align::Center),
                        egui::style::ScrollAnimation::none(),
                    );
                }
                if response.clicked() {
                    actions.push(StripAction::Activate(index));
                    ui.close();
                }
            }
        });
}

/// One row of the "N tabs" list: state, tag, title, group and agents.
fn list_row(
    ui: &mut Ui,
    tab: &StripTab,
    group: Option<&StripGroup>,
    highlighted: bool,
    state_w: f32,
    tags: bool,
) -> Response {
    let (rect, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), tokens::ROW), Sense::click());
    let painter = ui.painter_at(rect);
    if highlighted {
        painter.rect_filled(rect, 0.0, palette().select);
    } else if response.hovered() {
        painter.rect_filled(rect, 0.0, palette().hover);
    }
    if tab.active {
        painter.rect_filled(
            Rect::from_min_size(rect.min, vec2(tokens::ACTIVE_LINE, rect.height())),
            0.0,
            palette().text_strong,
        );
    }
    let center_y = |height: f32| (rect.center().y - height / 2.0 + 0.5).round();
    let mut x = rect.left() + tokens::S3;
    let (glyph, glyph_color) = tab.state.glyph();
    let galley = painter.layout_no_wrap(glyph, fonts::caption(), glyph_color);
    painter.galley(
        pos2(
            x + (state_w - galley.size().x) / 2.0,
            center_y(galley.size().y),
        ),
        galley,
        glyph_color,
    );
    x += state_w + tokens::S2;
    // The tag column, when any tab has a tag.
    if tags {
        if let Some(color) = tab.color {
            paint_marker(
                &painter,
                Rect::from_center_size(
                    pos2(x + MARKER / 2.0, rect.center().y),
                    Vec2::splat(MARKER),
                ),
                color,
            );
        }
        x += MARKER_W;
    }
    let mut right = rect.right() - tokens::S3;
    let mut tail = Vec::new();
    if tab.agents > 0 {
        tail.push((
            text::counted(tab.agents, "agent", "agents"),
            palette().observed,
        ));
    }
    if let Some(group) = group {
        tail.push((group.name.clone(), group.color.color()));
    }
    if tab.pinned {
        tail.push(("Pinned".to_owned(), palette().text_muted));
    }
    for (label, color) in tail {
        let galley = painter.layout_no_wrap(label, fonts::caption(), color);
        right -= galley.size().x;
        painter.galley(pos2(right, center_y(galley.size().y)), galley, color);
        right -= tokens::S4;
    }
    let mut title = tab.label.clone();
    if tab.session {
        title = format!("{SESSION_GLYPH} {title}");
    }
    let color = if tab.active || highlighted {
        palette().text_strong
    } else {
        palette().text
    };
    let mut job = egui::text::LayoutJob::simple_singleline(title, fonts::ui(), color);
    job.wrap = egui::text::TextWrapping::truncate_at_width((right - x).max(0.0));
    let galley = painter.layout_job(job);
    painter.galley(pos2(x, center_y(galley.size().y)), galley, color);
    let name = format!("{}, {}", tab.label, tab.state.describe());
    let selected = tab.active;
    response.widget_info(|| WidgetInfo::selected(Role::ListItem, true, selected, &name));
    let tip = tab.tooltip.clone();
    response.on_hover_ui(|ui| {
        ui.label(text::ui(tip));
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::Pos2;

    fn rects(n: usize) -> Vec<(usize, Rect)> {
        (0..n)
            .map(|i| {
                (
                    i,
                    Rect::from_min_size(pos2(i as f32 * 100.0, 0.0), vec2(100.0, HEIGHT)),
                )
            })
            .collect()
    }

    #[test]
    fn tabs_fit_their_titles_and_shrink_evenly_when_crowded() {
        let natural = [40.0, 120.0, 260.0, 150.0];
        let pinned = [false, false, false, false];
        // Room for all: content width within the bounds.
        assert_eq!(
            fit_widths(&natural, &pinned, 2000.0),
            [MIN_WIDTH, 120.0, MAX_WIDTH, 150.0]
        );
        // Crowded: the wide ones share what is left, the narrow keep theirs.
        let fitted = fit_widths(&natural, &pinned, 400.0);
        assert_eq!(fitted[0], MIN_WIDTH);
        assert!(
            (fitted.iter().sum::<f32>() - 400.0).abs() < 0.01,
            "{fitted:?}"
        );
        assert_eq!(fitted[1], fitted[2]);
        assert_eq!(fitted[2], fitted[3]);
        // Past the floor the row overflows instead.
        let fitted = fit_widths(&natural, &pinned, 100.0);
        assert_eq!(
            fitted,
            [MIN_WIDTH, SHRINK_FLOOR, SHRINK_FLOOR, SHRINK_FLOOR]
        );
        // Pinned tabs keep their width.
        let fitted = fit_widths(&natural, &[false, false, true, false], 400.0);
        assert_eq!(fitted[2], MAX_WIDTH);
        assert!(fitted[1] < 120.0 && fitted[1] == fitted[3]);
    }

    #[test]
    fn the_active_tab_stands_out_grouped_or_not() {
        // The kit's File tab: a lighter fill than the strip and a bright,
        // neutral top line, brighter than any tag color.
        let luma = |c: Color32| c.r() as u32 + c.g() as u32 + c.b() as u32;
        assert!(luma(palette().active_fill) > luma(palette().bg_panel));
        let line = palette().text_strong;
        assert!(line.r().abs_diff(line.g()) < 20 && line.g().abs_diff(line.b()) < 20);
        for color in TagColor::ALL {
            assert!(
                crate::theme::palette::contrast(line, palette().bg_panel)
                    > crate::theme::palette::contrast(color.color(), palette().bg_panel),
                "{color:?}"
            );
        }
    }

    #[test]
    fn list_label_counts_in_words() {
        assert_eq!(list_label(1), "1 tab");
        assert_eq!(list_label(2), "2 tabs");
        assert_eq!(list_label(36), "36 tabs");
    }

    #[test]
    fn pinned_labels_end_in_an_ellipsis_when_cut() {
        let label = pinned_label("libplt-clang-O2.a64.so");
        assert!(label.ends_with('…'), "{label}");
        assert_eq!(label.chars().count(), PINNED_CHARS);
        assert_eq!(pinned_label("ls"), "ls");
        assert_eq!(pinned_label("0123456789"), "0123456789");
    }

    /// A fit by character count, as if every glyph were one unit wide.
    fn chars_fit(max: usize) -> impl Fn(&str) -> bool {
        move |text: &str| text.chars().count() <= max
    }

    #[test]
    fn colliding_prefixes_elide_in_the_middle() {
        let names = [
            "libplt-clang-O2.a64.so",
            "libplt-gcc-O2.x64.so",
            "hier-mingw-O2.exe",
            "hier-msvc-O0.exe",
            "hier-msvc-i686-O2.exe",
            "ls",
            "unproven-clang-O2.a64",
        ];
        for width in [9, 11, 12, 14] {
            let shown: Vec<String> = names
                .iter()
                .map(|name| {
                    let others: Vec<&str> = names
                        .iter()
                        .copied()
                        .filter(|other| other != name)
                        .collect();
                    elide_label(name, &others, chars_fit(width))
                })
                .collect();
            for (i, a) in shown.iter().enumerate() {
                assert!(a.chars().count() <= width, "{a} wider than {width}");
                for b in &shown[i + 1..] {
                    assert_ne!(a, b, "at {width}: {shown:?}");
                }
            }
            // A title that collides with none is cut at the end.
            assert!(shown[6].ends_with('…'), "{shown:?}");
            assert_eq!(shown[5], "ls");
        }
        // Cut at the end both would read "libplt-…": the ends stay.
        let pair = ["libplt-clang-O2.a64.so", "libplt-gcc-O2.x64.so"];
        let a = elide_label(pair[0], &pair[1..], chars_fit(8));
        let b = elide_label(pair[1], &pair[..1], chars_fit(8));
        assert_eq!((a.as_str(), b.as_str()), ("l…a64.so", "l…x64.so"));
        let a = elide_label(pair[0], &pair[1..], chars_fit(11));
        assert_eq!(a, "libplt-cla…");
        // Room enough to differ at the start: cut at the end as usual.

        // Nothing fits: just the ellipsis.
        assert_eq!(elide_label("abc", &[], chars_fit(0)), "…");
    }

    #[test]
    fn overflow_windows_show_whole_cells_and_count_the_hidden() {
        let widths = [100.0; 10];
        // 350 points hold three whole cells.
        assert_eq!(window_end(&widths, 0, 350.0), 3);
        assert_eq!(window_end(&widths, 8, 350.0), 10);
        // Bringing the last cell into view shows the last three.
        assert_eq!(settle_first(&widths, 0, Some(9), 350.0), 7);
        // Nothing to reveal: the row never ends short while cells hide.
        assert_eq!(settle_first(&widths, 9, None, 350.0), 7);
        assert_eq!(settle_first(&widths, 4, None, 350.0), 4);
        // Back from a cell to its left.
        assert_eq!(settle_first(&widths, 6, Some(2), 350.0), 2);
        assert_eq!(page_back(&widths, 7, 350.0), 4);
        assert_eq!(page_back(&widths, 2, 350.0), 0);
        let is_tab = [true, false, true, true, true, true, true, true, true, true];
        assert_eq!(hidden_counts(&is_tab, 0, 3), (0, 7));
        assert_eq!(hidden_counts(&is_tab, 3, 6), (2, 4));
        assert_eq!(hidden_counts(&is_tab, 7, 10), (6, 0));
    }

    #[test]
    fn a_drag_whose_tab_closed_ends_quietly() {
        let tabs: Vec<StripTab> = (0..3)
            .map(|i| StripTab {
                label: format!("f{i}"),
                active: i == 0,
                ..Default::default()
            })
            .collect();
        let mut state = StripState {
            dragging: Some(7),
            ..Default::default()
        };
        let ctx = egui::Context::default();
        let at = pos2(40.0, 12.0);
        let actions = frame(
            &ctx,
            &tabs,
            &[],
            &mut state,
            vec![egui::Event::PointerMoved(at)],
        );
        assert!(actions.is_empty());
        assert_eq!(state.dragging, None);
    }

    #[test]
    fn drop_slots_split_at_tab_centers() {
        let rects = rects(3);
        assert_eq!(drop_target(&rects, 10.0), Some((0, 0.0)));
        assert_eq!(drop_target(&rects, 60.0), Some((1, 100.0)));
        assert_eq!(drop_target(&rects, 260.0), Some((3, 300.0)));
        assert_eq!(drop_target(&[], 10.0), None);
    }

    const WIDTH: f32 = 1200.0;

    fn frame(
        ctx: &egui::Context,
        tabs: &[StripTab],
        groups: &[StripGroup],
        state: &mut StripState,
        events: Vec<egui::Event>,
    ) -> Vec<StripAction> {
        let mut actions = Vec::new();
        let raw = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(WIDTH, 400.0))),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(raw, |ui| {
            actions = show(ui, tabs, groups, state);
        });
        // No renderer here: drop the font atlas upload on purpose.
        output.textures_delta.clear();
        actions
    }

    fn installed() -> egui::Context {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        ctx
    }

    fn click(at: Pos2) -> Vec<egui::Event> {
        let button = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        vec![egui::Event::PointerMoved(at), button(true), button(false)]
    }

    fn key(key: Key) -> Vec<egui::Event> {
        vec![egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        }]
    }

    #[test]
    fn many_tabs_draw_and_a_click_activates() {
        let tabs: Vec<StripTab> = (0..40)
            .map(|i| StripTab {
                label: format!("file{i}"),
                tooltip: format!("/tmp/file{i}"),
                active: i == 0,
                color: (i % 3 == 0).then_some(TagColor::Blue),
                agents: i % 5,
                ..Default::default()
            })
            .collect();
        let mut state = StripState::default();
        let ctx = installed();
        assert!(frame(&ctx, &tabs, &[], &mut state, Vec::new()).is_empty());
        let widths: Vec<f32> = state.cells.iter().map(|(_, r)| r.width()).collect();
        assert!(widths[1] >= MIN_WIDTH, "{widths:?}");
        let at = state.cells[1].1.center();
        let actions = frame(&ctx, &tabs, &[], &mut state, click(at));
        assert_eq!(actions, [StripAction::Activate(1)]);
    }

    /// The 36 files of the scale run.
    const SCALE: [&str; 36] = [
        "libplt-clang-O2.a64.so",
        "libplt-gcc-O2.x64.so",
        "cat",
        "chain-clang-O2.a64",
        "chain-gcc-O2.x64",
        "cp",
        "curl",
        "date",
        "dd",
        "echo",
        "floats.so",
        "grep",
        "hidden.macho",
        "hier-gcc-O2",
        "hier-macho-O2.dylib",
        "hier-mingw-O2.exe",
        "hier-msvc-O0.exe",
        "hier-msvc-i686-O2.exe",
        "hier.exe",
        "less",
        "lld-arm64-catch",
        "lld-arm64-chained.dylib",
        "ls",
        "m4-hard-O2.elf",
        "m7-hard-O2.elf",
        "mv",
        "ps",
        "saves_win.dll",
        "ssh",
        "switch-O0.dll",
        "unproven-clang-O2.a64",
        "unzip",
        "x1-universal.macho",
        "zip",
        "sqlite3",
        "vim",
    ];

    fn scale_tabs(active: usize) -> Vec<StripTab> {
        SCALE
            .iter()
            .enumerate()
            .map(|(i, name)| StripTab {
                label: (*name).into(),
                tooltip: format!("/samples/{name}"),
                active: i == active,
                state: if i == active {
                    TabState::Live
                } else {
                    TabState::Dormant
                },
                ..Default::default()
            })
            .collect()
    }

    #[test]
    fn at_36_tabs_titles_differ_whole_tabs_show_and_counts_add_up() {
        let ctx = installed();
        let mut state = StripState::default();
        let tabs = scale_tabs(2);
        frame(&ctx, &tabs, &[], &mut state, Vec::new());
        frame(&ctx, &tabs, &[], &mut state, Vec::new());
        let shown = state.cells.len();
        assert!(shown < 36, "the row should overflow at {WIDTH} points");
        assert_eq!(state.hidden, (0, 36 - shown));
        // The two libplt files read differently.
        assert_eq!(state.cells[0].0, 0);
        assert_eq!(state.cells[1].0, 1);
        let (a, b) = (&state.shown_labels[0], &state.shown_labels[1]);
        assert_ne!(a, b);
        assert!(a.contains('…') && b.contains('…'), "{a} {b}");
        // No tab is cut by the row's ends: every cell lies between the
        // chevrons.
        let (left, right) = state.bounds;
        assert!(left > 0.0 && right < WIDTH, "{:?}", state.bounds);
        for (_, rect) in &state.cells {
            assert!(rect.left() >= left - 0.5, "{rect:?}");
            assert!(rect.right() <= right + 0.5, "{rect:?}");
        }
        let chevron = left;
        // The active tab keeps its whole title in the crowded row.
        let tabs = scale_tabs(15);
        frame(&ctx, &tabs, &[], &mut state, Vec::new());
        let at = state.cells.iter().position(|(index, _)| *index == 15);
        let label = &state.shown_labels[at.expect("the active tab is shown")];
        assert_eq!(label, "hier-mingw-O2.exe");
        // Showing the last tab scrolls it into view at the right end.
        let tabs = scale_tabs(35);
        frame(&ctx, &tabs, &[], &mut state, Vec::new());
        let shown = state.cells.len();
        assert_eq!(state.cells.last().unwrap().0, 35);
        assert_eq!(state.hidden, (36 - shown, 0));
        // The left chevron pages back.
        let left = pos2(chevron / 2.0, HEIGHT / 2.0);
        frame(&ctx, &tabs, &[], &mut state, click(left));
        frame(&ctx, &tabs, &[], &mut state, Vec::new());
        assert!(state.hidden.0 < 36 - shown, "{:?}", state.hidden);
        assert_eq!(
            state.hidden.0 + state.cells.len() + state.hidden.1,
            36,
            "{:?}",
            state.hidden
        );
    }

    #[test]
    fn inactive_tabs_reserve_no_close_button() {
        let ctx = installed();
        let tabs: Vec<StripTab> = ["alpha", "bravo"]
            .iter()
            .enumerate()
            .map(|(i, name)| StripTab {
                label: (*name).into(),
                active: i == 0,
                ..Default::default()
            })
            .collect();
        let mut state = StripState::default();
        frame(&ctx, &tabs, &[], &mut state, Vec::new());
        let (active, inactive) = (state.cells[0].1.width(), state.cells[1].1.width());
        // Same title length; only the active one has the close button.
        assert!(active > inactive + CLOSE_W / 2.0, "{active} {inactive}");
        // Both titles fit whole, the active one beside its close button.
        assert_eq!(state.shown_labels, ["alpha", "bravo"]);
        // Short titles too (the tab is at its narrowest).
        let short: Vec<StripTab> = ["vim", "ls"]
            .iter()
            .enumerate()
            .map(|(i, name)| StripTab {
                label: (*name).into(),
                active: i == 0,
                ..Default::default()
            })
            .collect();
        frame(&ctx, &short, &[], &mut state, Vec::new());
        assert_eq!(state.shown_labels, ["vim", "ls"]);
    }

    #[test]
    fn session_and_failed_marks_are_never_cut() {
        let ctx = installed();
        let tabs = vec![
            StripTab {
                label: "a-rather-long-session-file-name".into(),
                session: true,
                active: true,
                ..Default::default()
            },
            StripTab {
                label: "x".into(),
                state: TabState::Failed,
                ..Default::default()
            },
        ];
        let mut state = StripState::default();
        frame(&ctx, &tabs, &[], &mut state, Vec::new());
        // The glyphs are painted apart from the title, which carries no
        // marks of its own.
        assert!(!state.shown_labels[0].contains(SESSION_GLYPH));
        assert_eq!(state.shown_labels[1], "x");
        // The title starts after the glyphs.
        let mut out = ctx.run_ui(Default::default(), |ui| {
            assert!(prefix_width(ui, &tabs[0]) > 0.0);
            assert!(prefix_width(ui, &tabs[1]) > 0.0);
        });
        out.textures_delta.clear();
    }

    #[test]
    fn the_tab_list_opens_with_the_filter_focused_and_keys_move() {
        let ctx = installed();
        let mut state = StripState::default();
        let tabs = scale_tabs(22);
        frame(&ctx, &tabs, &[], &mut state, Vec::new());
        let list = pos2(WIDTH - 10.0, HEIGHT / 2.0);
        frame(&ctx, &tabs, &[], &mut state, click(list));
        frame(&ctx, &tabs, &[], &mut state, Vec::new());
        assert!(state.list.open);
        // The cursor starts on the active tab ("ls").
        assert_eq!(state.list.cursor, 22);
        assert!(ctx.memory(|memory| memory.focused().is_some()));
        // Typing filters; Down moves the highlight; Enter shows it.
        frame(
            &ctx,
            &tabs,
            &[],
            &mut state,
            vec![egui::Event::Text("hier".into())],
        );
        assert_eq!(state.list.filter, "hier");
        assert_eq!(state.list.cursor, 0);
        frame(&ctx, &tabs, &[], &mut state, key(Key::ArrowDown));
        frame(&ctx, &tabs, &[], &mut state, key(Key::ArrowDown));
        assert_eq!(state.list.cursor, 2);
        let actions = frame(&ctx, &tabs, &[], &mut state, key(Key::Enter));
        // hier-gcc-O2, hier-macho-O2.dylib, hier-mingw-O2.exe: index 15.
        assert_eq!(actions, [StripAction::Activate(15)]);
        frame(&ctx, &tabs, &[], &mut state, Vec::new());
        assert!(!state.list.open);
    }

    #[test]
    fn tab_states_have_glyphs_in_the_bundled_fonts() {
        let ctx = installed();
        let mut out = ctx.run_ui(Default::default(), |_| {});
        out.textures_delta.clear();
        let states = [
            TabState::Live,
            TabState::Dormant,
            TabState::Loading,
            TabState::Failed,
            TabState::Analyzing(Some(0.42)),
            TabState::Analyzing(None),
        ];
        ctx.fonts_mut(|fonts| {
            for state in states {
                let (glyph, _) = state.glyph();
                for c in glyph
                    .chars()
                    .chain(SESSION_GLYPH.chars())
                    .chain("‹›".chars())
                {
                    assert!(fonts.has_glyph(&fonts::caption(), c), "{c} for {state:?}");
                    assert!(fonts.has_glyph(&fonts::ui(), c), "{c} for {state:?}");
                }
            }
        });
        assert_eq!(TabState::Analyzing(Some(0.42)).glyph().0, "42%");
    }

    #[test]
    fn collapsed_groups_hide_their_inactive_tabs() {
        let tabs: Vec<StripTab> = (0..4)
            .map(|i| StripTab {
                label: format!("f{i}"),
                active: i == 3,
                group: (i < 2).then_some(7),
                ..Default::default()
            })
            .collect();
        let groups = [StripGroup {
            id: 7,
            name: "libs".into(),
            color: TagColor::Green,
            collapsed: true,
        }];
        let mut state = StripState::default();
        let ctx = egui::Context::default();
        frame(&ctx, &tabs, &groups, &mut state, Vec::new());
        // The first visible cell after the header is f2: a click there
        // activates index 2, not a hidden grouped tab.
        assert_eq!(
            state.cells.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
            [2, 3]
        );
        let at = state.cells[0].1.center();
        let actions = frame(&ctx, &tabs, &groups, &mut state, click(at));
        assert_eq!(actions, [StripAction::Activate(2)]);
    }
}

#[cfg(test)]
mod context_menus {
    use super::*;
    use egui::Pos2;

    #[test]
    fn right_click_opens_the_tab_menu_even_on_the_close_button() {
        let tabs: Vec<StripTab> = (0..3)
            .map(|i| StripTab {
                label: format!("file{i}"),
                active: i == 0,
                ..Default::default()
            })
            .collect();
        let ctx = egui::Context::default();
        let mut state = StripState::default();
        let raw = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1200.0, 400.0))),
            ..Default::default()
        };
        ctx.run_ui(raw, |ui| {
            show(ui, &tabs, &[], &mut state);
        })
        .textures_delta
        .clear();
        // On the close button of the first tab.
        let first = state.cells[0].1;
        let at = pos2(first.right() - 12.0, first.center().y);
        let ev = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: Default::default(),
        };
        let mut opened = Vec::new();
        for events in [
            vec![],
            vec![egui::Event::PointerMoved(at)],
            vec![ev(true)],
            vec![ev(false)],
            vec![],
            vec![],
        ] {
            let raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1200.0, 400.0))),
                events,
                ..Default::default()
            };
            let mut out = ctx.run_ui(raw, |ui| {
                show(ui, &tabs, &[], &mut state);
            });
            out.textures_delta.clear();
            opened.push(egui::Popup::is_any_open(&ctx));
        }
        assert_eq!(opened, [false, false, false, true, true, true]);
    }
}
