// theme-lint: 0
//! Find in a code view: the matcher, a pane's matches, stepping through
//! them, and the find bar.
//!
//! Matches are found in each row's text as the pane shows it (pseudocode
//! with its inline comments, disassembly rows as their columns read), so
//! the count, the highlights and the cursor agree. The tab draws the bar
//! under the pane header and hands the pane a [`Query`]; the pane keeps
//! its matches between frames and reports a [`Summary`] back. Both travel
//! through egui's memory under ids of the pane's `Ui` ([`query_id`],
//! [`summary_id`]), so the panes keep their drawing signatures.
//!
//! Matching is GUI-only: it reads the rows the pane already has. Searching
//! the decompiled text of the whole binary would need an engine index.

use std::ops::{Range, RangeInclusive};
use std::sync::Arc;

use egui::text::{CCursor, CCursorRange};
use egui::{
    Align, Context, Id, Key, KeyboardShortcut, Layout, Modifiers, Painter, Rect, Response, Stroke,
    StrokeKind, Ui, Vec2, pos2, vec2,
};

use crate::theme::{palette, text, tokens, widgets};

/// The most matches a pane keeps; the count then reads "100,000+".
pub const MAX_HITS: usize = 100_000;

/// The bar's toggles.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Match case (off: ASCII letters match either case).
    pub case: bool,
    /// The query is a regular expression (off: literal text).
    pub regex: bool,
}

/// A compiled query.
#[derive(Clone, Debug)]
pub struct Matcher {
    regex: regex_lite::Regex,
}

impl Matcher {
    /// The matcher for `query`: `None` for an empty query, an error for an
    /// invalid regular expression.
    pub fn new(query: &str, options: Options) -> Result<Option<Matcher>, String> {
        if query.is_empty() {
            return Ok(None);
        }
        let pattern = if options.regex {
            query.to_owned()
        } else {
            regex_lite::escape(query)
        };
        regex_lite::RegexBuilder::new(&pattern)
            .case_insensitive(!options.case)
            .size_limit(1 << 20)
            .nest_limit(64)
            .build()
            .map(|regex| Some(Matcher { regex }))
            .map_err(|error| {
                let reason = error.to_string();
                let reason = reason.lines().last().unwrap_or_default().trim().to_owned();
                format!("Invalid regex: {reason}")
            })
    }

    /// The matches in `text`, left to right, as byte ranges. Empty matches
    /// (`^`, `x*`) are skipped: there is nothing to mark.
    pub fn find_iter<'t>(&'t self, text: &'t str) -> impl Iterator<Item = Range<usize>> + 't {
        self.regex
            .find_iter(text)
            .map(|found| found.range())
            .filter(|range| !range.is_empty())
    }
}

/// A match: a pane row and a byte range of the row's shown text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub row: usize,
    pub range: Range<usize>,
}

/// Every match in `rows` (row index and shown text, in row order), and
/// whether the search stopped at [`MAX_HITS`].
pub fn find_all<I, S>(matcher: &Matcher, rows: I) -> (Vec<Hit>, bool)
where
    I: IntoIterator<Item = (usize, S)>,
    S: AsRef<str>,
{
    let mut hits = Vec::new();
    for (row, text) in rows {
        for range in matcher.find_iter(text.as_ref()) {
            if hits.len() == MAX_HITS {
                return (hits, true);
            }
            hits.push(Hit { row, range });
        }
    }
    (hits, false)
}

/// A move through the matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Next,
    Previous,
}

/// The match nearest the cursor as a query is typed: the first at or
/// after the cursor's rows, wrapping to the first.
pub fn nearest(hits: &[Hit], cursor: Option<RangeInclusive<usize>>) -> Option<usize> {
    if hits.is_empty() {
        return None;
    }
    let row = cursor.map_or(0, |rows| *rows.start());
    Some(hits.iter().position(|hit| hit.row >= row).unwrap_or(0))
}

/// The match a step moves to, wrapping at either end. `cursor` is the rows
/// of the cursor's place (a disassembly instruction with its label row).
/// From the current match while it is still at the cursor; after the
/// cursor moved elsewhere, the first match past (or before) its rows.
pub fn step(
    hits: &[Hit],
    current: Option<usize>,
    cursor: Option<RangeInclusive<usize>>,
    step: Step,
) -> Option<usize> {
    let last = hits.len().checked_sub(1)?;
    let at_cursor = current.filter(|&index| index <= last).filter(|&index| {
        cursor
            .as_ref()
            .is_none_or(|rows| rows.contains(&hits[index].row))
    });
    Some(match (at_cursor, cursor, step) {
        (Some(index), _, Step::Next) => (index + 1) % hits.len(),
        (Some(index), _, Step::Previous) => index.checked_sub(1).unwrap_or(last),
        (None, None, Step::Next) => 0,
        (None, None, Step::Previous) => last,
        (None, Some(rows), Step::Next) => hits
            .iter()
            .position(|hit| hit.row > *rows.end())
            .unwrap_or(0),
        (None, Some(rows), Step::Previous) => hits
            .iter()
            .rposition(|hit| hit.row < *rows.start())
            .unwrap_or(last),
    })
}

// ---- Between the tab and the pane ------------------------------------------

/// What the tab hands a pane each frame while its bar has a query.
#[derive(Clone, Debug)]
pub struct Query {
    pub matcher: Arc<Matcher>,
    /// Changes with the query, its options and each opening of the bar:
    /// the pane then moves to the nearest match.
    pub generation: u64,
    /// A step asked for this frame.
    pub step: Option<Step>,
}

/// What a pane reports back about its matches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// The [`Query::generation`] these matches are for.
    pub generation: u64,
    pub total: usize,
    /// The cursor's match, from 0.
    pub current: Option<usize>,
    /// The search stopped at [`MAX_HITS`].
    pub capped: bool,
}

impl Summary {
    /// "3 of 12", "12 matches" before a step, "No matches".
    pub fn label(&self) -> String {
        let total = if self.capped {
            format!("{}+", text::grouped(self.total as u64))
        } else {
            text::grouped(self.total as u64)
        };
        match (self.total, self.current) {
            (0, _) => "No matches".to_owned(),
            (_, Some(index)) => format!("{} of {total}", text::grouped(index as u64 + 1)),
            (1, None) if !self.capped => "1 match".to_owned(),
            (_, None) => format!("{total} matches"),
        }
    }
}

/// Where the tab leaves a pane's [`Query`]: keyed by the pane's `Ui`.
pub fn query_id(ui: &Ui) -> Id {
    ui.scope_id().with("find-query")
}

/// Where a pane leaves its [`Summary`].
pub fn summary_id(ui: &Ui) -> Id {
    ui.scope_id().with("find-summary")
}

/// Hand the pane drawn in `ui` its query (`None`: no marks).
pub fn publish(ui: &Ui, query: Option<Query>) {
    let id = query_id(ui);
    ui.data_mut(|data| match query {
        Some(query) => {
            data.insert_temp(id, query);
        }
        None => data.remove::<Query>(id),
    });
}

/// The pane's last report, if it is for `generation`.
pub fn summary(ui: &Ui, generation: u64) -> Option<Summary> {
    ui.data(|data| data.get_temp::<Summary>(summary_id(ui)))
        .filter(|summary| summary.generation == generation)
}

/// The pane's query this frame. The step is taken: a pane drawn twice in a
/// frame moves once.
pub fn take_query(ui: &Ui) -> Option<Query> {
    let id = query_id(ui);
    ui.data_mut(|data| {
        let query = data.get_temp::<Query>(id)?;
        if query.step.is_some() {
            data.insert_temp(
                id,
                Query {
                    step: None,
                    ..query.clone()
                },
            );
        }
        Some(query)
    })
}

// ---- The pane's matches ----------------------------------------------------

/// A pane's matches, kept between frames under its `Ui`.
#[derive(Clone)]
struct Kept<K> {
    generation: u64,
    key: K,
    hits: Arc<Vec<Hit>>,
    capped: bool,
    current: Option<usize>,
    /// The rows drawn last frame read differently from the matches: find
    /// again, keeping the current match.
    stale: bool,
}

/// A pane's matches this frame.
#[derive(Clone, Debug, Default)]
pub struct Matches {
    pub hits: Arc<Vec<Hit>>,
    pub current: Option<usize>,
    /// The match the cursor moves to this frame (a new query or a step).
    pub moved_to: Option<Hit>,
}

impl Matches {
    /// The matches on `row`, as byte ranges, and which of them is current.
    pub fn on_row(&self, row: usize) -> impl Iterator<Item = (Range<usize>, bool)> + '_ {
        let start = self.hits.partition_point(|hit| hit.row < row);
        let current = self.current.and_then(|index| self.hits.get(index));
        self.hits[start..]
            .iter()
            .take_while(move |hit| hit.row == row)
            .map(move |hit| (hit.range.clone(), Some(hit) == current))
    }
}

fn kept_id(ui: &Ui) -> Id {
    ui.scope_id().with("find-matches")
}

/// The pane's matches for `query`. `key` names what the rows read (the
/// function, its text, the columns): when it or the query changes, `rows`
/// finds them again. A new query moves the cursor to the nearest match,
/// and the query's step moves it on from `cursor` (the cursor's rows).
pub fn matches<K>(
    ui: &Ui,
    query: &Query,
    key: K,
    cursor: Option<RangeInclusive<usize>>,
    rows: impl FnOnce(&Matcher) -> (Vec<Hit>, bool),
) -> Matches
where
    K: Clone + PartialEq + Send + Sync + 'static,
{
    let id = kept_id(ui);
    let kept = ui.data(|data| data.get_temp::<Kept<K>>(id));
    let new_query = kept
        .as_ref()
        .is_none_or(|kept| kept.generation != query.generation);
    let mut moved = None;
    let mut kept = match kept {
        Some(kept) if !new_query && !kept.stale && kept.key == key => kept,
        previous => {
            let (hits, capped) = rows(&query.matcher);
            let current = if new_query {
                moved = nearest(&hits, cursor.clone());
                moved
            } else {
                // The same query over changed rows: keep the current match
                // where it still is.
                previous
                    .as_ref()
                    .and_then(|kept| kept.current.and_then(|index| kept.hits.get(index)))
                    .and_then(|was| hits.iter().position(|hit| hit == was))
            };
            Kept {
                generation: query.generation,
                key,
                hits: Arc::new(hits),
                capped,
                current,
                stale: false,
            }
        }
    };
    if let Some(step) = query.step {
        kept.current = self::step(&kept.hits, kept.current, cursor, step);
        moved = kept.current;
    }
    let summary = Summary {
        generation: query.generation,
        total: kept.hits.len(),
        current: kept.current,
        capped: kept.capped,
    };
    let previous = ui.data(|data| data.get_temp::<Summary>(summary_id(ui)));
    if previous != Some(summary) {
        // The bar above was drawn with the old count.
        ui.ctx().request_repaint();
    }
    let matches = Matches {
        hits: kept.hits.clone(),
        current: kept.current,
        moved_to: moved.and_then(|index| kept.hits.get(index).cloned()),
    };
    ui.data_mut(|data| {
        data.insert_temp(summary_id(ui), summary);
        data.insert_temp(id, kept);
    });
    matches
}

/// A drawn row read differently from the kept matches (a name or comment
/// changed under them): find again next frame.
pub fn mark_stale<K>(ui: &Ui)
where
    K: Clone + PartialEq + Send + Sync + 'static,
{
    let id = kept_id(ui);
    ui.data_mut(|data| {
        if let Some(mut kept) = data.get_temp::<Kept<K>>(id) {
            kept.stale = true;
            data.insert_temp(id, kept);
        }
    });
    ui.ctx().request_repaint();
}

/// Paint the marks of `ranges` (character ranges of a row's text) on a row:
/// the token-highlight fill, with a `focus` edge on the current match.
/// `span` turns a character range into its on-screen rect.
pub fn paint_marks(
    painter: &Painter,
    marks: impl IntoIterator<Item = (Range<usize>, bool)>,
    span: impl Fn(&Range<usize>) -> Rect,
) {
    for (chars, current) in marks {
        let rect = span(&chars);
        painter.rect_filled(rect, 0.0, palette().highlight);
        let edge = if current {
            palette().focus
        } else {
            palette().line_strong
        };
        painter.rect_stroke(
            rect,
            0.0,
            Stroke::new(tokens::HAIRLINE, edge),
            StrokeKind::Inside,
        );
    }
}

/// The scroll offsets that bring a match into view: `None` on an axis
/// that stays put. The match's row lies `top..top + height` down the
/// content and the match `x` across it; `offset` is the scroll area's
/// offset and `viewport` the size of what it shows. A row out of view
/// lands a third of the way down. Sideways the view scrolls only as far as
/// the match needs, with a margin, and back towards the left edge when the
/// match allows: so after a match at the end of a long line, the next one
/// on a short line brings the short lines back into view. A match wider
/// than the view shows its start.
pub fn reveal_offset(
    offset: Vec2,
    viewport: Vec2,
    top: f32,
    height: f32,
    x: Range<f32>,
) -> (Option<f32>, Option<f32>) {
    const SLACK: f32 = 0.5;
    const MARGIN: f32 = 40.0;
    let y = (top < offset.y - SLACK || top + height > offset.y + viewport.y + SLACK)
        .then(|| (top - viewport.y / 3.0).max(0.0));
    let margin = (viewport.x * 0.1).min(MARGIN);
    // The least offset that shows the match's end, held to its start.
    let least = (x.end - viewport.x + margin).max(0.0);
    let want = least.min((x.start - margin).max(0.0));
    let x = ((want - offset.x).abs() > SLACK).then_some(want);
    (y, x)
}

/// Where find's sideways moves left a pane: its offset before the first
/// one, and the offset the last one left (`None` until the frame after a
/// move shows it: the scroll area may hold an offset short of the end).
#[derive(Clone, Copy, Debug, PartialEq)]
struct Sideways {
    before: f32,
    left: Option<f32>,
}

/// Find's sideways scroll of the pane drawn in `ui` this frame. `open`:
/// the bar has a query; `offset`: the pane's horizontal offset now;
/// `moved`: the offset a find move asks for ([`reveal_offset`]). Returns
/// the offset to set: the move's while the bar is open, and once it
/// closes the offset from before find scrolled sideways, unless the view
/// was scrolled by hand since.
pub fn sideways(ui: &Ui, open: bool, offset: f32, moved: Option<f32>) -> Option<f32> {
    const SLACK: f32 = 0.5;
    let id = ui.scope_id().with("find-sideways");
    let kept = ui.data(|data| data.get_temp::<Sideways>(id));
    if open {
        let kept = match (kept, moved) {
            (kept, Some(_)) => Sideways {
                before: kept.map_or(offset, |kept| kept.before),
                left: None,
            },
            (Some(Sideways { before, left: None }), None) => Sideways {
                before,
                left: Some(offset),
            },
            (Some(kept), None) => kept,
            (None, None) => return None,
        };
        ui.data_mut(|data| data.insert_temp(id, kept));
        return moved;
    }
    let kept = kept?;
    ui.data_mut(|data| data.remove::<Sideways>(id));
    let untouched = kept.left.is_none_or(|left| (offset - left).abs() <= SLACK);
    (untouched && (offset - kept.before).abs() > SLACK).then_some(kept.before)
}

/// The character range of byte range `bytes` in `text`.
pub fn char_range(text: &str, bytes: &Range<usize>) -> Range<usize> {
    let end = bytes.end.min(text.len());
    let start = bytes.start.min(end);
    let chars = |byte: usize| {
        text.get(..byte)
            .map_or_else(|| text.len(), |head| head.chars().count())
    };
    chars(start)..chars(end)
}

// ---- The bar ---------------------------------------------------------------

/// The bar's state, kept by the tab.
#[derive(Clone, Debug, Default)]
pub struct Bar {
    pub query: String,
    pub options: Options,
}

/// What the user did in the bar this frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BarEvents {
    /// The query or an option changed.
    pub changed: bool,
    pub step: Option<Step>,
    /// Escape in the field or ×.
    pub close: bool,
}

/// Next match: Enter in the field.
pub const NEXT_KEY: KeyboardShortcut = KeyboardShortcut::new(Modifiers::NONE, Key::Enter);
/// Previous match: Shift+Enter in the field.
pub const PREVIOUS_KEY: KeyboardShortcut = KeyboardShortcut::new(Modifiers::SHIFT, Key::Enter);
/// Previous match anywhere in the pane: Shift+Cmd+G (Cmd+G is Go to
/// Address's key, which steps forward while the bar is open).
pub const PREVIOUS_ALT: KeyboardShortcut =
    KeyboardShortcut::new(Modifiers::COMMAND.plus(Modifiers::SHIFT), Key::G);

/// Whether a key press of `key` with exactly `modifiers` came this frame.
fn pressed(ui: &Ui, shortcut: KeyboardShortcut) -> bool {
    ui.input(|input| {
        input.events.iter().any(|event| {
            matches!(event, egui::Event::Key { key, pressed: true, modifiers, .. }
                if *key == shortcut.logical_key && modifiers.matches_exact(shortcut.modifiers))
        })
    })
}

/// Give the field `id` the keyboard with its whole text selected, so typing
/// replaces the query.
fn focus_all(ctx: &Context, id: Id, len: usize) {
    let mut state = egui::text_edit::TextEditState::load(ctx, id).unwrap_or_default();
    state
        .cursor
        .set_char_range(Some(CCursorRange::two(CCursor::new(0), CCursor::new(len))));
    state.store(ctx, id);
    ctx.memory_mut(|memory| memory.request_focus(id));
}

/// The find bar: a header band under the pane header with the query field,
/// Match Case and Regex toggles, "n of N", previous, next and close.
/// `summary` is the pane's last report for this query; `error` an invalid
/// regex.
pub fn bar(
    ui: &mut Ui,
    field: Id,
    bar: &mut Bar,
    focus: bool,
    hint: &str,
    summary: Option<Summary>,
    error: Option<&str>,
) -> BarEvents {
    let mut events = BarEvents::default();
    if focus {
        focus_all(ui.ctx(), field, bar.query.chars().count());
    }
    let width = ui.available_width();
    let band = Rect::from_min_size(ui.cursor().min, vec2(width, tokens::HEADER_H));
    ui.painter().rect_filled(band, 0.0, palette().bg_faint);
    ui.allocate_ui_with_layout(
        vec2(width, tokens::HEADER_H),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_min_size(vec2(width, tokens::HEADER_H));
            ui.add_space(tokens::S3);
            // Previous, next and close on the right; the field, the
            // toggles and the count from the left in what is left.
            let right = ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_space(tokens::S1);
                let close = format!(
                    "Close ({})",
                    text::key_name(Key::Escape, crate::shortcuts::is_mac())
                );
                if widgets::icon_button(ui, "×", &close).clicked() {
                    events.close = true;
                }
                let has = summary.is_some_and(|s| s.total > 0);
                ui.add_enabled_ui(has, |ui| {
                    let next = format!("Next Match ({})", text::key_hint(NEXT_KEY));
                    if widgets::icon_button(ui, "↓", &next).clicked() {
                        events.step = Some(Step::Next);
                    }
                    let previous = format!("Previous Match ({})", text::key_hint(PREVIOUS_KEY));
                    if widgets::icon_button(ui, "↑", &previous).clicked() {
                        events.step = Some(Step::Previous);
                    }
                });
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    let edit = field_edit(ui, field, &mut bar.query, hint);
                    events.changed |= edit.changed();
                    events.changed |= toggle(ui, &mut bar.options.case, "Aa", "Match Case");
                    events.changed |= toggle(ui, &mut bar.options.regex, ".*", "Regex");
                    ui.add_space(tokens::S2);
                    count_label(ui, &bar.query, summary, error);
                    edit
                })
                .inner
            });
            let edit = right.inner;
            let in_field = ui.memory(|memory| memory.has_focus(edit.id)) || edit.lost_focus();
            if in_field {
                if ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape))
                    || (edit.lost_focus()
                        && pressed(ui, KeyboardShortcut::new(Modifiers::NONE, Key::Escape)))
                {
                    events.close = true;
                    edit.surrender_focus();
                } else if pressed(ui, PREVIOUS_KEY) {
                    events.step = Some(Step::Previous);
                    edit.request_focus();
                } else if pressed(ui, NEXT_KEY) {
                    events.step = Some(Step::Next);
                    edit.request_focus();
                }
            }
        },
    );
    widgets::rule(ui);
    events
}

/// The query field: code text, half the bar wide (within limits), so the
/// toggles and the count sit beside it.
fn field_edit(ui: &mut Ui, id: Id, query: &mut String, hint: &str) -> Response {
    let room = ui.available_width();
    let width = (room * 0.5).clamp(FIELD_MIN.min(room), FIELD_MAX);
    ui.add(
        egui::TextEdit::singleline(query)
            .id(id)
            .font(text::code_font(ui.style()))
            .hint_text(text::caption(hint))
            .desired_width(width),
    )
}

/// The field's narrowest and widest, in points.
const FIELD_MIN: f32 = 140.0;
const FIELD_MAX: f32 = 360.0;

/// A toggle: a small action drawn selected while on.
fn toggle(ui: &mut Ui, on: &mut bool, label: &str, tooltip: &str) -> bool {
    let response = ui
        .add(widgets::small_action(label).selected(*on))
        .on_hover_text(tooltip);
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::CheckBox, true, *on, tooltip));
    widgets::focus_ring(ui, &response);
    if response.clicked() {
        *on = !*on;
        return true;
    }
    false
}

/// "3 of 12", "No matches" or the regex error, as a caption.
fn count_label(ui: &mut Ui, query: &str, summary: Option<Summary>, error: Option<&str>) {
    if let Some(error) = error {
        let short = error.lines().next().unwrap_or_default();
        ui.label(text::caption(format!("{} {short}", text::BAD_GLYPH)).color(palette().bad))
            .on_hover_text(error);
        return;
    }
    if query.is_empty() {
        return;
    }
    match summary {
        Some(summary) if summary.total == 0 => {
            ui.label(text::caption(summary.label()).color(palette().text_weak));
        }
        Some(summary) => {
            ui.label(text::caption(summary.label()).color(palette().text_muted));
        }
        None => {
            ui.label(text::caption(text::ELLIPSIS).color(palette().text_weak));
        }
    }
}

/// The rect of a character range of a row's galley drawn at `origin`, the
/// full height of `row`.
pub fn mark_rect(
    galley: &egui::Galley,
    origin: egui::Pos2,
    row: Rect,
    chars: &Range<usize>,
) -> Rect {
    let start = galley.pos_from_cursor(CCursor::new(chars.start));
    let end = galley.pos_from_cursor(CCursor::new(chars.end));
    Rect::from_min_max(
        pos2(origin.x + start.min.x, row.top()),
        pos2(origin.x + end.min.x, row.bottom()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matcher(query: &str, case: bool, regex: bool) -> Matcher {
        Matcher::new(query, Options { case, regex })
            .unwrap()
            .unwrap()
    }

    /// The matches as (start, end) byte pairs.
    fn found(m: &Matcher, text: &str) -> Vec<(usize, usize)> {
        m.find_iter(text).map(|r| (r.start, r.end)).collect()
    }

    #[test]
    fn literal_queries_ignore_case_unless_asked() {
        let text = "x8 = 0x68; X8 = 0X68;";
        assert_eq!(
            found(&matcher("0x68", false, false), text),
            [(5, 9), (16, 20)]
        );
        assert_eq!(found(&matcher("0x68", true, false), text), [(5, 9)]);
        assert_eq!(found(&matcher("x8", true, false), text), [(0, 2)]);
    }

    #[test]
    fn literal_queries_are_not_patterns() {
        let text = "a.b axb (x)";
        assert_eq!(found(&matcher("a.b", false, false), text), [(0, 3)]);
        assert_eq!(found(&matcher("(x)", false, false), text), [(8, 11)]);
    }

    #[test]
    fn regex_queries_match_and_respect_case() {
        let text = "ldr x0, [x1, #0x68]; LDR X2, [x3]";
        // The x6 of 0x68 too.
        assert_eq!(
            found(&matcher(r"x\d", false, true), text),
            [(4, 6), (9, 11), (15, 17), (25, 27), (30, 32)]
        );
        assert_eq!(
            found(&matcher(r"x\d", true, true), text),
            [(4, 6), (9, 11), (15, 17), (30, 32)]
        );
        assert_eq!(found(&matcher("^ldr", false, true), text), [(0, 3)]);
    }

    #[test]
    fn empty_matches_and_queries_mark_nothing() {
        assert!(found(&matcher("z*", false, true), "abc").is_empty());
        assert!(found(&matcher("^", false, true), "abc").is_empty());
        assert!(Matcher::new("", Options::default()).unwrap().is_none());
    }

    #[test]
    fn an_invalid_regex_is_an_error_only_in_regex_mode() {
        let error = Matcher::new(
            "(x",
            Options {
                case: false,
                regex: true,
            },
        )
        .unwrap_err();
        assert!(error.starts_with("Invalid regex: "), "{error}");
        assert!(!error.contains('\n'));
        assert!(Matcher::new("(x", Options::default()).unwrap().is_some());
    }

    #[test]
    fn matches_keep_unicode_boundaries() {
        let text = "é0x68 « 0x68 »";
        let m = matcher("0X68", false, false);
        let ranges: Vec<Range<usize>> = m.find_iter(text).collect();
        assert_eq!(ranges.len(), 2);
        for range in &ranges {
            assert_eq!(&text[range.clone()], "0x68");
        }
        assert_eq!(char_range(text, &ranges[0]), 1..5);
        assert_eq!(char_range(text, &ranges[1]), 8..12);
        // Out of range is clamped, never a panic.
        assert_eq!(char_range("ab", &(1..9)), 1..2);
    }

    #[test]
    fn find_all_walks_rows_in_order_and_caps() {
        let rows = ["a a", "", "b a"];
        let (hits, capped) = find_all(
            &matcher("a", false, false),
            rows.iter().enumerate().map(|(i, r)| (i, *r)),
        );
        assert!(!capped);
        assert_eq!(
            hits,
            [
                Hit {
                    row: 0,
                    range: 0..1
                },
                Hit {
                    row: 0,
                    range: 2..3
                },
                Hit {
                    row: 2,
                    range: 2..3
                },
            ]
        );
        let long = "a".repeat(MAX_HITS + 5);
        let (hits, capped) = find_all(&matcher("a", false, false), [(0, long.as_str())]);
        assert!(capped);
        assert_eq!(hits.len(), MAX_HITS);
    }

    fn hits(rows: &[usize]) -> Vec<Hit> {
        rows.iter().map(|&row| Hit { row, range: 0..1 }).collect()
    }

    #[test]
    fn nearest_is_at_or_after_the_cursor_and_wraps() {
        let h = hits(&[2, 5, 5, 9]);
        assert_eq!(nearest(&h, None), Some(0));
        assert_eq!(nearest(&h, Some(5..=5)), Some(1));
        assert_eq!(nearest(&h, Some(6..=6)), Some(3));
        assert_eq!(nearest(&h, Some(10..=10)), Some(0));
        assert_eq!(nearest(&[], Some(1..=1)), None);
    }

    #[test]
    fn steps_go_on_from_the_current_match_and_wrap() {
        let h = hits(&[2, 5, 5, 9]);
        assert_eq!(step(&h, Some(1), Some(5..=5), Step::Next), Some(2));
        assert_eq!(step(&h, Some(2), Some(5..=5), Step::Next), Some(3));
        assert_eq!(step(&h, Some(3), Some(9..=9), Step::Next), Some(0));
        assert_eq!(step(&h, Some(0), Some(2..=2), Step::Previous), Some(3));
        assert_eq!(step(&h, Some(2), Some(5..=5), Step::Previous), Some(1));
        assert_eq!(step(&[], Some(0), Some(0..=0), Step::Next), None);
    }

    #[test]
    fn steps_after_the_cursor_moved_start_from_its_row() {
        let h = hits(&[2, 5, 5, 9]);
        // The cursor left the current match's row for row 6.
        assert_eq!(step(&h, Some(0), Some(6..=6), Step::Next), Some(3));
        assert_eq!(step(&h, Some(0), Some(6..=6), Step::Previous), Some(2));
        // On a row with a match but no current: past it.
        assert_eq!(step(&h, None, Some(5..=5), Step::Next), Some(3));
        assert_eq!(step(&h, None, Some(5..=5), Step::Previous), Some(0));
        // Past either end: wrap.
        assert_eq!(step(&h, None, Some(9..=9), Step::Next), Some(0));
        assert_eq!(step(&h, None, Some(1..=1), Step::Previous), Some(3));
        // An instruction's label row and its own row are one place.
        assert_eq!(step(&h, Some(1), Some(4..=5), Step::Next), Some(2));
        assert_eq!(step(&h, None, Some(4..=5), Step::Next), Some(3));
        assert_eq!(step(&h, None, Some(5..=6), Step::Previous), Some(0));
        // No cursor: the ends.
        assert_eq!(step(&h, None, None, Step::Next), Some(0));
        assert_eq!(step(&h, None, None, Step::Previous), Some(3));
    }

    #[test]
    fn reveal_scrolls_only_an_axis_out_of_view() {
        let view = vec2(400.0, 300.0);
        let at = Vec2::new(0.0, 170.0);
        // Rows 10 and 20 (17 pt) under an offset of 170: both in view.
        assert_eq!(
            reveal_offset(at, view, 170.0, 17.0, 0.0..40.0),
            (None, None)
        );
        assert_eq!(
            reveal_offset(at, view, 340.0, 17.0, 0.0..40.0),
            (None, None)
        );
        // Above or below: a third of the way down.
        assert_eq!(
            reveal_offset(at, view, 85.0, 17.0, 0.0..40.0),
            (Some(0.0), None)
        );
        assert_eq!(
            reveal_offset(at, view, 1700.0, 17.0, 0.0..40.0),
            (Some(1600.0), None)
        );
        // Past the right edge: just enough, with a margin.
        assert_eq!(
            reveal_offset(at, view, 170.0, 17.0, 600.0..640.0),
            (None, Some(280.0))
        );
        // Wider than the view: its start.
        assert_eq!(
            reveal_offset(at, view, 170.0, 17.0, 600.0..1100.0),
            (None, Some(560.0))
        );
        // Left of a scrolled view: back to the left edge.
        assert_eq!(
            reveal_offset(Vec2::new(300.0, 170.0), view, 170.0, 17.0, 100.0..140.0),
            (None, Some(0.0))
        );
    }

    #[test]
    fn find_scrolls_sideways_only_as_far_as_needed_and_back() {
        let view = vec2(400.0, 300.0);
        // A match at the end of a long line (char 120 of 8 pt glyphs).
        let long = 960.0..1000.0;
        let (_, x) = reveal_offset(Vec2::ZERO, view, 0.0, 17.0, long.clone());
        assert_eq!(x, Some(640.0), "the end in view with a margin, no further");
        // Further along the same line, still in view: back as far as the
        // match allows, not a jump.
        let (_, x) = reveal_offset(Vec2::new(640.0, 0.0), view, 0.0, 17.0, 900.0..940.0);
        assert_eq!(x, Some(580.0));
        let (_, x) = reveal_offset(Vec2::new(580.0, 0.0), view, 0.0, 17.0, 900.0..940.0);
        assert_eq!(x, None, "where it is already");
        // The next match on a short line: all the way back.
        let (_, x) = reveal_offset(Vec2::new(640.0, 0.0), view, 17.0, 17.0, 32.0..72.0);
        assert_eq!(x, Some(0.0));

        // Closing the bar puts the view back where find found it.
        let ctx = Context::default();
        let run = |open: bool, offset: f32, moved: Option<f32>| {
            let mut out = None;
            ctx.run_ui(Default::default(), |ui| {
                out = sideways(ui, open, offset, moved);
            })
            .textures_delta
            .clear();
            out
        };
        assert_eq!(run(true, 24.0, Some(640.0)), Some(640.0));
        assert_eq!(run(true, 640.0, None), None);
        assert_eq!(run(true, 640.0, Some(580.0)), Some(580.0));
        // The scroll area held it a little short of the end.
        assert_eq!(run(true, 571.0, None), None);
        assert_eq!(run(false, 571.0, None), Some(24.0), "back where it was");
        assert_eq!(run(false, 24.0, None), None, "once");
        // Scrolled by hand after find moved: left where the user put it.
        run(true, 0.0, Some(640.0));
        run(true, 640.0, None);
        assert_eq!(run(false, 300.0, None), None);
    }

    #[test]
    fn summary_labels() {
        let s = |total, current, capped| Summary {
            generation: 0,
            total,
            current,
            capped,
        };
        assert_eq!(s(0, None, false).label(), "No matches");
        assert_eq!(s(1, None, false).label(), "1 match");
        assert_eq!(s(12, None, false).label(), "12 matches");
        assert_eq!(s(12, Some(2), false).label(), "3 of 12");
        assert_eq!(s(1234, Some(0), false).label(), "1 of 1,234");
        assert_eq!(s(MAX_HITS, Some(0), true).label(), "1 of 100,000+");
    }

    #[test]
    fn rows_report_their_marks_and_the_current_one() {
        let m = Matches {
            hits: Arc::new(vec![
                Hit {
                    row: 1,
                    range: 0..2,
                },
                Hit {
                    row: 3,
                    range: 1..2,
                },
                Hit {
                    row: 3,
                    range: 4..6,
                },
            ]),
            current: Some(2),
            moved_to: None,
        };
        assert_eq!(m.on_row(0).count(), 0);
        assert_eq!(m.on_row(1).collect::<Vec<_>>(), [(0..2, false)]);
        assert_eq!(
            m.on_row(3).collect::<Vec<_>>(),
            [(1..2, false), (4..6, true)]
        );
    }

    #[test]
    fn a_new_query_moves_to_the_nearest_match_and_steps_move_on() {
        let ctx = Context::default();
        let rows = ["one", "two 0x68", "three", "0x68 0x68"];
        let find = |m: &Matcher| find_all(m, rows.iter().enumerate().map(|(i, r)| (i, *r)));
        let query = |generation, step| Query {
            matcher: Arc::new(matcher("0x68", false, false)),
            generation,
            step,
        };
        let mut out = Vec::new();
        let mut run = |q: Query, cursor: Option<usize>| {
            ctx.run_ui(Default::default(), |ui| {
                let m = matches(ui, &q, 7u64, cursor.map(|r| r..=r), find);
                out.push((
                    m.current,
                    m.moved_to.map(|h| h.row),
                    summary(ui, q.generation),
                ));
            })
            .textures_delta
            .clear();
        };
        run(query(1, None), Some(2));
        run(query(1, None), Some(3));
        run(query(1, Some(Step::Next)), Some(3));
        run(query(1, Some(Step::Next)), Some(3));
        run(query(2, None), Some(0));
        assert_eq!(out[0].0, Some(1), "first at or after line 2");
        assert_eq!(out[0].1, Some(3));
        assert_eq!(out[0].2.map(|s| s.label()), Some("2 of 3".into()));
        assert_eq!(out[1].1, None, "no move without a step");
        assert_eq!(out[2].0, Some(2));
        assert_eq!(out[2].2.map(|s| s.label()), Some("3 of 3".into()));
        assert_eq!(out[3].0, Some(0), "wraps to the first");
        assert_eq!(out[3].1, Some(1));
        assert_eq!(out[4].0, Some(0), "a new generation starts again");
        assert_eq!(summary_for(&ctx, 1), None);
    }

    fn summary_for(ctx: &Context, generation: u64) -> Option<Summary> {
        let mut found = None;
        ctx.run_ui(Default::default(), |ui| found = summary(ui, generation))
            .textures_delta
            .clear();
        found
    }
}
