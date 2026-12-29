//! The widget kit: the only place chrome is built.
//!
//! - Headers: [`pane_header`], [`pane_header_with`], [`subheader`], [`rule`].
//! - Tabs: [`tab_row`] with [`TabVariant::File`], [`TabVariant::View`] and
//!   [`TabVariant::Sub`]; [`paint_tab`] for strips that draw their own
//!   cells; [`sub_tab`] for one sub tab; [`fit_tabs`] for the stable
//!   overflow (a fixed prefix, the active overflowed tab in the "»" cell).
//! - Tables: [`table`], [`column_header`], [`cell`], [`addr_cell`],
//!   [`num_cell`], [`empty_state`], [`wants_more`].
//! - Code: [`code_row`], [`code_row_height`], [`code_frame`].
//! - Buttons: [`action`], [`small_action`], [`primary`], [`icon_button`],
//!   [`action_with_hint`]; [`nav_arrow`] and [`nav_chevron`] for the
//!   toolbar's history; [`focus_ring`], [`elided`], [`count_badge`].
//! - Dialogs: [`dialog`] (placed under the toolbar), [`dialog_header`]
//!   (Escape closes the front dialog only), [`dialog_buttons`]
//!   ([Cancel][Primary], Enter runs Primary).
//! - [`flash`]: a short notice ("Copied") that fades by itself.
//!
//! Every self-painted widget reports itself through `widget_info`.

use egui::{
    Align, Align2, Button, Color32, Context, FontId, Frame, Id, InnerResponse, Key, Layout,
    Modifiers, Order, Pos2, Rect, Response, RichText, Role, Sense, Stroke, StrokeKind, Ui, Vec2,
    WidgetInfo, pos2, vec2,
};

use super::{fonts, palette, text, tokens};
use crate::i18n;

// ---- Rules and headers -----------------------------------------------------

/// A 1px horizontal rule across the available width, with no spacing
/// (never `ui.separator()`).
pub fn rule(ui: &mut Ui) {
    rule_colored(ui, palette().line);
}

/// A rule in a given colour (`focus` under a focused pane's header).
pub fn rule_colored(ui: &mut Ui, color: Color32) {
    let (rect, _) =
        ui.allocate_exact_size(vec2(ui.available_width(), tokens::HAIRLINE), Sense::hover());
    ui.painter().hline(
        rect.x_range(),
        rect.center().y,
        Stroke::new(tokens::HAIRLINE, color),
    );
}

/// A vertical 1px divider the height of the current row.
pub fn vrule(ui: &mut Ui) {
    let height = ui.available_height().min(tokens::INTERACT_H);
    let (rect, _) = ui.allocate_exact_size(vec2(tokens::HAIRLINE, height), Sense::hover());
    ui.painter().vline(
        rect.center().x,
        rect.y_range(),
        Stroke::new(tokens::HAIRLINE, palette().line),
    );
}

/// A pane header: HEADER title, then CAPTION meta, over a 1px rule.
/// Returns the title's response.
pub fn pane_header(ui: &mut Ui, title: &str, meta: &str) -> Response {
    pane_header_with(ui, title, meta, false, |_| ()).0
}

/// [`pane_header`] with right-aligned small actions; a focused pane draws
/// its rule in `focus`.
pub fn pane_header_with<R>(
    ui: &mut Ui,
    title: &str,
    meta: &str,
    focused: bool,
    actions: impl FnOnce(&mut Ui) -> R,
) -> (Response, R) {
    let width = ui.available_width();
    let inner = ui.allocate_ui_with_layout(
        vec2(width, tokens::HEADER_H),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_min_size(vec2(width, tokens::HEADER_H));
            let title = ui.label(text::header(title));
            if !meta.is_empty() {
                ui.label(text::caption(meta));
            }
            let actions = ui
                .with_layout(Layout::right_to_left(Align::Center), actions)
                .inner;
            (title, actions)
        },
    );
    rule_colored(
        ui,
        if focused {
            palette().focus
        } else {
            palette().line
        },
    );
    inner.inner
}

/// A group inside a pane: SUBHEADER text, no rule. Also the title of a
/// collapsing section: `CollapsingHeader::new(theme::text::subheader(..))`.
pub fn subheader(ui: &mut Ui, title: &str) -> Response {
    ui.label(text::subheader(title))
}

// ---- Tabs ------------------------------------------------------------------

/// The three kinds of tab, one look.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabVariant {
    /// The file strip: 26 pt, UI font, a 3px group stripe.
    File,
    /// The inspector's views: 22 pt, UI font.
    View,
    /// Sections inside a view: 20 pt, CAPTION in text_muted.
    Sub,
}

impl TabVariant {
    pub const fn height(self) -> f32 {
        match self {
            TabVariant::File => tokens::TAB_H,
            TabVariant::View => tokens::VIEW_TAB_H,
            TabVariant::Sub => tokens::SUB_TAB_H,
        }
    }

    pub fn font(self) -> FontId {
        match self {
            TabVariant::File | TabVariant::View => fonts::ui(),
            TabVariant::Sub => fonts::caption(),
        }
    }

    /// Horizontal padding inside the tab, each side.
    pub const fn pad(self) -> f32 {
        match self {
            TabVariant::File => 10.0,
            TabVariant::View => tokens::TAB_PAD_X,
            TabVariant::Sub => tokens::S3,
        }
    }

    /// Text colour for a tab state.
    pub fn text_color(self, look: TabLook) -> Color32 {
        if look.selected {
            palette().text_strong
        } else if look.hovered {
            palette().text
        } else {
            match self {
                TabVariant::File | TabVariant::View => palette().text_muted,
                TabVariant::Sub => palette().text_muted,
            }
        }
    }
}

/// The state a tab cell is painted in.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TabLook {
    pub selected: bool,
    pub hovered: bool,
    pub focused: bool,
    /// A group or tag colour along the bottom edge (File tabs).
    pub stripe: Option<Color32>,
}

/// Paint a tab cell's background and markers (not its text): the active
/// tab has a lighter fill, a 2px `text_strong` top line and 1px edges, no
/// bottom rule; others a hover fill, a short right divider and the bottom
/// rule. Never a filled selection box, never colour-only.
pub fn paint_tab(painter: &egui::Painter, rect: Rect, look: TabLook) {
    let hair = Stroke::new(tokens::HAIRLINE, palette().line);
    if look.selected {
        painter.rect_filled(rect, 0.0, palette().active_fill);
        painter.rect_filled(
            Rect::from_min_size(rect.min, vec2(rect.width(), tokens::ACTIVE_LINE)),
            0.0,
            palette().text_strong,
        );
        for x in [rect.left() + 0.5, rect.right() - 0.5] {
            painter.vline(
                x,
                rect.y_range(),
                Stroke::new(tokens::HAIRLINE, palette().line_strong),
            );
        }
    } else {
        if look.hovered {
            painter.rect_filled(rect.shrink2(vec2(0.0, 0.5)), 0.0, palette().hover);
        }
        painter.hline(rect.x_range(), rect.bottom() - 0.5, hair);
        painter.vline(rect.right() - 0.5, rect.y_range().shrink(5.0), hair);
    }
    if let Some(color) = look.stripe {
        painter.rect_filled(
            Rect::from_min_max(pos2(rect.left(), rect.bottom() - tokens::STRIPE), rect.max),
            0.0,
            color,
        );
    }
    if look.focused {
        paint_focus(painter, rect);
    }
}

/// How many leading tabs stay in place in `available` points: all of them
/// when they fit, otherwise the longest prefix that leaves room for the
/// "»" cell at its widest (`cells[i]` is the cell naming tab `i`). The
/// active tab never changes this, so tabs never move, and an overflowed
/// active tab always fits in the cell.
pub fn fit_tabs(widths: &[f32], cells: &[f32], available: f32) -> usize {
    if widths.iter().sum::<f32>() <= available {
        return widths.len();
    }
    (0..widths.len())
        .rev()
        .find(|&k| {
            let cell = cells[k..]
                .iter()
                .copied()
                .fold(tokens::OVERFLOW_W, f32::max);
            widths[..k].iter().sum::<f32>() + cell <= available
        })
        .unwrap_or(0)
}

/// The tabs shown in place, `0..k` (see [`fit_tabs`]), when each "»"
/// cell is its tab plus the "» " mark. `_active` does not change them.
pub fn fit_view_tabs(widths: &[f32], _active: usize, available: f32) -> Vec<usize> {
    let cells: Vec<f32> = widths.iter().map(|w| w + tokens::OVERFLOW_W).collect();
    (0..fit_tabs(widths, &cells, available)).collect()
}

/// A row of tabs with a 1px rule under it. Tabs that do not fit are in a
/// "»" menu; an active one among them is named in the "»" cell, marked
/// active. Returns the tab picked this frame.
pub fn tab_row<T: Copy + PartialEq>(
    ui: &mut Ui,
    id: impl egui::AsIdSalt,
    variant: TabVariant,
    tabs: &[(T, &str)],
    active: T,
) -> Option<T> {
    let base = ui.make_persistent_id(id);
    let font = variant.font();
    let height = variant.height();
    let pad = variant.pad();
    let widths: Vec<f32> = tabs
        .iter()
        .map(|(_, label)| (text_width(ui, i18n::tr(label), &font) + 2.0 * pad).ceil())
        .collect();
    let cells: Vec<f32> = tabs
        .iter()
        .map(|(_, label)| {
            (text_width(ui, &format!("» {}", i18n::tr(label)), &font) + 2.0 * pad).ceil()
        })
        .collect();
    let active_index = tabs.iter().position(|(tab, _)| *tab == active);
    let available = ui.available_width();
    let shown = fit_tabs(&widths, &cells, available);
    let (row, _) = ui.allocate_exact_size(vec2(available, height), Sense::hover());
    let painter = ui.painter_at(row);
    painter.hline(
        row.x_range(),
        row.bottom() - 0.5,
        Stroke::new(tokens::HAIRLINE, palette().line),
    );
    let mut picked = None;
    let mut x = row.left();
    for (index, (tab, label)) in tabs.iter().enumerate().take(shown) {
        let rect = Rect::from_min_size(pos2(x, row.top()), vec2(widths[index], height));
        x += widths[index];
        let response = ui.interact(rect, base.with(index), Sense::click());
        let look = TabLook {
            selected: Some(index) == active_index,
            hovered: response.hovered(),
            focused: response.has_focus(),
            stripe: None,
        };
        paint_tab(&painter, rect, look);
        paint_label(
            &painter,
            rect,
            i18n::tr(label),
            &font,
            variant.text_color(look),
            pad,
        );
        report_tab(ui, &response, i18n::tr(label), look.selected);
        if response.clicked() {
            picked = Some(*tab);
        }
    }
    if shown < tabs.len() {
        let overflowed_active = active_index.filter(|&index| index >= shown);
        let rect = Rect::from_min_max(pos2(x, row.top()), pos2(row.right(), row.bottom()));
        let label = match overflowed_active {
            Some(index) => format!("» {}", i18n::tr(tabs[index].1)),
            None => "»".to_owned(),
        };
        let natural = (text_width(ui, &label, &font) + 2.0 * pad).ceil();
        let rect = Rect::from_min_size(
            rect.min,
            vec2(
                natural.max(tokens::OVERFLOW_W).min(rect.width().max(0.0)),
                height,
            ),
        );
        let response = ui
            .interact(rect, base.with("more"), Sense::click())
            .on_hover_text("More views");
        let look = TabLook {
            selected: overflowed_active.is_some(),
            hovered: response.hovered(),
            focused: response.has_focus(),
            stripe: None,
        };
        paint_tab(&painter, rect, look);
        paint_label(
            &painter,
            rect,
            &label,
            &font,
            variant.text_color(look),
            pad.min(6.0),
        );
        report_tab(ui, &response, "More views", look.selected);
        egui::Popup::menu(&response).show(|ui| {
            for (index, (tab, label)) in tabs.iter().enumerate().skip(shown) {
                let selected = Some(index) == active_index;
                if ui
                    .add(Button::selectable(selected, text::ui(*label)))
                    .clicked()
                {
                    picked = Some(*tab);
                    ui.close();
                }
            }
        });
    }
    picked
}

/// One sub tab (Sub variant) in a horizontal row of them. Selected state
/// is drawn with the active marker and reported to accessibility.
pub fn sub_tab(ui: &mut Ui, selected: bool, label: &str) -> Response {
    let label = i18n::tr(label);
    let variant = TabVariant::Sub;
    let font = variant.font();
    let pad = variant.pad();
    let width = (text_width(ui, label, &font) + 2.0 * pad).ceil();
    let (rect, response) = ui.allocate_exact_size(vec2(width, variant.height()), Sense::click());
    if ui.is_rect_visible(rect) {
        let look = TabLook {
            selected,
            hovered: response.hovered(),
            focused: response.has_focus(),
            stripe: None,
        };
        let painter = ui.painter_at(rect);
        paint_tab(&painter, rect, look);
        paint_label(&painter, rect, label, &font, variant.text_color(look), pad);
    }
    report_tab(ui, &response, label, selected);
    response
}

fn report_tab(ui: &Ui, response: &Response, label: &str, selected: bool) {
    let enabled = ui.is_enabled();
    response.widget_info(|| WidgetInfo::selected(Role::Tab, enabled, selected, label));
    ui.ctx()
        .accesskit_node_builder(response.id, |node| node.set_selected(selected));
}

fn text_width(ui: &Ui, label: &str, font: &FontId) -> f32 {
    ui.painter()
        .layout_no_wrap(label.to_owned(), font.clone(), Color32::WHITE)
        .size()
        .x
}

/// A single-line label inside `rect`, cut with "…" if it does not fit.
fn paint_label(
    painter: &egui::Painter,
    rect: Rect,
    label: &str,
    font: &FontId,
    color: Color32,
    pad: f32,
) {
    let mut job = egui::text::LayoutJob::simple_singleline(label.to_owned(), font.clone(), color);
    job.wrap = egui::text::TextWrapping::truncate_at_width((rect.width() - 2.0 * pad).max(0.0));
    let galley = painter.layout_job(job);
    // Centred on the cell, a half point low so cap height sits centred.
    let y = (rect.center().y - galley.size().y / 2.0 + 0.5).round();
    painter.galley(pos2(rect.left() + pad, y), galley, color);
}

// ---- Tables ----------------------------------------------------------------

/// A table in the classic look: ROW pitch (rows use [`tokens::ROW`]), no
/// striping, hover and select fills, CAPTION headers over a 1px rule (from
/// the installed visuals), resizable columns, clickable rows.
pub fn table(ui: &mut Ui, id_salt: impl egui::AsIdSalt) -> egui_extras::TableBuilder<'_> {
    egui_extras::TableBuilder::new(ui)
        .id_salt(id_salt)
        .striped(false)
        .resizable(true)
        .sense(Sense::click())
        .cell_layout(Layout::left_to_right(Align::Center))
        .auto_shrink([false, false])
}

/// Which column a table is sorted by.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sort {
    pub column: usize,
    pub descending: bool,
}

impl Sort {
    /// A click on `column`'s header: sort by it, or flip the direction.
    pub fn toggle(&mut self, column: usize) {
        if self.column == column {
            self.descending = !self.descending;
        } else {
            *self = Sort {
                column,
                descending: false,
            };
        }
    }
}

/// A column header: CAPTION in text_muted, right-aligned for numbers, with
/// ▲/▼ when the table is sorted by it. Clicking toggles `sort`.
pub fn column_header(
    ui: &mut Ui,
    label: &str,
    column: usize,
    sort: Option<&mut Sort>,
    numeric: bool,
) -> Response {
    let sorted = sort
        .as_ref()
        .filter(|sort| sort.column == column)
        .map(|sort| sort.descending);
    let shown = match sorted {
        Some(false) => format!("{label} ▲"),
        Some(true) => format!("{label} ▼"),
        None => label.to_owned(),
    };
    let layout = if numeric {
        Layout::right_to_left(Align::Center)
    } else {
        Layout::left_to_right(Align::Center)
    };
    let sortable = sort.is_some();
    let response = ui
        .with_layout(layout, |ui| {
            ui.add(
                egui::Label::new(text::caption(shown))
                    .truncate()
                    .sense(if sortable {
                        Sense::click()
                    } else {
                        Sense::hover()
                    }),
            )
        })
        .inner;
    if let Some(sort) = sort
        && response.clicked()
    {
        sort.toggle(column);
    }
    if sortable {
        response.on_hover_text(format!("Sort by {}", label.to_lowercase()))
    } else {
        response
    }
}

/// A text cell: cut with "…", the full text on hover.
pub fn cell(ui: &mut Ui, text: impl Into<RichText>) -> Response {
    ui.add(egui::Label::new(text.into()).truncate().selectable(false))
}

/// An address cell: CODE in `observed`, bare hex zero-padded to `width`.
pub fn addr_cell(ui: &mut Ui, addr: u64, width: usize) -> Response {
    cell(
        ui,
        text::code(text::addr_col(addr, width)).color(palette().observed),
    )
}

/// A number, right-aligned, with thousands separators.
pub fn num_cell(ui: &mut Ui, n: u64) -> Response {
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        cell(ui, text::code(text::grouped(n)))
    })
    .inner
}

/// An empty table or list: one CAPTION line and an optional action.
/// True when the action was clicked.
pub fn empty_state(ui: &mut Ui, message: &str, action_label: Option<&str>) -> bool {
    let mut clicked = false;
    ui.horizontal(|ui| {
        ui.label(text::caption(message));
        if let Some(label) = action_label {
            clicked = ui.add(small_action(label)).clicked();
        }
    });
    clicked
}

/// Whether a paged table should fetch more: the last visible row is within
/// [`tokens::PREFETCH_ROWS`] of the loaded end and more are known to exist
/// (an unknown total counts as more).
pub fn wants_more(last_visible_row: usize, loaded: usize, total: Option<usize>) -> bool {
    let more = total.is_none_or(|total| loaded < total);
    more && last_visible_row + tokens::PREFETCH_ROWS >= loaded
}

// ---- Code rows -------------------------------------------------------------

/// The state of one code row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RowState {
    pub selected: bool,
    /// Synced from another view, or a token occurrence.
    pub highlighted: bool,
    pub hovered: bool,
    /// The cursor row of its pane.
    pub cursor: bool,
    /// Whether its pane has keyboard focus.
    pub pane_focused: bool,
}

/// Paint a code row's background: select, then highlight, then hover
/// fills; a 1px focus outline only on the cursor row of the focused pane.
/// The one painter for pseudocode, disassembly, IR, hex and graph lines.
pub fn code_row(painter: &egui::Painter, rect: Rect, state: RowState) {
    let fill = if state.selected {
        Some(palette().select)
    } else if state.highlighted {
        Some(palette().highlight)
    } else if state.hovered {
        Some(palette().hover)
    } else {
        None
    };
    if let Some(fill) = fill {
        painter.rect_filled(rect, 0.0, fill);
    }
    if state.cursor && state.pane_focused {
        paint_focus(painter, rect);
    }
}

/// The height of one code row at the current code size.
pub fn code_row_height(ui: &Ui) -> f32 {
    ui.text_style_height(&egui::TextStyle::Monospace) + tokens::CODE_ROW_EXTRA
}

/// The frame of a code or listing surface: `bg_code`, flush with the pane.
pub fn code_frame() -> Frame {
    Frame::NONE.fill(palette().bg_code)
}

// ---- Buttons ---------------------------------------------------------------

/// A frameless action (toolbar, dialogs, rows): UI text.
pub fn action(label: &str) -> Button<'static> {
    Button::new(text::ui(label)).frame_when_inactive(false)
}

/// A small frameless action in headers and rows: CAPTION text.
pub fn small_action(label: &str) -> Button<'static> {
    Button::new(RichText::new(i18n::tr(label)).text_style(egui::TextStyle::Small))
        .frame_when_inactive(false)
        .small()
}

/// The primary action of a dialog has a solid fill at rest.
pub fn primary(label: &str) -> Button<'static> {
    Button::new(text::ui(label).color(palette().text_strong))
        .fill(palette().select)
        .stroke(Stroke::NONE)
        .corner_radius(tokens::S2)
}

/// Keep confirmations legible at high zoom without hiding a long path.
pub fn confirmation(ui: &mut Ui, title: &str) {
    let width = (ui.ctx().content_rect().width() - 2.0 * tokens::S6).clamp(180.0, 360.0);
    ui.set_width(width);
    ui.spacing_mut().button_padding = vec2(tokens::S4, tokens::S2);
    ui.add_space(tokens::S3);
    ui.label(text::title(title));
    ui.add_space(tokens::S4);
}

/// A frameless icon button; the tooltip is required and is also its name
/// for accessibility.
pub fn icon_button(ui: &mut Ui, icon: &str, tooltip: &str) -> Response {
    let enabled = ui.is_enabled();
    let response = ui.add(
        Button::new(RichText::new(icon).text_style(egui::TextStyle::Button))
            .frame_when_inactive(false),
    );
    response.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, tooltip));
    focus_ring(ui, &response);
    response
        .on_hover_text(tooltip)
        .on_disabled_hover_text(tooltip)
}

/// An action with its shortcut in the tooltip, and a reason when it is
/// disabled (shown on hover, which egui hides for disabled widgets unless
/// set). A status is a label, never a disabled button.
pub fn action_with_hint(
    ui: &mut Ui,
    label: &str,
    shortcut: Option<egui::KeyboardShortcut>,
    disabled_reason: Option<&str>,
) -> Response {
    let hint = match shortcut {
        Some(shortcut) => format!("{label} ({})", text::key_hint(shortcut)),
        None => label.to_owned(),
    };
    let enabled = disabled_reason.is_none();
    let response = ui.add_enabled(enabled, action(label));
    focus_ring(ui, &response);
    let disabled = match disabled_reason {
        Some(reason) => format!("{hint}: {reason}"),
        None => hint.clone(),
    };
    response
        .on_hover_text(hint)
        .on_disabled_hover_text(disabled)
}

/// Which way a [`nav_arrow`] points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arrow {
    Back,
    Forward,
}

/// The colour of a [`nav_arrow`]: the green, lighter on hover, darker
/// while pressed, the disabled grey when it cannot go anywhere.
pub fn nav_arrow_color(enabled: bool, hovered: bool, pressed: bool) -> Color32 {
    match (enabled, pressed, hovered) {
        (false, _, _) => palette().nav_arrow_disabled,
        (true, true, _) => palette().nav_arrow_pressed,
        (true, false, true) => palette().nav_arrow_hover,
        (true, false, false) => palette().nav_arrow,
    }
}

/// A history arrow (Back, Forward) as IDA and Ghidra draw them: a filled
/// vector arrow in a square cell the height of a row, so it stays crisp
/// at any zoom. `label` is its accessible name; the tooltip is the label
/// with its shortcut, and with `disabled_reason` when it is disabled. A
/// right-click is reported on the response (its history menu).
pub fn nav_arrow(
    ui: &mut Ui,
    arrow: Arrow,
    label: &str,
    shortcut: Option<egui::KeyboardShortcut>,
    disabled_reason: Option<&str>,
) -> Response {
    let enabled = disabled_reason.is_none();
    let side = ui.spacing().interact_size.y;
    let response = ui
        .add_enabled_ui(enabled, |ui| {
            ui.allocate_exact_size(vec2(side, side), Sense::click()).1
        })
        .inner;
    if ui.is_rect_visible(response.rect) {
        let painter = ui.painter();
        let hovered = enabled && response.hovered();
        let pressed = enabled && response.is_pointer_button_down_on();
        if hovered || pressed {
            painter.rect_filled(response.rect, 0.0, palette().hover);
        }
        paint_arrow(
            painter,
            response.rect,
            arrow,
            nav_arrow_color(enabled, hovered, pressed),
        );
    }
    response.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, label));
    focus_ring(ui, &response);
    let hint = match shortcut {
        Some(shortcut) => format!("{label} ({})", text::key_hint(shortcut)),
        None => label.to_owned(),
    };
    let disabled = match disabled_reason {
        Some(reason) => format!("{hint}: {reason}"),
        None => hint.clone(),
    };
    response
        .on_hover_text(format!("{hint}\nRight-click for the history"))
        .on_disabled_hover_text(disabled)
}

/// The arrow of [`nav_arrow`] in `rect`: a triangular head and a shaft,
/// two convex shapes in one colour.
fn paint_arrow(painter: &egui::Painter, rect: Rect, arrow: Arrow, color: Color32) {
    let side = rect.height().min(rect.width());
    let inset = (side * 0.18).round();
    let left = rect.left() + inset;
    let right = rect.right() - inset;
    let mid = rect.center().y;
    let head = ((right - left) * 0.5).round();
    let half = (side * 0.32).round();
    let shaft = (side * 0.11).max(1.0);
    let (tip, base, tail) = match arrow {
        Arrow::Back => (left, left + head, right),
        Arrow::Forward => (right, right - head, left),
    };
    painter.add(egui::Shape::convex_polygon(
        vec![
            pos2(tip, mid),
            pos2(base, mid - half),
            pos2(base, mid + half),
        ],
        color,
        Stroke::NONE,
    ));
    // The shaft runs into the head by half a point, so no seam shows.
    let into = if arrow == Arrow::Back { 0.5 } else { -0.5 };
    painter.rect_filled(
        Rect::from_two_pos(pos2(base - into, mid - shaft), pos2(tail, mid + shaft)),
        0.0,
        color,
    );
}

/// The narrow ▾ beside a [`nav_arrow`] that opens its history list (as
/// IDA's toolbar has). `label` names it for accessibility and its
/// tooltip.
pub fn nav_chevron(ui: &mut Ui, label: &str, enabled: bool) -> Response {
    let height = ui.spacing().interact_size.y;
    let response = ui
        .add_enabled_ui(enabled, |ui| {
            ui.allocate_exact_size(vec2(tokens::S4 + tokens::S1, height), Sense::click())
                .1
        })
        .inner;
    if ui.is_rect_visible(response.rect) {
        let painter = ui.painter();
        let hovered = enabled && response.hovered();
        if hovered {
            painter.rect_filled(response.rect, 0.0, palette().hover);
        }
        let color = match (enabled, hovered) {
            (false, _) => palette().text_disabled,
            (true, true) => palette().text_strong,
            (true, false) => palette().text_muted,
        };
        let c = response.rect.center();
        let w = tokens::S1 + 0.5;
        painter.add(egui::Shape::convex_polygon(
            vec![
                pos2(c.x - w, c.y - w * 0.5),
                pos2(c.x + w, c.y - w * 0.5),
                pos2(c.x, c.y + w * 0.75),
            ],
            color,
            Stroke::NONE,
        ));
    }
    response.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, label));
    focus_ring(ui, &response);
    response.on_hover_text(label).on_disabled_hover_text(label)
}

/// A 1px `focus` outline inside a focused widget.
pub fn focus_ring(ui: &Ui, response: &Response) {
    if response.has_focus() {
        paint_focus(ui.painter(), response.rect);
    }
}

fn paint_focus(painter: &egui::Painter, rect: Rect) {
    painter.rect_stroke(
        rect,
        0.0,
        Stroke::new(tokens::HAIRLINE, palette().focus),
        StrokeKind::Inside,
    );
}

/// A label cut with "…" at the available width; the full text on hover.
pub fn elided(ui: &mut Ui, text: impl Into<RichText>) -> Response {
    cell(ui, text)
}

/// A count badge: CAPTION digits in a 1px frame of `color`.
pub fn count_badge(ui: &mut Ui, n: usize, color: Color32) -> Response {
    let label = text::grouped(n as u64);
    let galley = ui
        .painter()
        .layout_no_wrap(label.clone(), fonts::caption(), color);
    let size = vec2(galley.size().x + 2.0 * tokens::S2, 14.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::hover());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect_stroke(
            rect,
            0.0,
            Stroke::new(tokens::HAIRLINE, color),
            StrokeKind::Inside,
        );
        painter.galley(
            pos2(
                rect.left() + tokens::S2,
                (rect.center().y - galley.size().y / 2.0).round(),
            ),
            galley,
            color,
        );
    }
    response.widget_info(|| WidgetInfo::labeled(Role::Label, true, &label));
    response
}

// ---- Dialogs ---------------------------------------------------------------

const CHROME_BOTTOM: &str = "theme.chrome_bottom";

/// Record where the toolbar and tab strip end this frame, so dialogs open
/// below them. Call after the top panels.
pub fn set_chrome_bottom(ctx: &Context, y: f32) {
    ctx.data_mut(|data| data.insert_temp(Id::unique(CHROME_BOTTOM), y));
}

/// The bottom of the toolbar and tab strip, or the top of the window.
pub fn chrome_bottom(ctx: &Context) -> f32 {
    ctx.data(|data| data.get_temp::<f32>(Id::unique(CHROME_BOTTOM)))
        .unwrap_or_else(|| ctx.content_rect().top())
}

/// A dialog in the classic look: no title bar; its content starts with
/// [`dialog_header`]. It opens centred horizontally with its top 40 pt
/// under the toolbar and tab strip, and never moves over them. It is not
/// resizable (and has no grip) unless the caller allows it for scrolling
/// content.
pub struct Dialog<'open> {
    window: egui::Window<'open>,
}

pub fn dialog<'open>(title: impl Into<String>) -> Dialog<'open> {
    Dialog {
        window: egui::Window::new(title.into())
            .title_bar(false)
            .collapsible(false)
            .resizable(false),
    }
}

impl<'open> Dialog<'open> {
    pub fn open(self, open: &'open mut bool) -> Self {
        Self {
            window: self.window.open(open),
        }
    }

    pub fn id(self, id: Id) -> Self {
        Self {
            window: self.window.id(id),
        }
    }

    /// Only for dialogs whose content scrolls.
    pub fn resizable(self, resizable: bool) -> Self {
        Self {
            window: self.window.resizable(resizable),
        }
    }

    pub fn default_width(self, width: f32) -> Self {
        Self {
            window: self.window.default_width(width),
        }
    }

    pub fn default_size(self, size: impl Into<Vec2>) -> Self {
        Self {
            window: self.window.default_size(size),
        }
    }

    pub fn max_height(self, height: f32) -> Self {
        Self {
            window: self.window.max_height(height),
        }
    }

    pub fn min_width(self, width: f32) -> Self {
        Self {
            window: self.window.min_width(width),
        }
    }

    pub fn show<R>(
        self,
        ctx: &Context,
        add_contents: impl FnOnce(&mut Ui) -> R,
    ) -> Option<InnerResponse<Option<R>>> {
        let content = ctx.content_rect();
        let top = chrome_bottom(ctx);
        let area = Rect::from_min_max(pos2(content.left(), top), content.max);
        self.window
            .pivot(Align2::CENTER_TOP)
            .default_pos(pos2(content.center().x, top + tokens::DIALOG_TOP_GAP))
            .constrain_to(area)
            .show(ctx, add_contents)
    }
}

/// Whether `ui` is in the front dialog: the top visible window, with no
/// modal above it. Outside any window, true when no window is open.
pub fn is_front_dialog(ui: &Ui) -> bool {
    let layer = ui.layer_id();
    ui.ctx().memory(|memory| {
        if memory.top_modal_layer().is_some_and(|modal| modal != layer) {
            return false;
        }
        let areas = memory.areas();
        let front = memory
            .layer_ids()
            .filter(|id| id.order == Order::Middle && areas.is_visible(id))
            .last();
        match front {
            Some(front) => layer == front,
            None => layer.order != Order::Middle,
        }
    })
}

/// The first row of a [`dialog`]: HEADER title on the left, a square ×
/// on the right, a 1px rule under them. True when × was clicked, or when
/// Escape was pressed and this is the front dialog (the key is consumed,
/// so one Escape closes one dialog).
pub fn dialog_header(ui: &mut Ui, title: &str) -> bool {
    let mut close = false;
    ui.horizontal(|ui| {
        ui.set_min_height(tokens::HEADER_H);
        ui.label(text::header(title));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let (rect, response) = ui.allocate_exact_size(vec2(18.0, 18.0), Sense::click());
            let painter = ui.painter();
            if response.hovered() {
                painter.rect_filled(rect, 0.0, palette().line);
            }
            let center = rect.center();
            let r = 3.5;
            let color = if response.hovered() {
                palette().text_strong
            } else {
                palette().text_muted
            };
            let stroke = Stroke::new(1.2, color);
            painter.line_segment([center - Vec2::splat(r), center + Vec2::splat(r)], stroke);
            painter.line_segment([center + vec2(-r, r), center + vec2(r, -r)], stroke);
            focus_ring(ui, &response);
            response.widget_info(|| WidgetInfo::labeled(Role::Button, true, "Close"));
            close = response.on_hover_text("Close (Esc)").clicked();
        });
    });
    rule(ui);
    ui.add_space(tokens::S2);
    let escape = is_front_dialog(ui)
        && ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape));
    close || escape
}

/// The buttons at the foot of a dialog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialogButton {
    Cancel,
    Primary,
}

/// A right-aligned [Cancel][Primary] row under a 1px rule, the same on
/// every platform. Enter runs Primary in the front dialog (unless a text
/// field still holds the keyboard, as a multi-line one does).
pub fn dialog_buttons(
    ui: &mut Ui,
    cancel: &str,
    primary_label: &str,
    primary_enabled: bool,
) -> Option<DialogButton> {
    let keys = is_front_dialog(ui);
    dialog_button_row(ui, cancel, primary_label, primary_enabled, keys)
}

/// [`dialog_buttons`] for a confirmation inside a pane: Enter runs the
/// primary action only while `keys` (the pane has the keyboard and no
/// dialog is in front), so Enter meant for another pane never confirms
/// it. The pane's owner cancels it on Escape.
pub fn confirm_buttons(
    ui: &mut Ui,
    cancel: &str,
    primary_label: &str,
    primary_enabled: bool,
    keys: bool,
) -> Option<DialogButton> {
    let keys = keys && is_front_dialog(ui);
    dialog_button_row(ui, cancel, primary_label, primary_enabled, keys)
}

fn dialog_button_row(
    ui: &mut Ui,
    cancel: &str,
    primary_label: &str,
    primary_enabled: bool,
    keys: bool,
) -> Option<DialogButton> {
    ui.add_space(tokens::S2);
    rule(ui);
    ui.add_space(tokens::S2);
    let mut pressed = None;
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        let primary_response = ui.add_enabled(primary_enabled, primary(primary_label));
        focus_ring(ui, &primary_response);
        if primary_response.clicked() {
            pressed = Some(DialogButton::Primary);
        }
        let cancel_response = ui.add(action(cancel));
        focus_ring(ui, &cancel_response);
        if cancel_response.clicked() {
            pressed = Some(DialogButton::Cancel);
        }
    });
    if pressed.is_none() && primary_enabled && keys {
        let typing = ui.ctx().memory(|memory| memory.focused().is_some())
            && ui.ctx().egui_wants_keyboard_input();
        let enter = ui.input_mut(|input| {
            input.consume_key(Modifiers::COMMAND, Key::Enter)
                || (!typing && input.consume_key(Modifiers::NONE, Key::Enter))
        });
        if enter {
            pressed = Some(DialogButton::Primary);
        }
    }
    pressed
}

// ---- Flash -----------------------------------------------------------------

const FLASH: &str = "theme.flash";

#[derive(Clone)]
struct FlashNotice {
    text: String,
    until: f64,
}

/// Show a short notice ("Copied 0x100007f4") near the bottom of the
/// window; it goes by itself. A later one replaces it.
pub fn flash(ctx: &Context, text: impl Into<String>) {
    let until = ctx.input(|input| input.time) + tokens::FLASH_SECS;
    ctx.data_mut(|data| {
        data.insert_temp(
            Id::unique(FLASH),
            FlashNotice {
                text: text.into(),
                until,
            },
        );
    });
    ctx.request_repaint();
}

/// The notice [`flash`] is showing, if any.
pub fn flash_text(ctx: &Context) -> Option<String> {
    let now = ctx.input(|input| input.time);
    ctx.data(|data| data.get_temp::<FlashNotice>(Id::unique(FLASH)))
        .filter(|notice| notice.until > now)
        .map(|notice| notice.text)
}

const FLASH_DOCKED: &str = "theme.flash.docked";

/// The status bar showed this pass's [`flash`] notice, so the floating
/// notice is not drawn as well. Call in every pass that shows it.
pub fn dock_flash(ctx: &Context) {
    ctx.data_mut(|data| data.insert_temp(Id::unique(FLASH_DOCKED), true));
}

/// Draws the [`flash`] notice at the end of every pass (registered by
/// `theme::install`), unless the status bar showed it ([`dock_flash`]).
pub(super) struct FlashPlugin;

impl egui::Plugin for FlashPlugin {
    fn debug_name(&self) -> &'static str {
        "zword_flash"
    }

    fn on_end_pass(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let Some(notice) = ctx.data(|data| data.get_temp::<FlashNotice>(Id::unique(FLASH))) else {
            return;
        };
        let now = ctx.input(|input| input.time);
        if notice.until <= now {
            ctx.data_mut(|data| data.remove::<FlashNotice>(Id::unique(FLASH)));
            return;
        }
        let docked = ctx.data_mut(|data| data.remove_temp::<bool>(Id::unique(FLASH_DOCKED)));
        if docked == Some(true) {
            ctx.request_repaint_after(std::time::Duration::from_secs_f64(
                (notice.until - now).max(0.0),
            ));
            return;
        }
        let content = ctx.content_rect();
        let anchor = Pos2::new(
            content.center().x,
            content.bottom() - tokens::STATUS_H - tokens::S6,
        );
        egui::Area::new(Id::unique(FLASH).with("area"))
            .order(Order::Tooltip)
            .pivot(Align2::CENTER_BOTTOM)
            .fixed_pos(anchor)
            .interactable(false)
            .show(&ctx, |ui| {
                Frame::NONE
                    .fill(palette().bg_window)
                    .stroke(Stroke::new(tokens::HAIRLINE, palette().line_strong))
                    .inner_margin(egui::Margin::symmetric(tokens::S4 as i8, tokens::S2 as i8))
                    .show(ui, |ui| {
                        let response =
                            ui.label(text::ui(&notice.text).color(palette().text_strong));
                        response
                            .widget_info(|| WidgetInfo::labeled(Role::Status, true, &notice.text));
                    });
            });
        ctx.request_repaint_after(std::time::Duration::from_secs_f64(
            (notice.until - now).max(0.0),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input_with(events: Vec<egui::Event>) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1200.0, 800.0))),
            events,
            ..Default::default()
        }
    }

    fn key(key: Key, modifiers: Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    fn ctx() -> Context {
        let ctx = Context::default();
        super::super::install(&ctx);
        ctx
    }

    #[test]
    fn view_tabs_keep_their_places_when_the_active_one_overflows() {
        let widths = [80.0, 70.0, 60.0, 40.0, 50.0];
        let narrow = [22.0; 5];
        assert_eq!(fit_tabs(&widths, &narrow, 300.0), 5);
        // Not all fit: the prefix that leaves room for a "»" cell.
        assert_eq!(fit_tabs(&widths, &narrow, 200.0), 2);
        // Room is kept for the widest cell that could name an active tab.
        let cells = [90.0, 80.0, 70.0, 50.0, 60.0];
        assert_eq!(fit_tabs(&widths, &cells, 220.0), 2);
        assert_eq!(fit_tabs(&widths, &cells, 200.0), 1);
        for active in 0..widths.len() {
            assert_eq!(fit_view_tabs(&widths, active, 240.0), [0, 1], "{active}");
        }
        assert!(fit_view_tabs(&widths, 3, 10.0).is_empty());
    }

    #[test]
    fn the_overflowed_active_view_shows_in_the_overflow_cell() {
        let ctx = ctx();
        let tabs = [
            (0, "Disassembly"),
            (1, "References"),
            (2, "Strings"),
            (3, "Overview"),
        ];
        let mut out = ctx.run_ui(input_with(vec![]), |ui| {
            ui.set_width(260.0);
            ui.allocate_ui(vec2(260.0, 30.0), |ui| {
                tab_row(ui, "views", TabVariant::View, &tabs, 3);
            });
        });
        out.textures_delta.clear();
        let texts: Vec<String> = out
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        assert!(texts.iter().any(|t| t == "Disassembly"), "{texts:?}");
        assert!(texts.iter().any(|t| t.starts_with("» ")), "{texts:?}");
        assert!(!texts.iter().any(|t| t == "Overview"), "{texts:?}");
    }

    #[test]
    fn two_dialogs_one_escape_closes_only_the_front_one() {
        let ctx = ctx();
        let mut first = true;
        let mut second = true;
        let frame = |events: Vec<egui::Event>, first: &mut bool, second: &mut bool| {
            let mut out = ctx.run_ui(input_with(events), |ui| {
                let ctx = ui.ctx().clone();
                if *first {
                    let mut close = false;
                    dialog("First").show(&ctx, |ui| close = dialog_header(ui, "First"));
                    *first &= !close;
                }
                if *second {
                    let mut close = false;
                    dialog("Second").show(&ctx, |ui| close = dialog_header(ui, "Second"));
                    *second &= !close;
                }
            });
            out.textures_delta.clear();
        };
        frame(vec![], &mut first, &mut second);
        frame(vec![], &mut first, &mut second);
        frame(
            vec![key(Key::Escape, Modifiers::NONE)],
            &mut first,
            &mut second,
        );
        assert!(first, "the back dialog stays");
        assert!(!second, "the front dialog closes");
        frame(vec![], &mut first, &mut second);
        frame(
            vec![key(Key::Escape, Modifiers::NONE)],
            &mut first,
            &mut second,
        );
        assert!(!first);
    }

    #[test]
    fn dialogs_open_under_the_toolbar_centred() {
        let ctx = ctx();
        let mut rect = None;
        for _ in 0..3 {
            let mut out = ctx.run_ui(input_with(vec![]), |ui| {
                set_chrome_bottom(ui.ctx(), 60.0);
                rect = dialog("Settings")
                    .default_width(300.0)
                    .show(ui.ctx(), |ui| {
                        dialog_header(ui, "Settings");
                        ui.label("Body");
                    })
                    .map(|inner| inner.response.rect);
            });
            out.textures_delta.clear();
        }
        let rect = rect.unwrap();
        assert!((rect.top() - 100.0).abs() < 1.0, "{rect:?}");
        assert!((rect.center().x - 600.0).abs() < 2.0, "{rect:?}");
    }

    #[test]
    fn dialog_buttons_run_primary_on_enter() {
        let ctx = ctx();
        let mut pressed = None;
        let mut out = ctx.run_ui(input_with(vec![key(Key::Enter, Modifiers::NONE)]), |ui| {
            pressed = dialog_buttons(ui, "Cancel", "Save", true);
        });
        out.textures_delta.clear();
        assert_eq!(pressed, Some(DialogButton::Primary));
        // Disabled: nothing.
        let mut out = ctx.run_ui(input_with(vec![key(Key::Enter, Modifiers::NONE)]), |ui| {
            pressed = dialog_buttons(ui, "Cancel", "Save", false);
        });
        out.textures_delta.clear();
        assert_eq!(pressed, None);
        // A confirmation in a pane takes Enter only while the pane has the
        // keys.
        for (keys, expected) in [(false, None), (true, Some(DialogButton::Primary))] {
            let mut out = ctx.run_ui(input_with(vec![key(Key::Enter, Modifiers::NONE)]), |ui| {
                pressed = confirm_buttons(ui, "Cancel", "Revert", true, keys);
            });
            out.textures_delta.clear();
            assert_eq!(pressed, expected, "keys {keys}");
        }
        // Cancel sits left of Primary.
        let mut out = ctx.run_ui(input_with(vec![]), |ui| {
            pressed = dialog_buttons(ui, "Cancel", "Save", true);
        });
        let x_of = |label: &str| {
            out.shapes.iter().find_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) if text.galley.text() == label => Some(text.pos.x),
                _ => None,
            })
        };
        assert!(x_of("Cancel").unwrap() < x_of("Save").unwrap());
        out.textures_delta.clear();
    }

    #[test]
    fn sub_tabs_report_selection_and_paint_the_active_line() {
        let ctx = ctx();
        ctx.enable_accesskit();
        let mut out = ctx.run_ui(input_with(vec![]), |ui| {
            ui.horizontal(|ui| {
                sub_tab(ui, false, "Image");
                sub_tab(ui, true, "Imports");
            });
        });
        out.textures_delta.clear();
        let update = out
            .platform_output
            .accesskit_update
            .expect("accesskit tree");
        let selected: Vec<(String, Option<bool>)> = update
            .nodes
            .iter()
            .filter(|(_, node)| node.role() == Role::Tab)
            .map(|(_, node)| {
                (
                    node.label().unwrap_or_default().to_owned(),
                    node.is_selected(),
                )
            })
            .collect();
        assert!(
            selected.contains(&("Imports".to_owned(), Some(true))),
            "{selected:?}"
        );
        assert!(
            selected.contains(&("Image".to_owned(), Some(false))),
            "{selected:?}"
        );
        // One 2pt `text_strong` line on top of the active tab.
        let lines = out
            .shapes
            .iter()
            .filter(|clipped| match &clipped.shape {
                egui::Shape::Rect(rect) => {
                    rect.fill == palette().text_strong
                        && (rect.rect.height() - tokens::ACTIVE_LINE).abs() < 0.01
                }
                _ => false,
            })
            .count();
        assert_eq!(lines, 1);
    }

    #[test]
    fn flash_notices_expire() {
        let ctx = ctx();
        let mut out = ctx.run_ui(input_with(vec![]), |ui| flash(ui.ctx(), "Copied"));
        out.textures_delta.clear();
        assert_eq!(flash_text(&ctx).as_deref(), Some("Copied"));
        let mut late = input_with(vec![]);
        late.time = Some(10.0);
        let mut out = ctx.run_ui(late, |_| {});
        out.textures_delta.clear();
        assert_eq!(flash_text(&ctx), None);
    }

    #[test]
    fn paging_fetches_near_the_end_only() {
        assert!(wants_more(10, 50, Some(500)));
        assert!(!wants_more(10, 500, Some(500)));
        assert!(!wants_more(10, 200, Some(500)));
        assert!(wants_more(140, 200, None));
        let mut sort = Sort::default();
        sort.toggle(0);
        assert!(sort.descending);
        sort.toggle(2);
        assert_eq!(
            sort,
            Sort {
                column: 2,
                descending: false
            }
        );
    }
}
