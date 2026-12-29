// theme-lint: 0
//! The classic look as the views used it before `crate::theme`: a thin
//! shim that re-exports the theme's tokens and helpers under their old
//! names. New code uses `crate::theme` directly; callers move over as their
//! packages restyle them.

use egui::{Button, Color32, Context, Response, RichText, Ui};

use crate::mcp::tools::Status;
use crate::theme::{self, text, tokens, widgets};

pub const HEADER_SIZE: f32 = tokens::HEADER;

/// Fonts, type scale, spacing and colours, in both theme slots.
pub fn install(ctx: &Context) {
    theme::install(ctx);
}

/// A section or dialog header in the classic look: HEADER text on the
/// left, then a 1px rule across the width (no big centred titles).
pub fn header(ui: &mut Ui, title: &str) -> Response {
    let response = ui.label(header_text(title));
    rule(ui);
    response
}

/// A header's text, for headers that share a row with counts or buttons.
pub fn header_text(title: &str) -> RichText {
    text::header(title)
}

/// A dialog: see [`widgets::dialog`] (placed under the toolbar, not
/// resizable unless asked, no grip).
pub fn dialog<'a>(title: impl Into<String>) -> widgets::Dialog<'a> {
    widgets::dialog(title)
}

/// The first row of a [`dialog`]; Escape closes the front dialog only.
pub fn dialog_header(ui: &mut Ui, title: &str) -> bool {
    widgets::dialog_header(ui, title)
}

/// A 1px horizontal rule (never `ui.separator()`).
pub fn rule(ui: &mut Ui) {
    widgets::rule(ui);
}

pub const ACTIVE_LINE_WIDTH: f32 = tokens::ACTIVE_LINE;

/// The view tabs that stay in place: a fixed prefix (see
/// [`widgets::fit_tabs`]).
pub fn fit_view_tabs(widths: &[f32], active: usize, available: f32) -> Vec<usize> {
    widgets::fit_view_tabs(widths, active, available)
}

/// A row of view tabs (View variant). Returns the tab picked.
pub fn view_tabs<T: Copy + PartialEq>(
    ui: &mut Ui,
    id: &str,
    tabs: &[(T, &str)],
    active: T,
) -> Option<T> {
    widgets::tab_row(ui, id, widgets::TabVariant::View, tabs, active)
}

/// "1 agent", "2 agents".
pub fn counted(n: usize, one: &str, many: &str) -> String {
    text::counted(n, one, many)
}

/// A frameless button for an action (toolbar, dialogs, rows): UI text.
pub fn action(label: &str) -> Button<'static> {
    widgets::action(label)
}

/// A small frameless action inside headers and rows: CAPTION text.
pub fn small_action(label: &str) -> Button<'static> {
    widgets::small_action(label)
}

/// A sub tab (Overview, Search and References sections): the Sub variant
/// of the theme's tabs, with the view-tab active marker.
pub fn tab(ui: &mut Ui, selected: bool, label: &str) -> Response {
    widgets::sub_tab(ui, selected, label)
}

pub fn status_color(status: &Status) -> Color32 {
    theme::status_color(status)
}

/// A plain-text status in sentence case ("Partial"), CAPTION size, with ▲
/// when it warns, optionally with a tooltip.
pub fn badge(ui: &mut Ui, prefix: &str, status: &Status, tooltip: &str) -> egui::Response {
    let response = ui.add(badge_label(prefix, status));
    if tooltip.is_empty() {
        response
    } else {
        response.on_hover_text(tooltip)
    }
}

/// The label [`badge`] adds.
pub fn badge_label(prefix: &str, status: &Status) -> egui::Label {
    egui::Label::new(text::caption(badge_text(prefix, status)).color(status_color(status)))
}

/// "Partial", "▲ Analysis: Partial".
pub fn badge_text(prefix: &str, status: &Status) -> String {
    let label = crate::i18n::tr(&text::sentence_case(status.label())).to_owned();
    let text = if prefix.is_empty() {
        label
    } else {
        format!("{prefix}: {label}")
    };
    if theme::status_warns(status) {
        format!("{} {text}", text::WARN_GLYPH)
    } else {
        text
    }
}

/// A small filled circle (status lights; the default font has no bullet glyph).
pub fn dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}

/// Group hex bytes in pairs: `488b05` -> `48 8b 05`.
pub fn spaced_bytes(hex: &str) -> String {
    let digits: Vec<char> = hex.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    digits
        .chunks(2)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::palette;

    #[test]
    fn widgets_windows_and_menus_are_square_and_flat() {
        let ctx = Context::default();
        install(&ctx);
        let visuals = ctx.global_style().visuals.clone();
        assert_eq!(
            visuals.widgets.inactive.corner_radius,
            egui::CornerRadius::ZERO
        );
        assert_eq!(
            visuals.widgets.hovered.corner_radius,
            egui::CornerRadius::ZERO
        );
        assert_eq!(visuals.window_corner_radius, egui::CornerRadius::ZERO);
        assert_eq!(visuals.menu_corner_radius, egui::CornerRadius::ZERO);
        assert_eq!(visuals.popup_shadow, egui::Shadow::NONE);
        assert_eq!(visuals.panel_fill, palette().bg_panel);
    }

    #[test]
    fn headers_are_small_left_aligned_and_ruled() {
        let ctx = Context::default();
        install(&ctx);
        let mut placed = None;
        let mut out = ctx.run_ui(Default::default(), |ui| {
            let left = ui.max_rect().left();
            let response = header(ui, "Recent");
            let after = ui.cursor().top();
            placed = Some((response.rect, left, after));
        });
        out.textures_delta.clear();
        let (rect, left, after) = placed.unwrap();
        // At the left edge, not centred, and one small line tall.
        assert!((rect.left() - left).abs() < 0.5);
        assert!(rect.height() < 18.0, "{rect:?}");
        // The rule sits right under it.
        assert!(after - rect.bottom() <= 10.0, "{rect:?} {after}");
    }

    #[test]
    fn view_tabs_fit_one_row_and_keep_the_active_one() {
        let widths = [80.0, 70.0, 60.0, 40.0, 50.0];
        // Room for all: all, in order.
        assert_eq!(fit_view_tabs(&widths, 4, 300.0), [0, 1, 2, 3, 4]);
        // Not all: the first ones that fit beside the "»" cell, whichever
        // is active (an overflowed active tab is named in that cell).
        assert_eq!(fit_view_tabs(&widths, 0, 240.0), [0, 1]);
        assert_eq!(fit_view_tabs(&widths, 4, 240.0), [0, 1]);
        assert_eq!(fit_view_tabs(&widths, 2, 180.0), [0]);
        assert!(fit_view_tabs(&widths, 3, 10.0).is_empty());
    }

    #[test]
    fn inspector_views_draw_in_one_row_at_normal_widths() {
        use crate::views::inspection::DetailPanel;
        let ctx = Context::default();
        install(&ctx);
        for width in [420.0, 700.0] {
            let mut height = 0.0;
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 300.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    let top = ui.cursor().top();
                    view_tabs(ui, "t", &DetailPanel::ALL, DetailPanel::Bookmarks);
                    height = ui.cursor().top() - top;
                },
            );
            out.textures_delta.clear();
            // One 22pt row (plus item spacing), never two.
            assert!(height < 30.0, "{width}: {height}");
        }
        // All seventeen views fit in about 950 points (narrower strips put
        // the rest in the overflow menu).
        let ctx = Context::default();
        install(&ctx);
        let mut total = 0.0;
        let mut out = ctx.run_ui(Default::default(), |ui| {
            total = DetailPanel::ALL
                .iter()
                .map(|(_, label)| {
                    ui.painter()
                        .layout_no_wrap(
                            (*label).to_owned(),
                            theme::fonts::ui(),
                            palette().text_muted,
                        )
                        .size()
                        .x
                        + 2.0 * tokens::TAB_PAD_X
                })
                .sum::<f32>();
        });
        out.textures_delta.clear();
        assert!(total < 950.0, "{total}");
    }

    #[test]
    fn dialogs_have_a_small_left_header_that_closes() {
        let ctx = Context::default();
        install(&ctx);
        let mut closed = None;
        let mut out = ctx.run_ui(Default::default(), |ui| {
            closed = Some(dialog_header(ui, "Settings"));
        });
        out.textures_delta.clear();
        assert_eq!(closed, Some(false));
        let escape = egui::RawInput {
            events: vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Default::default(),
            }],
            ..Default::default()
        };
        let mut out = ctx.run_ui(escape, |ui| {
            closed = Some(dialog_header(ui, "Settings"));
        });
        out.textures_delta.clear();
        assert_eq!(closed, Some(true));
    }

    #[test]
    fn bytes_are_spaced() {
        assert_eq!(spaced_bytes("488b05"), "48 8b 05");
        assert_eq!(spaced_bytes(""), "");
    }
}
