//! The "classic" look: dense, square, 1px rules, small left-aligned
//! headers, in a light theme by default (with a dark alternative).
//!
//! - [`tokens`]: the type scale, spacing and metrics.
//! - [`palette`]: colour tokens ([`palette::LIGHT`], [`palette::DARK`]).
//! - [`fonts`]: the bundled faces and font IDs.
//! - [`text`]: `RichText` for each step of the type scale, and formatters
//!   for addresses, counts, key hints, statuses and errors.
//! - [`widgets`]: headers, rules, tabs, tables, code rows, buttons,
//!   dialogs and the flash notice; the only place chrome is built.
//!
//! The item context menu (`crate::item_menu`) builds on these.
//!
//! [`install`] puts the active palette into both egui theme slots, so a
//! system appearance switch keeps the look. Views never set a size, family
//! or colour of their own: they take them from here.

pub mod fonts;
#[cfg(test)]
mod lint;
pub mod palette;
pub mod text;
pub mod tokens;
pub mod widgets;

use std::sync::atomic::{AtomicU8, Ordering};

use egui::{Color32, Context, CornerRadius, FontId, Margin, Shadow, Stroke, Style, TextStyle};
use serde::{Deserialize, Serialize};

pub use palette::{DARK, LIGHT, Palette};

/// The interface theme the user picked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeChoice {
    #[default]
    Light,
    Dark,
}

impl ThemeChoice {
    pub const ALL: [ThemeChoice; 2] = [ThemeChoice::Light, ThemeChoice::Dark];

    pub fn palette(self) -> &'static Palette {
        match self {
            ThemeChoice::Light => &LIGHT,
            ThemeChoice::Dark => &DARK,
        }
    }

    pub fn egui_theme(self) -> egui::Theme {
        match self {
            ThemeChoice::Light => egui::Theme::Light,
            ThemeChoice::Dark => egui::Theme::Dark,
        }
    }

    /// The theme's name in the picker.
    pub fn label(self) -> &'static str {
        match self {
            ThemeChoice::Light => "Light",
            ThemeChoice::Dark => "Dark",
        }
    }
}

static ACTIVE_THEME: AtomicU8 = AtomicU8::new(0);

/// The theme in use. Light is the default.
pub fn theme_choice() -> ThemeChoice {
    if ACTIVE_THEME.load(Ordering::Relaxed) == 1 {
        ThemeChoice::Dark
    } else {
        ThemeChoice::Light
    }
}

/// The palette in use.
pub fn palette() -> &'static Palette {
    theme_choice().palette()
}

/// Install fonts, text styles, spacing and colours. Both theme slots get
/// the active palette, and the theme follows [`theme_choice`].
pub fn install(ctx: &Context) {
    ctx.set_fonts(fonts::definitions());
    ctx.set_theme(theme_preference());
    ctx.all_styles_mut(apply);
    ctx.add_plugin(widgets::FlashPlugin);
}

fn theme_preference() -> egui::ThemePreference {
    match theme_choice() {
        ThemeChoice::Light => egui::ThemePreference::Light,
        ThemeChoice::Dark => egui::ThemePreference::Dark,
    }
}

/// Remember the theme choice without touching any context, for the next
/// [`install`].
pub fn set_choice(theme: ThemeChoice) {
    ACTIVE_THEME.store(
        match theme {
            ThemeChoice::Light => 0,
            ThemeChoice::Dark => 1,
        },
        Ordering::Relaxed,
    );
}

/// Switch the palette in use and repaint every style slot with it.
pub fn set_theme(ctx: &Context, theme: ThemeChoice) {
    set_choice(theme);
    ctx.set_theme(theme_preference());
    ctx.all_styles_mut(apply);
    ctx.request_repaint();
}

/// Apply the classic look to one style.
pub fn apply(style: &mut Style) {
    let code_size = code_size_of(style);
    style.text_styles = text_styles(code_size);
    style.override_text_style = None;
    style.override_font_id = None;
    // Pieces of one row that differ in size share a bottom line.
    style.override_text_valign = Some(egui::Align::BOTTOM);
    style.drag_value_text_style = TextStyle::Monospace;
    style.animation_time = 0.0;

    let spacing = &mut style.spacing;
    spacing.item_spacing = tokens::ITEM_SPACING.into();
    spacing.button_padding = tokens::BUTTON_PADDING.into();
    spacing.interact_size.y = tokens::INTERACT_H;
    spacing.window_margin = Margin::same(tokens::S4 as i8);
    spacing.menu_margin = Margin::same(tokens::S2 as i8);
    spacing.indent = tokens::S5;
    spacing.combo_height = 240.0;

    style.visuals = visuals();
}

/// The current code size (the Monospace text style), or the default.
fn code_size_of(style: &Style) -> f32 {
    style
        .text_styles
        .get(&TextStyle::Monospace)
        .filter(|font| font.family == egui::FontFamily::Monospace && is_code_size(font.size))
        .map_or(tokens::CODE, |font| font.size)
}

fn is_code_size(size: f32) -> bool {
    (tokens::CODE_MIN..=tokens::CODE_MAX).contains(&size)
}

/// Every egui text style on the classic scale, with code at `code_size`.
pub fn text_styles(code_size: f32) -> std::collections::BTreeMap<TextStyle, FontId> {
    let code_size = code_size.clamp(tokens::CODE_MIN, tokens::CODE_MAX);
    [
        (TextStyle::Small, fonts::caption()),
        (TextStyle::Body, fonts::ui()),
        (TextStyle::Button, fonts::ui()),
        (TextStyle::Monospace, fonts::mono(code_size)),
        (TextStyle::Heading, fonts::sans_semibold(tokens::TITLE)),
    ]
    .into()
}

/// Change the code size (CODE, and CODE_BOLD with it) in both theme
/// slots.
pub fn set_code_size(ctx: &Context, size: f32) {
    let size = size.clamp(tokens::CODE_MIN, tokens::CODE_MAX);
    ctx.all_styles_mut(|style| {
        style
            .text_styles
            .insert(TextStyle::Monospace, fonts::mono(size));
    });
}

/// The code size in use.
pub fn code_size(ctx: &Context) -> f32 {
    code_size_of(&ctx.global_style())
}

/// The classic visuals for the palette in use.
pub fn visuals() -> egui::Visuals {
    visuals_for(palette(), theme_choice())
}

/// The classic visuals for a palette and theme.
pub fn visuals_for(p: &Palette, theme: ThemeChoice) -> egui::Visuals {
    let light = theme == ThemeChoice::Light;
    let mut v = if light {
        egui::Visuals::light()
    } else {
        egui::Visuals::dark()
    };
    v.dark_mode = !light;
    v.override_text_color = None;
    v.weak_text_color = Some(p.text_weak);
    v.panel_fill = p.bg_panel;
    v.window_fill = p.bg_window;
    v.window_stroke = Stroke::new(tokens::HAIRLINE, p.line);
    v.window_highlight_topmost = false;
    v.extreme_bg_color = p.bg_code;
    v.text_edit_bg_color = Some(p.bg_code);
    v.faint_bg_color = p.bg_faint;
    // Inline `code` spans sit on the code surface, square, unframed.
    v.code.bg_color = p.bg_code;
    v.code.stroke = Stroke::NONE;
    v.code.corner_radius = CornerRadius::same(tokens::RADIUS);
    v.code.text_color = None;
    v.hyperlink_color = p.observed;
    v.warn_fg_color = p.warn;
    v.error_fg_color = p.bad;
    v.selection.bg_fill = p.select;
    v.selection.stroke = Stroke::new(tokens::HAIRLINE, p.focus);
    v.text_cursor.stroke = Stroke::new(2.0, p.text_strong);

    let widgets = &mut v.widgets;
    widgets.noninteractive.bg_fill = p.bg_window;
    widgets.noninteractive.weak_bg_fill = p.bg_panel;
    widgets.noninteractive.bg_stroke = Stroke::new(tokens::HAIRLINE, p.line);
    widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    widgets.inactive.bg_fill = p.hover;
    widgets.inactive.weak_bg_fill = p.bg_faint;
    widgets.inactive.bg_stroke = Stroke::new(tokens::HAIRLINE, p.line);
    widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
    widgets.hovered.bg_fill = p.hover;
    widgets.hovered.weak_bg_fill = p.hover;
    widgets.hovered.bg_stroke = Stroke::new(tokens::HAIRLINE, p.line_strong);
    widgets.hovered.fg_stroke = Stroke::new(1.5, p.text_strong);
    widgets.active.bg_fill = p.select;
    widgets.active.weak_bg_fill = p.select;
    widgets.active.bg_stroke = Stroke::new(tokens::HAIRLINE, p.focus);
    widgets.active.fg_stroke = Stroke::new(2.0, p.text_strong);
    widgets.open.bg_fill = p.hover;
    widgets.open.weak_bg_fill = p.hover;
    widgets.open.bg_stroke = Stroke::new(tokens::HAIRLINE, p.line_strong);
    widgets.open.fg_stroke = Stroke::new(1.0, p.text_strong);
    for widget in [
        &mut widgets.noninteractive,
        &mut widgets.inactive,
        &mut widgets.hovered,
        &mut widgets.active,
        &mut widgets.open,
    ] {
        widget.corner_radius = CornerRadius::same(tokens::RADIUS);
        widget.expansion = 0.0;
    }

    v.window_corner_radius = CornerRadius::same(tokens::RADIUS);
    v.menu_corner_radius = CornerRadius::same(tokens::RADIUS);
    v.window_shadow = Shadow::NONE;
    v.popup_shadow = Shadow::NONE;
    // No resize grip: dialogs that scroll stay resizable by their edges.
    v.resize_corner_size = 0.0;
    v.collapsing_header_frame = false;
    v.grid.striped = false;
    v.grid.stripe_fill = Some(p.bg_faint);
    v.table.striped = false;
    v.table.stripe_fill = Some(p.bg_faint);
    v.table.header_fill = p.bg_faint;
    v.table.hovered_row_fill = Some(p.hover);
    v.table.selected_row_fill = Some(p.select);
    v.table.outer_stroke = Stroke::NONE;
    v.table.corner_radius = CornerRadius::same(tokens::RADIUS);
    v.table.header_stroke = Stroke::new(tokens::HAIRLINE, p.line);
    v.table.row_stroke = Stroke::NONE;
    v.table.column_stroke = Stroke::NONE;
    v.table.resize_stroke = Some(Stroke::new(tokens::HAIRLINE, p.line));
    v.table.cell_margin = Margin::symmetric(tokens::CELL_PAD_X as i8, 0);
    v
}

/// Text colour of a status: `ok`, `warn`, `bad` or muted.
pub fn status_color(status: &crate::mcp::tools::Status) -> Color32 {
    use crate::mcp::tools::Status;
    let p = palette();
    match status {
        Status::Complete => p.ok,
        Status::Partial | Status::Preparing | Status::Busy => p.warn,
        Status::Failed => p.bad,
        Status::Unsupported | Status::NotFound | Status::Missing | Status::Other(_) => {
            p.text_muted
        }
    }
}

/// Whether a status is shown with the warning glyph.
pub fn status_warns(status: &crate::mcp::tools::Status) -> bool {
    status_color(status) == palette().warn
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_classic(style: &Style) {
        let font = |s: TextStyle| style.text_styles[&s].clone();
        assert_eq!(font(TextStyle::Small), fonts::sans(11.0));
        assert_eq!(font(TextStyle::Body), fonts::sans(12.0));
        assert_eq!(font(TextStyle::Button), fonts::sans(12.0));
        assert_eq!(font(TextStyle::Monospace), fonts::mono(13.0));
        assert_eq!(font(TextStyle::Heading).size, 15.0);
        for (text_style, font) in &style.text_styles {
            assert!(font.size >= tokens::MIN_TEXT, "{text_style:?} {font:?}");
        }
        let v = &style.visuals;
        for widget in [
            &v.widgets.noninteractive,
            &v.widgets.inactive,
            &v.widgets.hovered,
            &v.widgets.active,
            &v.widgets.open,
        ] {
            assert_eq!(widget.corner_radius, CornerRadius::ZERO);
        }
        assert_eq!(v.window_corner_radius, CornerRadius::ZERO);
        assert_eq!(v.menu_corner_radius, CornerRadius::ZERO);
        assert_eq!(v.window_shadow, Shadow::NONE);
        assert_eq!(v.popup_shadow, Shadow::NONE);
        assert_eq!(v.panel_fill, palette().bg_panel);
        // Body text is the `text` token, not egui's grey 140.
        assert_eq!(v.text_color(), palette().text);
        assert_eq!(v.weak_text_color(), palette().text_weak);
        assert_eq!(style.spacing.item_spacing, egui::vec2(6.0, 2.0));
        assert_eq!(style.spacing.interact_size.y, 18.0);
    }

    #[test]
    fn both_theme_slots_carry_the_classic_scale() {
        let ctx = Context::default();
        install(&ctx);
        assert_classic(&ctx.style_of(egui::Theme::Light));
        assert_classic(&ctx.style_of(egui::Theme::Dark));
        assert_classic(&ctx.global_style());
        // A system switch to the other theme keeps the look.
        ctx.set_theme(egui::Theme::Dark);
        assert_classic(&ctx.global_style());
    }

    #[test]
    fn theme_choice_switches_the_palette_and_restores_light() {
        let ctx = Context::default();
        install(&ctx);
        assert_eq!(theme_choice(), ThemeChoice::Light);
        assert_eq!(palette(), &LIGHT);
        set_theme(&ctx, ThemeChoice::Dark);
        assert_eq!(theme_choice(), ThemeChoice::Dark);
        assert_eq!(palette(), &DARK);
        assert_eq!(ctx.global_style().visuals.panel_fill, DARK.bg_panel);
        set_theme(&ctx, ThemeChoice::Light);
        assert_eq!(theme_choice(), ThemeChoice::Light);
        assert_eq!(palette(), &LIGHT);
        assert_eq!(ctx.global_style().visuals.panel_fill, LIGHT.bg_panel);
    }

    #[test]
    fn code_size_changes_code_only_and_stays_in_range() {
        let ctx = Context::default();
        install(&ctx);
        assert_eq!(code_size(&ctx), 13.0);
        set_code_size(&ctx, 16.0);
        assert_eq!(code_size(&ctx), 16.0);
        let style = ctx.style_of(egui::Theme::Light);
        assert_eq!(text::code_bold_font(&style), fonts::mono_bold(16.0));
        assert_eq!(style.text_styles[&TextStyle::Body], fonts::sans(12.0));
        set_code_size(&ctx, 40.0);
        assert_eq!(code_size(&ctx), tokens::CODE_MAX);
        // Installing again keeps the user's size.
        install(&ctx);
        assert_eq!(code_size(&ctx), tokens::CODE_MAX);
    }

    #[test]
    fn headers_use_the_semibold_face() {
        assert_eq!(fonts::header().family, fonts::sans_semibold_family());
        assert_eq!(fonts::title().family, fonts::mono_bold_family());
        let ctx = Context::default();
        install(&ctx);
        let style = ctx.global_style();
        let mut out = ctx.run_ui(Default::default(), |ui| {
            let galley = egui::WidgetText::from(text::header("Functions")).into_galley(
                ui,
                None,
                f32::INFINITY,
                TextStyle::Body,
            );
            let font = &galley.job.sections[0].format.font_id;
            assert_eq!(font, &fonts::header());
        });
        out.textures_delta.clear();
        let _ = style;
    }

    #[test]
    fn warn_has_its_own_hue_and_glyph() {
        use crate::mcp::tools::Status;
        assert!(status_warns(&Status::Partial));
        assert!(!status_warns(&Status::Complete));
        assert_ne!(status_color(&Status::Partial), palette().inferred);
    }
}
