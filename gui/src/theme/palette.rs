//! Colour tokens of the classic look (light and dark).
//!
//! Every colour the GUI paints comes from the active [`Palette`] ([`LIGHT`]
//! or [`DARK`]). Evidence colours keep observed bytes and metadata apart
//! from inferred results; `warn` is a distinct hue from `inferred`, so a
//! provenance colour never reads as a warning.

use egui::Color32;

const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

/// One full set of colour tokens.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Palette {
    // Surfaces
    /// Code and listing surfaces, flush with the pane edges.
    pub bg_code: Color32,
    pub bg_panel: Color32,
    pub bg_window: Color32,
    /// Gutters and header bands.
    pub bg_faint: Color32,
    pub hover: Color32,
    pub select: Color32,
    /// Synced rows and token occurrences.
    pub highlight: Color32,
    /// The active tab's fill: lighter than the strip.
    pub active_fill: Color32,

    // Lines
    pub line: Color32,
    pub line_strong: Color32,
    /// Keyboard focus: a 1px outline inside the widget.
    pub focus: Color32,

    // Text
    pub text_strong: Color32,
    pub text: Color32,
    pub text_muted: Color32,
    /// At least 4.5:1 on the panel and code surfaces.
    pub text_weak: Color32,
    pub text_disabled: Color32,

    // Evidence
    pub observed: Color32,
    pub observed_bytes: Color32,
    /// Provenance only, never a warning.
    pub inferred: Color32,
    pub inferred_type: Color32,
    pub code_text: Color32,
    /// Keywords and mnemonics (with the bold code face).
    pub keyword: Color32,
    pub literal: Color32,
    pub comment: Color32,
    pub assumption: Color32,

    // States
    pub ok: Color32,
    /// Always shown with [`super::text::WARN_GLYPH`].
    pub warn: Color32,
    pub bad: Color32,

    // Graph
    pub edge_true: Color32,
    pub edge_false: Color32,
    pub edge_jump: Color32,
    pub edge_back: Color32,
    pub grid: Color32,

    // Navigation
    /// The toolbar's Back and Forward arrows (IDA's and Ghidra's green).
    pub nav_arrow: Color32,
    pub nav_arrow_hover: Color32,
    pub nav_arrow_pressed: Color32,
    /// A disabled arrow: the disabled grey, never green.
    pub nav_arrow_disabled: Color32,

    /// Tag colours in [`Tag`] order; each is at least 4.5:1 as text on the
    /// panel.
    pub tags: [Color32; 8],
}

/// The eight tag colours, in palette order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tag {
    Red,
    Orange,
    Yellow,
    Green,
    Teal,
    Blue,
    Purple,
    Grey,
}

impl Palette {
    pub const fn tag(&self, tag: Tag) -> Color32 {
        self.tags[tag as usize]
    }

    /// The text tokens that must stay readable, with their names. Each is
    /// at least 4.5:1 on `bg_panel`, `bg_code` and `select`, except
    /// `text_weak` (panel and code only) and `text_disabled` (exempt).
    pub fn text_tokens(&self) -> [(&'static str, Color32); 16] {
        [
            ("text_strong", self.text_strong),
            ("text", self.text),
            ("text_muted", self.text_muted),
            ("text_weak", self.text_weak),
            ("observed", self.observed),
            ("observed_bytes", self.observed_bytes),
            ("inferred", self.inferred),
            ("inferred_type", self.inferred_type),
            ("code_text", self.code_text),
            ("keyword", self.keyword),
            ("literal", self.literal),
            ("comment", self.comment),
            ("assumption", self.assumption),
            ("ok", self.ok),
            ("warn", self.warn),
            ("bad", self.bad),
        ]
    }
}

/// The dark palette.
///
/// `text_muted`, `observed_bytes`, `keyword` and `comment` keep a contrast
/// ratio of at least 4.5:1 on selected rows and panels.
pub const DARK: Palette = Palette {
    bg_code: rgb(24, 26, 30),
    bg_panel: rgb(29, 32, 37),
    bg_window: rgb(36, 39, 45),
    bg_faint: rgb(32, 35, 41),
    hover: rgb(41, 47, 56),
    select: rgb(48, 65, 84),
    highlight: rgb(40, 52, 64),
    active_fill: rgb(43, 47, 55),

    line: rgb(54, 59, 68),
    line_strong: rgb(74, 80, 91),
    focus: rgb(154, 189, 225),

    text_strong: rgb(232, 236, 242),
    text: rgb(208, 213, 220),
    text_muted: rgb(164, 174, 187),
    text_weak: rgb(128, 136, 148),
    text_disabled: rgb(104, 111, 121),

    observed: rgb(158, 184, 207),
    observed_bytes: rgb(155, 173, 192),
    inferred: rgb(212, 181, 141),
    inferred_type: rgb(198, 185, 221),
    code_text: rgb(219, 221, 226),
    keyword: rgb(130, 170, 250),
    literal: rgb(175, 199, 158),
    comment: rgb(158, 177, 165),
    assumption: rgb(187, 167, 145),

    ok: rgb(155, 191, 163),
    warn: rgb(236, 160, 80),
    bad: rgb(234, 149, 148),

    edge_true: rgb(120, 186, 130),
    edge_false: rgb(214, 120, 120),
    edge_jump: rgb(110, 160, 220),
    edge_back: rgb(190, 150, 230),
    grid: rgb(44, 48, 55),

    nav_arrow: rgb(86, 182, 98),
    nav_arrow_hover: rgb(122, 210, 132),
    nav_arrow_pressed: rgb(62, 146, 74),
    nav_arrow_disabled: rgb(104, 111, 121),

    tags: [
        rgb(228, 112, 112), // red
        rgb(214, 132, 64),  // orange
        rgb(190, 160, 40),  // yellow
        rgb(92, 160, 96),   // green
        rgb(56, 156, 160),  // teal
        rgb(96, 136, 214),  // blue
        rgb(176, 130, 220), // purple
        rgb(140, 146, 156), // grey
    ],
};

/// The light palette.
///
/// Text tokens keep a contrast ratio of at least 4.5:1 on the panel, code
/// and selection surfaces, and the tag and navigation colours keep their
/// own thresholds on the light surfaces.
pub const LIGHT: Palette = Palette {
    bg_code: rgb(251, 251, 253),
    bg_panel: rgb(244, 245, 247),
    bg_window: rgb(255, 255, 255),
    bg_faint: rgb(236, 238, 242),
    hover: rgb(230, 234, 240),
    select: rgb(213, 227, 247),
    highlight: rgb(226, 236, 250),
    active_fill: rgb(255, 255, 255),

    line: rgb(212, 217, 224),
    line_strong: rgb(180, 188, 200),
    focus: rgb(42, 107, 181),

    text_strong: rgb(22, 26, 32),
    text: rgb(38, 44, 52),
    text_muted: rgb(77, 85, 97),
    text_weak: rgb(103, 112, 125),
    text_disabled: rgb(152, 160, 172),

    observed: rgb(31, 86, 120),
    observed_bytes: rgb(59, 86, 110),
    inferred: rgb(122, 90, 42),
    inferred_type: rgb(107, 76, 143),
    code_text: rgb(26, 30, 36),
    keyword: rgb(30, 79, 174),
    literal: rgb(44, 106, 53),
    comment: rgb(63, 106, 79),
    assumption: rgb(122, 86, 38),

    ok: rgb(38, 107, 56),
    warn: rgb(158, 64, 0),
    bad: rgb(178, 44, 38),

    edge_true: rgb(46, 125, 58),
    edge_false: rgb(179, 58, 58),
    edge_jump: rgb(42, 102, 176),
    edge_back: rgb(125, 78, 168),
    grid: rgb(223, 227, 233),

    nav_arrow: rgb(46, 125, 50),
    nav_arrow_hover: rgb(56, 142, 60),
    nav_arrow_pressed: rgb(27, 94, 32),
    nav_arrow_disabled: rgb(152, 160, 172),

    tags: [
        rgb(179, 38, 30),  // red
        rgb(154, 82, 0),   // orange
        rgb(138, 109, 0),  // yellow
        rgb(46, 107, 53),  // green
        rgb(15, 107, 112), // teal
        rgb(31, 91, 181),  // blue
        rgb(106, 63, 160), // purple
        rgb(92, 99, 110),  // grey
    ],
};

/// WCAG 2 relative luminance.
pub fn luminance(color: Color32) -> f32 {
    fn channel(c: u8) -> f32 {
        let c = f32::from(c) / 255.0;
        if c <= 0.040_45 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * channel(color.r()) + 0.7152 * channel(color.g()) + 0.0722 * channel(color.b())
}

/// WCAG 2 contrast ratio between two opaque colours (1.0 to 21.0).
pub fn contrast(a: Color32, b: Color32) -> f32 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PALETTES: [(&str, &Palette); 2] = [("light", &LIGHT), ("dark", &DARK)];

    #[test]
    fn text_tokens_reach_aa_on_panels_code_and_selection() {
        for (theme, p) in PALETTES {
            for (name, color) in p.text_tokens() {
                for (surface, bg) in [("bg_panel", p.bg_panel), ("bg_code", p.bg_code)] {
                    let ratio = contrast(color, bg);
                    assert!(ratio >= 4.5, "{theme}: {name} on {surface}: {ratio:.2}");
                }
                if name != "text_weak" {
                    let ratio = contrast(color, p.select);
                    assert!(ratio >= 4.5, "{theme}: {name} on select: {ratio:.2}");
                }
            }
        }
    }

    #[test]
    fn tags_read_as_text_and_warn_is_not_inferred() {
        for (theme, p) in PALETTES {
            for tag in p.tags {
                assert!(contrast(tag, p.bg_panel) >= 4.5, "{theme}: {tag:?}");
            }
            // A distinct hue: warn is orange, inferred a muted tan.
            let (w, i) = (p.warn, p.inferred);
            let distance = (i32::from(w.r()) - i32::from(i.r())).abs()
                + (i32::from(w.g()) - i32::from(i.g())).abs()
                + (i32::from(w.b()) - i32::from(i.b())).abs();
            assert!(distance >= 60, "{theme}: {distance}");
        }
        // In the dark palette body text is brighter than muted, muted than weak.
        let p = DARK;
        assert!(luminance(p.text) > luminance(p.text_muted));
        assert!(luminance(p.text_muted) > luminance(p.text_weak));
        assert!(luminance(p.text_weak) > luminance(p.text_disabled));
        // In the light palette stronger text is darker.
        let p = LIGHT;
        assert!(luminance(p.text) < luminance(p.text_muted));
        assert!(luminance(p.text_muted) < luminance(p.text_weak));
        assert!(luminance(p.text_weak) < luminance(p.text_disabled));
    }

    #[test]
    fn nav_arrows_read_on_the_toolbar_and_disabled_is_grey() {
        for (theme, p) in PALETTES {
            // Non-text UI: at least 3:1 on the toolbar (panel) and windows.
            for color in [p.nav_arrow, p.nav_arrow_hover, p.nav_arrow_pressed] {
                for bg in [p.bg_panel, p.bg_window, p.hover] {
                    let ratio = contrast(color, bg);
                    assert!(ratio >= 3.0, "{theme}: {color:?} on {bg:?}: {ratio:.2}");
                }
                assert!(
                    color.g() > color.r() && color.g() > color.b(),
                    "{theme}: green"
                );
            }
            assert!(luminance(p.nav_arrow_hover) > luminance(p.nav_arrow));
            assert!(luminance(p.nav_arrow) > luminance(p.nav_arrow_pressed));
            assert_eq!(p.nav_arrow_disabled, p.text_disabled);
        }
    }

    #[test]
    fn light_and_dark_are_opposite_surfaces() {
        assert!(luminance(LIGHT.bg_panel) > luminance(LIGHT.text));
        assert!(luminance(DARK.bg_panel) < luminance(DARK.text));
        assert!(luminance(LIGHT.bg_panel) > luminance(DARK.bg_panel));
    }

    #[test]
    fn contrast_matches_known_values() {
        assert!((contrast(Color32::WHITE, Color32::BLACK) - 21.0).abs() < 0.01);
        assert!((contrast(Color32::WHITE, Color32::WHITE) - 1.0).abs() < 0.01);
    }
}
