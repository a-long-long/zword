//! Bundled fonts (SIL OFL 1.1, see `assets/fonts/README`) and font IDs.
//!
//! | Family          | Face                     | Use                          |
//! |-----------------|--------------------------|------------------------------|
//! | Proportional    | Inter Regular            | chrome and prose             |
//! | `sans-semibold` | Inter SemiBold           | headers                      |
//! | Monospace       | JetBrains Mono NL Regular| code, addresses, identifiers |
//! | `mono-bold`     | JetBrains Mono NL Bold   | keywords, mnemonics, titles  |
//!
//! egui's own fonts stay behind them as fallbacks for symbols. A weight is
//! always a family of its own: `RichText::strong` never means bold.

use std::sync::Arc;

use egui::{FontData, FontDefinitions, FontFamily, FontId};

use super::tokens;

const INTER_REGULAR: &[u8] = include_bytes!("../../assets/fonts/Inter-Regular.ttf");
const INTER_SEMIBOLD: &[u8] = include_bytes!("../../assets/fonts/Inter-SemiBold.ttf");
const MONO_REGULAR: &[u8] = include_bytes!("../../assets/fonts/JetBrainsMonoNL-Regular.ttf");
const MONO_BOLD: &[u8] = include_bytes!("../../assets/fonts/JetBrainsMonoNL-Bold.ttf");

/// Family names of the extra weights.
pub const SANS_SEMIBOLD: &str = "sans-semibold";
pub const MONO_BOLD_FAMILY: &str = "mono-bold";

pub fn sans_semibold_family() -> FontFamily {
    FontFamily::Name(SANS_SEMIBOLD.into())
}

pub fn mono_bold_family() -> FontFamily {
    FontFamily::Name(MONO_BOLD_FAMILY.into())
}

/// Inter Regular at `size`.
pub fn sans(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

/// Inter SemiBold at `size`.
pub fn sans_semibold(size: f32) -> FontId {
    FontId::new(size, sans_semibold_family())
}

/// JetBrains Mono Regular at `size`.
pub fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

/// JetBrains Mono Bold at `size`.
pub fn mono_bold(size: f32) -> FontId {
    FontId::new(size, mono_bold_family())
}

// Font IDs of the type scale. CODE and CODE_BOLD take the size from the
// user's code size setting: use `super::text::code_font(ui)` where the
// setting matters (it is CODE unless changed).

pub fn caption() -> FontId {
    sans(tokens::CAPTION)
}
pub fn subheader() -> FontId {
    sans_semibold(tokens::SUBHEADER)
}
pub fn ui() -> FontId {
    sans(tokens::UI)
}
pub fn header() -> FontId {
    sans_semibold(tokens::HEADER)
}
pub fn code_meta() -> FontId {
    mono(tokens::CODE_META)
}
pub fn title() -> FontId {
    mono_bold(tokens::TITLE)
}

/// The system's CJK face, when one is installed: the bundled faces carry
/// no Chinese glyphs, so Chinese labels fall back to this.
fn cjk_fallback() -> Option<Arc<FontData>> {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Some(windir) = std::env::var_os("WINDIR") {
        for name in ["msyh.ttc", "msyh.ttf", "Deng.ttf", "simhei.ttf"] {
            candidates.push(std::path::Path::new(&windir).join("Fonts").join(name));
        }
    }
    for path in [
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/STHeiti Light.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
        "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
    ] {
        candidates.push(std::path::PathBuf::from(path));
    }
    for path in candidates {
        if let Ok(bytes) = std::fs::read(&path)
            && !bytes.is_empty()
        {
            return Some(Arc::new(FontData::from_owned(bytes)));
        }
    }
    None
}

/// The font set: the bundled faces first, a system CJK fallback for
/// Chinese, egui's defaults as fallbacks.
pub fn definitions() -> FontDefinitions {
    let mut defs = FontDefinitions::default();
    for (name, bytes) in [
        ("Inter-Regular", INTER_REGULAR),
        ("Inter-SemiBold", INTER_SEMIBOLD),
        ("JetBrainsMonoNL-Regular", MONO_REGULAR),
        ("JetBrainsMonoNL-Bold", MONO_BOLD),
    ] {
        defs.font_data
            .insert(name.to_owned(), Arc::new(FontData::from_static(bytes)));
    }
    let cjk = cjk_fallback();
    if let Some(data) = &cjk {
        defs.font_data
            .insert("CJK-Fallback".to_owned(), data.clone());
    }
    let fallback_sans = defs
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let fallback_mono = defs
        .families
        .get(&FontFamily::Monospace)
        .cloned()
        .unwrap_or_default();
    let chain = |first: &[&str], rest: &[String]| -> Vec<String> {
        let mut names: Vec<String> = first.iter().map(|name| (*name).to_owned()).collect();
        if cjk.is_some() && !names.iter().any(|name| name == "CJK-Fallback") {
            names.push("CJK-Fallback".to_owned());
        }
        for name in rest {
            if !names.contains(name) {
                names.push(name.clone());
            }
        }
        names
    };
    let sans = chain(&["Inter-Regular"], &fallback_sans);
    // Code falls back to Inter for symbols the mono face lacks, then the
    // CJK face, before the egui defaults.
    let mono = chain(
        &["JetBrainsMonoNL-Regular", "Inter-Regular"],
        &fallback_mono,
    );
    defs.families
        .insert(sans_semibold_family(), chain(&["Inter-SemiBold"], &sans));
    defs.families
        .insert(mono_bold_family(), chain(&["JetBrainsMonoNL-Bold"], &mono));
    defs.families.insert(FontFamily::Proportional, sans);
    defs.families.insert(FontFamily::Monospace, mono);
    defs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_family_starts_with_its_bundled_face() {
        let defs = definitions();
        let first = |family: FontFamily| defs.families[&family][0].clone();
        assert_eq!(first(FontFamily::Proportional), "Inter-Regular");
        assert_eq!(first(FontFamily::Monospace), "JetBrainsMonoNL-Regular");
        assert_eq!(first(sans_semibold_family()), "Inter-SemiBold");
        assert_eq!(first(mono_bold_family()), "JetBrainsMonoNL-Bold");
        // egui's fonts remain as fallbacks.
        assert!(
            defs.families[&FontFamily::Proportional]
                .iter()
                .any(|name| name == "egui-icons")
        );
    }

    #[test]
    fn symbols_the_ui_uses_have_glyphs() {
        let ctx = egui::Context::default();
        ctx.set_fonts(definitions());
        let mut out = ctx.run_ui(Default::default(), |_| {});
        out.textures_delta.clear();
        ctx.fonts_mut(|fonts| {
            for font in [caption(), ui(), header(), mono(tokens::CODE), title()] {
                for c in "▲▼▶»«‹›×…·⌘⇧⌥⌃←→↑↓↔↗↻↺—–−⚠↩⇥⌫⌦●○ƒ“”".chars()
                {
                    assert!(fonts.has_glyph(&font, c), "{c} in {font:?}");
                }
            }
        });
    }

    #[test]
    fn code_has_no_ligatures() {
        // At 10 pt a JetBrains Mono cell is exactly 6 pt, so two of the
        // same glyph rasterise alike unless a ligature joined them.
        let ctx = egui::Context::default();
        ctx.set_fonts(definitions());
        let mut out = ctx.run_ui(Default::default(), |ui| {
            for pair in ["==", "!=", "->", "<=", "&&"] {
                let text = format!("{pair}{pair}");
                let galley = ui
                    .painter()
                    .layout_no_wrap(text, mono(10.0), egui::Color32::WHITE);
                let glyphs = &galley.rows[0].row.glyphs;
                assert_eq!(glyphs.len(), 4, "{pair}");
                assert_eq!(glyphs[0].uv_rect, glyphs[2].uv_rect, "{pair}");
                assert_eq!(glyphs[1].uv_rect, glyphs[3].uv_rect, "{pair}");
                if pair == "==" {
                    assert_eq!(glyphs[0].uv_rect, glyphs[1].uv_rect, "{pair}");
                }
            }
        });
        out.textures_delta.clear();
    }
}
