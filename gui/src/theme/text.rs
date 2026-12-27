//! Text helpers: the type scale as `RichText`, and formatters for
//! addresses, counts, progress, key hints, statuses and errors.
//!
//! Size and family always come together from here; call sites never chain
//! `.small().monospace()` or pass a bare point size.

use egui::text::{LayoutJob, TextFormat};
use egui::{Color32, FontId, Key, KeyboardShortcut, RichText, TextStyle};

use super::{fonts, palette};

/// The warning glyph, always shown with `warn` coloured text.
pub const WARN_GLYPH: &str = "▲";
/// Marks a failed tab or row (with `bad`).
pub const BAD_GLYPH: &str = "⚠";
pub const ELLIPSIS: &str = "…";

/// A label from an artifact or annotation must fit on one visual line.
/// Escape invisible direction controls without changing the stored value.
pub fn display_label(raw: &str) -> String {
    display_line(raw, 512)
}

pub(crate) fn display_line(raw: &str, limit: usize) -> String {
    display_text(raw, limit, false)
}

/// Preserve deliberate line breaks in multi-line widgets only.
pub(crate) fn display_text(raw: &str, limit: usize, multiline: bool) -> String {
    let mut label = String::with_capacity(raw.len().min(limit));
    let mut remaining = limit;
    for c in raw.chars() {
        if (c.is_control() && !(multiline && c == '\n'))
            || matches!(c,
                '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                | '\u{e000}'..='\u{f8ff}' | '\u{e0000}'..='\u{e007f}'
                | '\u{f0000}'..='\u{ffffd}' | '\u{100000}'..='\u{10fffd}'
            )
        {
            let escaped = c.escape_unicode();
            if escaped.len() > remaining {
                label.push('…');
                break;
            }
            remaining -= escaped.len();
            label.extend(escaped);
        } else {
            if remaining == 0 {
                label.push('…');
                break;
            }
            remaining -= 1;
            label.push(c);
        }
    }
    label
}

#[test]
fn artifact_labels_are_bounded_and_keep_control_characters_visible() {
    assert_eq!(display_label("λ\n\u{202e}abc"), r"λ\u{a}\u{202e}abc");
    assert_eq!(display_label(&"π".repeat(800)), "π".repeat(512) + "…");
    assert_eq!(display_label("hello::world()"), "hello::world()");
}

#[test]
fn labels_escape_invisible_text_tags_and_icon_glyphs_within_the_budget() {
    for c in [
        '\u{ad}',
        '\u{2060}',
        '\u{2064}',
        '\u{e0041}',
        '\u{e001}',
        '\u{f1234}',
        '\u{101234}',
    ] {
        assert_eq!(
            display_label(&c.to_string()),
            c.escape_unicode().to_string()
        );
    }
    let escaped = display_label(&"\u{2060}".repeat(1000));
    assert!(escaped.ends_with('…') && escaped.len() <= 512 + '…'.len_utf8());
}

// ---- RichText for each step of the type scale ------------------------------

/// CAPTION: 11 sans, text_muted (meta, counts, hints, column headers).
pub fn caption(text: impl Into<String>) -> RichText {
    let text = text.into();
    RichText::new(crate::i18n::tr(&text))
        .text_style(TextStyle::Small)
        .color(palette().text_muted)
}

/// SUBHEADER: 11 sans semibold, text_muted (groups inside a pane).
pub fn subheader(text: impl Into<String>) -> RichText {
    let text = text.into();
    RichText::new(crate::i18n::tr(&text))
        .text_style(TextStyle::Small)
        .family(fonts::sans_semibold_family())
        .color(palette().text_muted)
}

/// UI: 12 sans, body text colour (tabs, buttons, rows, prose).
pub fn ui(text: impl Into<String>) -> RichText {
    let text = text.into();
    RichText::new(crate::i18n::tr(&text)).text_style(TextStyle::Body)
}

/// HEADER: 12 sans semibold, text_strong (pane, section, dialog headers).
pub fn header(text: impl Into<String>) -> RichText {
    let text = text.into();
    RichText::new(crate::i18n::tr(&text))
        .text_style(TextStyle::Body)
        .family(fonts::sans_semibold_family())
        .color(palette().text_strong)
}

/// CODE: the code size (13 by default), mono.
pub fn code(text: impl Into<String>) -> RichText {
    RichText::new(text).text_style(TextStyle::Monospace)
}

/// CODE_BOLD: the code size, mono bold (keywords, mnemonics).
pub fn code_bold(text: impl Into<String>) -> RichText {
    RichText::new(text)
        .text_style(TextStyle::Monospace)
        .family(fonts::mono_bold_family())
}

/// CODE_META: 11 mono (secondary addresses in meta rows).
pub fn code_meta(text: impl Into<String>) -> RichText {
    RichText::new(text)
        .font(fonts::code_meta())
        .color(palette().text_muted)
}

/// TITLE: 15 mono, heaviest weight (the pane's subject).
pub fn title(text: impl Into<String>) -> RichText {
    RichText::new(text)
        .font(fonts::title())
        .color(palette().text_strong)
}

/// The code font at the current code size setting.
pub fn code_font(style: &egui::Style) -> FontId {
    TextStyle::Monospace.resolve(style)
}

/// The bold code font at the current code size setting.
pub fn code_bold_font(style: &egui::Style) -> FontId {
    FontId::new(code_font(style).size, fonts::mono_bold_family())
}

/// A one-line layout of differently sized pieces that share a baseline
/// (rows that mix sizes; egui centres them otherwise).
pub fn baseline_job(parts: &[(&str, FontId, Color32)]) -> LayoutJob {
    let mut job = LayoutJob::default();
    for (text, font_id, color) in parts {
        job.append(
            text,
            0.0,
            TextFormat {
                font_id: font_id.clone(),
                color: *color,
                valign: egui::Align::BOTTOM,
                ..Default::default()
            },
        );
    }
    job
}

// ---- Addresses -------------------------------------------------------------

/// Hex digits an address column needs for a binary whose highest address
/// is `max`: 8 for a 32-bit image, 16 above that.
pub fn addr_width(max: u64) -> usize {
    if max <= u64::from(u32::MAX) { 8 } else { 16 }
}

/// Hex digits for a binary of `bits` (32 or 64).
pub fn addr_width_for_bits(bits: u32) -> usize {
    if bits <= 32 { 8 } else { 16 }
}

/// A listing column address: bare hex, zero-padded to `width` digits.
pub fn addr_col(addr: u64, width: usize) -> String {
    format!("{addr:0width$x}")
}

/// An address in headers, prose, links and pickers: `0x` and hex, never
/// decimal.
pub fn addr(addr: u64) -> String {
    format!("0x{addr:x}")
}

/// A file offset: "off 0x…".
pub fn offset(offset: u64) -> String {
    format!("off 0x{offset:x}")
}

// ---- Counts and progress ---------------------------------------------------

/// "1 tab", "2 tabs", "0 tabs" ("2 个标签页" in Chinese).
pub fn counted(n: usize, one: &str, many: &str) -> String {
    if let Some(translated) = crate::i18n::counted(n, one, many) {
        return translated;
    }
    format!("{} {}", grouped(n as u64), if n == 1 { one } else { many })
}

/// Thousands separated with a thin comma: 13193 -> "13,193".
pub fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, c) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Progress through a known or unknown total: "64 of 223", "64".
pub fn progress(done: usize, total: Option<usize>) -> String {
    match total {
        Some(total) if crate::i18n::is_chinese() => {
            format!("{} / {}", grouped(done as u64), grouped(total as u64))
        }
        Some(total) => format!("{} of {}", grouped(done as u64), grouped(total as u64)),
        None => grouped(done as u64),
    }
}

/// A percentage of a fraction 0..=1: "42%".
pub fn percent(fraction: f32) -> String {
    format!("{:.0}%", (fraction.clamp(0.0, 1.0) * 100.0).floor())
}

// ---- Key hints -------------------------------------------------------------

/// A shortcut as the platform writes it: "⌘⇧F" on macOS, "Ctrl+Shift+F"
/// elsewhere.
pub fn key_hint(shortcut: KeyboardShortcut) -> String {
    key_hint_for(shortcut, crate::shortcuts::is_mac())
}

/// [`key_hint`] for either platform.
pub fn key_hint_for(shortcut: KeyboardShortcut, mac: bool) -> String {
    let m = shortcut.modifiers;
    let key = key_name(shortcut.logical_key, mac);
    if mac {
        let mut out = String::new();
        if m.ctrl && !(m.command && !m.mac_cmd) {
            out.push('⌃');
        }
        if m.alt {
            out.push('⌥');
        }
        if m.shift {
            out.push('⇧');
        }
        if m.command || m.mac_cmd {
            out.push('⌘');
        }
        out.push_str(&key);
        out
    } else {
        let mut parts: Vec<String> = Vec::new();
        if m.command || m.ctrl {
            parts.push("Ctrl".into());
        }
        if m.alt {
            parts.push("Alt".into());
        }
        if m.shift {
            parts.push("Shift".into());
        }
        parts.push(key);
        parts.join("+")
    }
}

/// A single key, for single-key commands ("N", "X", ";", "Esc").
pub fn key_name(key: Key, mac: bool) -> String {
    match key {
        Key::ArrowLeft => if mac { "←" } else { "Left" }.into(),
        Key::ArrowRight => if mac { "→" } else { "Right" }.into(),
        Key::ArrowUp => if mac { "↑" } else { "Up" }.into(),
        Key::ArrowDown => if mac { "↓" } else { "Down" }.into(),
        Key::Enter => if mac { "↩" } else { "Enter" }.into(),
        Key::Escape => "Esc".into(),
        Key::Tab => if mac { "⇥" } else { "Tab" }.into(),
        Key::Backspace => if mac { "⌫" } else { "Backspace" }.into(),
        Key::Delete => if mac { "⌦" } else { "Delete" }.into(),
        Key::Space => "Space".into(),
        Key::OpenBracket => "[".into(),
        Key::CloseBracket => "]".into(),
        Key::Semicolon => ";".into(),
        Key::Comma => ",".into(),
        Key::Period => ".".into(),
        Key::Slash => "/".into(),
        Key::Minus => "-".into(),
        Key::Plus => "+".into(),
        Key::Equals => "=".into(),
        other => other.name().to_owned(),
    }
}

// ---- Statuses and errors ---------------------------------------------------

/// Upper-case the first letter: "partial" -> "Partial".
pub fn sentence_case(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// "...": replaced by a real ellipsis.
pub fn ellipsize_dots(text: &str) -> String {
    text.replace("...", ELLIPSIS)
}

/// An error as the user reads it: one plain sentence. The engine tool that
/// failed goes to `detail`, for the tooltip and the Log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorText {
    pub message: String,
    /// "list_functions: …", the raw text, when a tool prefix was removed.
    pub detail: Option<String>,
}

/// Strip a leading `tool_name:` (snake_case, possibly with a namespace
/// like `zword/session`) and keep the raw text for the tooltip.
pub fn error_text(raw: &str) -> ErrorText {
    let trimmed = raw.trim();
    let mut rest = trimmed;
    let mut stripped = false;
    // Peel any number of prefixes ("open_binary: list_functions: …").
    while let Some((head, tail)) = rest.split_once(':') {
        let is_tool = !head.is_empty()
            && head.len() <= 48
            && head
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '/'))
            && head.contains(['_', '/'])
            && tail.starts_with(' ');
        if !is_tool {
            break;
        }
        rest = tail.trim_start();
        stripped = true;
    }
    let message = sentence_case(&ellipsize_dots(rest));
    ErrorText {
        detail: stripped.then(|| trimmed.to_owned()),
        message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::Modifiers;

    #[test]
    fn counts_read_as_words() {
        assert_eq!(counted(1, "tab", "tabs"), "1 tab");
        assert_eq!(counted(0, "tab", "tabs"), "0 tabs");
        assert_eq!(counted(2, "block", "blocks"), "2 blocks");
        assert_eq!(counted(13193, "string", "strings"), "13,193 strings");
        assert_eq!(progress(64, Some(223)), "64 of 223");
        assert_eq!(progress(5, None), "5");
        assert_eq!(grouped(1_000_000), "1,000,000");
        assert_eq!(grouped(999), "999");
        assert_eq!(percent(0.426), "42%");
    }

    #[test]
    fn addresses_pad_to_the_binary_width() {
        assert_eq!(
            addr_col(0x1000_07f4, addr_width(0x1_0000_7fff)),
            "00000000100007f4"
        );
        assert_eq!(addr_col(0x401000, addr_width(0x0050_0000)), "00401000");
        assert_eq!(addr_col(0x401000, addr_width_for_bits(32)), "00401000");
        assert_eq!(
            addr_col(0x1_0000_07f4, addr_width_for_bits(64)),
            "00000001000007f4"
        );
        assert_eq!(addr(0x1000_07f4), "0x100007f4");
        assert_eq!(offset(0x7f4), "off 0x7f4");
    }

    #[test]
    fn errors_drop_the_tool_name() {
        let e = error_text("list_functions: artifact is not a supported executable");
        assert_eq!(e.message, "Artifact is not a supported executable");
        assert_eq!(
            e.detail.as_deref(),
            Some("list_functions: artifact is not a supported executable")
        );
        let e = error_text("open_binary: list_functions: timed out...");
        assert_eq!(e.message, "Timed out…");
        // Prose with a colon keeps it.
        let e = error_text("Cannot open file: permission denied");
        assert_eq!(e.message, "Cannot open file: permission denied");
        assert_eq!(e.detail, None);
        let e = error_text("server: stopped");
        assert_eq!(e.message, "Server: stopped");
        assert_eq!(e.detail, None);
    }

    #[test]
    fn key_hints_follow_the_platform() {
        let find = KeyboardShortcut::new(Modifiers::COMMAND.plus(Modifiers::SHIFT), Key::F);
        assert_eq!(key_hint_for(find, true), "⇧⌘F");
        assert_eq!(key_hint_for(find, false), "Ctrl+Shift+F");
        let d = KeyboardShortcut::new(Modifiers::COMMAND, Key::D);
        assert_eq!(key_hint_for(d, true), "⌘D");
        let back = KeyboardShortcut::new(Modifiers::ALT, Key::ArrowLeft);
        assert_eq!(key_hint_for(back, true), "⌥←");
        assert_eq!(key_hint_for(back, false), "Alt+Left");
        assert_eq!(key_name(Key::Semicolon, true), ";");
        assert_eq!(key_name(Key::N, false), "N");
    }

    #[test]
    fn statuses_are_sentence_case() {
        assert_eq!(sentence_case("partial"), "Partial");
        assert_eq!(sentence_case(""), "");
        assert_eq!(ellipsize_dots("Browse..."), "Browse…");
    }
}
