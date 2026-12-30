// theme-lint: 0
//! What the code pane shows before a function is selected, in the classic
//! dense style, left-aligned under the pane's top edge:
//!
//! - [`show`]: a summary of the open file. The TITLE line (the same style
//!   as the function heading), then label and value rows: labels in
//!   CAPTION, prose values in UI sans, mono only for IDs and hashes. Values
//!   are cut with "…" at the pane edge, the whole value on hover.
//! - [`failure`]: a file the engine cannot analyze. One panel: "Cannot
//!   analyze notes.txt", one plain reason, a collapsed muted detail with
//!   the engine's own text (tool names stay there and in the Log), and the
//!   actions View Bytes, Show Log and Close Tab.
//! - [`loading`]: a spinner and what is happening ("Listing functions…").

use egui::{Align, Key, KeyboardShortcut, Layout, Margin, Modifiers, RichText, Ui, vec2};

use crate::labels;
use crate::shortcuts;
use crate::theme::{fonts, palette, text, tokens, widgets};

/// One row: a label, its value, and whether the engine observed it (as
/// opposed to this window's own state).
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub label: &'static str,
    pub value: String,
    pub tip: Option<String>,
    pub tone: Tone,
    /// An ID or hash: drawn in mono. Everything else is prose (sans).
    pub mono: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Normal,
    Muted,
    Warn,
    Bad,
}

impl Row {
    pub fn new(label: &'static str, value: impl Into<String>) -> Self {
        Self {
            label,
            value: value.into(),
            tip: None,
            tone: Tone::Normal,
            mono: false,
        }
    }

    pub fn tip(mut self, tip: impl Into<String>) -> Self {
        self.tip = Some(tip.into());
        self
    }

    pub fn tone(mut self, tone: Tone) -> Self {
        self.tone = tone;
        self
    }

    /// Draw the value in mono (IDs and hashes only).
    pub fn mono(mut self) -> Self {
        self.mono = true;
        self
    }

    fn rich(&self) -> RichText {
        let value = if self.mono {
            text::code_meta(&self.value)
        } else {
            text::ui(&self.value)
        };
        value.color(tone_color(self.tone))
    }
}

fn tone_color(tone: Tone) -> egui::Color32 {
    match tone {
        Tone::Normal => palette().text,
        Tone::Muted => palette().text_muted,
        Tone::Warn => palette().warn,
        Tone::Bad => palette().bad,
    }
}

/// A byte count for people: 1 decimal above a KiB.
pub fn size_label(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return text::counted(bytes as usize, "byte", "bytes");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// The line under the summary: how to open a function, with the bound
/// Quick Open key.
pub fn hint() -> String {
    format!(
        "Select a function in the list, or press {} to find one.",
        text::key_hint(shortcuts::QUICK_OPEN)
    )
}

/// The panels' outer margin: they sit S6 in from the pane's top left.
fn margin() -> Margin {
    Margin::same(tokens::S6 as i8)
}

/// Draw the file summary. `hint` is the line under the rows ([`hint`]).
pub fn show(ui: &mut Ui, title: &str, rows: &[Row], hint: &str) {
    egui::Frame::NONE.inner_margin(margin()).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.add(egui::Label::new(text::title(title)).truncate());
        ui.add_space(tokens::S3);
        let label_w = rows
            .iter()
            .map(|row| text_width(ui, fonts::caption(), row.label))
            .fold(0.0, f32::max)
            + tokens::S5;
        for row in rows {
            ui.allocate_ui_with_layout(
                vec2(ui.available_width(), tokens::ROW),
                Layout::left_to_right(Align::Center),
                |ui| {
                    let label = ui.label(text::caption(row.label));
                    ui.add_space((label_w - label.rect.width()).max(0.0));
                    let value = ui.add(egui::Label::new(row.rich()).truncate());
                    if let Some(tip) = &row.tip {
                        value.on_hover_text(tip);
                    }
                },
            );
        }
        ui.add_space(tokens::S4);
        ui.add(egui::Label::new(text::caption(hint)).truncate());
    });
}

fn text_width(ui: &Ui, font: egui::FontId, label: &str) -> f32 {
    ui.painter()
        .layout_no_wrap(label.to_owned(), font, palette().text)
        .size()
        .x
}

/// A spinner and what is happening, at the top left of the pane.
pub fn loading(ui: &mut Ui, what: &str) {
    egui::Frame::NONE.inner_margin(margin()).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.add(egui::Spinner::new().size(tokens::CAPTION));
            ui.label(text::caption(what));
        });
    });
}

// ---- A file that cannot be analyzed ---------------------------------------

/// Bytes read from the start of a file, for View Bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileBytes {
    pub bytes: Vec<u8>,
    /// The file's whole length.
    pub total: u64,
}

/// The failure panel's widest line.
const PANEL_MAX_W: f32 = tokens::MIN_CENTER * 1.5;

/// How many bytes View Bytes reads from the start of the file.
pub const VIEW_BYTES_LIMIT: usize = 4096;

/// Read up to [`VIEW_BYTES_LIMIT`] bytes from the start of `path`. The
/// file is only read, never run or parsed.
pub fn read_file_bytes(path: &std::path::Path) -> Result<FileBytes, String> {
    use std::io::Read;
    let file =
        std::fs::File::open(path).map_err(|error| format!("Could not read the file: {error}"))?;
    let total = file.metadata().map(|meta| meta.len()).unwrap_or_default();
    let mut bytes = Vec::with_capacity(VIEW_BYTES_LIMIT);
    file.take(VIEW_BYTES_LIMIT as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("Could not read the file: {error}"))?;
    Ok(FileBytes { bytes, total })
}

/// One hex dump line: file offset, 16 bytes in two groups of 8, and the
/// printable ASCII.
pub fn dump_line(offset: usize, chunk: &[u8]) -> String {
    let mut hex = String::with_capacity(16 * 3 + 1);
    for i in 0..16 {
        if i == 8 {
            hex.push(' ');
        }
        match chunk.get(i) {
            Some(byte) => hex.push_str(&format!("{byte:02x} ")),
            None => hex.push_str("   "),
        }
    }
    let ascii: String = chunk
        .iter()
        .map(|&byte| {
            if byte.is_ascii_graphic() || byte == b' ' {
                byte as char
            } else {
                '.'
            }
        })
        .collect();
    format!("{offset:08x}  {hex} {ascii}")
}

/// The panel's view of a failed file.
pub struct Failure<'a> {
    /// The file's name, as its tab shows it.
    pub file: &'a str,
    /// The engine's error, as it arrived (tool names and all).
    pub raw: &'a str,
    /// What View Bytes read, once asked.
    pub bytes: Option<&'a Result<FileBytes, String>>,
    /// Why View Bytes cannot run (an attached session has no file here; an
    /// empty file has no bytes).
    pub bytes_disabled: Option<&'a str>,
    /// Offer the firmware dialog: the format is unknown, or the file was
    /// opened as a firmware image and the engine refused it.
    pub firmware: bool,
}

/// What the user chose in the failure panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureAction {
    ViewBytes,
    HideBytes,
    OpenFirmware,
    ShowLog,
    CloseTab,
}

/// The Close Tab key, as the File menu binds it.
const CLOSE_TAB_KEY: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::W);

/// The engine's error as one plain sentence for people: what is wrong with
/// the file, without tool names or the engine's advice for agents.
pub fn failure_reason(raw: &str) -> String {
    let lower = raw.to_lowercase();
    if lower.contains("input is empty") || lower.contains("(0 bytes)") {
        return "The file is empty.".to_owned();
    }
    if lower.contains("unrecognized input format") || lower.contains("unsupported format") {
        return "Zword does not recognize this file's format. It reads ELF, PE, Mach-O, COFF, \
                WebAssembly, JVM and DEX files and their containers."
            .to_owned();
    }
    if lower.contains("extends beyond the file")
        || lower.contains("truncated")
        || lower.contains("unexpected end")
    {
        return "The file is cut short: its headers describe data past its end.".to_owned();
    }
    if lower.contains("could not be opened") || lower.contains("no such file") {
        return "The file could not be opened.".to_owned();
    }
    // Otherwise the engine's first sentence, without tool prefixes.
    let mut message = text::error_text(raw).message;
    let bare = message.trim_end_matches(':');
    if bare.contains('_') && !bare.contains(char::is_whitespace) {
        // Only a tool name ("list_functions:") and nothing after it.
        message.clear();
    }
    let first = message
        .split_inclusive(". ")
        .next()
        .unwrap_or(&message)
        .trim_end();
    let mut sentence = first.trim_end_matches('.').to_owned();
    if sentence.is_empty() {
        sentence = "The engine could not analyze this file".to_owned();
    }
    sentence.push('.');
    sentence
}

/// Draw the failure panel. Returns what the user chose.
pub fn failure(ui: &mut Ui, failure: &Failure) -> Option<FailureAction> {
    let mut action = None;
    egui::Frame::NONE.inner_margin(margin()).show(ui, |ui| {
        // Prose lines stay a readable length in a wide pane.
        ui.set_max_width(ui.available_width().min(PANEL_MAX_W));
        ui.horizontal(|ui| {
            ui.label(text::header(text::BAD_GLYPH).color(palette().bad));
            ui.add(
                egui::Label::new(text::header(format!("Cannot analyze {}", failure.file)))
                    .truncate(),
            );
        });
        ui.add_space(tokens::S2);
        ui.label(text::ui(failure_reason(failure.raw)));
        if failure.firmware {
            ui.label(text::caption(
                "A raw firmware image has no header that names its format. Open it as one to \
                 choose the architecture and the load base.",
            ));
        }
        ui.add_space(tokens::S2);
        egui::CollapsingHeader::new(text::subheader("Details"))
            .id_salt("failure_detail")
            .default_open(false)
            .show(ui, |ui| {
                ui.add(egui::Label::new(text::code_meta(failure.raw.trim())).wrap());
            });
        ui.add_space(tokens::S3);
        ui.horizontal(|ui| {
            // Frameless actions: line their text up with the prose above.
            ui.add_space(-ui.spacing().button_padding.x);
            let showing = matches!(failure.bytes, Some(Ok(_)));
            let label = if showing {
                labels::HIDE_BYTES
            } else {
                labels::VIEW_BYTES
            };
            if widgets::action_with_hint(ui, label, None, failure.bytes_disabled).clicked() {
                action = Some(if showing {
                    FailureAction::HideBytes
                } else {
                    FailureAction::ViewBytes
                });
            }
            if failure.firmware
                && widgets::action_with_hint(ui, labels::OPEN_AS_FIRMWARE, None, None).clicked()
            {
                action = Some(FailureAction::OpenFirmware);
            }
            if widgets::action_with_hint(ui, labels::SHOW_LOG, None, None).clicked() {
                action = Some(FailureAction::ShowLog);
            }
            if widgets::action_with_hint(ui, labels::CLOSE_TAB, Some(CLOSE_TAB_KEY), None).clicked()
            {
                action = Some(FailureAction::CloseTab);
            }
        });
        match failure.bytes {
            Some(Ok(bytes)) => byte_dump(ui, bytes),
            Some(Err(error)) => {
                ui.label(text::caption(error).color(palette().bad));
            }
            None => {}
        }
    });
    action
}

/// The bytes read for View Bytes: a caption, then a CODE hex dump that
/// scrolls inside the pane.
fn byte_dump(ui: &mut Ui, bytes: &FileBytes) {
    ui.add_space(tokens::S3);
    widgets::rule(ui);
    let shown = bytes.bytes.len();
    let caption = if (shown as u64) < bytes.total {
        format!(
            "First {} of {} · read from the file on disk",
            text::grouped(shown as u64),
            size_label(bytes.total)
        )
    } else {
        format!("{} · read from the file on disk", size_label(bytes.total))
    };
    ui.label(text::caption(caption));
    let rows = shown.div_ceil(16);
    let height = widgets::code_row_height(ui);
    egui::ScrollArea::both()
        .id_salt("failure_bytes")
        .auto_shrink([false, true])
        .show_rows(ui, height, rows, |ui, range| {
            for row in range {
                let start = row * 16;
                let chunk = &bytes.bytes[start..(start + 16).min(shown)];
                ui.add(
                    egui::Label::new(
                        text::code(dump_line(start, chunk)).color(palette().observed_bytes),
                    )
                    .extend(),
                );
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_read_naturally() {
        assert_eq!(size_label(1), "1 byte");
        assert_eq!(size_label(512), "512 bytes");
        assert_eq!(size_label(252_512), "246.6 KiB");
        assert_eq!(size_label(3 * 1024 * 1024), "3.0 MiB");
    }

    #[test]
    fn the_hint_names_the_bound_quick_open_key() {
        let hint = hint();
        assert!(
            hint.contains(&text::key_hint(shortcuts::QUICK_OPEN)),
            "{hint}"
        );
        // Not spelled out by hand ("Cmd" and a plus).
        assert!(!hint.contains("Cmd"), "{hint}");
    }

    fn texts(output: &egui::FullOutput) -> Vec<String> {
        output
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    fn run(width: f32, draw: impl FnMut(&mut Ui)) -> egui::FullOutput {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                vec2(width, 600.0),
            )),
            ..Default::default()
        };
        let mut draw = draw;
        let mut output = ctx.run_ui(input.clone(), &mut draw);
        output.textures_delta.clear();
        output = ctx.run_ui(input, &mut draw);
        output.textures_delta.clear();
        output
    }

    #[test]
    fn draws_rows() {
        let rows = vec![
            Row::new("Format", "Mach-O · arm64e").tip("observed"),
            Row::new("Analysis", "not started").tone(Tone::Muted),
            Row::new("Error", "x").tone(Tone::Bad),
            Row::new("Binary ID", "3f2a").mono(),
        ];
        let output = run(800.0, |ui| show(ui, "ls", &rows, "hint"));
        let shown = texts(&output);
        assert!(shown.iter().any(|t| t == "Mach-O · arm64e"), "{shown:?}");
        assert!(shown.iter().any(|t| t == "Binary ID"), "{shown:?}");
    }

    #[test]
    fn long_values_are_cut_with_an_ellipsis() {
        let long = "a very long value that cannot fit in a narrow pane ".repeat(4);
        let rows = vec![Row::new("Format", long.clone())];
        let output = run(220.0, |ui| show(ui, "ls", &rows, "hint"));
        let elided = output.shapes.iter().any(|clipped| match &clipped.shape {
            egui::Shape::Text(shape) => shape.galley.elided && shape.galley.text() == long,
            _ => false,
        });
        assert!(elided, "{:?}", texts(&output));
    }

    #[test]
    fn values_use_sans_and_ids_use_mono() {
        let rows = vec![
            Row::new("Format", "Mach-O · arm64e"),
            Row::new("Binary ID", "3f2a").mono(),
        ];
        let output = run(800.0, |ui| show(ui, "ls", &rows, "hint"));
        let family = |wanted: &str| {
            output
                .shapes
                .iter()
                .find_map(|clipped| match &clipped.shape {
                    egui::Shape::Text(shape) if shape.galley.text() == wanted => {
                        Some(shape.galley.job.sections[0].format.font_id.family.clone())
                    }
                    _ => None,
                })
                .expect(wanted)
        };
        assert_eq!(family("Mach-O · arm64e"), egui::FontFamily::Proportional);
        assert_eq!(family("3f2a"), egui::FontFamily::Monospace);
        assert_eq!(family("ls"), fonts::title().family);
    }

    #[test]
    fn reasons_are_plain_and_name_no_tool() {
        let cases = [
            (
                "list_functions: Native analysis needs an ELF, PE, or Mach-O image or a view of \
                 one: unrecognized input format: it has no ELF, PE, Mach-O, COFF header",
                "does not recognize",
            ),
            (
                "list_functions: Native analysis needs an ELF, PE, or Mach-O image or a view of \
                 one: the input is empty (0 bytes): there is nothing to analyze",
                "The file is empty.",
            ),
            (
                "list_functions: image segment extends beyond the file",
                "cut short",
            ),
            (
                "open_binary: something odd happened. Try again later",
                "Something odd happened.",
            ),
            (
                "list_functions: ",
                "The engine could not analyze this file.",
            ),
        ];
        for (raw, want) in cases {
            let reason = failure_reason(raw);
            assert!(reason.contains(want), "{raw} -> {reason}");
            assert!(!reason.contains("list_functions"), "{reason}");
            assert!(!reason.contains("open_binary"), "{reason}");
            assert!(reason.ends_with('.'), "{reason}");
        }
    }

    #[test]
    fn the_failure_panel_hides_the_tool_text_until_asked() {
        let raw = "list_functions: image segment extends beyond the file";
        let failure_view = Failure {
            file: "trunc.exe",
            raw,
            bytes: None,
            bytes_disabled: None,
            firmware: false,
        };
        let output = run(800.0, |ui| {
            failure(ui, &failure_view);
        });
        let shown = texts(&output);
        assert!(
            shown.iter().any(|t| t == "Cannot analyze trunc.exe"),
            "{shown:?}"
        );
        for label in [labels::VIEW_BYTES, labels::SHOW_LOG, labels::CLOSE_TAB] {
            assert!(shown.iter().any(|t| t == label), "{label}: {shown:?}");
        }
        assert!(
            !shown.iter().any(|t| t.contains("list_functions")),
            "{shown:?}"
        );
        // The firmware dialog is offered only where it may help.
        let offered = |shown: &[String]| shown.iter().any(|t| t == labels::OPEN_AS_FIRMWARE);
        assert!(!offered(&shown), "{shown:?}");
        let output = run(800.0, |ui| {
            failure(
                ui,
                &Failure {
                    firmware: true,
                    ..failure_view
                },
            );
        });
        assert!(offered(&texts(&output)));
    }

    #[test]
    fn dump_lines_show_offset_hex_and_ascii() {
        let line = dump_line(0x10, b"\x7fELF\x02\x01\x01\0abcdefgh");
        assert_eq!(
            line,
            "00000010  7f 45 4c 46 02 01 01 00  61 62 63 64 65 66 67 68  .ELF....abcdefgh"
        );
        let short = dump_line(0, b"hi");
        assert!(short.starts_with("00000000  68 69 "), "{short}");
        assert!(short.ends_with(" hi"), "{short}");
    }

    #[test]
    fn view_bytes_reads_only_the_start() {
        let dir = std::env::temp_dir().join(format!("zword-gui-summary-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("big.bin");
        std::fs::write(&path, vec![0x41u8; VIEW_BYTES_LIMIT + 100]).unwrap();
        let read = read_file_bytes(&path).unwrap();
        assert_eq!(read.bytes.len(), VIEW_BYTES_LIMIT);
        assert_eq!(read.total, (VIEW_BYTES_LIMIT + 100) as u64);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(read_file_bytes(&dir.join("missing")).is_err());
    }

    #[test]
    fn the_bytes_draw_as_a_dump() {
        let bytes = Ok(FileBytes {
            bytes: b"hello, notes\n".to_vec(),
            total: 13,
        });
        let failure_view = Failure {
            file: "notes.txt",
            raw: "list_functions: unrecognized input format",
            bytes: Some(&bytes),
            bytes_disabled: None,
            firmware: false,
        };
        let output = run(900.0, |ui| {
            failure(ui, &failure_view);
        });
        let shown = texts(&output);
        assert!(
            shown.iter().any(|t| t.starts_with("00000000  68 65 6c 6c")),
            "{shown:?}"
        );
        assert!(shown.iter().any(|t| t == labels::HIDE_BYTES), "{shown:?}");
    }
}
