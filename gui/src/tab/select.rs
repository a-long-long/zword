// theme-lint: 0
//! Code selections and Copy. A Shift-click or a drag in the pseudocode or
//! the disassembly picks a range of lines or instructions; Copy (⌘C or
//! Edit, Copy) puts the range on the clipboard, else the cursor's line,
//! else the whole function, as the pane shows it.

use std::collections::BTreeMap;
use std::ops::{Range, RangeInclusive};

use egui::layers::ShapeIdx;
use egui::{Rect, Shape, Ui, pos2};

use super::panes::{Pane, Viewport};
use super::*;
use crate::mcp::tools::{Instruction, PseudoLine};
use crate::theme::{palette, text, widgets};
use crate::views::disassembly::{self, CopyLabels};

/// The code pane a range is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CodePane {
    Pseudocode,
    Disassembly,
}

/// A range of rows in one code pane of one function: pseudocode line
/// indices, or instruction addresses. `anchor` is where it started and
/// `end` is the cursor; either can come first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CodeRange {
    pub(super) pane: CodePane,
    pub(super) function: u64,
    pub(super) anchor: u64,
    pub(super) end: u64,
}

/// A press in a code pane, while the button is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Press {
    pane: CodePane,
    anchor: u64,
    /// The pointer left the row it was pressed on (a drag).
    moved: bool,
}

/// The selection state, a field of the tab's navigation state.
#[derive(Debug, Default)]
pub(super) struct SelectState {
    pub(super) range: Option<CodeRange>,
    press: Option<Press>,
}

/// What Copy puts on the clipboard, and the notice that says so.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Copied {
    pub(super) text: String,
    pub(super) notice: String,
}

impl Tab {
    /// Follow the pointer in the code panes: a press starts a selection
    /// (Shift extends the current one from its anchor), a drag over more
    /// rows makes it a range, and the release puts the cursor at its end.
    /// Called once a frame, after the panes are drawn.
    pub(crate) fn track_code_selection(&mut self, ctx: &egui::Context) {
        let Some(function) = self.state.view.as_ref().map(|view| view.address) else {
            self.nav.select = SelectState::default();
            return;
        };
        let (pressed, down, pos, shift) = ctx.input(|input| {
            (
                input.pointer.primary_pressed(),
                input.pointer.primary_down(),
                input.pointer.interact_pos(),
                input.modifiers.shift,
            )
        });
        if pressed {
            self.nav.select.press = None;
            let on_panes = pos.is_some_and(|pos| {
                // Panels are in the background layer; a window, popup or
                // menu over them is not.
                ctx.layer_id_at(pos)
                    .is_none_or(|layer| layer.order == egui::Order::Background)
            });
            if let Some(pos) = pos.filter(|_| on_panes)
                && let Some((pane, at)) = self.code_row_at(ctx, pos, false)
            {
                let anchor = if shift {
                    self.range_anchor(pane).unwrap_or(at)
                } else {
                    at
                };
                self.nav.select.press = Some(Press {
                    pane,
                    anchor,
                    moved: false,
                });
                self.nav.select.range = shift.then_some(CodeRange {
                    pane,
                    function,
                    anchor,
                    end: at,
                });
            } else if on_panes {
                // A click elsewhere in the panes keeps a range only in a
                // pane it did not touch.
                self.nav.select.range = None;
            }
        } else if down {
            if let Some(press) = self.nav.select.press
                && let Some(pos) = pos
                && let Some((_, at)) = self
                    .code_row_at(ctx, pos, true)
                    .filter(|(pane, _)| *pane == press.pane)
            {
                let moved = press.moved || at != press.anchor;
                if moved {
                    let range = CodeRange {
                        pane: press.pane,
                        function,
                        anchor: press.anchor,
                        end: at,
                    };
                    if self.nav.select.range != Some(range) {
                        self.nav.select.range = Some(range);
                        ctx.request_repaint();
                    }
                    self.nav.select.press = Some(Press { moved, ..press });
                }
            }
        } else if let Some(press) = self.nav.select.press.take()
            && let Some(range) = self.nav.select.range
            && (press.moved || range.anchor != range.end)
        {
            self.put_cursor(range);
        }
        if self.nav.select.press.is_none()
            && let Some(range) = self.nav.select.range
            && !self.range_is_current(range)
        {
            self.nav.select.range = None;
        }
    }

    /// Where a Shift-click in `pane` extends from: the range's anchor, else
    /// the pane's cursor.
    fn range_anchor(&self, pane: CodePane) -> Option<u64> {
        if let Some(range) = self.nav.select.range.filter(|range| range.pane == pane) {
            return Some(range.anchor);
        }
        let view = self.state.view.as_ref()?;
        match pane {
            CodePane::Pseudocode => view.selected_line.map(|line| line as u64),
            CodePane::Disassembly => view.selected_instruction,
        }
    }

    /// Put the pane's cursor at the range's end (the last row dragged
    /// over), as a click there would.
    fn put_cursor(&mut self, range: CodeRange) {
        let Some(view) = self.state.view.as_mut() else {
            return;
        };
        match range.pane {
            CodePane::Pseudocode => {
                let line = range.end as usize;
                if view.selected_line != Some(line) {
                    view.select_line(line);
                }
            }
            CodePane::Disassembly => {
                if view.selected_instruction != Some(range.end) {
                    view.select_instruction(range.end);
                }
            }
        }
        self.details.hex_override = None;
        self.pending_instruction = None;
    }

    /// The range still describes what is shown: the same function, with
    /// the pane's cursor at its end (a key or click that moved the cursor
    /// ends it).
    fn range_is_current(&self, range: CodeRange) -> bool {
        let Some(view) = self.state.view.as_ref() else {
            return false;
        };
        view.address == range.function
            && match range.pane {
                CodePane::Pseudocode => view.selected_line == Some(range.end as usize),
                CodePane::Disassembly => view.selected_instruction == Some(range.end),
            }
    }

    /// The code row under `pos`: a pseudocode line index or an instruction
    /// address. With `clamp`, a point above or below the rows takes the
    /// first or last row (a drag past the edge).
    fn code_row_at(
        &mut self,
        ctx: &egui::Context,
        pos: egui::Pos2,
        clamp: bool,
    ) -> Option<(CodePane, u64)> {
        if let Some(viewport) = self.panes.pseudo
            && hits(&viewport, pos, clamp)
        {
            let lines = self.state.view.as_ref()?.lines().len();
            let row = row_at(ctx, &viewport, pos)?;
            let line = match row.checked_sub(self.panes.plate_rows) {
                Some(line) if line < lines => line,
                _ if !clamp || lines == 0 => return None,
                Some(_) => lines - 1,
                None => 0,
            };
            return Some((CodePane::Pseudocode, line as u64));
        }
        if self.details.panel == DetailPanel::Disassembly
            && let Some(viewport) = self.panes.disasm
            && hits(&viewport, pos, clamp)
        {
            let row = row_at(ctx, &viewport, pos)?;
            let rows = self.listing_rows();
            // A label row belongs to the instruction under it.
            let mut index = rows.partition_point(|&r| r < row);
            if index >= rows.len() {
                if !clamp || rows.is_empty() {
                    return None;
                }
                index = rows.len() - 1;
            }
            let address = self.state.view.as_ref()?.instructions.get(index)?.address;
            return Some((CodePane::Disassembly, address));
        }
        None
    }

    /// The pseudocode lines of the range, for the pane to draw as
    /// selected.
    pub(super) fn selected_lines(&self) -> Option<Range<usize>> {
        let range = self
            .nav
            .select
            .range
            .filter(|range| range.pane == CodePane::Pseudocode)?;
        let (first, last) = ordered(range.anchor, range.end);
        Some(first as usize..last as usize + 1)
    }

    /// Fill the rows of an instruction range under the listing: `slot` was
    /// taken from `ui`'s painter before the listing drew its rows.
    pub(super) fn paint_instruction_range(&mut self, ui: &Ui, slot: ShapeIdx, viewport: &Viewport) {
        let Some(range) = self
            .nav
            .select
            .range
            .filter(|range| range.pane == CodePane::Disassembly)
        else {
            return;
        };
        let Some(indices) = self.instruction_indices(range) else {
            return;
        };
        let rows = self.listing_rows();
        let (Some(&first), Some(&last)) = (rows.get(*indices.start()), rows.get(*indices.end()))
        else {
            return;
        };
        let offset = scroll_offset(ui.ctx(), viewport);
        let top = viewport.rect.top() + first as f32 * viewport.row_height - offset;
        let bottom = viewport.rect.top() + (last + 1) as f32 * viewport.row_height - offset;
        let rect = Rect::from_min_max(
            pos2(viewport.rect.left(), top),
            pos2(viewport.rect.right(), bottom),
        )
        .intersect(viewport.rect);
        if rect.is_positive() {
            ui.painter()
                .set(slot, Shape::rect_filled(rect, 0.0, palette().select));
        }
    }

    /// The instruction indices of a disassembly range, first to last.
    fn instruction_indices(&self, range: CodeRange) -> Option<RangeInclusive<usize>> {
        let instructions = &self.state.view.as_ref()?.instructions;
        let index = |address| instructions.iter().position(|i| i.address == address);
        let (a, b) = (index(range.anchor)?, index(range.end)?);
        let (first, last) = ordered(a as u64, b as u64);
        Some(first as usize..=last as usize)
    }

    /// Copy (⌘C): the range, else the focused pane's cursor line, else the
    /// whole function, with a notice. False when there is nothing to copy
    /// (the caller's text fields keep their own Copy).
    pub(crate) fn copy_selection(&mut self, ctx: &egui::Context) -> bool {
        match self.selection_text() {
            Some(copied) => {
                copy_text(ctx, copied.text, copied.notice);
                true
            }
            None => false,
        }
    }

    /// What Copy takes, as the pane shows it.
    pub(super) fn selection_text(&self) -> Option<Copied> {
        let view = self.state.view.as_ref()?;
        if let Some(range) = self
            .nav
            .select
            .range
            .filter(|range| self.range_is_current(*range))
        {
            return match range.pane {
                CodePane::Pseudocode => {
                    let (first, last) = ordered(range.anchor, range.end);
                    let lines = first as usize..=last as usize;
                    let count = lines.clone().count();
                    Some(Copied {
                        text: self.pseudocode_text(lines)?,
                        notice: format!("Copied {}", text::counted(count, "line", "lines")),
                    })
                }
                CodePane::Disassembly => {
                    let indices = self.instruction_indices(range)?;
                    let count = indices.clone().count();
                    Some(Copied {
                        text: self.disassembly_text(indices, CopyLabels::Inside)?,
                        notice: format!(
                            "Copied {}",
                            text::counted(count, "instruction", "instructions")
                        ),
                    })
                }
            };
        }
        let pane = match self.panes.focus {
            Pane::Pseudocode => CodePane::Pseudocode,
            Pane::Inspector if self.details.panel == DetailPanel::Disassembly => {
                CodePane::Disassembly
            }
            Pane::Inspector => return None,
            // The list's function: its pseudocode, else its listing.
            Pane::Functions => return self.function_copy(),
        };
        match pane {
            CodePane::Pseudocode => {
                if let Some(line) = view.selected_line.filter(|&line| line < view.lines().len()) {
                    return Some(Copied {
                        text: self.pseudocode_text(line..=line)?,
                        notice: "Copied line".into(),
                    });
                }
                let count = view.lines().len();
                Some(Copied {
                    text: self.pseudocode_text(0..=count.checked_sub(1)?)?,
                    notice: self.function_notice(text::counted(count, "line", "lines")),
                })
            }
            CodePane::Disassembly => {
                if let Some(index) = view
                    .selected_instruction
                    .and_then(|address| view.instructions.iter().position(|i| i.address == address))
                {
                    return Some(Copied {
                        text: self.disassembly_text(index..=index, CopyLabels::Inside)?,
                        notice: "Copied line".into(),
                    });
                }
                let count = view.instructions.len();
                // Nothing selected: the whole listing, as Copy Function
                // in its item menu takes it.
                Some(Copied {
                    text: self.disassembly_text(0..=count.checked_sub(1)?, CopyLabels::All)?,
                    notice: self.function_notice(text::counted(
                        count,
                        "instruction",
                        "instructions",
                    )),
                })
            }
        }
    }

    /// The whole open function, as Edit > Copy Function and Copy in the
    /// function list take it: its pseudocode, else its listing.
    pub(super) fn function_copy(&self) -> Option<Copied> {
        let view = self.state.view.as_ref()?;
        if !view.lines().is_empty() {
            let count = view.lines().len();
            return Some(Copied {
                text: self.pseudocode_text(0..=count - 1)?,
                notice: self.function_notice(text::counted(count, "line", "lines")),
            });
        }
        let count = view.instructions.len();
        Some(Copied {
            text: self.disassembly_text(0..=count.checked_sub(1)?, CopyLabels::All)?,
            notice: self.function_notice(text::counted(count, "instruction", "instructions")),
        })
    }

    /// "Copied sort_compare: 40 lines".
    fn function_notice(&self, what: String) -> String {
        let name = self
            .state
            .view
            .as_ref()
            .map(|view| self.address_label(function_entry(view)))
            .unwrap_or_default();
        format!("Copied {name}: {what}")
    }

    /// The open function's pseudocode `lines`, with their comments.
    fn pseudocode_text(&self, lines: RangeInclusive<usize>) -> Option<String> {
        let view = self.state.view.as_ref()?;
        let context = self.listing_context();
        let shown = pseudocode_text(view.lines(), lines, context.comments());
        (!shown.is_empty()).then_some(shown)
    }

    /// The row of the loaded instruction at `address`, as Copy writes it.
    pub(super) fn instruction_row(&self, address: u64) -> Option<String> {
        let index = self
            .state
            .view
            .as_ref()?
            .instructions
            .iter()
            .position(|instruction| instruction.address == address)?;
        self.disassembly_text(index..=index, CopyLabels::Inside)
    }

    /// The open function's instructions at `indices`, as rows: as the
    /// listing shows them (its byte column only while it is on), with
    /// the `labels` rows.
    fn disassembly_text(
        &self,
        indices: RangeInclusive<usize>,
        labels: CopyLabels,
    ) -> Option<String> {
        let view = self.state.view.as_ref()?;
        let context = self.listing_context();
        let names = |address| context.name(address);
        let comments = |address| context.comment(address).map(str::to_owned);
        let shown = disassembly_text(
            &view.instructions,
            function_entry(view),
            indices,
            &disassembly::ListingContext {
                names: &names,
                comments: &comments,
                show_bytes: self.opcode_bytes(),
                addr_width: self.addr_width(),
            },
            labels,
        );
        (!shown.is_empty()).then_some(shown)
    }
}

/// Put `text` on the clipboard and say so with `notice` in the status bar.
pub(crate) fn copy_text(ctx: &egui::Context, text: String, notice: String) {
    ctx.copy_text(text);
    widgets::flash(ctx, notice);
}

fn ordered(a: u64, b: u64) -> (u64, u64) {
    (a.min(b), a.max(b))
}

fn scroll_offset(ctx: &egui::Context, viewport: &Viewport) -> f32 {
    egui::scroll_area::State::load(ctx, viewport.scroll)
        .map_or(0.0, |state| state.clamped_offset().y)
}

/// Whether `pos` is in the viewport's rows (with `clamp`, anywhere across
/// its width: a drag can go past the top or bottom).
fn hits(viewport: &Viewport, pos: egui::Pos2, clamp: bool) -> bool {
    if clamp {
        viewport.rect.x_range().contains(pos.x)
    } else {
        viewport.rect.contains(pos)
    }
}

/// The row under `pos`, clamped to the viewport's height.
fn row_at(ctx: &egui::Context, viewport: &Viewport, pos: egui::Pos2) -> Option<usize> {
    if viewport.row_height <= 0.0 {
        return None;
    }
    let y = pos
        .y
        .clamp(viewport.rect.top(), viewport.rect.bottom() - 1.0);
    let row = (y - viewport.rect.top() + scroll_offset(ctx, viewport)) / viewport.row_height;
    Some(row.max(0.0) as usize)
}

/// Pseudocode `lines` as the pane shows them: each line's text, then the
/// comments at the addresses it is the first to cite (`  // note`).
pub(super) fn pseudocode_text(
    all: &[PseudoLine],
    lines: RangeInclusive<usize>,
    comments: &BTreeMap<u64, String>,
) -> String {
    crate::views::pseudocode::copy_text(all, lines, comments)
}

/// Instructions at `indices` as rows, with the `labels` rows
/// ([`disassembly::copy_rows`]: those inside a range, or every one for a
/// whole function, its own label first).
pub(super) fn disassembly_text(
    instructions: &[Instruction],
    entry: u64,
    indices: RangeInclusive<usize>,
    context: &disassembly::ListingContext,
    labels: CopyLabels,
) -> String {
    disassembly::copy_rows(instructions, entry, indices, context, labels)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tools::{Decompilation, FunctionRow, SourceSpan};

    fn instruction(address: u64, bytes: &str, text: &str) -> Instruction {
        Instruction {
            address,
            size: bytes.len() as u64 / 2,
            bytes: bytes.into(),
            text: text.into(),
            raw_text: None,
            block: None,
        }
    }

    fn line(text: &str, source: Option<u64>) -> PseudoLine {
        PseudoLine {
            text: text.into(),
            source: source.map(|address| SourceSpan {
                address,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn disassembly_rows_read_address_bytes_text() {
        let instructions = [
            instruction(0x1000, "fd7bbfa9", "stp x29, x30, [sp, #-0x10]!"),
            instruction(0x1004, "05000094", "bl 0x1018"),
            instruction(0x1008, "c0035fd6", "ret"),
        ];
        let names = |address| (address == 0x1018).then(|| "helper".to_owned());
        let comments = |address| (address == 0x1008).then(|| "done\nmore".to_owned());
        let context = disassembly::ListingContext {
            names: &names,
            comments: &comments,
            show_bytes: true,
            addr_width: Some(16),
        };
        let text = disassembly_text(&instructions, 0x1000, 1..=2, &context, CopyLabels::Inside);
        assert_eq!(
            text,
            "0000000000001004  05 00 00 94  bl helper\n\
             0000000000001008  c0 03 5f d6  ret  ; done"
        );
        // Unnamed targets read as the listing reads them; the width
        // defaults to the listing's.
        let text = disassembly_text(
            &instructions,
            0x1000,
            0..=1,
            &disassembly::ListingContext::default(),
            CopyLabels::Inside,
        );
        assert_eq!(
            text,
            "00001000  fd 7b bf a9  stp x29, x30, [sp, #-0x10]!\n\
             00001004  05 00 00 94  bl 0x1018"
        );
        // Out of range: nothing.
        assert_eq!(
            disassembly_text(&instructions, 0x1000, 2..=5, &context, CopyLabels::Inside),
            ""
        );
    }

    #[test]
    fn pseudocode_rows_are_the_shown_lines_with_comments() {
        let mut renamed = line("    sub_1018(a1);", Some(0x1004));
        renamed.annotated_text = Some("    helper(a1);".into());
        let lines = [
            line("int64_t main(int64_t a1)", None),
            line("{", None),
            renamed,
            line("    return 0;   ", Some(0x1008)),
            line("}", None),
        ];
        let mut comments = BTreeMap::new();
        comments.insert(0x1004, "calls the helper".to_owned());
        assert_eq!(
            pseudocode_text(&lines, 2..=3, &comments),
            "    helper(a1);  // calls the helper\n    return 0;"
        );
        assert_eq!(
            pseudocode_text(&lines, 0..=1, &BTreeMap::new()),
            "int64_t main(int64_t a1)\n{"
        );
        assert_eq!(pseudocode_text(&lines, 9..=12, &comments), "");
    }

    /// A tab with `main` open: five pseudocode lines and three
    /// instructions.
    fn open() -> Tab {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, LaunchOptions::default());
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.binary_id = Some("a".repeat(64));
        binary.functions = vec![FunctionRow {
            address: 0x1000,
            name: Some("main".into()),
            size: Some(0x20),
            ..Default::default()
        }];
        tab.state.begin_select(0x1000, 1);
        let view = tab.state.view.as_mut().unwrap();
        view.instructions = vec![
            instruction(0x1000, "fd7bbfa9", "stp x29, x30, [sp, #-0x10]!"),
            instruction(0x1004, "05000094", "bl 0x1000"),
            instruction(0x1008, "c0035fd6", "ret"),
        ];
        view.decompilation = Some(Decompilation {
            lines: vec![
                line("void main()", None),
                line("{", None),
                line("    main();", Some(0x1004)),
                line("    return;", Some(0x1008)),
                line("}", None),
            ],
            ..Default::default()
        });
        tab
    }

    #[test]
    fn copy_takes_the_range_then_the_cursor_then_the_function() {
        let mut tab = open();
        // Nothing selected: the whole function.
        tab.panes.focus = Pane::Pseudocode;
        let copied = tab.selection_text().unwrap();
        assert_eq!(copied.text.lines().count(), 5);
        assert_eq!(copied.notice, "Copied main: 5 lines");
        // The cursor's line.
        tab.state.view.as_mut().unwrap().select_line(3);
        let copied = tab.selection_text().unwrap();
        assert_eq!(copied.text, "    return;");
        assert_eq!(copied.notice, "Copied line");
        // A range, anchor below the cursor.
        tab.nav.select.range = Some(CodeRange {
            pane: CodePane::Pseudocode,
            function: 0x1000,
            anchor: 3,
            end: 1,
        });
        tab.state.view.as_mut().unwrap().select_line(1);
        assert_eq!(tab.selected_lines(), Some(1..4));
        let copied = tab.selection_text().unwrap();
        assert_eq!(copied.text, "{\n    main();\n    return;");
        assert_eq!(copied.notice, "Copied 3 lines");
        // Moving the cursor ends the range.
        tab.state.view.as_mut().unwrap().select_line(4);
        assert_eq!(tab.selection_text().unwrap().text, "}");

        // The disassembly, focused: its cursor row, then a range.
        tab.panes.focus = Pane::Inspector;
        tab.details.panel = DetailPanel::Disassembly;
        tab.state.view.as_mut().unwrap().select_instruction(0x1004);
        let copied = tab.selection_text().unwrap();
        assert_eq!(copied.text, "00001004  05 00 00 94  bl main");
        tab.nav.select.range = Some(CodeRange {
            pane: CodePane::Disassembly,
            function: 0x1000,
            anchor: 0x1000,
            end: 0x1004,
        });
        let copied = tab.selection_text().unwrap();
        assert_eq!(copied.notice, "Copied 2 instructions");
        assert!(copied.text.starts_with("00001000  fd 7b bf a9  stp"));
        // Another inspector view copies nothing (its own rows do).
        tab.nav.select.range = None;
        tab.details.panel = DetailPanel::Strings;
        assert!(tab.selection_text().is_none());
        // The list: the function's pseudocode.
        tab.panes.focus = Pane::Functions;
        assert_eq!(tab.selection_text().unwrap().notice, "Copied main: 5 lines");
    }

    #[test]
    fn copy_flashes_what_it_copied() {
        let ctx = egui::Context::default();
        let mut tab = open();
        tab.panes.focus = Pane::Pseudocode;
        tab.state.view.as_mut().unwrap().select_line(2);
        let mut copied = false;
        let mut out = ctx.run_ui(Default::default(), |ui| {
            copied = tab.copy_selection(ui.ctx());
        });
        out.textures_delta.clear();
        assert!(copied);
        assert_eq!(widgets::flash_text(&ctx).as_deref(), Some("Copied line"));
        assert!(out.platform_output.commands.iter().any(|command| matches!(
            command,
            egui::OutputCommand::CopyText(text) if text == "    main();"
        )));
    }

    /// A frame of `tab` with the pointer `events`: the panes' viewports
    /// are set by hand (pseudocode rows 20 pt from y=100, the disassembly
    /// from y=100 at x 600-900).
    fn pointer(ctx: &egui::Context, tab: &mut Tab, mut events: Vec<egui::Event>, shift: bool) {
        events.insert(
            0,
            egui::Event::ModifiersChanged(if shift {
                egui::Modifiers::SHIFT
            } else {
                egui::Modifiers::NONE
            }),
        );
        let mut out = ctx.run_ui(
            egui::RawInput {
                events,
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1000.0, 700.0),
                )),
                ..Default::default()
            },
            |ui| tab.track_code_selection(ui.ctx()),
        );
        out.textures_delta.clear();
    }

    fn press(at: egui::Pos2, pressed: bool, shift: bool) -> Vec<egui::Event> {
        vec![
            egui::Event::PointerMoved(at),
            egui::Event::PointerButton {
                pos: at,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: if shift {
                    egui::Modifiers::SHIFT
                } else {
                    egui::Modifiers::NONE
                },
            },
        ]
    }

    fn viewports(ctx: &egui::Context, tab: &mut Tab) {
        let viewport = |x: f32, salt: &str| Viewport {
            scroll: egui::Id::unique(salt),
            rect: Rect::from_min_max(pos2(x, 100.0), pos2(x + 300.0, 600.0)),
            row_height: 20.0,
        };
        let _ = ctx;
        tab.panes.pseudo = Some(viewport(200.0, "pseudo-test"));
        tab.panes.disasm = Some(viewport(600.0, "disasm-test"));
        tab.details.panel = DetailPanel::Disassembly;
    }

    #[test]
    fn a_drag_over_lines_selects_them_and_moves_the_cursor() {
        let ctx = egui::Context::default();
        let mut tab = open();
        viewports(&ctx, &mut tab);
        // Press on line 1 (rows from y=100, 20 pt each), drag to line 3.
        pointer(
            &ctx,
            &mut tab,
            press(pos2(250.0, 125.0), true, false),
            false,
        );
        assert_eq!(tab.nav.select.range, None);
        pointer(
            &ctx,
            &mut tab,
            vec![egui::Event::PointerMoved(pos2(250.0, 145.0))],
            false,
        );
        pointer(
            &ctx,
            &mut tab,
            vec![egui::Event::PointerMoved(pos2(250.0, 165.0))],
            false,
        );
        assert_eq!(tab.selected_lines(), Some(1..4));
        pointer(
            &ctx,
            &mut tab,
            press(pos2(250.0, 165.0), false, false),
            false,
        );
        assert_eq!(tab.state.view.as_ref().unwrap().selected_line, Some(3));
        assert_eq!(tab.selected_lines(), Some(1..4));
        // Past the bottom of the rows: the last line.
        pointer(
            &ctx,
            &mut tab,
            press(pos2(250.0, 105.0), true, false),
            false,
        );
        pointer(
            &ctx,
            &mut tab,
            vec![egui::Event::PointerMoved(pos2(250.0, 590.0))],
            false,
        );
        assert_eq!(tab.selected_lines(), Some(0..5));
        pointer(
            &ctx,
            &mut tab,
            press(pos2(250.0, 590.0), false, false),
            false,
        );
        assert_eq!(tab.state.view.as_ref().unwrap().selected_line, Some(4));
        // A plain click elsewhere ends the range.
        pointer(
            &ctx,
            &mut tab,
            press(pos2(250.0, 125.0), true, false),
            false,
        );
        assert_eq!(tab.selected_lines(), None);
    }

    #[test]
    fn shift_click_extends_from_the_cursor() {
        let ctx = egui::Context::default();
        let mut tab = open();
        viewports(&ctx, &mut tab);
        tab.state.view.as_mut().unwrap().select_instruction(0x1000);
        // Rows from y=100, 20 pt each; label rows come before some
        // instructions.
        let rows = tab.listing_rows().to_vec();
        let y = |index: usize| 100.0 + rows[index] as f32 * 20.0 + 5.0;
        // Shift-click on the third instruction.
        let at = pos2(700.0, y(2));
        pointer(&ctx, &mut tab, press(at, true, true), true);
        pointer(&ctx, &mut tab, press(at, false, true), true);
        let range = tab.nav.select.range.unwrap();
        assert_eq!(range.pane, CodePane::Disassembly);
        assert_eq!((range.anchor, range.end), (0x1000, 0x1008));
        assert_eq!(
            tab.state.view.as_ref().unwrap().selected_instruction,
            Some(0x1008)
        );
        assert_eq!(
            tab.selection_text().unwrap().notice,
            "Copied 3 instructions"
        );
        // Another Shift-click keeps the anchor.
        let at = pos2(700.0, y(1));
        pointer(&ctx, &mut tab, press(at, true, true), true);
        pointer(&ctx, &mut tab, press(at, false, true), true);
        let range = tab.nav.select.range.unwrap();
        assert_eq!((range.anchor, range.end), (0x1000, 0x1004));
    }
}
