// theme-lint: 0
//! Display the paired pseudocode and its change markers.

use super::*;

/// The pair's code changes, a line each where there are some.
pub(super) fn code_facts(ui: &mut Ui, detail: &PairDetail) {
    let Some(code) = &detail.code else {
        return;
    };
    let mut blocks = code.blocks_line();
    if let (Some(old), Some(new)) = (code.old_instructions, code.new_instructions) {
        blocks.push_str(&format!(
            " · {old} → {}",
            text::counted(new as usize, "instruction", "instructions")
        ));
    }
    let block_tip = code
        .block_pairs
        .iter()
        .map(|(old, new, similarity)| {
            format!(
                "{} → {} ({})",
                text::addr(*old),
                text::addr(*new),
                crate::mcp::diff::per_mille(*similarity)
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let shown = ui.label(text::caption(blocks).color(palette().text_muted));
    if !block_tip.is_empty() {
        shown.on_hover_text(format!("Changed blocks:\n{block_tip}"));
    }
    for (what, added, removed) in [
        ("Calls", &code.calls_added, &code.calls_removed),
        ("Strings", &code.strings_added, &code.strings_removed),
        ("Constants", &code.constants_added, &code.constants_removed),
    ] {
        if added.total == 0 && removed.total == 0 {
            continue;
        }
        ui.horizontal_wrapped(|ui| {
            ui.label(text::caption(what).color(palette().text_muted));
            for (glyph, listed, color) in
                [("+", added, palette().ok), ("−", removed, palette().bad)]
            {
                for item in &listed.items {
                    ui.label(text::code_meta(format!("{glyph} {item}")).color(color));
                }
                let more = listed.total.saturating_sub(listed.items.len());
                if more > 0 {
                    ui.label(
                        text::caption(format!("{glyph} {} more", text::grouped(more as u64)))
                            .color(color),
                    );
                }
            }
        });
    }
    for (side, note) in [("old", &detail.old_text), ("new", &detail.new_text)] {
        if !note.complete_text {
            warning_line(
                ui,
                &format!("The {side} build's pseudocode was cut at the decompile bound."),
            );
        }
    }
}

/// "Pseudocode · 1 line added · 1 removed".
pub(super) fn pseudocode_heading(ui: &mut Ui, detail: &PairDetail) {
    let lines = &detail.lines;
    ui.horizontal(|ui| {
        let heading = widgets::subheader(ui, "Pseudocode");
        if let Some(normalised) = &detail.normalised {
            heading.on_hover_text(normalised);
        }
        if !lines.equal && lines.message.is_none() {
            ui.label(
                text::caption(format!("+{}", text::grouped(lines.lines_added as u64)))
                    .color(palette().ok),
            );
            ui.label(
                text::caption(format!("−{}", text::grouped(lines.lines_removed as u64)))
                    .color(palette().bad),
            );
            ui.label(text::caption(format!(
                "{} → {}",
                lines.old_lines,
                text::counted(lines.new_lines, "line", "lines")
            )));
        }
        if lines.status != Status::Complete && lines.status != Status::Missing {
            status_badge(ui, &lines.status, lines.note.as_deref().unwrap_or_default());
        }
        if let Some(cut) = lines.cut_at {
            ui.label(
                text::caption(format!(
                    "{} Cut at {} lines",
                    text::WARN_GLYPH,
                    text::grouped(cut as u64)
                ))
                .color(palette().warn),
            );
        }
    });
}

/// More hunk lines are wanted: the last row shown is near the end.
pub(super) fn pair_wants_more(pair: &PairPane) -> bool {
    let row_count = match pair.layout {
        PairLayout::SideBySide => side_by_side(&pair.lines).len(),
        PairLayout::Unified => pair.lines.len(),
    };
    let (offset, height) = pair.scroll;
    let shown_rows = ((offset + height) / pair.row_height.max(1.0)).ceil() as usize;
    widgets::wants_more(shown_rows, row_count, pair.total)
}

/// The fill of a line of `kind`.
fn line_fill(kind: LineKind) -> Option<egui::Color32> {
    match kind {
        LineKind::Same => None,
        LineKind::Removed => Some(palette().bad.gamma_multiply(0.16)),
        LineKind::Added => Some(palette().ok.gamma_multiply(0.16)),
    }
}

fn line_glyph(kind: LineKind) -> (&'static str, egui::Color32) {
    match kind {
        LineKind::Same => (" ", palette().text_muted),
        LineKind::Removed => ("−", palette().bad),
        LineKind::Added => ("+", palette().ok),
    }
}

/// The characters a hunk line's text takes on screen (tabs as four
/// spaces).
pub(super) fn hunk_line_chars(line: &HunkLine) -> usize {
    match line {
        HunkLine::Same(text) | HunkLine::Removed(text) | HunkLine::Added(text) => {
            text.chars().map(|c| if c == '\t' { 4 } else { 1 }).sum()
        }
        HunkLine::Hunk { .. } => 0,
    }
}

/// Where a side's code starts after its gutter (number, gap, +/− mark
/// and a space), from the side's left edge.
fn code_inset(number_width: f32, glyph_width: f32) -> f32 {
    tokens::S2 + number_width + tokens::S3 + 2.0 * glyph_width
}

/// One side's line in `rect` (the side as shown): its number and the +/−
/// mark stay at the left; the text, moved `scroll_x` to the left, is cut
/// at the gutter and at the rect's right edge.
/// A blank side (the other has more lines) is faint unless the row's own
/// fill (`filled`: hover or cursor) is under it.
fn paint_side(
    ui: &Ui,
    rect: Rect,
    line: Option<SideLine<'_>>,
    number_width: f32,
    filled: bool,
    scroll_x: f32,
) {
    let clip = rect.intersect(ui.clip_rect());
    let painter = ui.painter().with_clip_rect(clip);
    let Some(line) = line else {
        if !filled {
            painter.rect_filled(rect, 0.0, palette().bg_faint);
        }
        return;
    };
    if let Some(fill) = line_fill(line.kind) {
        painter.rect_filled(rect, 0.0, fill);
    }
    let code = text::code_font(ui.style());
    let meta = fonts::code_meta();
    let center = rect.center().y;
    if let Some(number) = line.number {
        painter.text(
            pos2(rect.left() + tokens::S2 + number_width, center),
            egui::Align2::RIGHT_CENTER,
            number.to_string(),
            meta,
            palette().text_weak,
        );
    }
    let (glyph, glyph_color) = line_glyph(line.kind);
    let x = rect.left() + tokens::S2 + number_width + tokens::S3;
    painter.text(
        pos2(x, center),
        egui::Align2::LEFT_CENTER,
        glyph,
        code.clone(),
        glyph_color,
    );
    let color = match line.kind {
        LineKind::Same => palette().code_text,
        LineKind::Removed => palette().bad,
        LineKind::Added => palette().ok,
    };
    let glyph_width = ui.ctx().fonts_mut(|fonts| fonts.glyph_width(&code, '0'));
    let start = rect.left() + code_inset(number_width, glyph_width);
    let mut code_clip = clip;
    code_clip.min.x = code_clip.min.x.max(start);
    ui.painter().with_clip_rect(code_clip).text(
        pos2(start - scroll_x, center),
        egui::Align2::LEFT_CENTER,
        line.text.replace('\t', "    "),
        code,
        color,
    );
}

/// A hunk's header row: where it starts in each text.
fn paint_hunk(ui: &Ui, rect: Rect, old_line: Option<usize>, new_line: Option<usize>) {
    let painter = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
    painter.rect_filled(rect, 0.0, palette().bg_faint);
    let at = |line: Option<usize>| line.map_or_else(|| "–".to_owned(), |line| line.to_string());
    painter.text(
        pos2(rect.left() + tokens::S2, rect.center().y),
        egui::Align2::LEFT_CENTER,
        format!("@@ old line {} · new line {}", at(old_line), at(new_line)),
        fonts::code_meta(),
        palette().text_muted,
    );
}

/// The pair's pseudocode lines on the code surface, side by side or
/// unified. Returns the side whose function a double-click asked for.
pub(super) fn diff_lines(
    ui: &mut Ui,
    pair: &mut PairPane,
    keys: &[crate::views::inspection::ListKey],
    focused: bool,
    names: (&str, &str),
) -> Option<Which> {
    let row_height = widgets::code_row_height(ui).max(tokens::ROW);
    let meta_width = ui
        .ctx()
        .fonts_mut(|fonts| fonts.glyph_width(&fonts::code_meta(), '0'));
    let digits = pair
        .detail
        .as_ref()
        .map_or(3, |detail| {
            detail
                .lines
                .old_lines
                .max(detail.lines.new_lines)
                .max(1)
                .to_string()
                .len()
        })
        .max(2);
    let number_width = meta_width * digits as f32;
    let layout = pair.layout;
    let glyph_width = ui
        .ctx()
        .fonts_mut(|fonts| fonts.glyph_width(&text::code_font(ui.style()), '0'));
    let widest = pair.widest_line() as f32 * glyph_width;
    enum Row<'a> {
        Hunk(Option<usize>, Option<usize>),
        Side(Option<SideLine<'a>>, Option<SideLine<'a>>),
        One(SideLine<'a>, Which),
    }
    let rows: Vec<Row<'_>> = match pair.layout {
        PairLayout::SideBySide => side_by_side(&pair.lines)
            .into_iter()
            .map(|row| match row {
                SideRow::Hunk { old_line, new_line } => Row::Hunk(old_line, new_line),
                SideRow::Lines { left, right } => Row::Side(left, right),
            })
            .collect(),
        PairLayout::Unified => unified(&pair.lines)
            .into_iter()
            .map(|row| match row.line {
                HunkLine::Hunk { old_line, new_line } => Row::Hunk(*old_line, *new_line),
                HunkLine::Same(text) => Row::One(
                    SideLine {
                        number: row.old_number,
                        kind: LineKind::Same,
                        text,
                    },
                    Which::Old,
                ),
                HunkLine::Removed(text) => Row::One(
                    SideLine {
                        number: row.old_number,
                        kind: LineKind::Removed,
                        text,
                    },
                    Which::Old,
                ),
                HunkLine::Added(text) => Row::One(
                    SideLine {
                        number: row.new_number,
                        kind: LineKind::Added,
                        text,
                    },
                    Which::New,
                ),
            })
            .collect(),
    };
    // Enter opens the function of the row's side, as a double-click does.
    let mut jump = match pair.cursor.apply(keys, rows.len()) {
        Some(ListCommand::Follow(index)) => match rows.get(index) {
            Some(Row::Side(left, _)) => Some(if left.is_some() {
                Which::Old
            } else {
                Which::New
            }),
            Some(Row::One(_, which)) => Some(*which),
            _ => None,
        },
        _ => None,
    };
    let cursor = pair.cursor.selected;
    let scroll_to = pair.cursor.scroll_to.take();
    // The two columns' headings.
    if pair.layout == PairLayout::SideBySide {
        let (rect, _) =
            ui.allocate_exact_size(vec2(ui.available_width(), tokens::ROW), Sense::hover());
        let half = rect.width() / 2.0;
        let painter = ui.painter();
        for (index, (label, name)) in [("Old", names.0), ("New", names.1)].into_iter().enumerate() {
            let left = rect.left() + half * index as f32 + tokens::S2;
            let galley = painter.layout_no_wrap(
                format!("{label} · {name}"),
                fonts::caption(),
                palette().text_muted,
            );
            painter
                .with_clip_rect(Rect::from_x_y_ranges(
                    left..=left + half - tokens::S4,
                    rect.y_range(),
                ))
                .galley(
                    pos2(left, rect.center().y - galley.size().y / 2.0),
                    galley,
                    palette().text_muted,
                );
        }
    }
    // Long lines scroll sideways (Shift with the wheel, a trackpad, the
    // bar, or Left and Right with the keys); the numbers and marks stay.
    let sideways: f32 = crate::views::calls::tree_keys(ui, focused)
        .iter()
        .map(|arrow| match arrow {
            crate::views::calls::Arrow::Left => -SIDEWAYS_STEP,
            crate::views::calls::Arrow::Right => SIDEWAYS_STEP,
        })
        .sum();
    let mut area = egui::ScrollArea::both()
        .id_salt("diff_lines")
        .auto_shrink([false, false]);
    if sideways != 0.0 {
        area = area.horizontal_scroll_offset((pair.scroll_x + sideways * glyph_width).max(0.0));
    }
    if let Some(row) = scroll_to {
        let (offset, height) = pair.scroll;
        let top = row as f32 * row_height;
        if top < offset {
            area = area.vertical_scroll_offset(top);
        } else if top + row_height > offset + height {
            area = area.vertical_scroll_offset(top + row_height - height);
        }
    }
    let frame = widgets::code_frame();
    let output = frame
        .show(ui, |ui| {
            area.show_rows(ui, row_height, rows.len(), |ui, range| {
                // The rows are as wide as the longest line needs; each is
                // drawn in the part shown, its code moved by the scroll.
                let view = ui.clip_rect();
                let side_width = match layout {
                    PairLayout::SideBySide => view.width() / 2.0,
                    PairLayout::Unified => view.width(),
                };
                let room = side_width - code_inset(number_width, glyph_width) - tokens::S2;
                let overflow = (widest - room).max(0.0);
                let width = ui.available_width() + overflow;
                for index in range {
                    let (allocated, response) =
                        ui.allocate_exact_size(vec2(width, row_height), Sense::click());
                    let scroll_x = (view.left() - allocated.left()).clamp(0.0, overflow);
                    let rect = Rect::from_x_y_ranges(view.x_range(), allocated.y_range());
                    let half =
                        Rect::from_min_size(rect.min, vec2(rect.width() / 2.0, rect.height()));
                    let right = half.translate(vec2(half.width(), 0.0));
                    // The row's fill goes under its lines (the change
                    // tints show through it); the focus outline on top.
                    let state = widgets::RowState {
                        selected: cursor == Some(index),
                        hovered: response.hovered(),
                        cursor: cursor == Some(index),
                        pane_focused: focused,
                        ..Default::default()
                    };
                    let filled = state.selected || state.hovered;
                    if !matches!(rows[index], Row::Hunk(..)) {
                        widgets::code_row(
                            ui.painter(),
                            rect,
                            widgets::RowState {
                                cursor: false,
                                ..state
                            },
                        );
                    }
                    let shown: Vec<&str> = match &rows[index] {
                        Row::Hunk(old_line, new_line) => {
                            paint_hunk(ui, rect, *old_line, *new_line);
                            Vec::new()
                        }
                        Row::Side(left, right_line) => {
                            paint_side(ui, half, *left, number_width, filled, scroll_x);
                            paint_side(ui, right, *right_line, number_width, filled, scroll_x);
                            ui.painter().vline(
                                half.right(),
                                rect.y_range(),
                                egui::Stroke::new(tokens::HAIRLINE, palette().line),
                            );
                            [left, right_line]
                                .iter()
                                .filter_map(|line| line.map(|line| line.text))
                                .collect()
                        }
                        Row::One(line, _) => {
                            paint_side(ui, rect, Some(*line), number_width, filled, scroll_x);
                            vec![line.text]
                        }
                    };
                    widgets::code_row(
                        ui.painter(),
                        rect,
                        widgets::RowState {
                            selected: false,
                            hovered: false,
                            ..state
                        },
                    );
                    // The whole line, which the row may cut, in the code
                    // font.
                    if response.hovered() && !shown.is_empty() {
                        let tip = shown.join("\n").replace('\t', "    ");
                        response.clone().on_hover_ui(|ui| {
                            ui.label(text::code(tip).color(palette().code_text));
                        });
                    }
                    if response.clicked() || response.double_clicked() {
                        pair.cursor.selected = Some(index);
                    }
                    if response.double_clicked() {
                        jump = match &rows[index] {
                            Row::Side(..) => Some(
                                if response
                                    .interact_pointer_pos()
                                    .is_some_and(|at| at.x >= half.right())
                                {
                                    Which::New
                                } else {
                                    Which::Old
                                },
                            ),
                            Row::One(_, which) => Some(*which),
                            Row::Hunk(..) => None,
                        };
                    }
                }
            })
        })
        .inner;
    pair.scroll = (output.state.clamped_offset().y, output.inner_rect.height());
    pair.scroll_x = output.state.clamped_offset().x;
    pair.row_height = row_height;
    pair.cursor.page = ((output.inner_rect.height() / row_height).floor() as usize).max(1);
    jump
}
