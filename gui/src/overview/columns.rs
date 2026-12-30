// theme-lint: 0
//! Measure and fit columns shared by the dense metadata tables.

use super::*;

/// How one column of a dense table takes its width.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Col {
    /// The width the widest cell needs.
    pub natural: f32,
    /// Flexible columns shrink to this, eliding their text; fixed columns
    /// (addresses, numbers) never shrink.
    pub min: f32,
    /// Columns that may be left out of a very narrow table, lowest first.
    pub drop: Option<u8>,
    /// A flexible column that gives up its room before the others do.
    pub yields: bool,
    /// Elides its text to fit and takes spare room.
    pub flex: bool,
}

impl Col {
    pub fn fixed(width: f32) -> Self {
        Self {
            natural: width,
            min: width,
            drop: None,
            yields: false,
            flex: false,
        }
    }

    pub fn flex(natural: f32, min: f32) -> Self {
        Self {
            natural: natural.max(min),
            min,
            drop: None,
            yields: false,
            flex: true,
        }
    }

    pub fn optional(self, order: u8) -> Self {
        Self {
            drop: Some(order),
            ..self
        }
    }

    pub fn yielding(self) -> Self {
        Self {
            yields: true,
            ..self
        }
    }

    fn flexible(&self) -> bool {
        self.flex
    }
}

/// Fit columns into `available` points, each shown column also taking
/// `margin` (its cell margins): fixed columns get their natural width,
/// flexible ones share what is left (down to their minimum), and while even
/// the minimums do not fit, optional columns are left out. Spare room goes
/// to the first flexible column. `None` is a left-out column.
pub fn fit_columns(available: f32, margin: f32, columns: &[Col]) -> Vec<Option<f32>> {
    let mut shown: Vec<bool> = vec![true; columns.len()];
    let space = |shown: &[bool]| {
        let count = shown.iter().filter(|&&s| s).count();
        available - margin * count as f32
    };
    loop {
        let need: f32 = columns
            .iter()
            .zip(&shown)
            .filter(|(_, s)| **s)
            .map(|(c, _)| c.min)
            .sum();
        if need <= space(&shown) {
            break;
        }
        let next = columns
            .iter()
            .enumerate()
            .filter(|(i, c)| shown[*i] && c.drop.is_some())
            .min_by_key(|(_, c)| c.drop);
        match next {
            Some((index, _)) => shown[index] = false,
            None => break,
        }
    }
    let rest = space(&shown)
        - columns
            .iter()
            .zip(&shown)
            .filter(|(c, s)| **s && !c.flexible())
            .map(|(c, _)| c.natural)
            .sum::<f32>();
    let flex: Vec<usize> = (0..columns.len())
        .filter(|&i| shown[i] && columns[i].flexible())
        .collect();
    let natural: f32 = flex.iter().map(|&i| columns[i].natural).sum();
    let mut widths: Vec<Option<f32>> = columns
        .iter()
        .zip(&shown)
        .map(|(c, s)| s.then_some(c.natural))
        .collect();
    if natural <= rest {
        if let Some(&first) = flex.first() {
            widths[first] = Some(columns[first].natural + rest - natural);
        }
    } else {
        // Take the shortfall from yielding columns first, then from the
        // others, each in proportion to the room it can give.
        let mut short = natural - rest;
        for yields in [true, false] {
            let group: Vec<usize> = flex
                .iter()
                .copied()
                .filter(|&i| columns[i].yields == yields)
                .collect();
            let room: f32 = group
                .iter()
                .map(|&i| columns[i].natural - columns[i].min)
                .sum();
            if room <= 0.0 {
                continue;
            }
            let take = (short / room).clamp(0.0, 1.0);
            for &i in &group {
                let c = &columns[i];
                widths[i] = Some(c.natural - (c.natural - c.min) * take);
            }
            short -= room * take;
        }
    }
    widths
}

/// Fit columns so that every column shown is whole, never cut: the
/// columns that are not optional, then the optional ones from the highest
/// order down, each one only if it still fits. Room left over goes to the
/// last column shown. `None` when even the required columns do not fit.
pub fn fit_whole(available: f32, margin: f32, columns: &[Col]) -> Option<Vec<Option<f32>>> {
    let mut used: f32 = columns
        .iter()
        .filter(|column| column.drop.is_none())
        .map(|column| column.natural + margin)
        .sum();
    if used > available {
        return None;
    }
    let mut widths: Vec<Option<f32>> = columns
        .iter()
        .map(|column| column.drop.is_none().then_some(column.natural))
        .collect();
    let mut optional: Vec<usize> = (0..columns.len())
        .filter(|&index| columns[index].drop.is_some())
        .collect();
    optional.sort_by_key(|&index| std::cmp::Reverse(columns[index].drop));
    for index in optional {
        let need = columns[index].natural + margin;
        if used + need <= available {
            widths[index] = Some(columns[index].natural);
            used += need;
        }
    }
    if let Some(last) = widths.iter_mut().rev().find_map(Option::as_mut) {
        *last += (available - used).max(0.0);
    }
    Some(widths)
}

/// Text widths in the fonts the dense tables use: CODE for identifiers,
/// addresses and numbers, CAPTION for meta.
pub(crate) struct Measure {
    pub mono_char: f32,
    caption_char: f32,
    caption: egui::FontId,
}

impl Measure {
    pub fn new(ui: &Ui) -> Self {
        let mono = text::code_font(ui.style());
        let caption = fonts::caption();
        let (mono_char, caption_char) = ui.ctx().fonts_mut(|fonts| {
            (
                fonts.glyph_width(&mono, '0'),
                fonts.glyph_width(&caption, 'n'),
            )
        });
        Self {
            mono_char,
            caption_char,
            caption,
        }
    }

    /// About how wide `text` is in CAPTION, without laying it out.
    pub fn caption_estimate(&self, text: &str) -> f32 {
        (text.chars().count() as f32 * self.caption_char + 2.0).ceil()
    }

    /// `chars` monospace characters, with a little room for rounding.
    pub fn mono(&self, chars: usize) -> f32 {
        (chars as f32 * self.mono_char + 2.0).ceil()
    }

    pub fn caption(&self, ui: &Ui, text: &str) -> f32 {
        let galley =
            ui.painter()
                .layout_no_wrap(text.to_owned(), self.caption.clone(), palette().text);
        (galley.size().x + 2.0).ceil()
    }

    /// The widest of `texts` in CAPTION, measured on the longest.
    pub fn caption_widest<'a>(&self, ui: &Ui, texts: impl Iterator<Item = &'a str>) -> f32 {
        texts
            .max_by_key(|text| text.chars().count())
            .map_or(0.0, |text| self.caption(ui, text))
    }
}

/// A cell, cut with "…" when it does not fit. Without `hover` a cut cell
/// shows its full text on hover; a `hover` replaces that, so it should
/// start with the full text where it can be cut.
pub(crate) fn cell(
    ui: &mut Ui,
    text: impl Into<egui::WidgetText>,
    hover: Option<&str>,
) -> egui::Response {
    match hover {
        Some(hover) if !hover.is_empty() => ui
            .add(
                egui::Label::new(text)
                    .truncate()
                    .selectable(false)
                    .show_tooltip_when_elided(false),
            )
            .on_hover_text(crate::theme::text::display_text(hover, 1024, true)),
        _ => ui.add(egui::Label::new(text).truncate().selectable(false)),
    }
}

/// A number or offset: right-aligned in its cell.
pub(crate) fn right_cell(ui: &mut Ui, text: RichText, hover: Option<&str>) -> egui::Response {
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        cell(ui, text, hover)
    })
    .inner
}

/// A table in the classic look ([`widgets::table`]): ROW pitch, no
/// striping, CAPTION headers over a 1px rule (numeric ones right-aligned),
/// CELL_PAD_X on each side of a cell and exact column widths. `columns`
/// pairs a logical column (an index into `headers`, each a label and
/// whether it holds numbers) with its width; `fill` draws one row. Returns
/// the last row drawn, for automatic paging.
pub(crate) fn dense_table(
    ui: &mut Ui,
    id: impl egui::AsIdSalt,
    headers: &[(&str, bool)],
    columns: &[(usize, f32)],
    rows: usize,
    scroll: bool,
    mut fill: impl FnMut(&mut egui_extras::TableRow<'_, '_>, usize),
) -> Option<usize> {
    let mut table = widgets::table(ui, id)
        .resizable(false)
        .vscroll(scroll)
        .min_scrolled_height(0.0)
        .auto_shrink([false, !scroll]);
    for &(_, width) in columns {
        table = table.column(Column::exact(width).clip(true));
    }
    let mut last = None;
    table
        .header(tokens::ROW, |mut header| {
            for &(column, _) in columns {
                let (label, numeric) = headers[column];
                header.col(|ui| {
                    widgets::column_header(ui, label, column, None, numeric);
                });
            }
        })
        .body(|body| {
            body.rows(tokens::ROW, rows, |mut row| {
                let index = row.index();
                last = Some(last.map_or(index, |last: usize| last.max(index)));
                fill(&mut row, index);
            });
        });
    last
}

/// Fit `columns` into the space left in `ui`, as (logical column, width).
/// The total must stay inside the panel: a side panel grows to its content,
/// so a table wider than the space it measured would widen it every frame.
pub(crate) fn layout_columns(ui: &Ui, columns: &[Col]) -> Vec<(usize, f32)> {
    shown_columns(fit_columns(table_width(ui), CELL_MARGINS, columns))
}

/// The room a table has: clear of a vertical scroll bar.
pub(super) fn table_width(ui: &Ui) -> f32 {
    (ui.available_width() - ui.spacing().scroll.allocated_width() - 2.0).floor()
}

/// Columns where every column shown is whole ([`fit_whole`]): optional
/// ones leave instead of being cut, and the room left over goes to the
/// last one. Only when even the required ones do not fit are they cut.
pub(crate) fn layout_columns_whole(ui: &Ui, columns: &[Col]) -> Vec<(usize, f32)> {
    let available = table_width(ui);
    match fit_whole(available, CELL_MARGINS, columns) {
        Some(widths) => shown_columns(widths),
        None => shown_columns(spare_to_last(
            columns,
            fit_columns(available, CELL_MARGINS, columns),
        )),
    }
}

/// Give the room a column took beyond its natural width to the last shown
/// column instead.
pub(super) fn spare_to_last(columns: &[Col], mut widths: Vec<Option<f32>>) -> Vec<Option<f32>> {
    let spare: f32 = columns
        .iter()
        .zip(&mut widths)
        .filter_map(|(column, width)| {
            let width = width.as_mut()?;
            let extra = (*width - column.natural).max(0.0);
            *width -= extra;
            Some(extra)
        })
        .sum();
    if let Some(last) = widths.iter_mut().rev().find_map(Option::as_mut) {
        *last += spare;
    }
    widths
}

pub(super) fn shown_columns(widths: Vec<Option<f32>>) -> Vec<(usize, f32)> {
    widths
        .into_iter()
        .enumerate()
        .filter_map(|(index, width)| Some((index, width?)))
        .collect()
}

/// Both side margins of a table cell.
pub(super) const CELL_MARGINS: f32 = 2.0 * tokens::CELL_PAD_X;
