// theme-lint: 0
//! The control-flow graph of the selected function: every saved block as a
//! square card with its full text, in ranks, with edges coloured by what
//! they are to their block.
//!
//! The layout is inferred structure and is computed once per graph
//! ([`GraphViewport`] keeps it); block addresses and instructions are
//! observed, from the saved graph.

mod layout;

use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;

use egui::text::{LayoutJob, TextFormat};
use egui::{
    Align, Color32, FontId, Pos2, Rect, Role, Sense, Shape, Stroke, StrokeKind, Ui, Vec2,
    WidgetInfo, pos2, vec2,
};

use crate::mcp::inspection::{GRAPH_BLOCK_LIMIT, GraphBlock, GraphDocument};
use crate::mcp::tools::Status;
use crate::theme::{self, fonts, palette, text, tokens, widgets};

pub use layout::{EdgeRole, Layout, Metrics};

const MIN_ZOOM: f32 = 0.01;
const MAX_ZOOM: f32 = 3.0;
/// Below this code size (points, after zoom) a card shows only its title:
/// the graph never draws unreadable glyphs.
const TITLES_ONLY_BELOW: f32 = 8.0;
/// Warnings listed under the header before "and N more".
const LISTED_WARNINGS: usize = 12;

#[derive(Debug, Clone)]
pub struct GraphViewport {
    pan: Vec2,
    zoom: f32,
    fitted: bool,
    /// The layout and the graph identity it was built for.
    cache: Option<(u64, Arc<Layout>)>,
    /// How many layouts this viewport has built.
    layouts_built: usize,
    /// Whether the graph has been placed in the canvas once.
    placed: bool,
    /// The selection the view last centred on (or came from a click here).
    last_selected: Option<u64>,
    show_warnings: bool,
    /// The canvas of the last frame (screen points).
    canvas: Rect,
}

#[derive(Clone, serde::Deserialize, serde::Serialize)]
pub struct SavedViewport {
    pan: [f32; 2],
    zoom: f32,
    fitted: bool,
}

impl GraphViewport {
    pub fn snapshot(&self) -> SavedViewport {
        SavedViewport {
            pan: [self.pan.x, self.pan.y],
            zoom: self.zoom,
            fitted: self.fitted,
        }
    }

    pub fn restore(&mut self, saved: SavedViewport) {
        if saved.zoom.is_finite() && saved.pan.iter().all(|value| value.is_finite()) {
            self.pan = vec2(saved.pan[0], saved.pan[1]);
            self.zoom = saved.zoom.clamp(MIN_ZOOM, MAX_ZOOM);
            self.fitted = saved.fitted;
        }
    }

    /// The layout of `graph`, built only when the graph or the code font
    /// changes.
    pub fn layout(&mut self, graph: &GraphDocument, metrics: Metrics) -> Arc<Layout> {
        let key = identity(graph, metrics);
        match &self.cache {
            Some((cached, layout)) if *cached == key => layout.clone(),
            _ => {
                let layout = Arc::new(layout::build(graph, metrics));
                self.layouts_built += 1;
                self.cache = Some((key, layout.clone()));
                layout
            }
        }
    }

    /// How many layouts this viewport has built.
    pub fn layouts_built(&self) -> usize {
        self.layouts_built
    }
}

impl Default for GraphViewport {
    fn default() -> Self {
        Self {
            pan: Vec2::ZERO,
            zoom: 1.0,
            fitted: false,
            cache: None,
            layouts_built: 0,
            placed: false,
            last_selected: None,
            show_warnings: false,
            canvas: Rect::NOTHING,
        }
    }
}

/// What identifies a graph's layout: its blocks, links and text widths,
/// and the font metrics.
fn identity(graph: &GraphDocument, metrics: Metrics) -> u64 {
    let mut hasher = DefaultHasher::new();
    graph.entry.hash(&mut hasher);
    graph.total_blocks.hash(&mut hasher);
    graph.blocks.len().hash(&mut hasher);
    for block in &graph.blocks {
        block.address.hash(&mut hasher);
        block.successors.hash(&mut hasher);
        block.instructions.len().hash(&mut hasher);
        for instruction in &block.instructions {
            instruction.text.len().hash(&mut hasher);
        }
    }
    metrics.char_w.to_bits().hash(&mut hasher);
    metrics.line_h.to_bits().hash(&mut hasher);
    hasher.finish()
}

/// The code font's metrics at zoom 1.
fn metrics(ui: &Ui) -> Metrics {
    let font = text::code_font(ui.style());
    let (char_w, row) = ui.fonts_mut(|f| (f.glyph_width(&font, '0'), f.row_height(&font)));
    Metrics {
        char_w,
        line_h: row + tokens::CODE_ROW_EXTRA,
    }
}

pub fn show(
    ui: &mut Ui,
    graph: &GraphDocument,
    viewport: &mut GraphViewport,
    selected: Option<u64>,
) -> Option<u64> {
    let metrics = metrics(ui);
    let layout = viewport.layout(graph, metrics);
    let code_size = text::code_font(ui.style()).size;
    let header = header(ui, graph, &layout, viewport, code_size);
    if graph.blocks.is_empty() {
        let message = graph
            .warnings
            .first()
            .map(String::as_str)
            .unwrap_or("The saved graph has no blocks to display.");
        widgets::empty_state(ui, message, None);
        return None;
    }

    let (canvas, response) = ui.allocate_exact_size(
        ui.available_size().max(vec2(1.0, 1.0)),
        Sense::click_and_drag(),
    );
    viewport.canvas = canvas;
    response.widget_info(|| {
        WidgetInfo::labeled(
            Role::Canvas,
            true,
            format!(
                "Control-flow graph, {}",
                text::counted(graph.blocks.len(), "block", "blocks")
            ),
        )
    });
    let target = |address: Option<u64>| {
        let (index, row) = layout.locate(graph, address?)?;
        Some(match row {
            Some(row) => layout.row_rect(index, row).center(),
            None => layout.cards[index].center_top() + vec2(0.0, metrics.header_h() / 2.0),
        })
    };
    if !viewport.placed {
        viewport.placed = true;
        viewport.last_selected = selected;
        if !viewport.fitted {
            viewport.place(canvas, graph, &layout, target(selected), code_size);
        }
    } else if header.fit {
        viewport.fit(canvas, layout.bounds);
    } else if header.actual_size {
        let centre = viewport.to_layout(canvas, canvas.center());
        viewport.zoom = 1.0;
        viewport.centre_on(canvas, centre);
    } else if selected != viewport.last_selected {
        viewport.last_selected = selected;
        if let Some(point) = target(selected) {
            viewport.centre_on(canvas, point);
        }
    }

    if response.dragged() {
        viewport.pan += response.drag_delta();
    }
    if response.contains_pointer()
        && let Some(cursor) = ui.input(|input| input.pointer.hover_pos())
    {
        let (zoom, scroll) = ui.input(|input| (input.zoom_delta(), input.smooth_scroll_delta));
        if zoom != 1.0 {
            viewport.zoom_at(cursor - canvas.min, zoom);
        } else if scroll != Vec2::ZERO {
            viewport.pan += scroll;
        }
    }

    let painter = ui.painter_at(canvas);
    painter.rect_filled(canvas, 0.0, palette().bg_panel);
    draw_grid(&painter, canvas, viewport);
    let view = Rect::from_min_max(
        viewport.to_layout(canvas, canvas.min),
        viewport.to_layout(canvas, canvas.max),
    );
    let active = selected.and_then(|address| layout.locate(graph, address));
    let active_block = active.map(|(index, _)| index);
    let to_screen = |point: Pos2| canvas.min + viewport.pan + point.to_vec2() * viewport.zoom;
    let font_size = code_size * viewport.zoom;
    let titles_only = font_size < TITLES_ONLY_BELOW;

    // Hover: the card and row under the pointer.
    let hovered = response
        .hover_pos()
        .filter(|_| !response.dragged())
        .and_then(|pos| {
            let point = viewport.to_layout(canvas, pos);
            let (index, row) = layout.hit(point, graph)?;
            Some((index, if titles_only { None } else { row }))
        });

    for edge in &layout.edges {
        if edge.bounds.intersects(view) {
            let near = active_block.is_some_and(|block| block == edge.from || block == edge.to);
            draw_edge(&painter, edge, near, viewport.zoom, to_screen);
        }
    }
    for (index, card) in layout.cards.iter().enumerate() {
        if !card.intersects(view) {
            continue;
        }
        let rect = Rect::from_min_max(to_screen(card.min), to_screen(card.max));
        let card_view = CardView {
            block: &graph.blocks[index],
            entry: graph.entry == graph.blocks[index].address,
            successors: layout.successor_counts[index],
            active: active_block == Some(index),
            selected_row: active
                .filter(|(block, _)| *block == index)
                .and_then(|(_, row)| row),
            hovered_row: hovered
                .filter(|(block, _)| *block == index)
                .map(|(_, row)| row),
        };
        if titles_only {
            draw_title_only(&painter, rect, &card_view);
        } else {
            draw_card(
                &painter,
                canvas,
                rect,
                &layout,
                index,
                &card_view,
                viewport.zoom,
                font_size,
            );
        }
    }

    let mut picked = None;
    if let Some((index, row)) = hovered {
        let block = &graph.blocks[index];
        let (address, tip) = match row {
            Some(row) => {
                let instruction = &block.instructions[row];
                let mut tip = format!("Select instruction at {}", text::addr(instruction.address));
                if row_text(instruction, layout.addr_digits).1 {
                    tip.push_str(&format!("\n{}", instruction.text));
                }
                (instruction.address, tip)
            }
            None => (
                block.address,
                format!("Select block at {}", text::addr(block.address)),
            ),
        };
        if response.clicked() {
            picked = Some(address);
            // A click here never re-centres the view.
            viewport.last_selected = Some(address);
        }
        response.on_hover_text_at_pointer(tip);
    }
    picked
}

/// What the header row asked for this frame.
struct HeaderActions {
    fit: bool,
    actual_size: bool,
}

fn header(
    ui: &mut Ui,
    graph: &GraphDocument,
    layout: &Layout,
    viewport: &mut GraphViewport,
    code_size: f32,
) -> HeaderActions {
    let hidden_blocks = graph.total_blocks.saturating_sub(graph.blocks.len());
    let zoom = viewport.zoom;
    // The actions keep their place on the right; the meta wraps when the
    // inspector is narrow.
    let (_, actions) = egui::containers::Sides::new()
        .height(tokens::HEADER_H)
        .shrink_left()
        .show(
            ui,
            |ui| {
                // Items wrap whole; both sides use rows of the same height,
                // so their text shares a baseline.
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                ui.horizontal_wrapped(|ui| {
                    ui.label(text::caption("Inferred").color(palette().inferred))
                        .on_hover_text(
                            "Control flow is inferred. Block addresses and \
                             instructions are observed, from the saved graph.",
                        );
                    if graph.status != Status::Missing {
                        status_badge(ui, &graph.status);
                    }
                    ui.label(text::caption(format!(
                        "{} · {}",
                        text::counted(graph.blocks.len(), "block", "blocks"),
                        text::counted(layout.edges.len(), "edge", "edges"),
                    )));
                    if hidden_blocks > 0 {
                        ui.label(
                            text::caption(format!(
                                "{} {} omitted",
                                text::WARN_GLYPH,
                                text::counted(hidden_blocks, "block", "blocks")
                            ))
                            .color(palette().warn),
                        )
                        .on_hover_text(format!(
                            "The graph has {}; the view holds the first {}.",
                            text::counted(graph.total_blocks, "block", "blocks"),
                            text::grouped(GRAPH_BLOCK_LIMIT as u64),
                        ));
                    }
                    if layout.outside > 0 {
                        ui.label(text::caption(text::counted(
                            layout.outside,
                            "external link",
                            "external links",
                        )))
                        .on_hover_text(
                            "Successors outside this function's saved graph, such as tail jumps.",
                        );
                    }
                    if !graph.warnings.is_empty() {
                        warnings_label(ui, graph, viewport);
                    }
                });
            },
            |ui| {
                ui.horizontal(|ui| {
                    let fit = ui
                        .add(widgets::small_action("Fit"))
                        .on_hover_text("Fit the whole graph to the canvas.")
                        .clicked();
                    // The reset shows only away from full size, so the
                    // header never reads "100% 100%".
                    let actual_size = (zoom - 1.0).abs() > 0.005
                        && ui
                            .add(widgets::small_action("100%"))
                            .on_hover_text("Show the code at its full size.")
                            .clicked();
                    ui.label(text::caption(zoom_label(zoom)))
                        .on_hover_text(zoom_hint(code_size * zoom));
                    HeaderActions { fit, actual_size }
                })
                .inner
            },
        );
    widgets::rule(ui);
    if let Some(error) = &graph.read_error {
        let error = text::error_text(error);
        let label = ui.label(text::caption(&error.message).color(palette().bad));
        if let Some(detail) = &error.detail {
            label.on_hover_text(detail);
        }
    }
    if viewport.show_warnings && !graph.warnings.is_empty() {
        for warning in graph.warnings.iter().take(LISTED_WARNINGS) {
            widgets::elided(
                ui,
                text::caption(format!("{} {warning}", text::WARN_GLYPH)).color(palette().warn),
            );
        }
        if graph.warnings.len() > LISTED_WARNINGS {
            ui.label(text::caption(format!(
                "and {} more",
                text::grouped((graph.warnings.len() - LISTED_WARNINGS) as u64)
            )))
            .on_hover_text(graph.warnings[LISTED_WARNINGS..].join("\n"));
        }
        widgets::rule(ui);
    }
    actions
}

/// "▲ 3 warnings": the list on hover; a click shows it under the header.
fn warnings_label(ui: &mut Ui, graph: &GraphDocument, viewport: &mut GraphViewport) {
    let count = graph.warnings.len();
    let hover = {
        let mut lines: Vec<&str> = graph
            .warnings
            .iter()
            .take(LISTED_WARNINGS)
            .map(String::as_str)
            .collect();
        let more = count.saturating_sub(LISTED_WARNINGS);
        let tail = format!("and {} more", text::grouped(more as u64));
        if more > 0 {
            lines.push(&tail);
        }
        let action = if viewport.show_warnings {
            "Click to hide the list."
        } else {
            "Click to list them under the header."
        };
        format!("{}\n\n{action}", lines.join("\n"))
    };
    let label = format!(
        "{} {}",
        text::WARN_GLYPH,
        text::counted(count, "warning", "warnings")
    );
    let response = ui
        .add(egui::Label::new(text::caption(label).color(palette().warn)).sense(Sense::click()))
        .on_hover_text(hover);
    response.widget_info(|| {
        WidgetInfo::labeled(
            Role::Button,
            true,
            text::counted(count, "graph warning", "graph warnings"),
        )
    });
    if response.clicked() {
        viewport.show_warnings = !viewport.show_warnings;
    }
}

fn status_badge(ui: &mut Ui, status: &Status) {
    let label = crate::i18n::tr(&text::sentence_case(status.label())).to_owned();
    let label = if theme::status_warns(status) {
        format!("{} {label}", text::WARN_GLYPH)
    } else {
        label
    };
    ui.label(text::caption(label).color(theme::status_color(status)));
}

/// "62%", "1%", "250%".
fn zoom_label(zoom: f32) -> String {
    format!("{:.0}%", (zoom * 100.0).max(1.0))
}

fn zoom_hint(points: f32) -> String {
    format!(
        "Zoom. Code is {points:.0} pt here; below {TITLES_ONLY_BELOW:.0} pt cards show \
         their addresses only. Drag or scroll to pan; pinch or {} scroll to zoom.",
        zoom_modifier()
    )
}

fn zoom_modifier() -> &'static str {
    if crate::shortcuts::is_mac() {
        "⌘"
    } else {
        "Ctrl"
    }
}

impl GraphViewport {
    fn to_layout(&self, canvas: Rect, screen: Pos2) -> Pos2 {
        ((screen - canvas.min - self.pan) / self.zoom).to_pos2()
    }

    fn fit(&mut self, canvas: Rect, graph: Rect) {
        let margin = Vec2::splat(tokens::S6 * 2.0);
        let available = (canvas.size() - margin).max(Vec2::splat(1.0));
        self.zoom = (available.x / graph.width().max(1.0))
            .min(available.y / graph.height().max(1.0))
            .clamp(MIN_ZOOM, 1.0);
        self.pan =
            (canvas.size() - graph.size() * self.zoom) / 2.0 - graph.min.to_vec2() * self.zoom;
        self.fitted = true;
    }

    /// The first view of a graph: all of it when its code stays readable,
    /// otherwise full size at the selection (or the entry block's top).
    fn place(
        &mut self,
        canvas: Rect,
        graph: &GraphDocument,
        layout: &Layout,
        target: Option<Pos2>,
        code_size: f32,
    ) {
        self.fit(canvas, layout.bounds);
        if code_size * self.zoom >= TITLES_ONLY_BELOW {
            return;
        }
        self.zoom = 1.0;
        match target {
            Some(point) => self.centre_on(canvas, point),
            None => {
                let entry = layout
                    .by_address
                    .get(&graph.entry)
                    .map_or(layout.bounds, |&index| layout.cards[index]);
                self.pan = vec2(
                    canvas.width() / 2.0 - entry.center().x * self.zoom,
                    tokens::S6 - entry.top() * self.zoom,
                );
            }
        }
    }

    fn centre_on(&mut self, canvas: Rect, point: Pos2) {
        self.pan = canvas.size() / 2.0 - point.to_vec2() * self.zoom;
        self.fitted = true;
    }

    fn zoom_at(&mut self, cursor: Vec2, factor: f32) {
        let zoom = (self.zoom * factor).clamp(MIN_ZOOM, MAX_ZOOM);
        self.pan = cursor - (cursor - self.pan) * (zoom / self.zoom);
        self.zoom = zoom;
    }
}

fn draw_grid(painter: &egui::Painter, canvas: Rect, viewport: &GraphViewport) {
    let pitch = tokens::S6 * 1.5 * viewport.zoom;
    if pitch < tokens::S4 {
        return;
    }
    let dot = Vec2::splat(tokens::HAIRLINE);
    let mut x = canvas.left() + viewport.pan.x.rem_euclid(pitch);
    while x < canvas.right() {
        let mut y = canvas.top() + viewport.pan.y.rem_euclid(pitch);
        while y < canvas.bottom() {
            painter.rect_filled(Rect::from_min_size(pos2(x, y), dot), 0.0, palette().grid);
            y += pitch;
        }
        x += pitch;
    }
}

/// The colour of an edge: back edges first, then the successor's role.
pub fn edge_color(role: EdgeRole, back: bool) -> Color32 {
    if back {
        return palette().edge_back;
    }
    match role {
        EdgeRole::FallThrough => palette().edge_false,
        EdgeRole::Taken => palette().edge_true,
        EdgeRole::Unconditional => palette().edge_jump,
    }
}

fn draw_edge(
    painter: &egui::Painter,
    edge: &layout::Edge,
    near_active: bool,
    zoom: f32,
    to_screen: impl Fn(Pos2) -> Pos2,
) {
    let color = edge_color(edge.role, edge.back);
    // Far out, edges thin (and so fade) to keep the cards readable.
    let width = if near_active {
        tokens::ACTIVE_LINE
    } else {
        tokens::HAIRLINE * (zoom * 4.0).clamp(0.35, 1.0)
    };
    let points: Vec<Pos2> = edge.points.iter().map(|&point| to_screen(point)).collect();
    let Some(&tip) = points.last() else {
        return;
    };
    let size = (tokens::S3 * zoom).clamp(tokens::S1, tokens::S3);
    let base = tip.y - size;
    painter.add(Shape::line(points, Stroke::new(width, color)));
    painter.add(Shape::convex_polygon(
        vec![
            tip,
            pos2(tip.x - size * 0.6, base),
            pos2(tip.x + size * 0.6, base),
        ],
        color,
        Stroke::NONE,
    ));
}

struct CardView<'a> {
    block: &'a GraphBlock,
    entry: bool,
    successors: usize,
    active: bool,
    selected_row: Option<usize>,
    /// `Some(None)`: the title band is hovered.
    hovered_row: Option<Option<usize>>,
}

fn card_frame(painter: &egui::Painter, rect: Rect, card: &CardView) {
    painter.rect_filled(rect, f32::from(tokens::RADIUS), palette().bg_code);
    painter.rect_stroke(
        rect,
        f32::from(tokens::RADIUS),
        Stroke::new(
            tokens::HAIRLINE,
            if card.active {
                palette().focus
            } else {
                palette().line_strong
            },
        ),
        StrokeKind::Outside,
    );
}

/// A card too small for code: its address only, at a readable size and
/// only when it fits.
fn draw_title_only(painter: &egui::Painter, rect: Rect, card: &CardView) {
    card_frame(painter, rect, card);
    if card.active || card.hovered_row.is_some() {
        let fill = if card.active {
            palette().select
        } else {
            palette().hover
        };
        painter.rect_filled(rect.shrink(tokens::HAIRLINE), 0.0, fill);
    }
    let inner = rect.shrink(tokens::S1);
    if inner.height() < tokens::CODE_META || inner.width() < tokens::CODE_META * 4.0 {
        return;
    }
    let galley = painter.layout_no_wrap(
        text::addr(card.block.address),
        fonts::code_meta(),
        palette().observed,
    );
    if galley.size().x <= inner.width() && galley.size().y <= inner.height() {
        painter.galley(inner.min, galley, palette().observed);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_card(
    painter: &egui::Painter,
    canvas: Rect,
    rect: Rect,
    layout: &Layout,
    index: usize,
    card: &CardView,
    zoom: f32,
    font_size: f32,
) {
    card_frame(painter, rect, card);
    let painter = painter.with_clip_rect(canvas.intersect(rect));
    let metrics = layout.metrics;
    let pad = metrics.pad() * zoom;
    let header = Rect::from_min_size(rect.min, vec2(rect.width(), metrics.header_h() * zoom));
    let header_fill = if card.hovered_row == Some(None) {
        palette().hover
    } else {
        palette().bg_faint
    };
    painter.rect_filled(header, 0.0, header_fill);
    painter.hline(
        rect.x_range(),
        header.bottom(),
        Stroke::new(tokens::HAIRLINE, palette().line),
    );
    let mono = fonts::mono(font_size);
    let bold = fonts::mono_bold(font_size);
    let mut title = LayoutJob::default();
    push(
        &mut title,
        &text::addr(card.block.address),
        &bold,
        palette().observed,
    );
    if card.entry {
        push(&mut title, "  Entry", &mono, palette().text_muted);
    }
    let galley = painter.layout_job(title);
    painter.galley(
        pos2(
            header.left() + pad,
            header.center().y - galley.size().y / 2.0,
        ),
        galley,
        palette().observed,
    );

    for (row, instruction) in card.block.instructions.iter().enumerate() {
        let row_rect = layout.row_rect(index, row);
        let row_rect = Rect::from_min_max(
            rect.min + (row_rect.min - layout.cards[index].min) * zoom,
            rect.min + (row_rect.max - layout.cards[index].min) * zoom,
        );
        if !row_rect.intersects(canvas) {
            continue;
        }
        widgets::code_row(
            &painter,
            row_rect,
            widgets::RowState {
                selected: card.selected_row == Some(row),
                hovered: card.hovered_row == Some(Some(row)),
                ..Default::default()
            },
        );
        let (shown, _) = row_text(instruction, layout.addr_digits);
        let mut job = LayoutJob::default();
        push(&mut job, &shown.address, &mono, palette().observed);
        push(&mut job, "  ", &mono, palette().code_text);
        push(&mut job, &shown.mnemonic, &bold, palette().keyword);
        push(&mut job, &shown.operands, &mono, palette().code_text);
        let galley = painter.layout_job(job);
        painter.galley(
            pos2(
                row_rect.left() + pad,
                row_rect.center().y - galley.size().y / 2.0,
            ),
            galley,
            palette().code_text,
        );
    }
    if card.successors > 2 {
        let rows = card.block.instructions.len().max(1);
        let top = rect.top() + (metrics.header_h() + rows as f32 * metrics.line_h) * zoom;
        let note = Rect::from_min_size(
            pos2(rect.left(), top),
            vec2(rect.width(), metrics.line_h * zoom),
        );
        let galley = painter.layout_no_wrap(
            layout::switch_note(card.successors),
            mono,
            palette().inferred,
        );
        painter.galley(
            pos2(note.left() + pad, note.center().y - galley.size().y / 2.0),
            galley,
            palette().inferred,
        );
    }
}

fn push(job: &mut LayoutJob, piece: &str, font: &FontId, color: Color32) {
    job.append(
        piece,
        0.0,
        TextFormat {
            font_id: font.clone(),
            color,
            valign: Align::BOTTOM,
            ..Default::default()
        },
    );
}

/// One instruction row, cut to fit a card.
struct RowText {
    address: String,
    mnemonic: String,
    operands: String,
}

/// The row text of `instruction`, and whether it was cut ("…").
fn row_text(instruction: &crate::mcp::tools::Instruction, digits: usize) -> (RowText, bool) {
    let room = layout::MAX_ROW_CHARS.saturating_sub(digits + 2);
    let full = instruction.text.trim();
    let cut = full.chars().count() > room;
    let shown: String = if cut {
        let mut shown: String = full.chars().take(room.saturating_sub(1)).collect();
        shown.push_str(text::ELLIPSIS);
        shown
    } else {
        full.to_owned()
    };
    let (mnemonic, operands) = match shown.find(char::is_whitespace) {
        Some(at) => (shown[..at].to_owned(), shown[at..].to_owned()),
        None => (shown, String::new()),
    };
    (
        RowText {
            address: text::addr_col(instruction.address, digits),
            mnemonic,
            operands,
        },
        cut,
    )
}

#[cfg(test)]
mod tests {
    use super::layout::tests::{block, document, synthetic};
    use super::*;

    fn input(events: Vec<egui::Event>) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1200.0, 800.0))),
            events,
            ..Default::default()
        }
    }

    fn ctx() -> egui::Context {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        ctx
    }

    fn frame(
        ctx: &egui::Context,
        graph: &GraphDocument,
        viewport: &mut GraphViewport,
        selected: Option<u64>,
        events: Vec<egui::Event>,
    ) -> Option<u64> {
        let mut picked = None;
        let mut out = ctx.run_ui(input(events), |ui| {
            picked = show(ui, graph, viewport, selected);
        });
        out.textures_delta.clear();
        picked
    }

    fn diamond() -> GraphDocument {
        document(
            0x100,
            vec![
                block(0x100, 3, &[0x300, 0x10c]),
                block(0x10c, 2, &[0x400]),
                block(0x300, 4, &[0x400]),
                block(0x400, 2, &[]),
            ],
        )
    }

    #[test]
    fn the_layout_is_built_once_per_graph() {
        let ctx = ctx();
        let mut viewport = GraphViewport::default();
        let graph = diamond();
        for _ in 0..3 {
            frame(&ctx, &graph, &mut viewport, None, vec![]);
        }
        assert_eq!(viewport.layouts_built(), 1);
        frame(&ctx, &graph, &mut viewport, Some(0x304), vec![]);
        assert_eq!(viewport.layouts_built(), 1);
        let other = synthetic(60);
        frame(&ctx, &other, &mut viewport, None, vec![]);
        frame(&ctx, &other, &mut viewport, None, vec![]);
        assert_eq!(viewport.layouts_built(), 2);
    }

    #[test]
    fn a_new_selection_is_centred_but_a_click_here_is_not() {
        let ctx = ctx();
        let mut viewport = GraphViewport::default();
        let graph = synthetic(400);
        frame(&ctx, &graph, &mut viewport, None, vec![]);
        // Too big to read when fitted: shown at full size from the entry.
        assert_eq!(viewport.zoom, 1.0);
        let far = graph.blocks[300].instructions[1].address;
        frame(&ctx, &graph, &mut viewport, Some(far), vec![]);
        let layout = viewport.cache.as_ref().unwrap().1.clone();
        let (index, row) = layout.locate(&graph, far).unwrap();
        let centre = viewport.to_layout(viewport.canvas, viewport.canvas.center());
        let target = layout.row_rect(index, row.unwrap()).center();
        assert!((centre - target).length() < 1.0, "{centre:?} {target:?}");
        // A selection made by clicking in the graph keeps the view.
        let pan = viewport.pan;
        let near = graph.blocks[0].address;
        viewport.last_selected = Some(near);
        frame(&ctx, &graph, &mut viewport, Some(near), vec![]);
        assert_eq!(viewport.pan, pan);
    }

    #[test]
    fn clicking_a_title_selects_its_block_and_a_row_its_instruction() {
        let ctx = ctx();
        let mut viewport = GraphViewport::default();
        let graph = diamond();
        frame(&ctx, &graph, &mut viewport, None, vec![]);
        let layout = viewport.cache.as_ref().unwrap().1.clone();
        let screen =
            |point: Pos2| viewport.canvas.min + viewport.pan + point.to_vec2() * viewport.zoom;
        let title = screen(layout.cards[2].left_top() + vec2(20.0, 4.0));
        let row = screen(layout.row_rect(2, 3).center());
        for (pos, expected) in [(title, 0x300), (row, 0x30c)] {
            let press = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            frame(
                &ctx,
                &graph,
                &mut viewport,
                None,
                vec![egui::Event::PointerMoved(pos)],
            );
            frame(&ctx, &graph, &mut viewport, None, vec![press(true)]);
            let picked = frame(&ctx, &graph, &mut viewport, None, vec![press(false)]);
            assert_eq!(picked, Some(expected));
        }
    }

    #[test]
    fn fitting_a_large_graph_shows_titles_only() {
        let graph = synthetic(1624);
        let layout = layout::build(&graph, layout::tests::METRICS);
        let mut viewport = GraphViewport::default();
        viewport.fit(
            Rect::from_min_size(Pos2::ZERO, vec2(900.0, 900.0)),
            layout.bounds,
        );
        assert!(tokens::CODE * viewport.zoom < TITLES_ONLY_BELOW);
        assert!(viewport.zoom >= MIN_ZOOM);
    }

    #[test]
    fn edges_are_coloured_by_role_and_back_edges_stand_out() {
        let colours = [
            edge_color(EdgeRole::FallThrough, false),
            edge_color(EdgeRole::Taken, false),
            edge_color(EdgeRole::Unconditional, false),
            edge_color(EdgeRole::Taken, true),
        ];
        for (index, colour) in colours.iter().enumerate() {
            assert!(!colours[..index].contains(colour));
        }
        assert_eq!(colours[3], palette().edge_back);
    }

    #[test]
    fn long_rows_are_cut_with_an_ellipsis_and_nothing_is_dropped() {
        let mut long = block(0x100, 1, &[]).instructions[0].clone();
        long.text = format!("ldr x0, [{}]", "x1, ".repeat(40));
        let (shown, cut) = row_text(&long, 9);
        assert!(cut);
        assert!(shown.operands.ends_with(text::ELLIPSIS));
        assert_eq!(
            9 + 2 + shown.mnemonic.chars().count() + shown.operands.chars().count(),
            layout::MAX_ROW_CHARS
        );
        // No card hides instructions behind an "N more" line.
        for source in [include_str!("graph.rs"), include_str!("graph/layout.rs")] {
            assert!(!source.contains(concat!("more ", "instruction")));
        }
    }
}
