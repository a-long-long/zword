// theme-lint: 0
//! Pseudocode rows and their coverage summary. The gutter shows observed
//! addresses, while the code pane renders inferred text.
//!
//! The gutter is a fixed column on `bg_faint`: it does not scroll
//! sideways with the code, and its width fits the widest source address
//! of the decompilation (16 digits for a kernelcache). Identifiers are
//! live: a click marks every use of the word, a double-click follows a
//! callee or global, and a right-click opens the item menu. Resting the
//! pointer on a global shows its facts card (as in the Globals view).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::{Range, RangeInclusive};

use egui::text::{CCursor, LayoutJob};
use egui::{
    Color32, CursorIcon, FontId, Galley, Pos2, Rect, Role, Sense, Stroke, TextFormat, Ui, Vec2,
    WidgetInfo, pos2, vec2,
};

use super::global_card::{self, Hovered, Owner};
use super::{autoscroll, find};
use crate::item_menu::{self, ItemAction, ItemTarget};
use crate::mcp::states::Unknowns;
use crate::mcp::tools::{Decompilation, PseudoLine, Status};
use crate::model::FunctionView;
use crate::theme::{self, palette, text, tokens, widgets};

/// What the pseudocode pane asks its owner to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PseudoAction {
    /// Select a line (an index into the decompilation's lines).
    SelectLine(usize),
    /// Go to an address: a callee or global was double-clicked, or Follow
    /// was picked in its menu.
    Follow(u64),
    /// An item menu entry the pane does not handle itself (Rename,
    /// Comment, Xrefs, the copy entries of the item, Bookmark, Open in
    /// Hex, Show in Graph, Ask Agent). Copy Function is handled in place:
    /// it copies the function this pane shows.
    Item(ItemAction, ItemTarget),
}

/// What the pane knows beyond the decompilation itself.
#[derive(Clone, Copy, Debug, Default)]
pub struct PseudoContext<'a> {
    /// Current names of functions and globals, to follow a callee or
    /// global by name. Generated names (`sub_…`, `g_…`) are followed
    /// without it.
    pub names: Option<&'a HashMap<String, u64>>,
    /// Comments by instruction address. Each shows as `// comment` at the
    /// end of the first line citing its address.
    pub comments: Option<&'a BTreeMap<u64, String>>,
    /// The function's plate comment, shown above the code. `None` falls
    /// back to the decompilation's annotated comment.
    pub plate: Option<&'a str>,
    /// Whether the pane has keyboard focus (the cursor row gets the focus
    /// outline).
    pub focused: bool,
    /// Hex digits of the gutter, when the caller knows the binary's
    /// width. `None` fits the decompilation's widest address.
    pub addr_width: Option<usize>,
    /// The function's name as the list shows it now (a rename shows at
    /// once); `None` takes the decompilation's.
    pub function_name: Option<&'a str>,
}

// ---- Status row ------------------------------------------------------------

/// The single status line of a decompilation: every layer that is not
/// complete is named, with the reasons for the hover.
#[derive(Clone, Debug, PartialEq)]
pub struct StatusRow {
    /// "Pseudocode complete · graph partial", "▲" first when it warns.
    pub text: String,
    pub color: Color32,
    /// Why layers are not complete, one per line.
    pub reasons: Vec<String>,
}

fn severity(status: &Status) -> u8 {
    match status {
        Status::Complete | Status::Missing => 0,
        Status::Unsupported | Status::NotFound | Status::Other(_) => 1,
        Status::Partial | Status::Preparing | Status::Busy => 2,
        Status::Failed => 3,
    }
}

/// The status row of `d`. `page_error` is set when a later page of lines
/// could not be read, which leaves complete pseudocode partial here.
pub fn status_row(d: &Decompilation, page_error: Option<&str>) -> Option<StatusRow> {
    let mut reasons = Vec::new();
    let mut pseudo = summary_status(d).clone();
    if let Some(error) = page_error {
        if pseudo == Status::Complete {
            pseudo = Status::Partial;
        }
        reasons.push(format!("Pseudocode paging stopped. {error}"));
    }
    let mut layers: Vec<(&str, &Status)> = Vec::new();
    if pseudo != Status::Missing {
        layers.push(("pseudocode", &pseudo));
    }
    for (name, status) in [
        ("IR", &d.ir_status),
        ("graph", &d.graph_status),
        ("analysis", &d.analysis_status),
    ] {
        if !matches!(status, Status::Complete | Status::Missing) {
            layers.push((name, status));
        }
    }
    let worst = layers.iter().map(|(_, s)| *s).max_by_key(|s| severity(s))?;
    let body = layers
        .iter()
        .map(|(name, status)| {
            if crate::i18n::is_chinese() {
                let layer: &str = match *name {
                    "Pseudocode" => "伪代码",
                    "graph" => "控制流图",
                    "analysis" => "分析",
                    "IR" | "SSA" | "HIR" => name,
                    other => other,
                };
                let word = match status.label().to_ascii_lowercase().as_str() {
                    "partial" => "部分",
                    "complete" => "完整",
                    "failed" => "失败",
                    "unsupported" => "不支持",
                    "missing" => "缺失",
                    "not_found" | "notfound" => "未找到",
                    "preparing" => "准备中",
                    "busy" => "忙碌",
                    _ => return format!("{layer} {}", status.label()),
                };
                format!("{layer} {word}")
            } else {
                format!("{name} {}", status.label())
            }
        })
        .collect::<Vec<_>>()
        .join(" · ");
    let body = text::sentence_case(&body);
    let text = if theme::status_warns(worst) {
        format!("{} {body}", text::WARN_GLYPH)
    } else {
        body
    };
    reasons.extend(d.partial_reasons.iter().cloned());
    if !d.index.warnings.is_empty() {
        reasons.push(format!(
            "The index has {} — see Details",
            text::counted(d.index.warnings.len(), "warning", "warnings")
        ));
    }
    if let Some(relocations) = &d.unapplied_relocations {
        let count = relocations.count.unwrap_or(relocations.sites.len());
        reasons.push(if count > 0 {
            format!(
                "{} not applied by the object layout — see Details",
                text::counted(count, "relocation site", "relocation sites")
            )
        } else {
            "Relocations of this function were not applied — see Details".into()
        });
    }
    if let Some(unknowns) = &d.unknowns {
        reasons.extend(unknown_reasons(unknowns, Unknowns::HOVER));
    }
    if let Some(note) = &d.note {
        reasons.push(note.clone());
    }
    if reasons.is_empty() && severity(worst) > 0 {
        reasons.push("The engine gave no reason.".into());
    }
    Some(StatusRow {
        text,
        color: theme::status_color(worst),
        reasons,
    })
}

/// The unknowns of a decompilation for a hover: a heading line with the
/// count, then at most `limit` reasons and "and N more".
fn unknown_reasons(unknowns: &Unknowns, limit: usize) -> Vec<String> {
    if unknowns.total == 0 && unknowns.error.is_none() {
        return Vec::new();
    }
    let mut lines = vec![format!(
        "{} not resolved:",
        text::sentence_case(&text::counted(unknowns.total, "effect", "effects"))
    )];
    lines.extend(
        unknowns
            .lines(limit)
            .into_iter()
            .map(|line| format!("  {line}")),
    );
    if let Some(error) = &unknowns.error {
        lines.push(format!("  The reasons were not read ({error})"));
    }
    lines
}

/// The Unknowns part of the Details window: each reason the engine saved
/// with the decompilation, with its instruction address where it gives one.
fn unknown_details(ui: &mut Ui, unknowns: &Unknowns) {
    if unknowns.total == 0 && unknowns.error.is_none() {
        return;
    }
    ui.add_space(tokens::S2);
    ui.label(
        text::caption(format!(
            "{} Not resolved · {}",
            text::WARN_GLYPH,
            text::counted(unknowns.total, "effect", "effects")
        ))
        .color(palette().warn),
    );
    // One row each: the address, then the reason wrapped in what is left
    // of the window's width.
    for row in &unknowns.rows {
        ui.horizontal(|ui| {
            match row.address {
                Some(address) => {
                    ui.label(text::code(text::addr(address)).color(palette().observed))
                }
                None => ui.label(text::caption("no address").color(palette().text_muted)),
            };
            ui.add(egui::Label::new(text::caption(&row.reason).color(palette().text)).wrap());
        });
    }
    let more = unknowns.more(unknowns.rows.len());
    if more > 0 && !unknowns.rows.is_empty() {
        ui.label(text::caption(format!("and {more} more")).color(palette().text_muted));
    }
    if let Some(error) = &unknowns.error {
        ui.add(
            egui::Label::new(
                text::caption(format!("The reasons were not read ({error})")).color(palette().warn),
            )
            .wrap(),
        );
    }
}

/// The status row next to the function's address: one label that names
/// the layers that are not complete, with the reasons on hover.
pub fn summary(ui: &mut Ui, view: &FunctionView) {
    if view.pseudocode_loading {
        ui.spinner();
    }
    let Some(d) = &view.decompilation else {
        return;
    };
    let row = status_row(d, view.pseudocode_page_error.as_deref());
    // A first-pass answer says so before any layer status, and alone
    // while the better answer is on its way: its statuses are not final.
    if let Some(notice) = refine_notice(view) {
        if notice.refining {
            ui.spinner();
        }
        let mut hover = notice.reasons.clone();
        if let Some(row) = &row {
            hover.push(format!("First pass: {}", row.text));
        }
        ui.label(text::caption(&notice.text).color(notice.color))
            .on_hover_text(hover.join("\n"));
        if notice.refining {
            return;
        }
    }
    if let Some(row) = row {
        let response = ui.label(text::caption(&row.text).color(row.color));
        if !row.reasons.is_empty() {
            response.on_hover_text(row.reasons.join("\n"));
        }
    }
}

/// The notice of a first-pass answer (`refinement`).
#[derive(Clone, Debug, PartialEq)]
pub struct RefineNotice {
    pub text: String,
    pub color: Color32,
    /// A repeat is waiting or running.
    pub refining: bool,
    /// The hover: what the answer lacks and why.
    pub reasons: Vec<String>,
}

/// "First-pass answer, refining…" for a decompilation whose better answer
/// is being fetched, or the final word when it never arrived. `None` for
/// an answer that lacks nothing.
pub fn refine_notice(view: &FunctionView) -> Option<RefineNotice> {
    use crate::model::RefineState;
    let refinement = view.decompilation.as_ref()?.refinement.as_ref();
    let mut reasons = Vec::new();
    let lacks = refinement
        .map(|r| r.pending_label())
        .filter(|label| !label.is_empty());
    if let Some(lacks) = &lacks {
        reasons.push(format!("Not in this answer yet: {lacks}."));
    }
    let (text, color, refining) = match &view.refine {
        RefineState::Final | RefineState::Refined { .. } => return None,
        RefineState::FirstPass => ("First-pass answer".to_owned(), palette().inferred, false),
        RefineState::Retrying { attempt, of } => (
            format!(
                "First-pass answer, refining{} (repeat {attempt} of {of})",
                text::ELLIPSIS
            ),
            palette().inferred,
            true,
        ),
        RefineState::Ended { attempts, reason } => {
            reasons.push(reason.clone());
            reasons.push("Decompile again (F5) to ask once more.".into());
            (
                format!(
                    "{} First-pass answer, not refined after {}",
                    text::WARN_GLYPH,
                    text::counted(*attempts as usize, "repeat", "repeats")
                ),
                palette().warn,
                false,
            )
        }
    };
    if let Some(message) = refinement.and_then(|r| r.message.as_ref()) {
        reasons.push(message.clone());
    }
    Some(RefineNotice {
        text,
        color,
        refining,
        reasons,
    })
}

/// The Refinement section of the Details window.
fn refinement_details(ui: &mut Ui, view: &FunctionView, d: &Decompilation) {
    use crate::model::RefineState;
    let Some(notice) = refine_notice(view) else {
        if let RefineState::Refined { attempts } = &view.refine {
            ui.label(
                text::caption(format!(
                    "Refined answer: replaced the first pass after {}.",
                    text::counted(*attempts as usize, "repeat", "repeats")
                ))
                .color(palette().text_muted),
            );
        }
        return;
    };
    widgets::subheader(ui, "Refinement");
    ui.horizontal(|ui| {
        if notice.refining {
            ui.spinner();
        }
        ui.label(text::caption(&notice.text).color(notice.color));
    });
    if let Some(r) = &d.refinement {
        let mut facts = vec![format!("Engine state {}", r.state.label())];
        if let Some(bound) = &r.bounded_by {
            facts.push(format!("bounded by {}", bound.replace('_', " ")));
        }
        match r.index_stored {
            Some(true) => facts.push("function index stored".into()),
            Some(false) => facts.push("no function index yet".into()),
            None => {}
        }
        if let (Some(budget), Some(elapsed)) = (r.budget_ms, r.elapsed_ms) {
            facts.push(format!("{elapsed} ms of a {budget} ms budget"));
        }
        ui.add(
            egui::Label::new(text::caption(facts.join(" · ")).color(palette().text_muted)).wrap(),
        );
    }
    for reason in &notice.reasons {
        ui.add(egui::Label::new(text::caption(reason).color(palette().text_muted)).wrap());
    }
    widgets::rule(ui);
}

/// The relocation sites of the function the object layout did not apply:
/// one row per site with its type and address.
fn relocation_details(ui: &mut Ui, d: &Decompilation) {
    let Some(relocations) = &d.unapplied_relocations else {
        return;
    };
    ui.add_space(tokens::S2);
    let count = relocations.count.unwrap_or(relocations.sites.len());
    let title = if count > 0 {
        format!(
            "{} Unapplied relocations · {}",
            text::WARN_GLYPH,
            text::counted(count, "site", "sites")
        )
    } else {
        format!("{} Unapplied relocations", text::WARN_GLYPH)
    };
    ui.label(text::caption(title).color(palette().warn));
    if !relocations.sites.is_empty() {
        egui::Grid::new("unapplied_relocations")
            .spacing([tokens::S6, tokens::S1])
            .show(ui, |ui| {
                for site in &relocations.sites {
                    ui.label(text::code(&site.kind).color(palette().text));
                    match site.address {
                        Some(address) => {
                            ui.label(text::code(text::addr(address)).color(palette().observed))
                        }
                        None => ui.label(text::caption("address not given")),
                    };
                    match site.loaded_by {
                        Some(by) => ui.label(text::caption(format!(
                            "loaded by the instruction at {}",
                            text::addr(by)
                        ))),
                        None => ui.label(""),
                    };
                    ui.end_row();
                }
            });
        ui.add(
            egui::Label::new(
                text::caption(
                    "What is read at these sites is the object's stored bytes or the \
                     layout's marker, not a linked target or address.",
                )
                .color(palette().text_muted),
            )
            .wrap(),
        );
    }
    match relocations.unlisted() {
        Some(rest) => {
            ui.label(text::caption(format!(
                "+{} not listed by the engine",
                text::counted(rest, "site", "sites")
            )));
        }
        None if relocations.more => {
            ui.label(text::caption("More sites are not listed by the engine."));
        }
        None => {}
    }
    if relocations.sites.is_empty() && !relocations.text.is_empty() {
        ui.add(egui::Label::new(text::caption(&relocations.text).color(palette().warn)).wrap());
    }
}

fn summary_status(d: &Decompilation) -> &Status {
    if d.status == Status::Complete && d.coverage_status != Status::Missing {
        &d.coverage_status
    } else {
        &d.status
    }
}

/// Errors under the header: one plain sentence each, the raw text on
/// hover.
pub fn errors(ui: &mut Ui, view: &FunctionView) {
    let plain = |ui: &mut Ui, raw: &str, color: Color32, prefix: &str| {
        let error = text::error_text(raw);
        let response = ui.label(text::caption(format!("{prefix}{}", error.message)).color(color));
        if let Some(detail) = error.detail {
            response.on_hover_text(detail);
        }
    };
    if let Some(error) = &view.decompile_error {
        plain(ui, error, palette().bad, "");
    }
    if let Some(error) = &view.pseudocode_page_error {
        let prefix = format!("{} Pseudocode paging stopped. ", text::WARN_GLYPH);
        plain(ui, error, palette().warn, &prefix);
    }
    if let Some(d) = &view.decompilation
        && !d.status.has_answer()
        && let Some(message) = &d.message
    {
        plain(ui, message, palette().bad, "");
    }
}

fn status_label(ui: &mut Ui, status: &Status) {
    let label = crate::i18n::tr(&text::sentence_case(status.label())).to_owned();
    let label = if theme::status_warns(status) {
        format!("{} {label}", text::WARN_GLYPH)
    } else {
        label
    };
    ui.label(text::caption(label).color(theme::status_color(status)));
}

/// The Coverage section of the Details window.
pub fn coverage_details(ui: &mut Ui, view: &FunctionView) {
    if let Some(d) = &view.decompilation {
        refinement_details(ui, view, d);
    }
    widgets::subheader(ui, "Coverage");
    let Some(d) = &view.decompilation else {
        ui.label(text::caption("No decompilation result."));
        return;
    };
    egui::Grid::new("coverage_statuses")
        .spacing([tokens::S6, tokens::S1])
        .show(ui, |ui| {
            for (label, status) in [
                ("Answer", &d.status),
                ("Pseudocode", &d.coverage_status),
                ("Lifted instructions", &d.ir_status),
                ("Control flow", &d.graph_status),
                ("Analysis", &d.analysis_status),
            ] {
                if *status != Status::Missing {
                    ui.label(text::ui(label));
                    status_label(ui, status);
                    ui.end_row();
                }
            }
            if let Some(confidence) = &d.confidence {
                ui.label(text::ui("Confidence"));
                ui.label(text::caption(text::sentence_case(confidence)));
                ui.end_row();
            }
            if let Some(time) = view.decompile_time {
                ui.label(text::ui("Decompiled in"));
                ui.label(text::caption(format!("{} ms", time.as_millis())));
                ui.end_row();
            }
        });
    ui.add_space(tokens::S2);
    let line = |ui: &mut Ui, body: String, color: Color32| {
        ui.label(text::caption(body).color(color));
    };
    if let Some(note) = &d.note {
        line(ui, note.clone(), palette().text_muted);
    }
    for reason in &d.partial_reasons {
        line(ui, format!("{} {reason}", text::WARN_GLYPH), palette().warn);
    }
    if !d.index.warnings.is_empty() {
        line(
            ui,
            format!(
                "{} The index is {} · {} listed under Index below",
                text::WARN_GLYPH,
                match &d.index.status {
                    Status::Missing => "incomplete",
                    status => status.label(),
                },
                text::counted(d.index.warnings.len(), "warning", "warnings"),
            ),
            palette().warn,
        );
    }
    if let Some(unknowns) = &d.unknowns {
        unknown_details(ui, unknowns);
    }
    relocation_details(ui, d);
    if let Some(names) = d.decoded_names.as_ref().filter(|names| names.is_bounded()) {
        line(
            ui,
            format!(
                "{} Decoded C++ names · bounded{}",
                text::WARN_GLYPH,
                names
                    .note
                    .as_ref()
                    .map(|note| format!(" · {note}"))
                    .unwrap_or_default()
            ),
            palette().warn,
        );
    }
    if d.abi_assumed_calls > 0 || d.heuristic_arity_calls > 0 {
        line(
            ui,
            format!(
                "{} use an assumed calling convention, {} an inferred argument count",
                text::counted(d.abi_assumed_calls, "call", "calls"),
                text::grouped(d.heuristic_arity_calls as u64),
            ),
            palette().inferred,
        );
    }
    if d.declared_elf_start {
        line(ui, "Declared ELF function start".into(), palette().observed);
    }
    if let Some(source) = &d.name_inferred_from {
        line(
            ui,
            format!("Name inferred from {source}"),
            palette().inferred,
        );
    } else if !d.named_by.is_empty() {
        line(
            ui,
            format!("Name from {}", d.named_by.join(", ")),
            palette().text_muted,
        );
    }
    for u in &d.unmodeled {
        line(
            ui,
            format!("{} Unmodeled instruction {u}", text::WARN_GLYPH),
            palette().warn,
        );
    }
    if let Some(store) = &d.store_note {
        line(ui, format!("Saved records · {store}"), palette().text_muted);
    }
    for warning in &d.warnings {
        line(ui, warning.clone(), palette().text_muted);
    }
}

/// Names the first assumption line says were identified from code by a
/// library rule (inferred, though they look like table names).
fn identified_names(d: &Decompilation) -> HashSet<String> {
    let mut names = HashSet::new();
    for line in d.lines.iter().take(16) {
        let mut rest = line.shown();
        while let Some(pos) = rest.find("identified from its code: ") {
            rest = &rest[pos + "identified from its code: ".len()..];
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == ':' || *c == '.')
                .collect();
            if !name.is_empty() {
                names.insert(name);
            }
        }
    }
    names
}

// ---- Layout ----------------------------------------------------------------

/// What the pane keeps per decompilation: computed once, not per frame.
#[derive(Clone, Default)]
struct Layout {
    key: (u64, usize, usize, usize),
    /// Hex digits of the widest source address.
    addr_digits: usize,
    /// The longest line, in characters (the stable horizontal extent).
    max_chars: usize,
    /// Characters of each line.
    line_chars: Vec<usize>,
    /// The first line citing each instruction address (where its comment
    /// shows).
    first_line: HashMap<u64, usize>,
    identified: HashSet<String>,
}

impl Layout {
    fn key(view: &FunctionView, d: &Decompilation) -> (u64, usize, usize, usize) {
        let bytes = d.lines.iter().map(|l| l.shown().len()).sum();
        (
            view.address,
            d.lines.len(),
            bytes,
            d.lines.as_ptr() as usize,
        )
    }

    fn build(key: (u64, usize, usize, usize), d: &Decompilation) -> Layout {
        let mut max_addr = 0;
        let mut first_line = HashMap::new();
        let mut line_chars = Vec::with_capacity(d.lines.len());
        for (index, line) in d.lines.iter().enumerate() {
            line_chars.push(line.shown().chars().count());
            for span in line.cited() {
                max_addr = max_addr.max(span.address);
                first_line.entry(span.address).or_insert(index);
            }
        }
        Layout {
            key,
            addr_digits: text::addr_width(max_addr),
            max_chars: line_chars.iter().copied().max().unwrap_or(0),
            line_chars,
            first_line,
            identified: identified_names(d),
        }
    }

    /// The comment shown at the end of `line`: those at addresses the line
    /// is the first to cite.
    fn comment(&self, line: usize, d: &Decompilation, ctx: &PseudoContext) -> Option<String> {
        let comments = ctx.comments?;
        let mut out: Vec<String> = Vec::new();
        for span in d.lines.get(line)?.cited() {
            if self.first_line.get(&span.address) == Some(&line)
                && let Some(comment) = comments.get(&span.address)
            {
                out.push(text::display_label(
                    comment.lines().next().unwrap_or_default(),
                ));
            }
        }
        (!out.is_empty()).then(|| out.join("; "))
    }

    /// The widest row in characters, comments included.
    fn extent_chars(&self, d: &Decompilation, ctx: &PseudoContext, plate: &[String]) -> usize {
        let mut widest = self.max_chars;
        if let Some(comments) = ctx.comments {
            let mut lines: Vec<usize> = if comments.len() < self.first_line.len() {
                comments
                    .keys()
                    .filter_map(|a| self.first_line.get(a).copied())
                    .collect()
            } else {
                self.first_line
                    .iter()
                    .filter(|(a, _)| comments.contains_key(a))
                    .map(|(_, l)| *l)
                    .collect()
            };
            lines.sort_unstable();
            lines.dedup();
            for line in lines {
                if let Some(comment) = self.comment(line, d, ctx) {
                    let chars = self.line_chars[line] + COMMENT_GAP.len() + 3;
                    widest = widest.max(chars + comment.chars().count());
                }
            }
        }
        plate
            .iter()
            .map(|l| l.chars().count())
            .fold(widest, usize::max)
    }
}

const COMMENT_GAP: &str = "  ";

/// How an inline comment reads at the end of its line.
fn comment_suffix(comment: &str) -> String {
    format!("{COMMENT_GAP}// {comment}")
}

/// Line `index` as the pane shows it: its text, then its inline comment.
fn row_text<'d>(
    layout: &Layout,
    d: &'d Decompilation,
    ctx: &PseudoContext,
    index: usize,
) -> std::borrow::Cow<'d, str> {
    let shown = d.lines[index].shown();
    match layout.comment(index, d, ctx) {
        Some(comment) => format!("{shown}{}", comment_suffix(&comment)).into(),
        None => shown.into(),
    }
}

/// A visible row's gutter cell: its rect, fill state and address label
/// (dimmed when it repeats the line before).
type GutterRow = (Rect, widgets::RowState, Option<(String, bool)>);

/// Pixel geometry of the gutter and the code column.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Columns {
    /// Width of the fixed gutter, its rule included.
    gutter: f32,
    /// Where code starts, from the row's left edge.
    code_x: f32,
}

impl Columns {
    fn new(digits: usize, char_width: f32) -> Columns {
        let gutter = digits as f32 * char_width + 2.0 * tokens::S3 + tokens::HAIRLINE;
        Columns {
            gutter,
            code_x: gutter + tokens::S3,
        }
    }
}

/// The gutter text of `line`: its source address, zero-padded, and
/// whether it repeats the line before (drawn dimmed).
fn gutter_text(lines: &[PseudoLine], index: usize, digits: usize) -> Option<(String, bool)> {
    let address = lines.get(index)?.source.as_ref()?.address;
    let repeated = index
        .checked_sub(1)
        .and_then(|prev| lines[prev].source.as_ref())
        .is_some_and(|s| s.address == address);
    Some((text::addr_col(address, digits), repeated))
}

/// The plate comment as rows: `// ` and each of its lines.
fn plate_rows(plate: Option<&str>) -> Vec<String> {
    plate
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| {
            p.lines()
                .map(|l| format!("// {}", crate::mcp::text::line(l.trim_end())))
                .collect()
        })
        .unwrap_or_default()
}

// ---- Tokens ----------------------------------------------------------------

/// Generated names that carry their address in hex.
const ADDRESS_PREFIXES: &[&str] = &["sub_", "g_", "loc_", "off_", "unk_"];

/// The address `word` names: a current name in `names`, or a generated
/// name such as `sub_140001150` or `g_100008010`.
pub fn follow_target(word: &str, names: Option<&HashMap<String, u64>>) -> Option<u64> {
    if let Some(address) = names.and_then(|names| names.get(word)) {
        return Some(*address);
    }
    ADDRESS_PREFIXES.iter().find_map(|prefix| {
        let hex = word.strip_prefix(prefix)?;
        if hex.is_empty() || hex.len() > 16 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(hex, 16).ok().filter(|a| *a != 0)
    })
}

/// A word of a line: an identifier, keyword or type name, by byte range
/// into the line's shown text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub range: Range<usize>,
    pub kind: Token,
}

impl Span {
    pub fn text<'t>(&self, line: &'t str) -> &'t str {
        &line[self.range.clone()]
    }

    /// Whether a click marks this word's uses (identifiers and types, not
    /// keywords).
    fn marks(&self) -> bool {
        self.kind != Token::Keyword
    }
}

/// The span at byte `at`, if a word is there.
pub fn span_at(spans: &[Span], at: usize) -> Option<&Span> {
    spans.iter().find(|s| s.range.contains(&at))
}

/// The ranges of every use of `token` in a line.
pub fn token_marks(spans: &[Span], line: &str, token: &str) -> Vec<Range<usize>> {
    spans
        .iter()
        .filter(|s| s.marks() && s.text(line) == token)
        .map(|s| s.range.clone())
        .collect()
}

/// Whether the word at `range` is called: the next non-space character is
/// `(`.
fn is_call(line: &str, range: &Range<usize>) -> bool {
    line[range.end..].trim_start().starts_with('(')
}

/// Whether the word at `range` may name a global: not called, and not a
/// generated code name (`sub_…`, `loc_…`). A function's name used as a
/// value passes here; its card read then says it is code.
fn may_be_global(line: &str, range: &Range<usize>) -> bool {
    let word = &line[range.clone()];
    !is_call(line, range) && !word.starts_with("sub_") && !word.starts_with("loc_")
}

/// What a right-click on `span` (or the line, without one) points at.
fn item_target(
    line: &str,
    address: Option<u64>,
    span: Option<&Span>,
    ctx: &PseudoContext,
) -> ItemTarget {
    match span.filter(|s| s.kind != Token::Keyword) {
        Some(span) => {
            let name = span.text(line).to_owned();
            match follow_target(&name, ctx.names) {
                Some(address) if is_call(line, &span.range) => {
                    ItemTarget::Function { address, name }
                }
                target => ItemTarget::Name {
                    address: target,
                    name,
                },
            }
        }
        None => ItemTarget::Line {
            address,
            text: line.trim().to_owned(),
        },
    }
}

/// What the pane remembers between frames.
#[derive(Clone, Debug, Default)]
struct PaneState {
    function: u64,
    /// The marked word.
    token: Option<String>,
    /// The target of the open item menu, by row.
    menu: Option<(usize, ItemTarget)>,
}

/// The character under `local` (relative to the galley), hit-tested with
/// `cursor_from_pos`: `None` past either end of the text.
fn char_at(galley: &Galley, local: Vec2) -> Option<usize> {
    if local.x < 0.0 || local.x >= galley.size().x {
        return None;
    }
    let cursor = galley.cursor_from_pos(local);
    let mut index = cursor.index.0;
    // The cursor sits at the nearest glyph edge: step back when the
    // pointer is left of it.
    if index > 0 && local.x < galley.pos_from_cursor(cursor).min.x {
        index -= 1;
    }
    Some(index)
}

fn byte_of_char(text: &str, index: usize) -> usize {
    text.char_indices()
        .nth(index)
        .map_or(text.len(), |(byte, _)| byte)
}

fn char_of_byte(text: &str, byte: usize) -> usize {
    text[..byte.min(text.len())].chars().count()
}

// ---- Rows ------------------------------------------------------------------

/// The pseudocode rows, with the default context (no names or comments).
pub fn lines(
    ui: &mut Ui,
    view: &mut FunctionView,
    selection_range: Option<std::ops::Range<usize>>,
) -> Option<PseudoAction> {
    lines_with(ui, view, selection_range, &PseudoContext::default())
}

/// The pseudocode rows: a fixed address gutter, highlighted code, the
/// plate and inline comments, and live identifiers.
pub fn lines_with(
    ui: &mut Ui,
    view: &mut FunctionView,
    selection_range: Option<Range<usize>>,
    ctx: &PseudoContext,
) -> Option<PseudoAction> {
    let Some(dec) = &view.decompilation else {
        if view.pseudocode_loading {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(text::caption(format!("Decompiling{}", text::ELLIPSIS)));
            });
        }
        return None;
    };
    if dec.lines.is_empty() {
        widgets::empty_state(ui, "No pseudocode in the answer.", None);
        return None;
    }

    let font = text::code_font(ui.style());
    let bold = text::code_bold_font(ui.style());
    let row_height = widgets::code_row_height(ui);
    let char_width = ui.fonts_mut(|f| f.glyph_width(&font, '0'));

    let layout_id = ui.make_persistent_id("pseudocode_layout");
    let key = Layout::key(view, dec);
    let layout = match ui.data(|d| d.get_temp::<std::sync::Arc<Layout>>(layout_id)) {
        Some(layout) if layout.key == key => layout,
        _ => {
            let layout = std::sync::Arc::new(Layout::build(key, dec));
            ui.data_mut(|d| d.insert_temp(layout_id, layout.clone()));
            layout
        }
    };
    let digits = ctx.addr_width.unwrap_or(layout.addr_digits);
    let columns = Columns::new(digits, char_width);
    let plate = plate_rows(ctx.plate.or(dec.annotated_comment.as_deref()));
    let extent =
        columns.code_x + layout.extent_chars(dec, ctx, &plate) as f32 * char_width + tokens::S6;

    let view_address = view.address;
    let state_id = ui.make_persistent_id("pseudocode_tokens");
    let mut state: PaneState = ui.data(|d| d.get_temp(state_id)).unwrap_or_default();
    if state.function != view.address {
        state = PaneState {
            function: view.address,
            ..Default::default()
        };
    }

    let highlighted: HashSet<usize> = view.highlighted_lines().into_iter().collect();
    let plate_len = plate.len();
    let total = plate_len + dec.lines.len();

    // Find in view: the bar's query, every match in the lines as shown,
    // and the match a new query or a step moves the cursor to.
    let mut action = None;
    let mut reveal = None;
    let found = find::take_query(ui).map(|query| {
        let comments = ctx.comments.map_or((0, 0), |c| {
            (c as *const BTreeMap<u64, String> as usize, c.len())
        });
        find::matches(
            ui,
            &query,
            (key, comments),
            view.selected_line.map(|line| line..=line),
            |matcher| {
                find::find_all(
                    matcher,
                    (0..dec.lines.len()).map(|i| (i, row_text(&layout, dec, ctx, i))),
                )
            },
        )
    });
    let scroll_id = ui.make_persistent_id(egui::IdSalt::new("pseudocode"));
    let offset = egui::scroll_area::State::load(ui.ctx(), scroll_id)
        .map_or(Vec2::ZERO, |state| state.clamped_offset());
    if let Some(hit) = found.as_ref().and_then(|found| found.moved_to.clone()) {
        let text = row_text(&layout, dec, ctx, hit.row);
        let chars = find::char_range(&text, &hit.range);
        let viewport = vec2(ui.available_width() - columns.gutter, ui.available_height());
        // Sideways only as far as the match needs, and back: a match at the
        // end of a long line does not leave the short lines around it
        // scrolled out of view once the next match is elsewhere.
        reveal = Some(find::reveal_offset(
            offset,
            viewport,
            (hit.row + plate_len) as f32 * row_height,
            row_height,
            chars.start as f32 * char_width..chars.end as f32 * char_width,
        ));
        action = Some(PseudoAction::SelectLine(hit.row));
    }
    let sideways = find::sideways(ui, found.is_some(), offset.x, reveal.and_then(|(_, x)| x));
    let selected = match &action {
        Some(PseudoAction::SelectLine(line)) => Some(*line),
        _ => view.selected_line,
    };

    let mut scroll = egui::ScrollArea::both()
        .id_salt("pseudocode")
        .auto_shrink([false, false]);
    if let Some(line) = view.scroll_pseudo_to.take() {
        let row = line + plate_len;
        let target = (row as f32 * row_height - ui.available_height() / 3.0).max(0.0);
        // Deeply nested lines start far right: bring the code into view.
        // The gutter stays put, so only the code column counts.
        let indent = dec
            .lines
            .get(line)
            .map_or(0, |l| l.shown().len() - l.shown().trim_start().len());
        let code_width = ui.available_width() - columns.gutter;
        let x = (indent as f32 * char_width - code_width * 0.4).max(0.0);
        scroll = scroll
            .vertical_scroll_offset(target)
            .horizontal_scroll_offset(x);
    }
    if let Some(y) = view.scroll_pseudo_offset.take() {
        scroll = scroll.vertical_scroll_offset(y);
    }
    if let Some((Some(y), _)) = reveal {
        scroll = scroll.vertical_scroll_offset(y);
    }
    if let Some(x) = sideways {
        scroll = scroll.horizontal_scroll_offset(x);
    }
    // A drag selection past the top or bottom edge scrolls on.
    if let Some(y) = autoscroll::drag_offset(ui, offset.y) {
        scroll = scroll.vertical_scroll_offset(y);
    }

    // Rows are packed: show_rows must use the same zero spacing to map the
    // scroll offset to row indices.
    ui.spacing_mut().item_spacing.y = 0.0;
    scroll.show_rows(ui, row_height, total, |ui, range| {
        let clip = ui.clip_rect();
        let width = ui.available_width().max(extent);
        let gutter_right = clip.left() + columns.gutter;
        let pointer = ui.ctx().pointer_hover_pos();
        let mut gutter_rows: Vec<GutterRow> = Vec::new();
        let mut cursor_row = None;
        for row in range {
            let (rect, response) = ui.allocate_exact_size(vec2(width, row_height), Sense::click());
            let line_index = row.checked_sub(plate_len);
            let line = line_index.and_then(|i| dec.lines.get(i));
            let shown: &str = match line {
                Some(line) => line.shown(),
                None => &plate[row],
            };

            let mut job = LayoutJob::default();
            let spans = if line.is_some() {
                highlight(&mut job, shown, &font, &bold, &layout.identified)
            } else {
                job.append(
                    shown,
                    0.0,
                    TextFormat::simple(font.clone(), palette().comment),
                );
                Vec::new()
            };
            if let Some(comment) = line_index.and_then(|i| layout.comment(i, dec, ctx)) {
                job.append(
                    &comment_suffix(&comment),
                    0.0,
                    TextFormat::simple(font.clone(), palette().comment),
                );
            }
            let galley = ui.painter().layout_job(job);
            let text_pos = pos2(
                rect.left() + columns.code_x,
                rect.top() + ((row_height - galley.size().y) / 2.0).round(),
            );

            let is_selected = line_index.is_some_and(|i| {
                selected == Some(i) || selection_range.as_ref().is_some_and(|r| r.contains(&i))
            });
            let row_state = widgets::RowState {
                selected: is_selected,
                highlighted: line_index.is_some_and(|i| highlighted.contains(&i)),
                hovered: response.hovered(),
                cursor: line_index.is_some() && line_index == selected,
                pane_focused: ctx.focused || response.has_focus(),
            };
            widgets::code_row(
                ui.painter(),
                rect,
                widgets::RowState {
                    cursor: false,
                    ..row_state
                },
            );
            if row_state.cursor && row_state.pane_focused {
                cursor_row = Some(rect);
            }

            // Every use of the marked word.
            if let Some(token) = &state.token {
                for range in token_marks(&spans, shown, token) {
                    let start =
                        galley.pos_from_cursor(CCursor::new(char_of_byte(shown, range.start)));
                    let end = galley.pos_from_cursor(CCursor::new(char_of_byte(shown, range.end)));
                    let mark = Rect::from_min_max(
                        pos2(text_pos.x + start.min.x, rect.top()),
                        pos2(text_pos.x + end.min.x, rect.bottom()),
                    );
                    ui.painter().rect_filled(mark, 0.0, palette().highlight);
                    // On the selected row the fill is darker than the
                    // row's own: the edge carries the mark there.
                    let edge = if is_selected {
                        palette().focus
                    } else {
                        palette().line_strong
                    };
                    ui.painter().rect_stroke(
                        mark,
                        0.0,
                        Stroke::new(tokens::HAIRLINE, edge),
                        egui::StrokeKind::Inside,
                    );
                }
            }
            // Every match of the find bar's query; the current one edged.
            if let (Some(found), Some(i)) = (&found, line_index) {
                let text = galley.job.text.as_str();
                find::paint_marks(
                    ui.painter(),
                    found
                        .on_row(i)
                        .map(|(bytes, current)| (find::char_range(text, &bytes), current)),
                    |chars| find::mark_rect(&galley, text_pos, rect, chars),
                );
            }
            ui.painter()
                .galley(text_pos, galley.clone(), palette().code_text);

            // The word under the pointer (never under the gutter).
            let hovered_span = pointer
                .filter(|p| rect.contains(*p) && p.x >= gutter_right)
                .and_then(|p| char_at(&galley, p - text_pos))
                .and_then(|c| span_at(&spans, byte_of_char(shown, c)));
            let follow =
                hovered_span.and_then(|s| follow_target(s.text(shown), ctx.names).map(|a| (s, a)));

            response.widget_info(|| WidgetInfo::labeled(Role::Label, true, shown));
            let response = match follow {
                Some((span, address)) => {
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                    let name = span.text(shown).to_owned();
                    let global = may_be_global(shown, &span.range);
                    let owner = Owner::Binary(dec.binary_id.as_deref());
                    response.on_hover_ui_at_pointer(|ui| {
                        // A global's facts card, as the Globals view shows
                        // it; else the name and address.
                        if global && global_card::hover(ui, owner, &name, address) == Hovered::Card
                        {
                            return;
                        }
                        ui.label(text::code(name));
                        ui.label(text::code_meta(text::addr(address)).color(palette().observed));
                    })
                }
                None => response,
            };

            if response.clicked() || response.secondary_clicked() {
                state.token = hovered_span
                    .filter(|s| s.marks())
                    .map(|s| s.text(shown).to_owned());
                if let Some(i) = line_index {
                    action = Some(PseudoAction::SelectLine(i));
                }
            }
            if response.double_clicked()
                && let Some((_, address)) = follow
            {
                action = Some(PseudoAction::Follow(address));
            }
            let address = line.and_then(|l| l.source.as_ref()).map(|s| s.address);
            if response.secondary_clicked() {
                let mut target = item_target(shown, address, hovered_span, ctx);
                if let (Some(line), ItemTarget::Line { text, .. }) = (line, &mut target) {
                    *text = line.copy_source().trim().to_owned();
                }
                state.menu = Some((row, target));
            }
            let target = match &state.menu {
                Some((menu_row, target)) if *menu_row == row => target.clone(),
                _ => item_target(shown, address, None, ctx),
            };
            match item_menu::code_item_menu(&response, &target) {
                None => {}
                Some(ItemAction::Select) => {
                    if let Some(i) = line_index {
                        action = Some(PseudoAction::SelectLine(i));
                    }
                }
                Some(ItemAction::CopyFunction) => {
                    copy_function(ui.ctx(), view_address, dec, ctx);
                }
                Some(ItemAction::Follow) => {
                    if let Some(address) = target.address() {
                        action = Some(PseudoAction::Follow(address));
                    }
                }
                Some(other) => action = Some(PseudoAction::Item(other, target)),
            }

            gutter_rows.push((
                rect,
                widgets::RowState {
                    cursor: false,
                    hovered: false,
                    ..row_state
                },
                line_index.and_then(|i| gutter_text(&dec.lines, i, digits)),
            ));
        }

        // The gutter: a fixed column over whatever scrolled under it.
        let painter = ui.painter();
        let gutter = Rect::from_min_max(clip.left_top(), pos2(gutter_right, clip.bottom()));
        painter.rect_filled(gutter, 0.0, palette().bg_faint);
        for (rect, row_state, label) in gutter_rows {
            let cell = Rect::from_x_y_ranges(gutter.x_range(), rect.y_range());
            widgets::code_row(painter, cell, row_state);
            if let Some((label, repeated)) = label {
                let color = if repeated {
                    palette().text_weak
                } else {
                    palette().observed
                };
                let galley = painter.layout_no_wrap(label, font.clone(), color);
                let at = Pos2::new(
                    cell.left() + tokens::S3,
                    cell.top() + ((row_height - galley.size().y) / 2.0).round(),
                );
                painter.galley(at, galley, color);
            }
        }
        painter.vline(
            gutter_right - tokens::HAIRLINE / 2.0,
            gutter.y_range(),
            Stroke::new(tokens::HAIRLINE, palette().line),
        );
        if let Some(rect) = cursor_row {
            let rect = Rect::from_min_max(pos2(clip.left(), rect.top()), rect.max);
            widgets::code_row(
                painter,
                rect,
                widgets::RowState {
                    cursor: true,
                    pane_focused: true,
                    ..Default::default()
                },
            );
        }
    });
    ui.data_mut(|d| d.insert_temp(state_id, state));
    action
}

/// Pseudocode `lines` as the pane shows them, for Copy: each line's text
/// (trailing spaces dropped), then the comments at the addresses it is
/// the first to cite (`  // note`).
pub fn copy_text(
    all: &[PseudoLine],
    lines: RangeInclusive<usize>,
    comments: &BTreeMap<u64, String>,
) -> String {
    let mut first_line: BTreeMap<u64, usize> = BTreeMap::new();
    if !comments.is_empty() {
        for (index, line) in all.iter().enumerate() {
            for span in line.cited() {
                first_line.entry(span.address).or_insert(index);
            }
        }
    }
    let mut out = Vec::new();
    for index in lines {
        let Some(line) = all.get(index) else {
            break;
        };
        let mut row = line.copy_source().trim_end().to_owned();
        let notes: Vec<&str> = line
            .cited()
            .iter()
            .filter(|span| first_line.get(&span.address) == Some(&index))
            .filter_map(|span| comments.get(&span.address))
            .map(|comment| comment.lines().next().unwrap_or_default())
            .collect();
        if !notes.is_empty() {
            row.push_str(&format!("{COMMENT_GAP}// {}", notes.join("; ")));
        }
        out.push(row);
    }
    out.join("\n")
}

/// The whole function as the pane shows it, and the notice that says so
/// ("Copied main: 40 lines").
pub fn function_copy(
    address: u64,
    d: &Decompilation,
    ctx: &PseudoContext,
) -> Option<(String, String)> {
    let last = d.lines.len().checked_sub(1)?;
    let empty = BTreeMap::new();
    let text = copy_text(&d.lines, 0..=last, ctx.comments.unwrap_or(&empty));
    let entry = d.address.unwrap_or(address);
    let name = ctx
        .function_name
        .map(str::to_owned)
        .or_else(|| d.annotated_name.clone())
        .or_else(|| d.name.clone())
        .unwrap_or_else(|| format!("sub_{entry:x}"));
    let notice = format!(
        "Copied {name}: {}",
        text::counted(d.lines.len(), "line", "lines")
    );
    Some((text, notice))
}

/// Copy Function in the pane's item menu.
fn copy_function(egui_ctx: &egui::Context, address: u64, d: &Decompilation, ctx: &PseudoContext) {
    match function_copy(address, d, ctx) {
        Some((text, notice)) => {
            egui_ctx.copy_text(text);
            widgets::flash(egui_ctx, notice);
        }
        None => widgets::flash(egui_ctx, "No code to copy yet"),
    }
}

/// The marked word of the pane `ui` shows (for tests and callers that
/// show it elsewhere).
pub fn marked_token(ui: &Ui) -> Option<String> {
    let id = ui.make_persistent_id("pseudocode_tokens");
    ui.data(|d| d.get_temp::<PaneState>(id))
        .and_then(|s| s.token)
}

const KEYWORDS: &[&str] = &[
    "if", "else", "while", "for", "do", "return", "switch", "case", "default", "break", "continue",
    "goto", "sizeof",
];
const TYPES: &[&str] = &[
    "void",
    "char",
    "short",
    "int",
    "long",
    "unsigned",
    "signed",
    "bool",
    "float",
    "double",
    "struct",
    "union",
    "enum",
    "const",
    "size_t",
    "int8_t",
    "int16_t",
    "int32_t",
    "int64_t",
    "uint8_t",
    "uint16_t",
    "uint32_t",
    "uint64_t",
    "uint128_t",
    "int128_t",
    "uintptr_t",
    "intptr_t",
    "wchar_t",
];
const GENERATED_PREFIXES: &[&str] = &[
    "sub_", "local_", "field_", "stack_", "unknown_", "g_", "arg_", "var_", "pad_", "label_",
    "loc_", "s_", "tmp_", "ret_", "unk_", "data_", "str_",
];

/// Classify an identifier for coloring.
pub fn classify(word: &str, identified: &HashSet<String>) -> Token {
    if KEYWORDS.contains(&word) {
        Token::Keyword
    } else if TYPES.contains(&word) || is_struct_type(word) {
        Token::Type
    } else if identified.contains(word) || GENERATED_PREFIXES.iter().any(|p| word.starts_with(p)) {
        Token::InferredName
    } else {
        Token::Plain
    }
}

fn is_struct_type(word: &str) -> bool {
    word.starts_with("s_")
        && word[2..]
            .split('_')
            .next()
            .is_some_and(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token {
    Keyword,
    Type,
    InferredName,
    Plain,
}

impl Token {
    /// The colour and weight of a word of this kind.
    fn format(self, font: &FontId, bold: &FontId) -> TextFormat {
        match self {
            Token::Keyword => TextFormat::simple(bold.clone(), palette().keyword),
            Token::Type => TextFormat::simple(font.clone(), palette().inferred_type),
            Token::InferredName => TextFormat::simple(font.clone(), palette().inferred),
            Token::Plain => TextFormat::simple(font.clone(), palette().code_text),
        }
    }
}

/// Append `text` to `job` with syntax colours, and return its words.
fn highlight(
    job: &mut LayoutJob,
    text: &str,
    font: &FontId,
    bold: &FontId,
    identified: &HashSet<String>,
) -> Vec<Span> {
    let fmt = |color: Color32| TextFormat::simple(font.clone(), color);
    let mut spans = Vec::new();
    let trimmed = text.trim_start();
    if trimmed.starts_with("//") {
        let assumption = trimmed.starts_with("// assumes") || trimmed.contains("(inferred)");
        job.append(
            text,
            0.0,
            fmt(if assumption {
                palette().assumption
            } else {
                palette().comment
            }),
        );
        return spans;
    }
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut i = 0;
    while i < chars.len() {
        let (start, c) = chars[i];
        let end_of = |j: usize| chars.get(j).map_or(text.len(), |(p, _)| *p);
        if c == '/' && chars.get(i + 1).is_some_and(|(_, n)| *n == '/') {
            job.append(&text[start..], 0.0, fmt(palette().comment));
            return spans;
        }
        if c == '/' && chars.get(i + 1).is_some_and(|(_, n)| *n == '*') {
            let close = text[start + 2..]
                .find("*/")
                .map_or(text.len(), |p| start + 2 + p + 2);
            job.append(&text[start..close], 0.0, fmt(palette().comment));
            while i < chars.len() && chars[i].0 < close {
                i += 1;
            }
            continue;
        }
        if c == '"' || c == '\'' {
            let mut j = i + 1;
            while j < chars.len() && chars[j].1 != c {
                if chars[j].1 == '\\' {
                    j += 1;
                }
                j += 1;
            }
            let end = end_of((j + 1).min(chars.len()));
            job.append(&text[start..end], 0.0, fmt(palette().literal));
            i = j + 1;
            continue;
        }
        if c.is_ascii_digit() {
            let mut j = i;
            while j < chars.len() && (chars[j].1.is_ascii_alphanumeric() || chars[j].1 == '.') {
                j += 1;
            }
            job.append(&text[start..end_of(j)], 0.0, fmt(palette().literal));
            i = j;
            continue;
        }
        if c.is_alphabetic() || c == '_' {
            let mut j = i;
            while j < chars.len() && (chars[j].1.is_alphanumeric() || chars[j].1 == '_') {
                j += 1;
            }
            let end = end_of(j);
            let word = &text[start..end];
            let kind = classify(word, identified);
            job.append(word, 0.0, kind.format(font, bold));
            spans.push(Span {
                range: start..end,
                kind,
            });
            i = j;
            continue;
        }
        let mut j = i;
        while j < chars.len() {
            let ch = chars[j].1;
            if ch.is_alphanumeric() || ch == '_' || ch == '"' || ch == '\'' || ch == '/' {
                break;
            }
            j += 1;
        }
        let j = j.max(i + 1);
        job.append(&text[start..end_of(j)], 0.0, fmt(palette().code_text));
        i = j;
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tools::SourceSpan;
    use crate::theme::fonts;

    fn code_fonts() -> (FontId, FontId) {
        (fonts::mono(tokens::CODE), fonts::mono_bold(tokens::CODE))
    }

    fn spans_of(text: &str) -> Vec<Span> {
        let (font, bold) = code_fonts();
        let mut job = LayoutJob::default();
        highlight(&mut job, text, &font, &bold, &HashSet::new())
    }

    fn line(text: &str, address: Option<u64>) -> PseudoLine {
        PseudoLine {
            text: text.into(),
            source: address.map(|address| SourceSpan {
                address,
                size: 4,
                bytes: String::new(),
            }),
            ..Default::default()
        }
    }

    /// Texts painted by the Coverage section of Details for `view`.
    fn details_texts(view: &FunctionView) -> Vec<String> {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(510.0, 540.0))),
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| coverage_details(ui, view));
        out.textures_delta.clear();
        out.shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn details_list_the_unknowns_whole_with_their_addresses() {
        let reply = serde_json::json!({
            "status": "partial", "address": "0x5b0", "binary_id": "b",
            "decompilation": {"status": "partial", "artifact_id": "a", "unknown_count": 10}
        });
        let mut dec = Decompilation::parse(&reply);
        let long = "the order between integer and floating-point parameters is not \
                    determined by the registers the body reads";
        let mut rows = vec![serde_json::json!({"address": null, "reason": long})];
        rows.extend((1..8).map(|i| {
            serde_json::json!({"address": format!("0x{:x}", 0x5b0 + 4 * i), "reason": "floating-point return value is not rendered"})
        }));
        dec.set_unknowns(Ok(
            serde_json::json!({"unknown_count": 10, "unknowns": rows}),
        ));
        let mut view = FunctionView::default();
        view.decompilation = Some(dec);
        let texts = details_texts(&view);
        assert!(
            texts.iter().any(|t| t == "▲ Not resolved · 10 effects"),
            "{texts:?}"
        );
        assert!(texts.iter().any(|t| t == "no address"), "{texts:?}");
        assert!(texts.iter().any(|t| t == "0x5b4"), "{texts:?}");
        assert!(texts.iter().any(|t| t == long), "{texts:?}");
        assert!(texts.iter().any(|t| t == "and 2 more"), "{texts:?}");
        // The reason wraps in the window's width, not a word to a line.
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(510.0, 540.0))),
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| coverage_details(ui, &view));
        out.textures_delta.clear();
        let rows = out
            .shapes
            .iter()
            .find_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) if text.galley.text() == long => {
                    Some(text.galley.rows.len())
                }
                _ => None,
            })
            .unwrap();
        assert!((1..=3).contains(&rows), "{rows} rows");
    }

    #[test]
    fn details_list_each_unapplied_relocation_site_and_the_refinement() {
        use crate::model::RefineState;
        let reply = serde_json::json!({
            "status": "partial", "address": "0x10012",
            "decompilation": {"status": "partial"},
            "graph": {"status": "partial", "unapplied_relocations":
                "unapplied relocations: 3 relocation sites of this function were not applied \
                 by the object layout, so what is read there is the object's stored bytes, not \
                 a linked target or address: R_ARM_THM_JUMP8 (103) at 0x10014; type 250 at \
                 0x10020, loaded by the instruction at 0x10018; ..."},
            "index": {"status": "partial", "completeness": {"reasons": [
                {"reason": "warning", "warning": "first"}, {"reason": "warning", "warning": "second"}]}},
            "refinement": {"state": "pending", "bounded_by": "budget_ms", "index_stored": false,
                "budget_ms": 1, "elapsed_ms": 188, "retryable": true,
                "pending": ["function", "index", "declaration_types"],
                "message": "This call's budget ended before a function index existed."}
        });
        let mut view = FunctionView::default();
        view.decompilation = Some(Decompilation::parse(&reply));
        view.refine = RefineState::Retrying { attempt: 2, of: 4 };
        let texts = details_texts(&view);
        let has = |needle: &str| texts.iter().any(|t| t.contains(needle));
        assert!(has("Unapplied relocations · 3 sites"), "{texts:?}");
        assert!(texts.iter().any(|t| t == "R_ARM_THM_JUMP8 (103)"));
        assert!(texts.iter().any(|t| t == "type 250"));
        assert!(has("loaded by the instruction at"));
        assert!(has("+1 site not listed by the engine"));
        assert!(has(
            "The index is partial · 2 warnings listed under Index below"
        ));
        assert!(texts.iter().any(|t| t == "Refinement"));
        assert!(has("First-pass answer, refining… (repeat 2 of 4)"));
        assert!(has(
            "Engine state pending · bounded by budget ms · no function index yet"
        ));
        assert!(has("188 ms of a 1 ms budget"));
        assert!(has(
            "This call's budget ended before a function index existed."
        ));

        view.refine = RefineState::Ended {
            attempts: 4,
            reason: "The engine still answered with the first pass after 4 repeats.".into(),
        };
        let texts = details_texts(&view);
        assert!(
            texts
                .iter()
                .any(|t| t.contains("First-pass answer, not refined after 4 repeats")),
            "{texts:?}"
        );
        assert!(
            texts
                .iter()
                .any(|t| t.contains("still answered with the first pass"))
        );

        view.refine = RefineState::Refined { attempts: 1 };
        view.decompilation.as_mut().unwrap().refinement = None;
        let texts = details_texts(&view);
        assert!(!texts.iter().any(|t| t == "Refinement"));
        assert!(
            texts
                .iter()
                .any(|t| t == "Refined answer: replaced the first pass after 1 repeat.")
        );
        // An answer with none of the fields shows none of the sections.
        let plain = view_of(Vec::new());
        let texts = details_texts(&plain);
        assert!(
            !texts
                .iter()
                .any(|t| t.contains("relocation") || t.contains("Refine") || t.contains("Index")),
            "{texts:?}"
        );
    }

    fn view_of(lines: Vec<PseudoLine>) -> FunctionView {
        let mut view = FunctionView::default();
        view.address = 0xfffffff007004000;
        view.decompilation = Some(Decompilation {
            status: Status::Complete,
            coverage_status: Status::Complete,
            lines,
            ..Default::default()
        });
        view
    }

    /// Run one frame of the pane in a fixed-size window.
    fn frame(
        ctx: &egui::Context,
        view: &mut FunctionView,
        events: Vec<egui::Event>,
    ) -> (Option<PseudoAction>, Vec<egui::epaint::ClippedShape>) {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900.0, 400.0))),
            events,
            ..Default::default()
        };
        let mut action = None;
        let mut out = ctx.run_ui(input, |ui| {
            action = lines(ui, view, None);
        });
        out.textures_delta.clear();
        (action, out.shapes)
    }

    fn texts(shapes: &[egui::epaint::ClippedShape]) -> Vec<(String, Pos2, Rect)> {
        shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(t) => Some((
                    t.galley.text().to_owned(),
                    t.pos,
                    t.galley.rect.translate(t.pos.to_vec2()),
                )),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn coverage_distinguishes_a_declared_elf_start_from_an_inferred_name() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut view = FunctionView::default();
        for (matched, declared) in [("elf_symbol", true), ("entry", false)] {
            view.decompilation = Some(Decompilation::parse(&serde_json::json!({
                "address": "0x40010a", "address_match": matched, "status": "partial",
                "function": {"name": "helper", "name_inferred_from": "call sites"}
            })));
            let mut out = ctx.run_ui(Default::default(), |ui| coverage_details(ui, &view));
            out.textures_delta.clear();
            let labels = texts(&out.shapes);
            let shown = |label: &str| labels.iter().any(|(text, _, _)| text == label);
            assert_eq!(shown("Declared ELF function start"), declared);
            assert!(shown("Name inferred from call sites"));
        }
    }

    #[test]
    fn status_names_the_partial_layer() {
        let mut d = Decompilation {
            status: Status::Complete,
            coverage_status: Status::Complete,
            ir_status: Status::Complete,
            graph_status: Status::Partial,
            partial_reasons: vec!["Indirect branch at 0x1000".into()],
            ..Default::default()
        };
        let row = status_row(&d, None).unwrap();
        assert_eq!(row.text, "▲ Pseudocode complete · graph partial");
        assert_eq!(row.color, palette().warn);
        assert_eq!(row.reasons, ["Indirect branch at 0x1000"]);
        d.graph_status = Status::Complete;
        let row = status_row(&d, None).unwrap();
        assert_eq!(row.text, "Pseudocode complete");
        assert_eq!(row.color, palette().ok);
        let row = status_row(&d, Some("timed out")).unwrap();
        assert!(row.text.contains("Pseudocode partial"), "{}", row.text);
        assert!(row.reasons[0].contains("paging stopped"));
        d.analysis_status = Status::Failed;
        let row = status_row(&d, None).unwrap();
        assert_eq!(row.text, "Pseudocode complete · analysis failed");
        assert_eq!(row.color, palette().bad);
        assert!(status_row(&Decompilation::default(), None).is_none());
    }

    #[test]
    fn summary_keeps_incomplete_answer_and_coverage_states_visible() {
        let mut d = Decompilation {
            status: Status::Partial,
            coverage_status: Status::Complete,
            ..Default::default()
        };
        assert_eq!(summary_status(&d), &Status::Partial);
        d.status = Status::Complete;
        d.coverage_status = Status::Partial;
        assert_eq!(summary_status(&d), &Status::Partial);
    }

    #[test]
    fn classifies_generated_names_and_types() {
        let none = HashSet::new();
        assert_eq!(classify("sub_140001008", &none), Token::InferredName);
        assert_eq!(classify("local_58", &none), Token::InferredName);
        assert_eq!(classify("uint64_t", &none), Token::Type);
        assert_eq!(classify("s_140001008_1", &none), Token::Type);
        assert_eq!(classify("return", &none), Token::Keyword);
        assert_eq!(classify("CreateFileW", &none), Token::Plain);
        let ident: HashSet<String> = ["memcpy".to_string()].into();
        assert_eq!(classify("memcpy", &ident), Token::InferredName);
    }

    #[test]
    fn highlight_keeps_all_text() {
        let (font, bold) = code_fonts();
        for text in [
            "    return f(&g_1, \"a\\\"b\", 0x10); // c",
            "x = /* 0x1 */ y;",
            "// assumes: x",
            "tail 'c",
            "",
        ] {
            let mut job = LayoutJob::default();
            highlight(&mut job, text, &font, &bold, &HashSet::new());
            assert_eq!(job.text, text);
        }
    }

    #[test]
    fn keywords_are_bold_in_their_own_colour() {
        assert_ne!(palette().keyword, palette().code_text);
        assert_ne!(palette().keyword, palette().observed);
        let (font, bold) = code_fonts();
        let mut job = LayoutJob::default();
        highlight(&mut job, "  return v3;", &font, &bold, &HashSet::new());
        let section = job
            .sections
            .iter()
            .find(|s| &job.text[s.byte_range.start.0..s.byte_range.end.0] == "return")
            .unwrap();
        assert_eq!(section.format.color, palette().keyword);
        assert_eq!(section.format.font_id.family, fonts::mono_bold_family());
        let v3 = job
            .sections
            .iter()
            .find(|s| job.text[s.byte_range.start.0..s.byte_range.end.0].contains("v3"))
            .unwrap();
        assert_eq!(v3.format.color, palette().code_text);
        assert_eq!(v3.format.font_id.family, egui::FontFamily::Monospace);
    }

    #[test]
    fn a_callee_span_follows_its_address() {
        let text = "sub_140001150(3)";
        let spans = spans_of(text);
        let span = span_at(&spans, 2).unwrap();
        assert_eq!(span.text(text), "sub_140001150");
        assert_eq!(follow_target(span.text(text), None), Some(0x140001150));
        assert_eq!(
            item_target(text, None, Some(span), &PseudoContext::default()),
            ItemTarget::Function {
                address: 0x140001150,
                name: "sub_140001150".into()
            }
        );
        // Globals, and names the caller knows.
        assert_eq!(follow_target("g_100008010", None), Some(0x100008010));
        assert_eq!(follow_target("local_58", None), None);
        assert_eq!(follow_target("v3", None), None);
        assert_eq!(follow_target("sub_", None), None);
        let names: HashMap<String, u64> = [("printf".to_string(), 0x4010)].into();
        assert_eq!(follow_target("printf", Some(&names)), Some(0x4010));
        // The literal argument is not a word.
        assert!(span_at(&spans, 14).is_none());
    }

    #[test]
    fn a_double_click_on_a_callee_emits_follow() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut view = view_of(vec![line("    sub_140001150(3);", Some(0x140001000))]);
        frame(&ctx, &mut view, vec![]);
        let (_, shapes) = frame(&ctx, &mut view, vec![]);
        let (_, code_pos, _) = texts(&shapes)
            .into_iter()
            .find(|(t, ..)| t.contains("sub_140001150"))
            .unwrap();
        let char_width = ctx.fonts_mut(|f| f.glyph_width(&fonts::mono(tokens::CODE), '0'));
        let at = code_pos + vec2(char_width * 8.5, 6.0);
        let press = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        frame(&ctx, &mut view, vec![egui::Event::PointerMoved(at)]);
        let mut actions = Vec::new();
        for _ in 0..2 {
            actions.push(frame(&ctx, &mut view, vec![press(true)]).0);
            actions.push(frame(&ctx, &mut view, vec![press(false)]).0);
        }
        assert!(
            actions.contains(&Some(PseudoAction::Follow(0x140001150))),
            "{actions:?}"
        );
    }

    #[test]
    fn clicking_a_token_marks_every_use() {
        let text = "v3 = v3 + sub_1000(v3, v30);";
        let spans = spans_of(text);
        let at = text.find("v3").unwrap();
        let token = span_at(&spans, at).unwrap().text(text);
        assert_eq!(token, "v3");
        let marks = token_marks(&spans, text, token);
        assert_eq!(marks.len(), 3, "{marks:?}");
        for range in &marks {
            assert_eq!(&text[range.clone()], "v3");
        }

        // Through the pane: a click on `v3` marks its uses on every line.
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut view = view_of(vec![
            line("    v3 = 0;", Some(0x10)),
            line("    v4 = v3 + 1;", Some(0x14)),
            line("    return v3;", Some(0x18)),
        ]);
        frame(&ctx, &mut view, vec![]);
        let (_, shapes) = frame(&ctx, &mut view, vec![]);
        let (_, code_pos, _) = texts(&shapes)
            .into_iter()
            .find(|(t, ..)| t == "    v3 = 0;")
            .unwrap();
        let char_width = ctx.fonts_mut(|f| f.glyph_width(&fonts::mono(tokens::CODE), '0'));
        let at = code_pos + vec2(char_width * 4.5, 6.0);
        let press = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        frame(&ctx, &mut view, vec![egui::Event::PointerMoved(at)]);
        frame(&ctx, &mut view, vec![press(true)]);
        let (action, _) = frame(&ctx, &mut view, vec![press(false)]);
        assert_eq!(action, Some(PseudoAction::SelectLine(0)));
        let (_, shapes) = frame(&ctx, &mut view, vec![]);
        let marks = shapes
            .iter()
            .filter(|clipped| match &clipped.shape {
                egui::Shape::Rect(rect) => {
                    rect.fill == palette().highlight && rect.rect.width() < char_width * 3.0
                }
                _ => false,
            })
            .count();
        assert_eq!(marks, 3);
        let mut marked = None;
        let mut out = ctx.run_ui(Default::default(), |ui| {
            marked = marked_token(ui);
        });
        out.textures_delta.clear();
        assert_eq!(marked.as_deref(), Some("v3"));
    }

    #[test]
    fn the_code_column_ignores_the_gutter_text() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut view = view_of(vec![
            line(
                "int64_t sub_fffffff007004000(void)",
                Some(0xfffffff007004000),
            ),
            line("{", None),
            line("    return 0;", Some(0xfffffff007004010)),
            line("    return 0;", Some(0xfffffff007004010)),
        ]);
        frame(&ctx, &mut view, vec![]);
        let (_, shapes) = frame(&ctx, &mut view, vec![]);
        let texts = texts(&shapes);
        let x_of = |needle: &str| {
            texts
                .iter()
                .find(|(t, ..)| t == needle)
                .map(|(_, pos, _)| pos.x)
                .unwrap()
        };
        let code_x = x_of("{");
        assert_eq!(x_of("int64_t sub_fffffff007004000(void)"), code_x);
        assert_eq!(x_of("    return 0;"), code_x);
        // All 16 digits fit left of the code.
        let gutter: Vec<_> = texts
            .iter()
            .filter(|(t, ..)| t.starts_with("fffffff00700"))
            .collect();
        assert_eq!(gutter.len(), 3);
        for (label, _, rect) in &gutter {
            assert_eq!(label.len(), 16);
            assert!(rect.right() < code_x, "{label} {rect:?} {code_x}");
        }
        // The repeated address is dimmed.
        let colors: Vec<Color32> = shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(t) if t.galley.text() == "fffffff007004010" => {
                    Some(t.galley.job.sections[0].format.color)
                }
                _ => None,
            })
            .collect();
        assert_eq!(colors, [palette().observed, palette().text_weak]);
    }

    #[test]
    fn the_gutter_fits_the_widest_address() {
        let char_width = 8.0;
        let narrow = Columns::new(text::addr_width(0x401000), char_width);
        let wide = Columns::new(text::addr_width(0xfffffff007004000), char_width);
        assert!(narrow.code_x >= 8.0 * char_width);
        assert!(wide.code_x >= 16.0 * char_width);
        let lines = vec![
            line("a", Some(0x10)),
            line("b", Some(0x10)),
            line("c", None),
        ];
        assert_eq!(gutter_text(&lines, 0, 8), Some(("00000010".into(), false)));
        assert_eq!(gutter_text(&lines, 1, 8), Some(("00000010".into(), true)));
        assert_eq!(gutter_text(&lines, 2, 8), None);
    }

    #[test]
    fn comments_show_once_and_widen_the_extent() {
        let view = view_of(vec![
            line("    x = 1;", Some(0x10)),
            line("    y = 2;", Some(0x10)),
            line("    z = 3;", Some(0x14)),
        ]);
        let d = view.decompilation.as_ref().unwrap();
        let layout = Layout::build(Layout::key(&view, d), d);
        let comments: BTreeMap<u64, String> = [(0x10, "set x\nsecond line".to_string())].into();
        let ctx = PseudoContext {
            comments: Some(&comments),
            ..Default::default()
        };
        assert_eq!(layout.comment(0, d, &ctx).as_deref(), Some("set x"));
        assert_eq!(layout.comment(1, d, &ctx), None);
        assert_eq!(layout.comment(2, d, &ctx), None);
        let plain = layout.extent_chars(d, &PseudoContext::default(), &[]);
        assert_eq!(plain, 10);
        assert_eq!(
            layout.extent_chars(d, &ctx, &[]),
            10 + "  // set x".chars().count()
        );
        assert_eq!(
            plate_rows(Some("Parses options.\nReturns 0.")),
            ["// Parses options.", "// Returns 0."]
        );
        assert!(plate_rows(Some("  ")).is_empty());
    }

    #[test]
    fn finds_names_identified_from_code() {
        let d = Decompilation {
            lines: vec![crate::mcp::tools::PseudoLine {
                text:
                    "// assumes: x; callee identified from its code: _tlgWrite = sub_1400012dc; y"
                        .into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(identified_names(&d).contains("_tlgWrite"));
    }

    #[test]
    fn find_moves_to_the_nearest_match_scrolls_and_marks_every_one() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut rows: Vec<PseudoLine> = (0..60)
            .map(|i| {
                line(
                    &format!("    v{i} = v{i} + 1;"),
                    Some(0x1000 + i as u64 * 4),
                )
            })
            .collect();
        rows[5] = line("    x = 0x68;", Some(0x1014));
        rows[40] = line("    y = 0X68 + 0x68;", Some(0x10a0));
        let mut view = view_of(rows);
        view.selected_line = Some(10);
        let query = |generation, step| find::Query {
            matcher: std::sync::Arc::new(
                find::Matcher::new("0x68", find::Options::default())
                    .unwrap()
                    .unwrap(),
            ),
            generation,
            step,
        };
        let run = |view: &mut FunctionView, q: Option<find::Query>| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900.0, 400.0))),
                ..Default::default()
            };
            let mut action = None;
            let mut offset = 0.0;
            let mut out = ctx.run_ui(input, |ui| {
                find::publish(ui, q.clone());
                action = lines(ui, view, None);
                let id = ui.make_persistent_id(egui::IdSalt::new("pseudocode"));
                offset = egui::scroll_area::State::load(ui.ctx(), id)
                    .map_or(0.0, |state| state.clamped_offset().y);
            });
            out.textures_delta.clear();
            let marks = out
                .shapes
                .iter()
                .filter(
                    |c| matches!(&c.shape, egui::Shape::Rect(r) if r.fill == palette().highlight),
                )
                .count();
            (action, offset, marks)
        };
        // Line 40 is the first match at or after the cursor (line 10), and
        // far below: the pane scrolls to it.
        let (action, offset, _) = run(&mut view, Some(query(1, None)));
        assert_eq!(action, Some(PseudoAction::SelectLine(40)));
        view.select_line(40);
        let (_, after, marks) = run(&mut view, Some(query(1, None)));
        assert!(offset > 0.0, "scrolled down to line 40");
        assert_eq!(after, offset, "in view: stays put");
        assert_eq!(marks, 2, "both matches on line 40 (case-insensitive)");
        // Enter steps along the line, then wraps to line 5.
        let (action, _, _) = run(&mut view, Some(query(1, Some(find::Step::Next))));
        assert_eq!(action, Some(PseudoAction::SelectLine(40)));
        let (action, _, _) = run(&mut view, Some(query(1, Some(find::Step::Next))));
        assert_eq!(action, Some(PseudoAction::SelectLine(5)));
        let summary = {
            let mut s = None;
            let mut out = ctx.run_ui(Default::default(), |ui| s = find::summary(ui, 1));
            out.textures_delta.clear();
            s
        };
        assert_eq!(summary.map(|s| s.label()).as_deref(), Some("1 of 3"));
        // Closed: no marks.
        view.select_line(5);
        let (action, _, marks) = run(&mut view, None);
        assert_eq!((action, marks), (None, 0));
    }

    #[test]
    fn find_reads_inline_comments_as_shown() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut view = view_of(vec![
            line("int main() {", Some(0x1000)),
            line("    return 0;", Some(0x1004)),
            line("}", None),
        ]);
        let mut comments = BTreeMap::new();
        comments.insert(0x1004, "exit code checked".to_owned());
        let context = PseudoContext {
            comments: Some(&comments),
            ..Default::default()
        };
        let query = find::Query {
            matcher: std::sync::Arc::new(
                find::Matcher::new("checked", find::Options::default())
                    .unwrap()
                    .unwrap(),
            ),
            generation: 1,
            step: None,
        };
        let mut action = None;
        let mut out = ctx.run_ui(Default::default(), |ui| {
            find::publish(ui, Some(query.clone()));
            action = lines_with(ui, &mut view, None, &context);
        });
        out.textures_delta.clear();
        assert_eq!(action, Some(PseudoAction::SelectLine(1)));
    }

    #[test]
    fn find_on_a_long_line_scrolls_sideways_only_as_needed_and_back() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let long = format!("    int64_t v1 = {} + needle;", "a".repeat(200));
        let mut rows: Vec<PseudoLine> = (0..8)
            .map(|i| line(&format!("    v{i} = 0;"), Some(0x1000 + i as u64 * 4)))
            .collect();
        rows[2] = line(&long, Some(0x1008));
        rows[4] = line("    needle = 1;", Some(0x1010));
        let mut view = view_of(rows);
        view.selected_line = Some(0);
        let char_width = ctx.fonts_mut(|f| f.glyph_width(&fonts::mono(tokens::CODE), '0'));
        let query = |step| find::Query {
            matcher: std::sync::Arc::new(
                find::Matcher::new("needle", find::Options::default())
                    .unwrap()
                    .unwrap(),
            ),
            generation: 1,
            step,
        };
        let run = |view: &mut FunctionView, q: Option<find::Query>| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900.0, 400.0))),
                ..Default::default()
            };
            let mut offset = Vec2::ZERO;
            let mut out = ctx.run_ui(input, |ui| {
                find::publish(ui, q.clone());
                if let Some(PseudoAction::SelectLine(line)) = lines(ui, view, None) {
                    view.select_line(line);
                }
                let id = ui.make_persistent_id(egui::IdSalt::new("pseudocode"));
                offset = egui::scroll_area::State::load(ui.ctx(), id)
                    .map_or(Vec2::ZERO, |state| state.clamped_offset());
            });
            out.textures_delta.clear();
            offset
        };
        run(&mut view, None);
        // The match at the end of the long line: in view at the right
        // edge, the view scrolled no further than that; no vertical move.
        run(&mut view, Some(query(None)));
        let at = run(&mut view, Some(query(None)));
        assert_eq!(view.selected_line, Some(2));
        let end = long.len() as f32 * char_width;
        assert!(at.x > 0.0, "{at:?}");
        assert!(at.x < end - 400.0, "only as far as needed: {at:?} {end}");
        assert_eq!(at.y, 0.0);
        // The next match is on a short line: back to the left edge.
        run(&mut view, Some(query(Some(find::Step::Next))));
        let back = run(&mut view, Some(query(None)));
        assert_eq!(view.selected_line, Some(4));
        assert_eq!(back.x, 0.0);
        // Back to the long line, then the bar closes: where find found it.
        run(&mut view, Some(query(Some(find::Step::Next))));
        assert!(run(&mut view, Some(query(None))).x > 0.0);
        run(&mut view, None);
        assert_eq!(run(&mut view, None).x, 0.0);
    }

    #[test]
    fn copy_function_takes_every_line_with_its_comments_and_names_it() {
        let mut view = view_of(vec![
            line("int64_t compare(void)", Some(0x1000)),
            line("{", None),
            line("    return 0;   ", Some(0x1004)),
            line("}", None),
        ]);
        let d = view.decompilation.as_mut().unwrap();
        d.name = Some("compare".into());
        let comments: BTreeMap<u64, String> = [(0x1004, "always\nzero".to_owned())].into();
        let context = PseudoContext {
            comments: Some(&comments),
            ..Default::default()
        };
        let d = view.decompilation.as_ref().unwrap();
        let (text, notice) = function_copy(view.address, d, &context).unwrap();
        assert_eq!(
            text,
            "int64_t compare(void)\n{\n    return 0;  // always\n}"
        );
        assert_eq!(notice, "Copied compare: 4 lines");
        // Renamed since it was decompiled: the list's name.
        let current = PseudoContext {
            comments: Some(&comments),
            function_name: Some("compare_names"),
            ..Default::default()
        };
        let (_, notice) = function_copy(view.address, d, &current).unwrap();
        assert_eq!(notice, "Copied compare_names: 4 lines");
        let mut renamed = d.clone();
        renamed.name = None;
        let (_, notice) = function_copy(0x1000, &renamed, &context).unwrap();
        assert_eq!(notice, "Copied sub_1000: 4 lines");
        renamed.lines.clear();
        assert!(function_copy(0x1000, &renamed, &context).is_none());
        // A range copies as Copy does.
        assert_eq!(
            copy_text(&d.lines, 2..=3, &comments),
            "    return 0;  // always\n}"
        );
    }

    #[test]
    fn only_values_may_be_globals() {
        let text = "    v1 = g_100008010 + sub_1000(errno, &main);";
        let range = |word: &str| {
            let at = text.find(word).unwrap();
            at..at + word.len()
        };
        assert!(may_be_global(text, &range("g_100008010")));
        assert!(may_be_global(text, &range("errno")));
        assert!(may_be_global(text, &range("main")), "its read tells");
        assert!(!may_be_global(text, &range("sub_1000")));
        assert!(!may_be_global("    printf(x);", &(4..10)), "called");
    }

    #[test]
    fn dragging_past_the_bottom_edge_scrolls_the_pseudocode() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let rows: Vec<PseudoLine> = (0..200)
            .map(|i| line(&format!("    v{i} = 0;"), Some(0x1000 + i as u64 * 4)))
            .collect();
        let mut view = view_of(rows);
        let inside = pos2(300.0, 60.0);
        let mut offset = 0.0;
        let mut frame = |events: Vec<egui::Event>| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900.0, 400.0))),
                events,
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                ui.allocate_ui(vec2(900.0, 200.0), |ui| {
                    lines(ui, &mut view, None);
                    let id = ui.make_persistent_id(egui::IdSalt::new("pseudocode"));
                    offset = egui::scroll_area::State::load(ui.ctx(), id)
                        .map_or(0.0, |state| state.clamped_offset().y);
                });
            });
            out.textures_delta.clear();
            offset
        };
        frame(vec![]);
        frame(vec![egui::Event::PointerMoved(inside)]);
        frame(vec![egui::Event::PointerButton {
            pos: inside,
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: Default::default(),
        }]);
        frame(vec![egui::Event::PointerMoved(pos2(300.0, 330.0))]);
        let mut last = 0.0;
        for _ in 0..6 {
            last = frame(vec![]);
        }
        assert!(last > 0.0, "scrolled down");
        // Past the top: back up.
        frame(vec![egui::Event::PointerMoved(pos2(300.0, -40.0))]);
        let mut up = last;
        for _ in 0..6 {
            up = frame(vec![]);
        }
        assert!(up < last, "{up} {last}");
    }
}
