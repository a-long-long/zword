// theme-lint: 0
//! The function list: an IDA-class functions window.
//!
//! - Columns: Address (zero-padded to the binary's width, as in the code
//!   panes: 8 digits for a 32-bit image, 16 above), Name, Size, Status (pseudocode),
//!   By (who renamed it) and Flags (thunk, import, inferred start); every
//!   column sorts and resizes.
//! - Filter modes: substring, regex, named, renamed, partial. Escape in the
//!   field clears the filter, Up/Down move from the field into the list,
//!   × clears it, and a "Filtered" badge marks a restored filter.
//! - Names: observed names in `text`, auto `sub_` names dimmer, the user's
//!   renames in `comment` and agents' in `inferred_type` (the colour the
//!   Changes view gives agents), with the agent's name in the By column;
//!   C++ and Rust symbols demangled, the raw name in the tooltip and the
//!   filter.
//! - Rows are virtualized (only visible rows are laid out, so 40k+
//!   functions scroll smoothly) at the ROW pitch, with the item menu.

use egui::{Align, FontId, Key, Layout, Margin, Modifiers, RichText, Sense, Stroke, Ui};
use egui_extras::Column;

use crate::item_menu::{self, ItemAction, ItemTarget};
use crate::mcp::tools::{FunctionRow, Status};
use crate::model::{AppState, BinaryState, FilterMode, ListColumn, NameSource};
use crate::theme::{self, fonts, palette, text, tokens, widgets};

/// What the user did in the list.
pub enum ListAction {
    /// Open a function (click, Enter, Follow, Up/Down from the filter).
    Select(u64),
    /// An item menu entry on a row, for the tab to carry out
    /// (`Tab::item_action`): every entry but the right-click's Select.
    Item(ItemAction, ItemTarget),
}

/// [`show_with`] for a list that does not have the keyboard.
pub fn show(
    ui: &mut Ui,
    state: &mut AppState,
    focus_filter: bool,
    scroll_to_selected: bool,
) -> Option<ListAction> {
    show_with(ui, state, focus_filter, scroll_to_selected, false)
}

/// The list; `focused` draws its header rule in the focus colour (the
/// list's pane has the cursor keys).
pub fn show_with(
    ui: &mut Ui,
    state: &mut AppState,
    focus_filter: bool,
    scroll_to_selected: bool,
    focused: bool,
) -> Option<ListAction> {
    let mut action = None;
    let scroll = state.take_list_scroll() | scroll_to_selected;
    // A filter set from outside since the last frame was restored.
    state.note_filter(false);
    state.refresh_filter();
    header(ui, state, focused);
    filter_row(ui, state, focus_filter, &mut action);
    state.refresh_filter();

    let binary = state.binary.as_ref()?;
    if state.filtered.is_empty() {
        if !binary.functions.is_empty() {
            let message = empty_message(state);
            if widgets::empty_state(ui, &message, Some("Clear Filter")) {
                state.clear_filter();
            }
        } else {
            // A file that failed to list says why once, in the centre
            // panel; here it is only an empty list.
            ui.add_space(tokens::S1);
            ui.label(text::caption(empty_list_line(binary)));
        }
        if let Some(note) = bounded_search_note(state) {
            ui.add(egui::Label::new(text::caption(note).color(palette().warn)).wrap());
        }
        return action;
    }
    table(ui, state, scroll, &mut action);
    action
}

/// What to say under an empty result when the engine looked the filter
/// text up as a name and could not look at every decoded C++ name
/// (`decoded_names.state: bounded`).
fn bounded_search_note(state: &AppState) -> Option<String> {
    state
        .binary
        .as_ref()?
        .name_answer(state.filter.trim())?
        .decoded_names
        .as_ref()
        .filter(|names| names.is_bounded())
        .map(|_| {
            format!(
                "{} The engine searched decoded C++ names only up to its bound, so no match \
                 is not evidence of none. Try the mangled name or a part of it.",
                text::WARN_GLYPH
            )
        })
}

/// The line in a list with no functions: still listing, or none.
fn empty_list_line(binary: &BinaryState) -> String {
    if binary.loading {
        format!("Listing functions{}", text::ELLIPSIS)
    } else if binary.error.is_some() {
        "Function list unavailable".to_owned()
    } else if binary.list_status != Status::Complete {
        "No functions in the available index".to_owned()
    } else {
        "No functions".to_owned()
    }
}

/// The empty state's line for a filter that hides every function.
fn empty_message(state: &AppState) -> String {
    if let Some(error) = state.filter_error() {
        return error.to_string();
    }
    let filter = state.filter.trim();
    let mut result = match state.filter_mode {
        FilterMode::Substring | FilterMode::Regex => {
            format!("No functions match \u{201c}{filter}\u{201d}")
        }
        mode if filter.is_empty() => {
            format!("No {} functions", mode.label().to_lowercase())
        }
        mode => format!(
            "No {} functions match \u{201c}{filter}\u{201d}",
            mode.label().to_lowercase()
        ),
    };
    if state.binary.as_ref().is_some_and(|b| {
        b.loading
            || b.error.is_some()
            || b.list_status != Status::Complete
            || b.total.is_some_and(|n| n > b.functions.len())
    }) {
        result.push_str(" in the available index");
    }
    if state.filter_mode == FilterMode::Partial {
        result.push_str(". Only functions with a known status are included.");
    }
    result
}

/// Evidence and table names are arrays. Bound the joined tooltip too.
fn tooltip_items(items: &[String]) -> String {
    let mut joined = items[..items.len().min(4)].join(", ");
    if items.len() > 4 {
        joined.push_str(", …");
    }
    text::display_label(&joined)
}

/// Warnings the index tooltip shows before it points at Details.
const TIP_WARNINGS: usize = 2;
/// Characters of one warning in the tooltip.
const TIP_WARNING_CHARS: usize = 180;

/// The index badge's tooltip: short. The status in a sentence, the first
/// warnings cut to a line or two, and how many more Details lists whole.
pub fn index_tip(binary: &BinaryState) -> String {
    let mut lines = Vec::new();
    match binary.index_status() {
        Status::Partial => {
            lines.push("The index is incomplete. Some functions may be missing.".to_owned());
        }
        Status::Unsupported => lines.push(
            "The engine cannot index this file's functions. The names it read are listed; \
             functions were not discovered."
                .to_owned(),
        ),
        Status::Failed => lines.push("The index could not be built.".to_owned()),
        _ => {}
    }
    let stated = lines.len();
    if let Some(bytes) = binary.unexplored_bytes.filter(|n| *n > 0) {
        lines.push(format!(
            "Unexplored executable bytes · {}",
            text::grouped(bytes)
        ));
    }
    // The index's own warnings, whole in Details; older engines give only
    // the flattened reasons.
    let structured = !binary.index.warnings.is_empty();
    let warnings: Vec<String> = if structured {
        binary.index.warnings.clone()
    } else {
        binary
            .partial_reasons
            .iter()
            .map(|reason| text::display_label(reason).replace('_', " "))
            .collect()
    };
    let mut cut = false;
    for warning in warnings.iter().take(TIP_WARNINGS) {
        let short = crate::mcp::states::short(warning, TIP_WARNING_CHARS);
        cut |= short.len() < warning.len();
        lines.push(short);
    }
    let mut more = warnings.len().saturating_sub(TIP_WARNINGS);
    if binary
        .index
        .name_details
        .as_ref()
        .is_some_and(|details| details.is_bounded())
    {
        lines.push("C++ name details were decoded only up to the engine's bound.".into());
    }
    if !binary.not_read.is_empty() {
        lines.push(format!(
            "Unread tables include {}.",
            tooltip_items(&binary.not_read)
        ));
        more += binary.not_read.len().saturating_sub(4);
    }
    if more > 0 {
        lines.push(format!("+{more} more — see Details"));
    } else if cut {
        lines.push("See Details for each warning in full.".into());
    }
    if lines.is_empty() {
        lines.push("The engine provided no further detail about the index.".into());
    } else if lines.len() == stated && binary.index_status() == &Status::Partial {
        lines.push("The engine reported no specific cause.".into());
    }
    lines.join("\n")
}

/// The Index section of the Details window: the index's status word and
/// every warning and reason the engine gave for it, each whole.
pub fn index_details(ui: &mut Ui, binary: &BinaryState) {
    let status = binary.index_status();
    let named = binary
        .index
        .name_details
        .as_ref()
        .filter(|details| details.is_bounded() || details.note.is_some());
    if matches!(status, Status::Missing | Status::Complete)
        && binary.index.warnings.is_empty()
        && named.is_none()
        && binary.not_read.is_empty()
    {
        return;
    }
    ui.horizontal(|ui| {
        widgets::subheader(ui, "Index");
        let mut label = crate::i18n::tr(&text::sentence_case(status.label())).to_owned();
        if theme::status_warns(status) {
            label = format!("{} {label}", text::WARN_GLYPH);
        }
        ui.label(text::caption(label).color(theme::status_color(status)));
        if !binary.index.warnings.is_empty() {
            ui.label(text::caption(text::counted(
                binary.index.warnings.len(),
                "warning",
                "warnings",
            )));
        }
    });
    if binary.index.status != Status::Missing && binary.index.status != binary.list_status {
        ui.label(text::caption(format!(
            "The function list answer is {}; the index behind it is {}.",
            binary.list_status.label(),
            binary.index.status.label()
        )));
    }
    let wrapped = |ui: &mut Ui, body: String, color: egui::Color32| {
        ui.add(egui::Label::new(text::caption(body).color(color)).wrap());
    };
    for (number, warning) in binary.index.warnings.iter().enumerate() {
        if number > 0 {
            ui.add_space(tokens::S1);
        }
        wrapped(
            ui,
            format!("{} {}. {warning}", text::WARN_GLYPH, number + 1),
            palette().warn,
        );
    }
    if binary.index.warnings.is_empty() {
        for reason in &binary.partial_reasons {
            wrapped(ui, format!("{} {reason}", text::WARN_GLYPH), palette().warn);
        }
    }
    if let Some(details) = named {
        let state = details.state.replace('_', " ");
        wrapped(
            ui,
            format!("{} C++ name details · {state}", text::WARN_GLYPH),
            palette().warn,
        );
        if let Some(note) = &details.note
            && !binary.index.warnings.contains(note)
        {
            wrapped(ui, note.clone(), palette().text_muted);
        }
    }
    if !binary.not_read.is_empty() {
        wrapped(
            ui,
            format!("Tables not read · {}", binary.not_read.join("; ")),
            palette().text_muted,
        );
    }
}

/// "Functions", the count, and the index status and filter badges, over
/// a rule in `focus` while the list has the keyboard.
fn header(ui: &mut Ui, state: &mut AppState, focused: bool) {
    let Some(binary) = state.binary.as_ref() else {
        widgets::pane_header_with(ui, "Functions", "", focused, |_| {});
        return;
    };
    let loaded = binary.functions.len();
    let meta = if binary.error.is_some() && loaded == 0 {
        // Nothing was listed: the list says so, the header stays quiet.
        String::new()
    } else if state.filter_active() {
        format!(
            "{} of {} shown",
            text::grouped(state.filtered.len() as u64),
            text::grouped(loaded as u64)
        )
    } else {
        match binary.total.filter(|&total| total > loaded) {
            Some(total) if binary.loading => {
                format!("{} loaded", text::progress(loaded, Some(total)))
            }
            Some(total) => text::progress(loaded, Some(total)),
            None => text::counted(loaded, "function", "functions"),
        }
    };
    let status = binary.index_status().clone();
    let loading = binary.loading;
    let restored = state.filter_restored();
    // Keep the coverage badge visible when zoom or a narrow pane leaves
    // too little room for both the count and the warning.
    let show_count = ui.available_width() >= 260.0
        || (matches!(status, Status::Missing | Status::Complete) && !restored);
    let meta = if show_count { &meta } else { "" };
    let mut details = false;
    let (_, clear) = widgets::pane_header_with(ui, "Functions", meta, focused, |ui| {
        let mut clear = false;
        if restored {
            clear = badge(ui, "Filtered")
                .on_hover_text("A saved filter hides some functions. Click to show them all.")
                .clicked();
        }
        if !matches!(status, Status::Missing | Status::Complete) {
            let mut label = if crate::i18n::is_chinese() {
                format!(
                    "{}索引",
                    crate::i18n::tr(
                        &crate::i18n::tr(&text::sentence_case(status.label())).to_owned()
                    )
                )
            } else {
                text::sentence_case(&format!("{} index", status.label()))
            };
            if theme::status_warns(&status) {
                label = format!("{} {label}", text::WARN_GLYPH);
            }
            // The badge opens Details, where every warning is whole.
            let badge = ui
                .add(
                    egui::Label::new(text::caption(label).color(theme::status_color(&status)))
                        .sense(Sense::click()),
                )
                .on_hover_ui(|ui| {
                    ui.label(text::ui(index_tip(binary)));
                });
            details = badge.clicked();
        }
        if loading {
            ui.spinner();
        }
        clear
    });
    if clear {
        state.clear_filter();
    }
    state.open_details |= details;
}

/// A CAPTION word in a 1px frame; clickable.
fn badge(ui: &mut Ui, label: &str) -> egui::Response {
    egui::Frame::NONE
        .stroke(Stroke::new(tokens::HAIRLINE, palette().line_strong))
        .inner_margin(Margin::symmetric(tokens::S2 as i8, 0))
        .show(ui, |ui| {
            ui.add(egui::Label::new(text::caption(label)).sense(Sense::click()))
        })
        .inner
}

/// The mode, the filter field and its × button, with the field's keys:
/// Enter opens the first match, Escape clears, Up/Down move into the list.
fn filter_row(
    ui: &mut Ui,
    state: &mut AppState,
    focus_filter: bool,
    action: &mut Option<ListAction>,
) {
    ui.add_space(tokens::S1);
    ui.horizontal(|ui| {
        let mut mode = state.filter_mode;
        let widest = FilterMode::ALL
            .iter()
            .map(|mode| text_width(ui, fonts::caption(), mode.label()))
            .fold(0.0, f32::max);
        egui::ComboBox::from_id_salt("function_filter_mode")
            .selected_text(text::caption(mode.label()))
            .width(widest + ui.spacing().icon_width + 2.0 * tokens::S2)
            .show_ui(ui, |ui| {
                for option in FilterMode::ALL {
                    ui.selectable_value(&mut mode, option, text::ui(option.label()))
                        .on_hover_text(option.describe());
                }
            })
            .response
            .on_hover_text(mode.describe());
        if mode != state.filter_mode {
            state.filter_mode = mode;
        }
        let mode_word = if mode == FilterMode::Regex {
            "Regex"
        } else {
            "Filter"
        };
        let key = text::key_hint(crate::shortcuts::FIND);
        let hint = if crate::i18n::is_chinese() {
            format!("{}（{key}）", crate::i18n::tr(mode_word))
        } else {
            format!("{mode_word} ({key})")
        };
        // × first, from the right, so the field takes exactly what is left
        // (a field that overshoots would widen the panel every frame).
        let edit = ui
            .with_layout(Layout::right_to_left(Align::Center), |ui| {
                if state.filter_active() && widgets::icon_button(ui, "×", "Clear Filter").clicked()
                {
                    state.clear_filter();
                }
                ui.add(
                    egui::TextEdit::singleline(&mut state.filter)
                        .id_salt("function_filter")
                        // Up/Down stay with the field (they move into the
                        // list below) instead of moving egui's focus.
                        .event_filter(egui::EventFilter {
                            horizontal_arrows: true,
                            vertical_arrows: true,
                            ..Default::default()
                        })
                        .hint_text(text::caption(hint))
                        .desired_width(ui.available_width()),
                )
            })
            .inner;
        if focus_filter {
            edit.request_focus();
        }
        state.note_filter(edit.changed());
        // egui's own focus, not `has_focus`, which also needs the window
        // to be focused (keys still arrive when it is not, as in QA runs).
        let in_field = ui.memory(|memory| memory.has_focus(edit.id)) || edit.lost_focus();
        if in_field {
            if ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape)) {
                let had_filter = state.filter_active();
                state.clear_filter();
                if had_filter {
                    edit.request_focus();
                } else {
                    edit.surrender_focus();
                }
            } else if let Some(delta) = ui.input_mut(|input| {
                if input.consume_key(Modifiers::NONE, Key::ArrowDown) {
                    Some(1)
                } else if input.consume_key(Modifiers::NONE, Key::ArrowUp) {
                    Some(-1)
                } else {
                    None
                }
            }) {
                state.refresh_filter();
                if let Some(address) = step(state, delta) {
                    *action = Some(ListAction::Select(address));
                    state.scroll_list_to_selection();
                }
                edit.surrender_focus();
            } else if edit.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter)) {
                state.refresh_filter();
                if let Some(binary) = state.binary.as_ref()
                    && let Some(&index) = state.filtered.first()
                {
                    *action = Some(ListAction::Select(binary.functions[index].address));
                    state.scroll_list_to_selection();
                }
            }
        }
    });
    ui.add_space(tokens::S1);
    widgets::rule(ui);
}

fn text_width(ui: &Ui, font: FontId, label: &str) -> f32 {
    ui.painter()
        .layout_no_wrap(label.to_owned(), font, palette().text)
        .size()
        .x
}

/// Columns that fit `available` points, in table order: Address and Name
/// (at least its minimum) always; then Status, Size, By and Flags while
/// they fit, so a narrow list never scrolls sideways and keeps the
/// pseudocode status longest. Widening the list shows the rest.
pub fn fit_columns(available: f32, widths: &[f32; 6], name_min: f32) -> Vec<ListColumn> {
    let mut shown = vec![ListColumn::Address, ListColumn::Name];
    let mut used = widths[ListColumn::Address.index()] + name_min;
    for column in [
        ListColumn::Status,
        ListColumn::Size,
        ListColumn::By,
        ListColumn::Flags,
    ] {
        used += widths[column.index()];
        if used > available {
            break;
        }
        shown.push(column);
    }
    shown.sort_by_key(|column| column.index());
    shown
}

/// Hex digits of the Address column: the binary's width, as the code
/// panes write its addresses (`text::addr_width` of the highest function
/// byte), not the widest address padded.
pub fn address_digits(binary: &BinaryState) -> usize {
    let end = binary.functions.last().map_or(0, |last| {
        last.address
            .saturating_add(last.size.unwrap_or(1).saturating_sub(1))
    });
    text::addr_width(end)
}

/// Characters of a name the list keeps before it drops Status, By and
/// Flags (a longer name is cut with "…" and shown whole on hover).
const NAME_MIN_CHARS: usize = 8;

/// The content widths of the columns (by [`ListColumn::index`]) and the
/// Name column's least width; the table adds the cell margins.
fn column_widths(ui: &Ui, binary: &BinaryState, digits: usize) -> ([f32; 6], f32) {
    let pad = tokens::S1;
    let code = text::code_font(ui.style());
    let caption = fonts::caption();
    // Room for a header with its sort arrow, or the widest content.
    let fit = |column: ListColumn, font: &FontId, content: &str| {
        let header = text_width(ui, caption.clone(), &format!("{} ▼", column.label()));
        header.max(text_width(ui, font.clone(), content)) + pad
    };
    let largest = binary.functions.iter().filter_map(|f| f.size).max();
    let widths = [
        fit(ListColumn::Address, &code, &"0".repeat(digits)),
        fit(ListColumn::Name, &code, "sub_00000000"),
        fit(
            ListColumn::Size,
            &code,
            &text::grouped(largest.unwrap_or(0)),
        ),
        fit(ListColumn::Status, &caption, "Complete"),
        fit(ListColumn::By, &caption, "Agent"),
        fit(ListColumn::Flags, &caption, "TI~"),
    ];
    let name_min = text_width(ui, code, &"0".repeat(NAME_MIN_CHARS)) + pad;
    (widths, name_min)
}

/// The columns shown in `available` points for `binary`.
fn shown_columns(ui: &Ui, widths: [f32; 6], name_min: f32, available: f32) -> Vec<ListColumn> {
    // Each column also takes its cell margins and the column spacing.
    let overhead = 2.0 * tokens::CELL_PAD_X + ui.spacing().item_spacing.x;
    fit_columns(
        available,
        &widths.map(|width| width + overhead),
        name_min + overhead,
    )
}

/// Use only significant digits in a cramped rail. Never clip an address.
fn rail_digits(binary: &BinaryState, available: f32) -> usize {
    if available >= 260.0 {
        return address_digits(binary);
    }
    let last = binary.functions.last().map_or(0, |row| row.address);
    ((u64::BITS - last.leading_zeros()).div_ceil(4) as usize).max(8)
}

/// The virtualized table.
fn table(ui: &mut Ui, state: &mut AppState, scroll: bool, action: &mut Option<ListAction>) {
    let Some(binary) = state.binary.as_ref() else {
        return;
    };
    let pad = tokens::S1;
    let available = ui.available_width() - ui.spacing().scroll.allocated_width();
    let digits = rail_digits(binary, available);
    let (widths, name_min) = column_widths(ui, binary, digits);
    let columns = shown_columns(ui, widths, name_min, available);
    let hidden: Vec<&str> = ListColumn::ALL
        .iter()
        .filter(|column| !columns.contains(column))
        .map(|column| column.label())
        .collect();
    let mut sort = state.sort;
    let selected = state.selected_function;
    let filtered = &state.filtered;

    // Widths are kept per column set, so a hidden column does not reset
    // the others.
    let mut table = widgets::table(ui, ("function_list", columns.len(), digits));
    for &column in &columns {
        let width = widths[column.index()];
        table = table.column(match column {
            // Not resizable, so it takes up whatever the list's width
            // leaves; the other columns keep a width the user drags.
            ListColumn::Name => Column::remainder()
                .at_least(pad * 2.0)
                .clip(true)
                .resizable(false),
            // Addresses and sizes are never cut: a larger code font (or
            // a width saved at a smaller one) widens them.
            ListColumn::Address | ListColumn::Size => {
                Column::initial(width).at_least(width).clip(true)
            }
            _ => Column::initial(width).at_least(pad).clip(true),
        });
    }
    let mut table = table.min_scrolled_height(0.0);
    if scroll
        && let Some(pos) = selected.and_then(|sel| {
            filtered
                .iter()
                .position(|&i| binary.functions[i].address == sel)
        })
    {
        table = table.scroll_to_row(pos, Some(Align::Center));
    }
    table
        .header(tokens::ROW, |mut header| {
            for &column in &columns {
                header.col(|ui| {
                    let numeric = column == ListColumn::Size;
                    let response = widgets::column_header(
                        ui,
                        column.label(),
                        column.index(),
                        Some(&mut sort),
                        numeric,
                    );
                    match column {
                        ListColumn::Flags => {
                            response.on_hover_text("T thunk · I import name · ~ inferred start");
                        }
                        ListColumn::Status => {
                            response.on_hover_text("Pseudocode or stored sweep status. Blank means no status is available.");
                        }
                        ListColumn::Name if !hidden.is_empty() => {
                            response.on_hover_text(format!(
                                "Widen the list to show {}",
                                hidden.join(", ")
                            ));
                        }
                        _ => {}
                    }
                });
            }
        })
        .body(|body| {
            body.rows(tokens::ROW, filtered.len(), |mut row| {
                let index = filtered[row.index()];
                let f = &binary.functions[index];
                row.set_selected(selected == Some(f.address));
                for &column in &columns {
                    row.col(|ui| match column {
                        ListColumn::Address => address_cell(ui, binary, f, digits),
                        ListColumn::Name => name_cell(ui, binary, index),
                        ListColumn::Size => size_cell(ui, f),
                        ListColumn::Status => status_cell(ui, binary, f.address),
                        ListColumn::By => by_cell(ui, binary, index),
                        ListColumn::Flags => flags_cell(ui, f),
                    });
                }
                let response = row.response();
                if response.clicked() {
                    *action = Some(ListAction::Select(f.address));
                }
                let target = ItemTarget::Function {
                    address: f.address,
                    name: binary.shown_name(index).to_owned(),
                };
                if let Some(picked) = item_menu::item_menu(&response, &target) {
                    *action = Some(item_action(picked, target));
                }
            });
        });
    state.set_sort(sort);
}

/// A row's item menu entry: the right-click selects the row; every entry
/// goes to the tab, which carries out the same entries for every pane.
fn item_action(action: ItemAction, target: ItemTarget) -> ListAction {
    match (action, target.address()) {
        (ItemAction::Select, Some(address)) => ListAction::Select(address),
        _ => ListAction::Item(action, target),
    }
}

fn address_cell(ui: &mut Ui, binary: &BinaryState, f: &FunctionRow, digits: usize) {
    let (color, provenance) = if f.start_is_observed() {
        (palette().observed, "Observed start")
    } else {
        (palette().inferred, "Inferred start")
    };
    let mut tip = format!("{} · {provenance}", text::addr(f.address));
    if let Some(confidence) = &f.confidence {
        tip.push_str(&format!(" ({})", confidence.replace('_', " ")));
    }
    if !f.evidence.is_empty() {
        tip.push_str(&format!("\nEvidence: {}", tooltip_items(&f.evidence)));
    }
    if let Some(status) = binary.function_status(f.address) {
        tip.push('\n');
        tip.push_str(&status_tip(binary, f.address, status));
    }
    widgets::cell(
        ui,
        text::code(text::addr_col(f.address, digits)).color(color),
    )
    .on_hover_text(tip);
}

/// The colour of a shown name by where it comes from.
pub fn name_color(source: NameSource) -> egui::Color32 {
    match source {
        NameSource::User | NameSource::Store => palette().comment,
        NameSource::Agent => palette().inferred_type,
        NameSource::File | NameSource::Import => palette().text,
        NameSource::Engine => palette().inferred,
        NameSource::Auto => palette().text_muted,
    }
}

fn name_cell(ui: &mut Ui, binary: &BinaryState, index: usize) {
    let f = &binary.functions[index];
    let shown = binary.shown_name(index);
    let source = binary.name_source(index);
    let mut tip = shown.to_string();
    if let Some(raw) = f.name.as_deref().filter(|raw| *raw != shown) {
        tip.push_str(&format!("\nSymbol {}", text::display_label(raw)));
    }
    // Our own full demangling, when the shown name is the engine's
    // shorter one: the parameter types tell overloads apart.
    if let Some(full) = f.local_demangled.as_deref().filter(|full| *full != shown) {
        tip.push_str(&format!("\nSignature {}", text::display_label(full)));
    }
    if binary.name_answer(shown).is_none()
        && f.name.is_some()
        && shown != f.name.as_deref().unwrap_or_default()
    {
        tip.push_str("\nPseudocode may print the symbol or a decoded spelling; filter by either");
    }
    tip.push('\n');
    tip.push_str(source.describe());
    if let Some(by) = binary
        .name_author(f.address)
        .filter(|_| source.is_annotation())
    {
        tip.push_str(&format!(" ({by})"));
    }
    if !f.named_by.is_empty() {
        tip.push_str(&format!("\nNamed by {}", tooltip_items(&f.named_by)));
    }
    if let Some(source) = &f.name_inferred_from {
        tip.push_str(&format!(
            "\nName inferred from {}",
            source.replace('_', " ")
        ));
    }
    if let Some(library) = &f.library {
        tip.push_str(&format!("\nImported from {library}"));
    }
    widgets::cell(ui, text::code(shown).color(name_color(source))).on_hover_text(tip);
}

fn size_cell(ui: &mut Ui, f: &FunctionRow) {
    let Some(size) = f.size else {
        return;
    };
    let declared = f.extent.as_deref() == Some("declared");
    let (color, extent) = if declared {
        (palette().text, "declared by the file")
    } else if f.extent.as_deref() == Some("next_start") {
        (palette().text_muted, "inferred to the next start")
    } else {
        (palette().text_muted, "reported extent")
    };
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        widgets::cell(ui, text::code(text::grouped(size)).color(color)).on_hover_text(format!(
            "{} · {extent}",
            text::counted(size as usize, "byte", "bytes")
        ));
    });
}

fn status_tip(binary: &BinaryState, address: u64, status: &Status) -> String {
    if binary.decompiled.contains_key(&address) {
        format!("Pseudocode {}", status.label())
    } else {
        format!("Stored sweep result · {}", status.label())
    }
}

fn status_cell(ui: &mut Ui, binary: &BinaryState, address: u64) {
    let Some(status) = binary.function_status(address) else {
        return;
    };
    let mut label = crate::i18n::tr(&text::sentence_case(status.label())).to_owned();
    if theme::status_warns(status) {
        label = format!("{} {label}", text::WARN_GLYPH);
    }
    widgets::cell(ui, text::caption(label).color(theme::status_color(status)))
        .on_hover_text(status_tip(binary, address, status));
}

fn by_cell(ui: &mut Ui, binary: &BinaryState, index: usize) {
    let source = binary.name_source(index);
    if !source.is_annotation() {
        return;
    }
    let address = binary.functions[index].address;
    let author = binary.name_author(address);
    let mut tip = source.describe().to_string();
    match author {
        Some(by) => tip.push_str(&format!(" ({by})")),
        None => tip.push_str("; the author is not known yet"),
    }
    let (label, color) = by_label(source, author);
    widgets::cell(ui, text::caption(label).color(color)).on_hover_text(tip);
}

/// The By column: an agent by the name it gave ("birch"), else "Agent";
/// "User" and "Store" (author not read yet) as they are.
pub fn by_label(source: NameSource, author: Option<&str>) -> (&str, egui::Color32) {
    match source {
        NameSource::Agent => (
            author
                .filter(|by| !by.trim().is_empty())
                .unwrap_or(source.by_label()),
            palette().inferred_type,
        ),
        NameSource::Store => (source.by_label(), palette().text_muted),
        _ => (source.by_label(), palette().comment),
    }
}

/// The flags of a row: T thunk, I import name, ~ inferred start.
pub fn flags(f: &FunctionRow) -> Vec<(char, &'static str)> {
    let mut out = Vec::new();
    if f.is_thunk() {
        out.push(('T', "Thunk: jumps through an import"));
    }
    if f.is_import() {
        out.push(('I', "Import: the name comes from an import table"));
    }
    if !f.start_is_observed() {
        out.push(('~', "Inferred start: no table of the file lists it"));
    }
    out
}

fn flags_cell(ui: &mut Ui, f: &FunctionRow) {
    let flags = flags(f);
    if flags.is_empty() {
        return;
    }
    let shown: String = flags.iter().map(|(flag, _)| *flag).collect();
    let tip: Vec<&str> = flags.iter().map(|(_, tip)| *tip).collect();
    let inferred_only = flags.iter().all(|(flag, _)| *flag == '~');
    let color = if inferred_only {
        palette().inferred
    } else {
        palette().text_muted
    };
    widgets::cell(
        ui,
        RichText::new(shown).font(fonts::code_meta()).color(color),
    )
    .on_hover_text(tip.join("\n"));
}

/// Keyboard navigation: the function above or below the selection, in the
/// list's order.
pub fn step(state: &AppState, delta: isize) -> Option<u64> {
    let binary = state.binary.as_ref()?;
    if state.filtered.is_empty() {
        return None;
    }
    let pos = state.selected_function.and_then(|sel| {
        state
            .filtered
            .iter()
            .position(|&i| binary.functions[i].address == sel)
    });
    let next = match pos {
        Some(p) => (p as isize + delta).clamp(0, state.filtered.len() as isize - 1) as usize,
        None => 0,
    };
    Some(binary.functions[state.filtered[next]].address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tools::{FunctionPage, FunctionRow};
    use crate::worker::Event;
    use egui::{Event as Input, PointerButton, Pos2};

    fn loaded(rows: Vec<FunctionRow>) -> AppState {
        let mut state = AppState::default();
        state.begin_open("x".into(), 1);
        let total = rows.len();
        state.apply(Event::FunctionsPage {
            generation: 1,
            page: FunctionPage {
                status: Status::Complete,
                binary_id: Some("id".into()),
                rows,
                total: Some(total),
                ..Default::default()
            },
        });
        state.apply(Event::FunctionsDone {
            generation: 1,
            elapsed: Default::default(),
        });
        state.refresh_filter();
        state
    }

    fn named(count: u64) -> AppState {
        loaded(
            (0..count)
                .map(|i| FunctionRow {
                    address: 0x1000 + i * 0x10,
                    name: Some(format!("f{i}")),
                    ..Default::default()
                })
                .collect(),
        )
    }

    struct Harness {
        context: egui::Context,
    }

    impl Harness {
        fn new() -> Self {
            let context = egui::Context::default();
            theme::install(&context);
            Harness { context }
        }

        fn frame(
            &self,
            state: &mut AppState,
            events: Vec<Input>,
            focus: bool,
        ) -> (Option<ListAction>, Vec<String>) {
            let mut action = None;
            let mut output = self.context.run_ui(
                egui::RawInput {
                    events,
                    screen_rect: Some(egui::Rect::from_min_size(
                        Pos2::ZERO,
                        egui::vec2(480.0, 400.0),
                    )),
                    ..Default::default()
                },
                |ui| action = show(ui, state, focus, false),
            );
            output.textures_delta.clear();
            let texts = output
                .shapes
                .iter()
                .filter_map(|clipped| match &clipped.shape {
                    egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                    _ => None,
                })
                .collect();
            (action, texts)
        }
    }

    fn key(key: Key) -> Input {
        Input::Key {
            key,
            physical_key: Some(key),
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        }
    }

    #[test]
    fn clicking_a_row_selects_its_function() {
        let mut state = named(5);
        let ui = Harness::new();
        ui.frame(&mut state, Vec::new(), false);
        ui.frame(&mut state, Vec::new(), false);
        // Rows start below the header, the filter and the column header.
        let mut hit = None;
        for y in (40..200).step_by(4) {
            let pos = Pos2::new(150.0, y as f32);
            let button = |pressed| Input::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            ui.frame(&mut state, vec![Input::PointerMoved(pos)], false);
            ui.frame(&mut state, vec![button(true)], false);
            if let (Some(ListAction::Select(address)), _) =
                ui.frame(&mut state, vec![button(false)], false)
            {
                hit = Some(address);
                break;
            }
        }
        assert!(hit.is_some(), "no row reacted to a click");
    }

    #[test]
    fn escape_in_the_field_clears_the_filter() {
        let mut state = named(5);
        state.filter = "f3".into();
        state.filter_mode = FilterMode::Named;
        let ui = Harness::new();
        ui.frame(&mut state, Vec::new(), true);
        ui.frame(&mut state, Vec::new(), false);
        assert_eq!(state.filtered.len(), 1);
        ui.frame(&mut state, vec![key(Key::Escape)], false);
        assert_eq!(state.filter, "");
        assert_eq!(state.filter_mode, FilterMode::Substring);
        ui.frame(&mut state, Vec::new(), false);
        assert_eq!(state.filtered.len(), 5);
    }

    #[test]
    fn down_from_the_field_selects_into_the_list() {
        let mut state = named(5);
        state.filter = "f".into();
        let ui = Harness::new();
        ui.frame(&mut state, Vec::new(), true);
        ui.frame(&mut state, Vec::new(), false);
        let (action, _) = ui.frame(&mut state, vec![key(Key::ArrowDown)], false);
        assert!(matches!(action, Some(ListAction::Select(0x1000))));
        // Focus leaves the field and goes nowhere else, so the tab's own
        // Up/Down handling takes the next key.
        ui.frame(&mut state, Vec::new(), false);
        assert!(ui.context.memory(|memory| memory.focused()).is_none());
        assert!(!ui.context.egui_wants_keyboard_input());
    }

    #[test]
    fn an_empty_filter_result_says_so_and_offers_clear() {
        let mut state = named(5);
        state.filter = "zzz".into();
        let ui = Harness::new();
        let (_, texts) = ui.frame(&mut state, Vec::new(), false);
        assert!(
            texts
                .iter()
                .any(|t| t == "No functions match \u{201c}zzz\u{201d}"),
            "{texts:?}"
        );
        assert!(texts.iter().any(|t| t == "Clear Filter"), "{texts:?}");
        assert!(texts.iter().any(|t| t == "0 of 5 shown"), "{texts:?}");
    }

    #[test]
    fn empty_filter_results_qualify_unknown_coverage() {
        let mut state = named(4);
        state.filter = "absent".into();
        for status in [
            Status::Missing,
            Status::Partial,
            Status::Other("new".into()),
        ] {
            state.binary.as_mut().unwrap().list_status = status;
            assert!(empty_message(&state).contains("available index"));
        }
        state.filter_mode = FilterMode::Partial;
        assert!(empty_message(&state).contains("known status"));
    }

    #[test]
    fn long_tooltip_lists_are_bounded_in_items_and_characters() {
        assert_eq!(tooltip_items(&["table".into()]), "table");
        assert_eq!(tooltip_items(&vec!["x".into(); 100]), "x, x, x, x, …");
        assert!(tooltip_items(&vec!["ø".repeat(512); 100]).chars().count() <= 513);
    }

    #[test]
    fn partial_index_explains_the_recorded_coverage_or_its_limits() {
        let mut state = named(1);
        let binary = state.binary.as_mut().unwrap();
        binary.list_status = Status::Partial;
        assert!(index_tip(binary).contains("no specific cause"));
        binary.unexplored_bytes = Some(9377);
        binary.not_read = vec!["PE delay-load slots".into()];
        binary.partial_reasons = vec!["indirect calls have unresolved targets".into()];
        let tip = index_tip(binary);
        for expected in [
            "may be missing",
            &text::grouped(9377),
            "PE delay-load slots",
            "unresolved targets",
        ] {
            assert!(tip.contains(expected), "{tip}");
        }
    }

    #[test]
    fn stored_status_drives_display_filter_and_sort_but_opened_results_win() {
        let mut state = named(3);
        state.filter_mode = FilterMode::Partial;
        state.refresh_filter();
        assert!(state.filtered.is_empty());
        let binary = state.binary.as_mut().unwrap();
        binary.decompiled.insert(0x1020, Status::Complete);
        binary.replace_stored_status([(0x1010, Status::Partial), (0x1020, Status::Failed)].into());
        assert_eq!(binary.function_status(0x1000), None);
        assert_eq!(binary.function_status(0x1020), Some(&Status::Complete));
        assert!(status_tip(binary, 0x1010, &Status::Partial).contains("Stored sweep"));
        state.refresh_filter();
        assert_eq!(state.filtered, [1]);
        state.filter_mode = FilterMode::Substring;
        state.set_sort(widgets::Sort {
            column: ListColumn::Status.index(),
            descending: false,
        });
        let texts = rail_headers(&Harness::new(), &mut state, 600.0);
        assert_eq!(state.filtered, [2, 1, 0]);
        assert!(texts.iter().any(|t| t.ends_with("Partial")), "{texts:?}");
        assert!(texts.iter().any(|t| t == "Complete"), "{texts:?}");
    }

    #[test]
    fn a_failed_list_is_distinct_from_an_empty_complete_list() {
        let mut state = AppState::default();
        state.begin_open("notes.txt".into(), 1);
        let ui = Harness::new();
        let (_, texts) = ui.frame(&mut state, Vec::new(), false);
        assert!(texts.iter().any(|t| t == "Listing functions…"), "{texts:?}");
        state.apply(Event::FunctionsFailed {
            generation: 1,
            message: "list_functions: unrecognized input format".into(),
        });
        let (_, texts) = ui.frame(&mut state, Vec::new(), false);
        assert!(
            texts.iter().any(|t| t == "Function list unavailable"),
            "{texts:?}"
        );
        assert!(!texts.iter().any(|t| t == "No functions"));
        let binary = state.binary.as_mut().unwrap();
        binary.error = None;
        binary.list_status = Status::Partial;
        assert_eq!(
            empty_list_line(binary),
            "No functions in the available index"
        );
        binary.list_status = Status::Complete;
        assert_eq!(empty_list_line(binary), "No functions");
        assert!(
            !texts.iter().any(|t| t.contains("list_functions")
                || t.contains("nrecognized")
                || t == "0 functions"),
            "{texts:?}"
        );
    }

    #[test]
    fn a_restored_filter_shows_the_badge_until_typed_over() {
        let mut state = named(5);
        state.filter = "f1".into();
        let ui = Harness::new();
        let (_, texts) = ui.frame(&mut state, Vec::new(), false);
        assert!(texts.iter().any(|t| t == "Filtered"), "{texts:?}");
        assert!(state.filter_restored());
        state.note_filter(true);
        let (_, texts) = ui.frame(&mut state, Vec::new(), false);
        assert!(!texts.iter().any(|t| t == "Filtered"), "{texts:?}");
    }

    #[test]
    fn sorting_by_size_keeps_the_selection() {
        let mut state = loaded(
            [(0x1000, 40), (0x2000, 8), (0x3000, 200), (0x4000, 16)]
                .into_iter()
                .map(|(address, size)| FunctionRow {
                    address,
                    size: Some(size),
                    ..Default::default()
                })
                .collect(),
        );
        state.selected_function = Some(0x3000);
        let ui = Harness::new();
        ui.frame(&mut state, Vec::new(), false);
        state.set_sort(widgets::Sort {
            column: ListColumn::Size.index(),
            descending: false,
        });
        assert!(state.take_list_scroll(), "a sort scrolls to the selection");
        ui.frame(&mut state, Vec::new(), false);
        let order: Vec<u64> = {
            let binary = state.binary.as_ref().unwrap();
            state
                .filtered
                .iter()
                .map(|&i| binary.functions[i].address)
                .collect()
        };
        assert_eq!(order, [0x2000, 0x4000, 0x1000, 0x3000]);
        assert_eq!(state.selected_function, Some(0x3000));
        // Keyboard steps follow the sorted order.
        assert_eq!(step(&state, -1), Some(0x1000));
        state.set_sort(widgets::Sort {
            column: ListColumn::Size.index(),
            descending: true,
        });
        state.refresh_filter();
        assert_eq!(step(&state, 1), Some(0x1000));
        assert_eq!(state.selected_function, Some(0x3000));
    }

    #[test]
    fn names_are_coloured_by_where_they_come_from() {
        let row = |name: Option<&str>| FunctionRow {
            address: 0x10,
            name: name.map(str::to_string),
            ..Default::default()
        };
        let main = NameSource::of(&row(Some("main")), None);
        let plt = NameSource::of(
            &FunctionRow {
                evidence: vec!["import_thunk".into()],
                ..row(Some("puts@plt"))
            },
            None,
        );
        let auto = NameSource::of(&row(None), None);
        let renamed = NameSource::of(
            &FunctionRow {
                annotated_name: Some("parse".into()),
                ..row(None)
            },
            Some("user"),
        );
        assert_eq!(main, NameSource::File);
        assert_eq!(plt, NameSource::Import);
        assert_eq!(renamed, NameSource::User);
        let luminance = |c: egui::Color32| crate::theme::palette::contrast(c, palette().bg_panel);
        assert!(luminance(name_color(main)) > luminance(name_color(auto)));
        assert!(luminance(name_color(plt)) > luminance(name_color(auto)));
        assert_eq!(name_color(renamed), palette().comment);
    }

    #[test]
    fn agents_names_are_marked_apart_from_the_users() {
        let renamed = FunctionRow {
            address: 0x10,
            annotated_name: Some("parse".into()),
            ..Default::default()
        };
        let agent = NameSource::of(&renamed, Some("birch"));
        let user = NameSource::of(&renamed, Some("user"));
        let store = NameSource::of(&renamed, None);
        assert_eq!(agent, NameSource::Agent);
        assert_ne!(name_color(agent), name_color(user));
        assert_eq!(name_color(agent), palette().inferred_type);
        assert_eq!(
            by_label(agent, Some("birch")),
            ("birch", palette().inferred_type)
        );
        assert_eq!(
            by_label(agent, Some("")),
            ("Agent", palette().inferred_type)
        );
        assert_eq!(by_label(user, Some("user")), ("User", palette().comment));
        assert_eq!(by_label(store, None), ("Store", palette().text_muted));
        // Both stay readable on the selection fill.
        for color in [name_color(agent), name_color(user)] {
            assert!(theme::palette::contrast(color, palette().select) >= 4.5);
        }
    }

    #[test]
    fn the_list_never_widens_its_panel() {
        let ui = Harness::new();
        for filter in ["", "f1", "zzz"] {
            let mut state = named(40);
            state.filter = filter.into();
            state.selected_function = Some(0x1010);
            state.set_sort(widgets::Sort {
                column: ListColumn::Size.index(),
                descending: true,
            });
            let mut widths = Vec::new();
            for _ in 0..12 {
                let mut output = ui.context.run_ui(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            Pos2::ZERO,
                            egui::vec2(1200.0, 600.0),
                        )),
                        ..Default::default()
                    },
                    |ui| {
                        let rail = egui::Panel::left("rail")
                            .resizable(true)
                            .default_size(292.0)
                            .min_size(208.0)
                            .show(ui, |ui| show(ui, &mut state, false, false));
                        widths.push(rail.response.rect.width());
                    },
                );
                output.textures_delta.clear();
            }
            assert!(
                widths.windows(2).all(|w| (w[0] - w[1]).abs() < 0.5),
                "{filter:?}: {widths:?}"
            );
        }
    }

    /// A 64-bit list like ls: addresses 0x1_0000_0700 and up.
    fn wide_addresses() -> AppState {
        let mut state = loaded(
            (0..40u64)
                .map(|i| FunctionRow {
                    address: 0x1_0000_0700 + i * 0x40,
                    size: Some(if i == 3 { 3456 } else { 16 }),
                    ..Default::default()
                })
                .collect(),
        );
        let first = state.binary.as_ref().unwrap().functions[0].address;
        state
            .binary
            .as_mut()
            .unwrap()
            .decompiled
            .insert(first, Status::Complete);
        state
    }

    /// The header texts of the list in a rail `width` points wide.
    fn rail_headers(ui: &Harness, state: &mut AppState, width: f32) -> Vec<String> {
        let mut texts = Vec::new();
        for _ in 0..3 {
            let mut output = ui.context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        Pos2::ZERO,
                        egui::vec2(1400.0, 600.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    egui::Panel::left("rail")
                        .resizable(false)
                        .exact_size(width)
                        .show(ui, |ui| show(ui, state, false, false));
                },
            );
            output.textures_delta.clear();
            texts = output
                .shapes
                .iter()
                .filter_map(|clipped| match &clipped.shape {
                    egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                    _ => None,
                })
                .collect();
        }
        texts
    }

    /// Texts painted by `add` in a Details-sized window.
    fn painted(ui: &Harness, mut add: impl FnMut(&mut Ui)) -> Vec<String> {
        let mut output = ui.context.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    Pos2::ZERO,
                    egui::vec2(510.0, 540.0),
                )),
                ..Default::default()
            },
            |ui| add(ui),
        );
        output.textures_delta.clear();
        output
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_badge_names_the_index_status_and_details_lists_every_warning_whole() {
        let ui = Harness::new();
        let mut state = wide_addresses();
        let long = format!(
            "relocatable object {} end of the first warning",
            "x ".repeat(400)
        );
        {
            let binary = state.binary.as_mut().unwrap();
            // The list answer is partial; the index behind it is unsupported.
            binary.list_status = Status::Partial;
            binary.index.status = Status::Unsupported;
            binary.index.warnings = vec![
                long.clone(),
                "2 relocations were not applied".into(),
                "third".into(),
                "fourth".into(),
            ];
            binary.index.name_details = Some(crate::mcp::states::StateNote {
                state: "bounded".into(),
                note: Some("decoded until the bound".into()),
            });
        }
        for width in [218.0, 420.0] {
            let headers = rail_headers(&ui, &mut state, width);
            assert!(
                headers.iter().any(|t| t.contains("Unsupported index")),
                "{headers:?}"
            );
            assert!(!headers.iter().any(|t| t.contains("Partial index")));
        }
        let binary = state.binary.as_ref().unwrap();
        // The tooltip stays short and says where the rest is.
        let tip = index_tip(binary);
        assert!(tip.contains("+2 more — see Details"), "{tip}");
        assert!(!tip.contains("end of the first warning"));
        assert!(tip.lines().all(|line| line.chars().count() <= 200), "{tip}");
        // Details has each warning whole, numbered, and the name details.
        let texts = painted(&ui, |ui| index_details(ui, binary));
        assert!(texts.iter().any(|t| t == "Unsupported"), "{texts:?}");
        assert!(texts.iter().any(|t| t == "4 warnings"));
        assert!(texts.iter().any(|t| t.ends_with(&format!("1. {long}"))));
        assert!(
            texts
                .iter()
                .any(|t| t.ends_with("2. 2 relocations were not applied"))
        );
        assert!(
            texts
                .iter()
                .any(|t| t.contains("C++ name details · bounded"))
        );
        assert!(texts.iter().any(|t| t == "decoded until the bound"));
        assert!(
            texts
                .iter()
                .any(|t| t.contains("list answer is partial; the index behind it is unsupported"))
        );
        // Nothing to say about a complete index.
        let complete = named(1);
        let binary = complete.binary.as_ref().unwrap();
        assert!(painted(&ui, |ui| index_details(ui, binary)).is_empty());
    }

    #[test]
    fn a_bounded_name_search_is_said_under_the_empty_list() {
        let ui = Harness::new();
        let mut state = named(2);
        state.filter = "zzz_int::bar".into();
        state.refresh_filter();
        assert!(bounded_search_note(&state).is_none());
        state.apply(Event::NameLookup {
            generation: 1,
            query: "zzz_int::bar".into(),
            result: Ok(crate::worker::refine::NameAnswer {
                decoded_names: Some(crate::mcp::states::StateNote {
                    state: "bounded".into(),
                    note: None,
                }),
                ..Default::default()
            }),
        });
        let (_, texts) = ui.frame(&mut state, Vec::new(), false);
        assert!(
            texts
                .iter()
                .any(|t| t.contains("only up to its bound") && t.contains("mangled name")),
            "{texts:?}"
        );
        // Another filter text has no such answer.
        state.filter = "zzz".into();
        state.refresh_filter();
        assert!(bounded_search_note(&state).is_none());
    }

    #[test]
    fn the_name_tooltip_and_filter_keep_the_raw_symbol_and_full_signature() {
        let row = FunctionRow::parse(&serde_json::json!({
            "address": "0x3120", "name": "_ZdlPvm@plt", "demangled": "operator delete",
            "import_thunk": true
        }))
        .unwrap();
        let mut state = loaded(vec![row]);
        let binary = state.binary.as_ref().unwrap();
        assert_eq!(binary.shown_name(0), "operator delete@plt");
        for query in [
            "_ZdlPvm",
            "operator delete@plt",
            "(void*, unsigned long)",
            "3120",
        ] {
            state.filter = query.into();
            state.refresh_filter();
            assert_eq!(state.filtered, [0], "{query}");
        }
    }

    #[test]
    fn narrow_rails_keep_the_partial_warning_and_significant_digits() {
        let ui = Harness::new();
        let mut state = wide_addresses();
        state.binary.as_mut().unwrap().list_status = Status::Partial;
        let narrow = rail_headers(&ui, &mut state, 218.0);
        assert!(
            narrow.iter().any(|t| t.contains("Partial index")),
            "{narrow:?}"
        );
        assert!(narrow.iter().any(|t| t == "100000700"), "{narrow:?}");
        assert!(!narrow.iter().any(|t| t.ends_with(" functions")));
        let wide = rail_headers(&ui, &mut state, 420.0);
        assert!(wide.iter().any(|t| t.contains("Partial index")), "{wide:?}");
        assert!(
            wide.iter()
                .any(|t| t.ends_with(" functions") || t.ends_with(" function")),
            "{wide:?}"
        );
        state.filter = "absent".into();
        assert!(empty_message(&state).contains("available index"));
    }

    #[test]
    fn addresses_take_the_binarys_width_and_status_fits_the_default_rail() {
        let ui = Harness::new();
        let mut state = wide_addresses();
        // One width per binary: 16 digits as the code panes write them,
        // not the 9 of the widest address.
        assert_eq!(address_digits(state.binary.as_ref().unwrap()), 16);
        let texts = rail_headers(&ui, &mut state, crate::pane_layout::FUNCTIONS_DEFAULT);
        assert!(texts.iter().any(|t| t == "0000000100000700"), "{texts:?}");
        // The name is whole, not "sub_1000007…".
        assert!(texts.iter().any(|t| t == "sub_100000700"), "{texts:?}");
        for column in ["Address", "Name", "Size", "Status"] {
            assert!(
                texts.iter().any(|t| t.starts_with(column)),
                "{column} at the default rail: {texts:?}"
            );
        }
        // Narrower, Size goes first and Status stays (it was gone below
        // about 350 points with 9 digits).
        let shown = |texts: &[String], column: &str| texts.iter().any(|t| t.starts_with(column));
        let narrow = rail_headers(&ui, &mut state, 330.0);
        assert!(
            shown(&narrow, "Status") && !shown(&narrow, "Size"),
            "{narrow:?}"
        );
        let narrower = rail_headers(&ui, &mut state, 320.0);
        assert!(shown(&narrower, "Status"), "{narrower:?}");
        let narrowest = rail_headers(&ui, &mut state, crate::pane_layout::FUNCTIONS_MIN);
        assert!(shown(&narrowest, "Address") && shown(&narrowest, "Name"));
        // A 32-bit list: 8 digits.
        let small = named(3);
        assert_eq!(address_digits(small.binary.as_ref().unwrap()), 8);
    }

    #[test]
    fn narrow_lists_drop_the_minor_columns_in_order() {
        let widths = [80.0, 0.0, 50.0, 60.0, 40.0, 40.0];
        let names = |available| -> Vec<&str> {
            fit_columns(available, &widths, 100.0)
                .into_iter()
                .map(ListColumn::label)
                .collect()
        };
        assert_eq!(names(180.0), ["Address", "Name"]);
        // Status goes last of the minor columns; the table keeps its order.
        assert_eq!(names(240.0), ["Address", "Name", "Status"]);
        assert_eq!(names(300.0), ["Address", "Name", "Size", "Status"]);
        assert_eq!(names(340.0), ["Address", "Name", "Size", "Status", "By"]);
        assert_eq!(names(380.0).len(), 6);
    }

    #[test]
    fn row_menu_selects_first_and_leaves_every_entry_to_the_tab() {
        let target = ItemTarget::Function {
            address: 0x1000,
            name: "main".into(),
        };
        assert!(matches!(
            item_action(ItemAction::Select, target.clone()),
            ListAction::Select(0x1000)
        ));
        for entry in ItemAction::ALL {
            assert!(matches!(
                item_action(entry, target.clone()),
                ListAction::Item(picked, _) if picked == entry
            ));
        }
    }

    #[test]
    fn the_header_rule_shows_the_focus() {
        let ui = Harness::new();
        let rule_colors = |focused: bool| {
            let mut state = named(3);
            let mut output = ui.context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        Pos2::ZERO,
                        egui::vec2(480.0, 400.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    show_with(ui, &mut state, false, false, focused);
                },
            );
            output.textures_delta.clear();
            output
                .shapes
                .iter()
                .filter_map(|clipped| match &clipped.shape {
                    egui::Shape::LineSegment { stroke, .. } => Some(stroke.color),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        assert!(rule_colors(true).contains(&palette().focus));
        assert!(!rule_colors(false).contains(&palette().focus));
    }
}
