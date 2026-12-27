// theme-lint: 0
//! Bookmarks and address notes, stored as the binary's annotations.
//!
//! A bookmark is a `note` annotation with the key `bookmark.0x<address>`
//! (note keys are letters, digits, `_`, `.` and `-`)
//! and its label as the value. A note at an address is the engine's
//! `address_comment`, the same entry agents read and write. Both live in the shared store, so agents see and
//! make the same bookmarks, and every save carries the revision it was
//! read at.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use egui::{Align, Layout, Ui};
use serde_json::{Value, json};

use crate::mcp::tools::{AnnotationQuery, Status, hex, parse_address};
use crate::remote::Remote;
use crate::theme::widgets::DialogButton;
use crate::theme::{palette, text, tokens, widgets};
use crate::views::annotation::{changed_elsewhere, conflict_buttons};
use crate::views::inspection::Action;
use crate::worker::Worker;

pub const KEY_PREFIX: &str = "bookmark.";
const PAGE: usize = 256;
const MAX_PAGES: usize = 8;

pub fn key(address: u64) -> String {
    format!("{KEY_PREFIX}{}", hex(address))
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Bookmark {
    pub address: u64,
    pub label: Option<String>,
    pub note: Option<String>,
    /// Who stated it: `agent` or `user`.
    pub by: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Listing {
    pub bookmarks: Vec<Bookmark>,
    pub revision: Option<u64>,
    /// More entries exist than were read.
    pub truncated: bool,
}

/// Merge `annotations` pages of bookmark notes and address comments.
pub fn merge(replies: &[Value]) -> Result<Listing, String> {
    let mut rows: BTreeMap<u64, Bookmark> = BTreeMap::new();
    let mut revision = None;
    let mut truncated = false;
    for reply in replies {
        let entries = reply["entries"].as_array().ok_or_else(|| {
            crate::mcp::tools::reply_message(reply, "The server returned no annotations.")
        })?;
        revision = revision.max(reply["revision"].as_u64());
        truncated |= reply["next_offset"].as_u64().is_some();
        for entry in entries {
            let by = entry["by"].as_str().map(text::display_label);
            let (address, is_label) = match entry["kind"].as_str() {
                Some("note") => {
                    let Some(address) = entry["key"]
                        .as_str()
                        .and_then(|key| key.strip_prefix(KEY_PREFIX))
                        .and_then(|address| parse_address(&json!(address)))
                    else {
                        continue;
                    };
                    (address, true)
                }
                Some("address_comment") => {
                    let Some(address) = parse_address(&entry["key"]) else {
                        continue;
                    };
                    (address, false)
                }
                _ => continue,
            };
            let value = entry["value"].as_str().ok_or("The bookmark has no text.")?;
            if entry["value_truncated"] == true || value.len() > crate::mcp::text::MAX_VALUE_BYTES {
                return Err("The bookmark could not be read in full.".into());
            }
            let value = Some(value.to_owned());
            let row = rows.entry(address).or_insert_with(|| Bookmark {
                address,
                ..Bookmark::default()
            });
            if is_label {
                row.label = value;
            } else {
                row.note = value;
            }
            if row.by.is_none() || by.as_deref() == Some("agent") {
                row.by = by;
            }
        }
    }
    Ok(Listing {
        bookmarks: rows.into_values().collect(),
        revision,
        truncated,
    })
}

/// The edits that make `address` carry `label` and `note`, given what is
/// stored there now. An empty label keeps the bookmark under its address.
pub fn save_edits(
    address: u64,
    label: &str,
    note: &str,
    existing: Option<&Bookmark>,
) -> Vec<Value> {
    field_edits(address, Some(label), note, existing)
}

fn field_edits(
    address: u64,
    label: Option<&str>,
    note: &str,
    existing: Option<&Bookmark>,
) -> Vec<Value> {
    let mut edits = Vec::new();
    // Compare exact values first. Trimming an untouched field can turn
    // another user's whitespace into an unintended write or removal.
    let stored_label = existing.and_then(|b| b.label.as_deref());
    if let Some(label) = label.filter(|value| Some(*value) != stored_label) {
        let label = match label.trim() {
            "" => hex(address),
            value => value.to_owned(),
        };
        if stored_label != Some(label.as_str()) {
            edits.push(json!({ "kind": "note", "key": key(address), "value": label }));
        }
    }
    let stored = existing.and_then(|b| b.note.as_deref());
    if stored == Some(note) {
        return edits;
    }
    let note = note.trim();
    if note.is_empty() {
        if stored.is_some() {
            edits.push(
                json!({ "kind": "address_comment", "address": hex(address), "op": "remove" }),
            );
        }
    } else if stored != Some(note) {
        edits.push(json!({ "kind": "address_comment", "address": hex(address), "value": note }));
    }
    edits
}

pub fn remove_edits(bookmark: &Bookmark) -> Vec<Value> {
    let mut edits = Vec::new();
    if bookmark.label.is_some() {
        edits.push(json!({ "kind": "note", "key": key(bookmark.address), "op": "remove" }));
    }
    if bookmark.note.is_some() {
        edits.push(json!({
            "kind": "address_comment", "address": hex(bookmark.address), "op": "remove",
        }));
    }
    edits
}

pub enum Saved {
    Applied,
    /// The annotations changed since they were read.
    Conflict,
}

pub fn parse_saved(reply: &Value) -> Result<Saved, String> {
    match reply["status"].as_str() {
        Some("applied" | "unchanged") => Ok(Saved::Applied),
        Some("conflict") => Ok(Saved::Conflict),
        _ => {
            let mut message =
                crate::mcp::tools::reply_message(reply, "The annotations were not saved.");
            for error in reply["errors"].as_array().into_iter().flatten() {
                if let Some(text) = error["message"].as_str() {
                    message.push('\n');
                    message.push_str(text);
                }
            }
            Err(message)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListKind {
    /// `note` entries keyed `bookmark.0x<address>`.
    Bookmarks,
    /// Every `address_comment`.
    Notes,
}

/// One `annotations` page. The bookmarks are listed by key prefix, or on an
/// older engine (`legacy`) by a text query that [`merge`] narrows to the
/// prefix.
fn listing_arguments(binary_id: &str, kind: ListKind, offset: usize, legacy: bool) -> Value {
    match kind {
        ListKind::Bookmarks if legacy => json!({
            "binary_id": binary_id, "kind": "note", "query": KEY_PREFIX,
            "offset": offset, "limit": PAGE, "detail": "full",
        }),
        ListKind::Bookmarks => json!({
            "binary_id": binary_id, "kind": "note", "key_prefix": KEY_PREFIX,
            "offset": offset, "limit": PAGE, "detail": "full",
        }),
        ListKind::Notes => json!({
            "binary_id": binary_id, "kind": "address_comment",
            "offset": offset, "limit": PAGE, "detail": "full",
        }),
    }
}

/// Read the bookmarks and address notes of `binary_id`, page by page.
/// `no_key_prefix` is set once the engine refuses `key_prefix` (before
/// 0.2.2), and the bookmarks are then listed by text query.
pub(crate) fn list(
    worker: &Worker,
    binary_id: &str,
    no_key_prefix: &AtomicBool,
    current: &dyn Fn() -> bool,
) -> Result<Listing, String> {
    let mut replies = Vec::new();
    for kind in [ListKind::Bookmarks, ListKind::Notes] {
        let mut offset = 0;
        for _ in 0..MAX_PAGES {
            let legacy = no_key_prefix.load(Ordering::Relaxed);
            let reply = match worker.call(
                "annotations",
                listing_arguments(binary_id, kind, offset, legacy),
                current,
            ) {
                Err(message) if kind == ListKind::Bookmarks && refuses_key_prefix(&message) => {
                    no_key_prefix.store(true, Ordering::Relaxed);
                    worker.call(
                        "annotations",
                        listing_arguments(binary_id, kind, offset, true),
                        current,
                    )?
                }
                reply => reply?,
            };
            let next = reply["next_offset"].as_u64();
            replies.push(reply);
            match next {
                Some(next) if next as usize > offset => offset = next as usize,
                _ => break,
            }
        }
    }
    coherent_listing(&replies)
}

/// Do not save against the newest revision of a mixture of old and new pages.
fn coherent_listing(replies: &[Value]) -> Result<Listing, String> {
    let listing = merge(replies)?;
    if listing.revision.is_none()
        || replies.iter().any(|page| {
            page["status"] != "complete" || page["revision"].as_u64() != listing.revision
        })
    {
        return Err(
            "The bookmarks changed while loading. Retry to read the current values.".into(),
        );
    }
    Ok(listing)
}

/// A partial listing can omit one half of a bookmark. Read both keys
/// before permitting an edit, including at an address outside the list.
fn complete_draft(
    listing: &mut Listing,
    worker: &Worker,
    binary_id: &str,
    address: u64,
    current: &dyn Fn() -> bool,
) -> Result<(), String> {
    let mut replies = Vec::new();
    for (kind, key) in [("note", key(address)), ("address_comment", hex(address))] {
        let query = AnnotationQuery {
            kind: Some(kind),
            key: Some(key),
            ..Default::default()
        };
        replies.push(worker.call("annotations", query.arguments(binary_id, 0), current)?);
    }
    let target = coherent_listing(&replies)?;
    if listing.revision != target.revision || target.truncated {
        return Err("Could not read the complete bookmark. Retry to refresh.".into());
    }
    listing.bookmarks.retain(|row| row.address != address);
    listing.bookmarks.extend(target.bookmarks);
    listing.bookmarks.sort_by_key(|row| row.address);
    Ok(())
}

/// An `annotations` error that names the argument it does not accept
/// (`unknown_argument` from an engine before 0.2.2).
fn refuses_key_prefix(message: &str) -> bool {
    message.contains("`key_prefix`") || message.contains("unknown_argument")
}

/// An open editor for one address.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Draft {
    pub address: u64,
    pub label: String,
    pub note: String,
}

#[derive(Default)]
pub struct Bookmarks {
    binary: Option<(u64, String)>,
    listing: Option<Result<Listing, String>>,
    load: Remote<Listing>,
    save: Remote<Saved>,
    pub draft: Option<Draft>,
    original: Option<Draft>,
    /// Stored values when editing started, excluding a suggested label.
    base: Bookmark,
    /// The latest read removed the label while this draft was open.
    label_removed: bool,
    focus_draft: bool,
    message: Option<(bool, String)>,
    /// The engine refused `key_prefix` (before 0.2.2).
    no_key_prefix: Arc<AtomicBool>,
}

impl Bookmarks {
    fn select_binary(&mut self, generation: u64, binary_id: &str) {
        if self
            .binary
            .as_ref()
            .is_some_and(|(g, id)| *g == generation && id == binary_id)
        {
            return;
        }
        // A draft opened before the pane first showed belongs to this
        // binary; one left from another binary does not.
        if self.binary.as_ref().is_some_and(|(_, id)| id != binary_id) {
            self.draft = None;
            self.original = None;
        }
        self.binary = Some((generation, binary_id.to_owned()));
        self.message = None;
        self.invalidate();
    }

    /// A bookmark or note save is in flight.
    pub fn saving(&self) -> bool {
        self.save.pending()
    }

    pub(crate) fn dirty(&self) -> bool {
        self.draft.is_some() && self.draft != self.original
    }

    /// Reload after anyone changed the annotations.
    pub fn invalidate(&mut self) {
        self.listing = None;
        self.load.cancel();
    }

    pub fn find(&self, address: u64) -> Option<&Bookmark> {
        match &self.listing {
            Some(Ok(listing)) => listing.bookmarks.iter().find(|b| b.address == address),
            _ => None,
        }
    }

    /// Open the editor for `address`, prefilled from its bookmark if any.
    pub fn edit(&mut self, address: u64, default_label: String) {
        if self.saving() || self.dirty() {
            self.focus_draft = true;
            return;
        }
        let existing = self.find(address).cloned();
        self.base = existing.clone().unwrap_or_default();
        self.label_removed = false;
        self.draft = Some(Draft {
            address,
            label: existing
                .as_ref()
                .and_then(|b| b.label.clone())
                .unwrap_or(default_label),
            note: existing.and_then(|b| b.note).unwrap_or_default(),
        });
        self.original = self.draft.clone();
        self.focus_draft = true;
        self.message = None;
        if self.load.pending() || matches!(&self.listing, Some(Ok(listing)) if listing.truncated) {
            self.invalidate();
        }
    }

    fn request_listing(&mut self, ctx: &egui::Context, worker: &Worker, binary_id: &str) {
        let id = binary_id.to_owned();
        let address = self.draft.as_ref().map(|draft| draft.address);
        let no_key_prefix = self.no_key_prefix.clone();
        self.load.request(ctx, worker, move |worker, current| {
            let mut listing = list(worker, &id, &no_key_prefix, current)?;
            if listing.truncated
                && let Some(address) = address
            {
                complete_draft(&mut listing, worker, &id, address, current)?;
            }
            Ok(listing)
        });
    }

    fn revision(&self) -> Option<u64> {
        self.listing.as_ref()?.as_ref().ok()?.revision
    }

    /// Merge untouched fields, leaving a conflicting draft on its old
    /// base until the user chooses Reload or Overwrite.
    fn update_draft(&mut self, choice: Option<DialogButton>) -> Option<Bookmark> {
        self.revision()?;
        let address = self.draft.as_ref()?.address;
        let found = self.find(address);
        if choice.is_none()
            && found.and_then(|row| row.label.as_ref()) == self.base.label.as_ref()
            && found.and_then(|row| row.note.as_ref()) == self.base.note.as_ref()
        {
            return None;
        }
        let latest = found.cloned().unwrap_or_default();
        let draft = self.draft.as_mut()?;
        let original = self.original.as_mut()?;
        let label_edited = draft.label != original.label;
        let note_edited = draft.note != original.note;
        if choice.is_none()
            && ((label_edited && latest.label != self.base.label)
                || (note_edited && latest.note != self.base.note))
        {
            return Some(latest);
        }
        let reload = choice == Some(DialogButton::Cancel);
        if latest.label != self.base.label {
            self.label_removed = latest.label.is_none();
            original.label = latest.label.clone().unwrap_or_default();
        }
        original.note = latest.note.clone().unwrap_or_default();
        if reload || !label_edited {
            draft.label = original.label.clone();
        }
        if reload || !note_edited {
            draft.note = original.note.clone();
        }
        self.base = latest;
        if choice.is_some() {
            self.message = None;
        }
        None
    }

    fn draft_edits(&self) -> Vec<Value> {
        let (Some(draft), Some(original)) = (&self.draft, &self.original) else {
            return Vec::new();
        };
        let label =
            (!self.label_removed || draft.label != original.label).then_some(draft.label.as_str());
        field_edits(draft.address, label, &draft.note, self.find(draft.address))
    }

    fn submit(&mut self, ctx: &egui::Context, worker: &Worker, binary_id: &str, edits: Vec<Value>) {
        let Some(revision) = self.revision() else {
            return;
        };
        if edits.is_empty() {
            self.draft = None;
            self.original = None;
            return;
        }
        let arguments = json!({ "binary_id": binary_id, "edits": edits, "by": "user", "expected_revision": revision });
        self.save.request(ctx, worker, move |worker, current| {
            parse_saved(&worker.call("annotate", arguments, current)?)
        });
    }

    pub(crate) fn poll_save(&mut self) {
        match self.save.poll() {
            Some(Ok(Saved::Applied)) => {
                self.draft = None;
                self.original = None;
                self.message = None;
                self.invalidate();
            }
            Some(Ok(Saved::Conflict)) => {
                self.message = Some((
                    false,
                    "The annotations changed since they were read. Review the reloaded bookmarks and save again."
                        .into(),
                ));
                self.invalidate();
            }
            Some(Err(error)) => self.message = Some((true, error)),
            None => {}
        }
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        worker: &Worker,
        binary: Option<(u64, &str)>,
        current: Option<(u64, String)>,
    ) -> Option<Action> {
        let Some((generation, binary_id)) = binary else {
            widgets::empty_state(ui, "Open a binary to keep bookmarks.", None);
            return None;
        };
        self.select_binary(generation, binary_id);
        let ctx = ui.ctx().clone();
        if let Some(result) = self.load.poll() {
            self.listing = Some(result);
        }
        self.poll_save();
        if self.listing.is_none() && !self.load.pending() {
            self.request_listing(&ctx, worker, binary_id);
        }

        ui.horizontal(|ui| {
            widgets::subheader(ui, "Annotations")
                .on_hover_text("Stated by a user or an agent; not observed or inferred by Zword.");
            if let Some((address, label)) = current.clone()
                && widgets::action_with_hint(
                    ui,
                    "Bookmark Here",
                    Some(crate::shortcuts::BOOKMARK),
                    None,
                )
                .clicked()
            {
                self.edit(address, label);
            }
            if self.load.pending() || self.save.pending() {
                ui.spinner();
            }
        });
        let submit = ui
            .add_enabled_ui(!self.saving(), |ui| self.draft_editor(ui))
            .inner;
        match submit {
            Some(DialogButton::Primary) => {
                self.submit(&ctx, worker, binary_id, self.draft_edits());
            }
            Some(DialogButton::Cancel) => {
                self.draft = None;
                self.original = None;
            }
            None => {}
        }
        match &self.message {
            Some((true, error)) => {
                crate::overview::error_line(ui, error);
            }
            Some((false, warning)) => {
                crate::overview::warning_line(ui, warning);
            }
            None => {}
        }
        let mut listing = match &self.listing {
            Some(Ok(listing)) => listing.clone(),
            Some(Err(error)) => {
                crate::overview::error_line(ui, error);
                if ui.add(widgets::small_action("Retry")).clicked() {
                    self.invalidate();
                }
                return None;
            }
            None => return None,
        };
        if listing.truncated {
            ui.horizontal(|ui| {
                crate::overview::status_badge(ui, &Status::Partial, "");
                ui.label(text::caption(format!(
                    "Showing the first {} read.",
                    text::counted(
                        listing.bookmarks.len(),
                        "bookmark or note",
                        "bookmarks and notes"
                    )
                )));
            });
        }
        if listing.bookmarks.is_empty() {
            widgets::empty_state(
                ui,
                &format!(
                    "No bookmarks yet. {} adds one at the current location.",
                    text::key_hint(crate::shortcuts::BOOKMARK)
                ),
                None,
            );
            return None;
        }
        // Escape the display copy, keeping the exact text for edit and save.
        for row in &mut listing.bookmarks {
            row.label = row.label.as_deref().map(text::display_label);
            row.note = row.note.as_deref().map(text::display_label);
        }
        let (action, edit, remove) = bookmark_table(ui, &listing.bookmarks);
        if let Some(bookmark) = edit {
            self.edit(bookmark.address, hex(bookmark.address));
        }
        if let Some(bookmark) = remove {
            if self.saving() || self.dirty() {
                widgets::flash(&ctx, "Finish editing the current bookmark first");
            } else {
                self.submit(&ctx, worker, binary_id, remove_edits(&bookmark));
            }
        }
        action
    }

    /// The editor for the open draft: address, label and note, then
    /// [Cancel][Save]. Enter in the label saves; so does ⌘Enter anywhere.
    fn draft_editor(&mut self, ui: &mut Ui) -> Option<DialogButton> {
        let saving = self.saving();
        let ready = !saving && self.revision().is_some();
        let conflict = self.update_draft(None);
        let draft = self.draft.as_mut()?;
        let mut pressed = None;
        ui.add_space(tokens::S2);
        egui::Grid::new("bookmark_draft")
            .num_columns(2)
            .spacing([tokens::S4, tokens::S2])
            .show(ui, |ui| {
                ui.label(text::ui("Address"));
                ui.label(text::code(text::addr(draft.address)).color(palette().observed));
                ui.end_row();
                ui.label(text::ui("Label"));
                let label = ui.add(
                    egui::TextEdit::singleline(&mut draft.label)
                        .hint_text(text::caption("Label"))
                        .desired_width(f32::INFINITY),
                );
                if std::mem::take(&mut self.focus_draft) {
                    label.request_focus();
                }
                if ready && label.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    pressed = Some(DialogButton::Primary);
                }
                ui.end_row();
                ui.label(text::ui("Note"));
                ui.add(
                    egui::TextEdit::multiline(&mut draft.note)
                        .hint_text(text::caption("Note at this address (an address comment)"))
                        .desired_rows(2)
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();
            });
        if let Some(latest) = conflict {
            if latest.label != self.base.label {
                changed_elsewhere(ui, "Label", latest.label.as_deref());
            }
            if latest.note != self.base.note {
                changed_elsewhere(ui, "Note", latest.note.as_deref());
            }
            if let Some(choice) = conflict_buttons(ui) {
                self.update_draft(Some(choice));
                return (choice == DialogButton::Primary).then_some(choice);
            }
            return None;
        }
        // The buttons' row lays out right to left: give it one row's
        // height, so it sits under the fields instead of in the middle of
        // the pane.
        let height = 3.0 * tokens::S2 + tokens::HAIRLINE + tokens::ROW;
        let buttons = ui
            .allocate_ui(egui::vec2(ui.available_width(), height), |ui| {
                widgets::dialog_buttons(ui, "Cancel", "Save", ready)
            })
            .inner;
        ui.add_space(tokens::S2);
        widgets::rule(ui);
        if saving { None } else { pressed.or(buttons) }
    }
}

/// The width of `label` in UI text.
fn ui_width(ui: &Ui, label: &str) -> f32 {
    let galley =
        ui.painter()
            .layout_no_wrap(label.to_owned(), crate::theme::fonts::ui(), palette().text);
    (galley.size().x + 2.0).ceil()
}

/// Which bookmark a row action is for.
type RowPick = Option<Bookmark>;

const BOOKMARK_HEADERS: [(&str, bool); 4] = [
    ("Address", false),
    ("Label", false),
    ("Note", false),
    ("", false),
];

/// The bookmarks as a dense table: address, label (with "Agent" when an
/// agent stated it), note, and Edit / Remove. A click on a row goes there.
fn bookmark_table(ui: &mut Ui, bookmarks: &[Bookmark]) -> (Option<Action>, RowPick, RowPick) {
    use crate::overview::{Col, Measure, cell, dense_table, layout_columns_whole};
    let measure = Measure::new(ui);
    let highest = bookmarks.iter().map(|b| b.address).max().unwrap_or(0);
    let digits = text::addr_width(highest);
    let spacing = ui.spacing().item_spacing.x;
    let label_width = bookmarks
        .iter()
        .map(|b| {
            let label = ui_width(ui, b.label.as_deref().unwrap_or("Note"));
            let agent = if b.by.as_deref() == Some("agent") {
                measure.caption(ui, "Agent") + spacing
            } else {
                0.0
            };
            label + agent
        })
        .fold(0.0, f32::max);
    let agent_width = measure.caption(ui, "Agent") + spacing;
    let note_width = measure.caption_widest(ui, bookmarks.iter().filter_map(|b| b.note.as_deref()));
    let padding = 2.0 * ui.spacing().button_padding.x;
    let actions_width =
        measure.caption(ui, "Edit") + measure.caption(ui, "Remove") + 2.0 * padding + spacing;
    // Columns are shown whole; the note leaves first (it is then on the
    // label's hover).
    let columns = layout_columns_whole(
        ui,
        &[
            Col::fixed(measure.mono(digits).max(measure.caption(ui, "Address"))),
            Col::flex(label_width, measure.caption(ui, "Label") * 2.0),
            Col::flex(note_width, measure.caption(ui, "Note") * 2.0)
                .yielding()
                .optional(1),
            Col::fixed(actions_width),
        ],
    );
    let note_shown = columns.iter().any(|&(column, _)| column == 2);
    let mut action = None;
    let mut edit = None;
    let mut remove = None;
    dense_table(
        ui,
        "bookmarks_table",
        &BOOKMARK_HEADERS,
        &columns,
        bookmarks.len(),
        true,
        |row, index| {
            let bookmark = &bookmarks[index];
            for &(column, _) in &columns {
                row.col(|ui| match column {
                    0 => {
                        cell(
                            ui,
                            text::code(text::addr_col(bookmark.address, digits))
                                .color(palette().observed),
                            Some(&format!("Go to {}", text::addr(bookmark.address))),
                        );
                    }
                    1 => {
                        let label = bookmark.label.as_deref().unwrap_or("Note");
                        let agent = bookmark.by.as_deref() == Some("agent");
                        let hover = bookmark
                            .note
                            .as_ref()
                            .filter(|_| !note_shown)
                            .map(|note| format!("{label}\n{note}"));
                        if agent {
                            let room = ui.available_width() - agent_width;
                            ui.allocate_ui_with_layout(
                                egui::vec2(room.max(0.0), ui.available_height()),
                                Layout::left_to_right(Align::Center),
                                |ui| cell(ui, text::ui(label), hover.as_deref()),
                            );
                            ui.label(text::caption("Agent").color(palette().inferred))
                                .on_hover_text("An agent stated this");
                        } else {
                            cell(ui, text::ui(label), hover.as_deref());
                        }
                    }
                    2 => {
                        if let Some(note) = &bookmark.note {
                            cell(ui, text::caption(note).color(palette().comment), None);
                        }
                    }
                    _ => {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.add(widgets::small_action("Remove")).clicked() {
                                remove = Some(bookmark.clone());
                            }
                            if ui.add(widgets::small_action("Edit")).clicked() {
                                edit = Some(bookmark.clone());
                            }
                        });
                    }
                });
            }
            if row.response().clicked() {
                action = Some(Action::GoTo {
                    address: bookmark.address,
                    function: None,
                });
            }
        },
    );
    (action, edit, remove)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(entries: Value, revision: u64, next: Option<u64>) -> Value {
        json!({ "status": "complete", "entries": entries, "revision": revision, "next_offset": next })
    }

    #[test]
    fn a_new_generation_of_the_same_binary_retains_the_draft() {
        let mut marks = Bookmarks::default();
        marks.select_binary(1, "a");
        marks.edit(0x100, "entry".into());
        marks.draft.as_mut().unwrap().note = "keep".into();
        marks.select_binary(2, "a");
        assert!(marks.dirty());
        assert_eq!(marks.draft.as_ref().unwrap().note, "keep");
    }

    #[test]
    fn a_bookmark_conflict_needs_a_decision_and_keeps_untouched_fields() {
        let listing = |label: &str, note: &str, revision| {
            Some(Ok(Listing {
                bookmarks: vec![Bookmark {
                    address: 0x10,
                    label: Some(label.into()),
                    note: Some(note.into()),
                    by: None,
                }],
                revision: Some(revision),
                truncated: false,
            }))
        };
        for choice in [DialogButton::Primary, DialogButton::Cancel] {
            let mut marks = Bookmarks {
                listing: listing("old", "first", 3),
                ..Default::default()
            };
            marks.edit(0x10, "entry".into());
            marks.draft.as_mut().unwrap().note = "mine".into();
            marks.invalidate();
            assert!(marks.dirty() && marks.revision().is_none());
            marks.listing = listing("renamed", "their note", 4);
            for _ in 0..2 {
                let conflict = marks.update_draft(None).unwrap();
                assert_eq!(conflict.note.as_deref(), Some("their note"));
                assert_eq!(marks.draft.as_ref().unwrap().note, "mine");
            }
            marks.update_draft(Some(choice));
            assert!(marks.update_draft(None).is_none());
            let draft = marks.draft.as_ref().unwrap();
            assert_eq!(draft.label, "renamed");
            assert_eq!(marks.revision(), Some(4));
            if choice == DialogButton::Primary {
                assert_eq!(draft.note, "mine");
                assert!(marks.dirty());
            } else {
                assert_eq!(draft.note, "their note");
                assert!(!marks.dirty());
            }
        }
    }

    #[test]
    fn a_bookmark_save_preserves_unchanged_whitespace_exactly() {
        let stored = Bookmark {
            address: 0x10,
            label: Some("  label  ".into()),
            note: Some("  indented\n".into()),
            by: Some("agent".into()),
        };
        assert_eq!(
            save_edits(0x10, "mine", "  indented\n", Some(&stored)),
            vec![json!({"kind":"note", "key":"bookmark.0x10", "value":"mine"})]
        );
        assert_eq!(
            save_edits(0x10, "  label  ", "mine", Some(&stored)),
            vec![json!({"kind":"address_comment", "address":"0x10", "value":"mine"})]
        );
    }

    #[test]
    fn editing_a_note_does_not_recreate_a_label_removed_elsewhere() {
        let mut marks = Bookmarks {
            listing: Some(Ok(Listing {
                bookmarks: vec![Bookmark {
                    address: 0x10,
                    label: Some("entry".into()),
                    ..Default::default()
                }],
                revision: Some(1),
                truncated: false,
            })),
            ..Default::default()
        };
        marks.edit(0x10, "entry".into());
        marks.draft.as_mut().unwrap().note = "mine".into();
        marks.listing = Some(Ok(Listing {
            revision: Some(2),
            ..Default::default()
        }));
        assert!(marks.update_draft(None).is_none());
        assert_eq!(
            marks.draft_edits(),
            vec![json!({"kind":"address_comment", "address":"0x10", "value":"mine"})]
        );
        // An explicit label edit can still create a new bookmark.
        marks.draft.as_mut().unwrap().label = "new".into();
        assert_eq!(marks.draft_edits().len(), 2);
    }

    #[test]
    fn a_missing_or_mixed_revision_cannot_authorize_a_bookmark_write() {
        let pages = [page(json!([]), 2, None), page(json!([]), 3, None)];
        assert!(coherent_listing(&pages).is_err());
        assert!(coherent_listing(&[json!({"entries":[]})]).is_err());
        assert!(coherent_listing(&[page(json!([{
            "kind": "note", "key": "bookmark.0x10", "value": "abbreviated", "value_truncated": true
        }]), 2, None)]).is_err());
        assert_eq!(coherent_listing(&pages[..1]).unwrap().revision, Some(2));
        let ctx = egui::Context::default();
        let (worker, _events) = Worker::new(|| {});
        let mut marks = Bookmarks::default();
        marks.edit(0x10, "start".into());
        marks.submit(&ctx, &worker, "a", save_edits(0x10, "new", "", None));
        assert!(!marks.saving() && marks.draft.is_some());
    }

    #[test]
    fn hidden_save_failure_keeps_the_bookmark_draft_and_a_retry_clears_it() {
        let ctx = egui::Context::default();
        let (worker, _events) = Worker::new(|| {});
        let mut marks = Bookmarks::default();
        marks.edit(0x10, "start".into());
        assert!(!marks.dirty());
        marks.draft.as_mut().unwrap().note = "entry".into();
        marks.edit(0x20, "other".into());
        assert_eq!(marks.draft.as_ref().unwrap().address, 0x10);
        for answer in [Err("offline".to_owned()), Ok(Saved::Applied)] {
            marks.save.request(&ctx, &worker, move |_, _| answer);
            assert!(marks.saving() && marks.dirty());
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while marks.saving() && std::time::Instant::now() < deadline {
                marks.poll_save();
                std::thread::yield_now();
            }
            assert!(!marks.saving());
        }
        assert!(!marks.dirty() && marks.draft.is_none());
    }

    #[test]
    fn bookmarks_and_notes_merge_by_address() {
        let notes = page(
            json!([
                {"kind": "note", "key": "bookmark.0x1000007f4", "value": "compare", "by": "user"},
                {"kind": "note", "key": "unrelated", "value": "x", "by": "user"},
                {"kind": "note", "key": "bookmark.nonsense", "value": "y", "by": "user"},
            ]),
            4,
            None,
        );
        let comments = page(
            json!([
                {"kind": "address_comment", "key": "0x1000007f4", "value": "sorts by size", "by": "agent"},
                {"kind": "address_comment", "key": "0x100000700", "value": "tail call", "by": "user"},
            ]),
            5,
            Some(256),
        );
        let listing = merge(&[notes, comments]).unwrap();
        assert_eq!(listing.revision, Some(5));
        assert!(listing.truncated);
        assert_eq!(listing.bookmarks.len(), 2);
        assert_eq!(listing.bookmarks[0].address, 0x1_0000_0700);
        assert_eq!(listing.bookmarks[0].label, None);
        let both = &listing.bookmarks[1];
        assert_eq!(both.label.as_deref(), Some("compare"));
        assert_eq!(both.note.as_deref(), Some("sorts by size"));
        assert_eq!(both.by.as_deref(), Some("agent"));
        assert!(merge(&[json!({"status": "failed", "message": "no"})]).is_err());
    }

    #[test]
    fn bookmarks_are_listed_by_key_prefix_or_by_query_on_older_engines() {
        let id = "a".repeat(64);
        let new = listing_arguments(&id, ListKind::Bookmarks, 256, false);
        assert_eq!(new["key_prefix"], "bookmark.");
        assert_eq!(new["kind"], "note");
        assert_eq!(new["offset"], 256);
        assert!(new.get("query").is_none());
        let old = listing_arguments(&id, ListKind::Bookmarks, 0, true);
        assert_eq!(old["query"], "bookmark.");
        assert!(old.get("key_prefix").is_none());
        let notes = listing_arguments(&id, ListKind::Notes, 0, false);
        assert_eq!(notes["kind"], "address_comment");
        assert!(notes.get("key_prefix").is_none() && notes.get("query").is_none());
        // 0.2.1's refusal, as the worker reports it; other errors are not one.
        assert!(refuses_key_prefix(
            "annotations: unknown_argument: annotations does not accept the argument `key_prefix`. Accepted arguments: `address`"
        ));
        assert!(!refuses_key_prefix(
            "annotations: zword-mcp did not answer in time"
        ));
        assert!(!refuses_key_prefix("Request superseded"));
        // A text match can also find notes that only mention the prefix.
        let listing = merge(&[page(
            json!([
                { "kind": "note", "key": "bookmark.0x1000", "value": "start" },
                { "kind": "note", "key": "todo", "value": "see bookmark.0x1000" },
            ]),
            3,
            None,
        )])
        .unwrap();
        assert_eq!(listing.bookmarks.len(), 1);
        assert_eq!(listing.bookmarks[0].address, 0x1000);
    }

    #[test]
    fn saves_change_only_what_differs() {
        let edits = save_edits(0x10, " start ", "", None);
        assert_eq!(
            edits,
            vec![json!({"kind": "note", "key": "bookmark.0x10", "value": "start"})]
        );
        assert_eq!(save_edits(0x10, "", "", None)[0]["value"], "0x10");
        let existing = Bookmark {
            address: 0x10,
            label: Some("start".into()),
            note: Some("old".into()),
            by: None,
        };
        assert!(save_edits(0x10, "start", "old", Some(&existing)).is_empty());
        let changed = save_edits(0x10, "start", "", Some(&existing));
        assert_eq!(
            changed,
            vec![json!({"kind": "address_comment", "address": "0x10", "op": "remove"})]
        );
        let renoted = save_edits(0x10, "start", "new", Some(&existing));
        assert_eq!(renoted[0]["value"], "new");
        let removed = remove_edits(&existing);
        assert_eq!(removed.len(), 2);
        assert!(removed.iter().all(|edit| edit["op"] == "remove"));
        assert!(matches!(
            parse_saved(&json!({"status": "applied"})),
            Ok(Saved::Applied)
        ));
        assert!(matches!(
            parse_saved(&json!({"status": "conflict"})),
            Ok(Saved::Conflict)
        ));
        assert!(parse_saved(&json!({"status": "failed"})).is_err());
        assert!(matches!(
            parse_saved(&json!({"status": "unchanged"})),
            Ok(Saved::Applied)
        ));
        let rejected = parse_saved(&json!({
            "status": "rejected", "message": "No edit was applied.",
            "errors": [{"index": 0, "message": "the key of a note is 1 to 64 bytes"}],
        }));
        assert_eq!(
            rejected.err().as_deref(),
            Some("No edit was applied.\nthe key of a note is 1 to 64 bytes")
        );
        // Keys stay within the engine's note key alphabet and length.
        let key = key(u64::MAX);
        assert!(key.len() <= 64);
        assert!(
            key.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        );
    }
}
