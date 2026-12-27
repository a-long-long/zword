// theme-lint: 0
//! The annotation editor: a small popup, anchored at the item it edits,
//! that renames a function, a local, a global or a label, or edits a
//! function's plate comment or the comment at an address.
//!
//! It opens prefilled with what the item shows now, all selected. Enter
//! saves a name and ⌘Enter a comment; the popup closes once the engine has
//! saved the edit and stays open with the error otherwise. Escape closes an
//! unchanged editor and asks first when there are changes.

use egui::text::CCursorRange;
use egui::text_edit::TextEditState;
use egui::{Id, Key, KeyboardShortcut, Modifiers, Pos2, Rect, TextEdit, Ui, pos2, vec2};

use crate::mcp::tools::{AnnotationTarget, FunctionAnnotations};
use crate::theme::{palette, text, tokens, widgets};

/// Width of a popup that edits a name.
const NAME_WIDTH: f32 = 300.0;
/// Width of a popup with a comment.
const COMMENT_WIDTH: f32 = 380.0;
/// Rows of the comment field.
const COMMENT_ROWS: usize = 3;

/// How many frames the editor asks for focus until its field has it.
const FOCUS_FRAMES: u8 = 8;

/// Which fields the editor shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EditorFields {
    /// A function's name and plate comment (Annotate).
    #[default]
    Both,
    Name,
    Comment,
}

impl EditorFields {
    fn name(self) -> bool {
        matches!(self, EditorFields::Both | EditorFields::Name)
    }

    fn comment(self) -> bool {
        matches!(self, EditorFields::Both | EditorFields::Comment)
    }
}

/// What the editor starts from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Prefill {
    /// The name the item shows now (annotated or generated).
    pub name: String,
    /// The name without an annotation (`v3`, `sub_1000`), when known.
    pub generated: String,
    /// The saved name annotation.
    pub saved_name: Option<String>,
    /// The saved comment.
    pub comment: Option<String>,
    /// The annotation revision these were read at.
    pub revision: Option<u64>,
}

/// An edit to save: each field that changed, as typed (`Some("")` removes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnotationSave {
    pub target: AnnotationTarget,
    pub rename: Option<String>,
    pub comment: Option<String>,
    /// What the editor started from.
    pub start: Prefill,
}

pub enum AnnotationAction {
    /// Read the target's annotations again.
    Reload,
    Save(AnnotationSave),
}

#[derive(Default)]
pub struct AnnotationEditor {
    pub open: bool,
    /// The open function's annotations are being read.
    pub loading: bool,
    pub saving: bool,
    /// The open function's name and comment, as last read.
    pub current: Option<FunctionAnnotations>,
    pub error: Option<String>,
    target: Option<AnnotationTarget>,
    fields: EditorFields,
    title: String,
    anchor: Option<Pos2>,
    start: Prefill,
    /// A newer snapshot that would replace a field the user edited.
    conflict: Option<Prefill>,
    /// Read the editor's own target, even if the selection has moved.
    pub(crate) refresh: bool,
    rename: String,
    comment: String,
    /// Focus the first field with its text selected on the next frame.
    select_all: bool,
    /// Focus the first field again, keeping its selection.
    refocus: bool,
    /// Frames left to ask for the first field's focus: the view the
    /// editor was opened from may take the keyboard back in the frames
    /// after (selecting the item moves both code views).
    focus_frames: u8,
    /// Escape was pressed with changes: ask before discarding them.
    confirm_discard: bool,
    /// The prefill follows the open function's annotations as they load.
    follows_current: bool,
}

impl AnnotationEditor {
    /// Open the editor on `target` (replacing any edit in progress).
    pub fn open_for(
        &mut self,
        target: AnnotationTarget,
        fields: EditorFields,
        title: String,
        prefill: Prefill,
        anchor: Option<Pos2>,
    ) {
        self.open = true;
        self.error = None;
        self.target = Some(target);
        self.fields = fields;
        self.title = text::display_label(&title);
        self.anchor = anchor;
        self.rename = prefill.name.clone();
        self.comment = prefill.comment.clone().unwrap_or_default();
        self.start = prefill;
        self.conflict = None;
        self.refresh = false;
        self.select_all = true;
        self.refocus = false;
        self.focus_frames = FOCUS_FRAMES;
        self.confirm_discard = false;
        self.follows_current = false;
    }

    /// Take the open function's annotations as they load (Annotate).
    pub fn follow_current(&mut self) {
        self.follows_current = true;
    }

    /// The heading follows the selection. An unsaved edit stays on its
    /// original target, even when the next function's annotations arrive.
    pub(crate) fn selection_changed(&mut self) {
        if self.target().is_some() && (self.dirty() || self.saving) {
            self.current = None;
            self.loading = false;
            self.follows_current = false;
            self.refresh |= self.start.revision.is_none();
        } else {
            *self = Self::default();
        }
    }

    pub fn target(&self) -> Option<&AnnotationTarget> {
        self.target.as_ref().filter(|_| self.open)
    }

    pub fn fields(&self) -> EditorFields {
        self.fields
    }

    /// The text of the name field.
    pub fn name_text(&self) -> &str {
        &self.rename
    }

    /// The text of the comment field.
    pub fn comment_text(&self) -> &str {
        &self.comment
    }

    /// Whether a shown field differs from what the editor started from.
    pub fn dirty(&self) -> bool {
        (self.fields.name() && self.rename != self.start.name)
            || (self.fields.comment()
                && self.comment != self.start.comment.as_deref().unwrap_or_default())
    }

    /// Whether Escape is waiting for the user to keep or discard changes.
    pub fn confirming_discard(&self) -> bool {
        self.confirm_discard
    }

    pub(crate) fn latest(&self) -> &Prefill {
        self.conflict.as_ref().unwrap_or(&self.start)
    }

    pub(crate) fn refresh_after(&mut self, revision: u64) {
        if self.open && self.latest().revision < Some(revision) {
            self.refresh = true;
        }
    }

    /// Only adopt a newer revision automatically when it did not change
    /// a field being edited. Keep the original base across repeated reads.
    pub fn refill(&mut self, prefill: Prefill) {
        if self.saving || prefill.revision < self.latest().revision {
            return;
        }
        let name_changed = self.fields.name()
            && self.rename != self.start.name
            && self.start.saved_name != prefill.saved_name;
        let comment_changed = self.fields.comment()
            && self.comment != self.start.comment.as_deref().unwrap_or_default()
            && self.start.comment != prefill.comment;
        // A successful background read does not erase a failed save.
        if name_changed || comment_changed || self.start.revision.is_none() {
            self.error = None;
        }
        if name_changed || comment_changed {
            self.conflict = Some(prefill);
            return;
        }
        self.adopt(prefill, true);
    }

    fn adopt(&mut self, prefill: Prefill, keep_edits: bool) {
        if !keep_edits || self.rename == self.start.name {
            self.rename = prefill.name.clone();
        }
        if !keep_edits || self.comment == self.start.comment.as_deref().unwrap_or_default() {
            self.comment = prefill.comment.clone().unwrap_or_default();
        }
        self.start = prefill;
        self.conflict = None;
    }

    fn resolve_conflict(&mut self, choice: widgets::DialogButton) -> Option<AnnotationSave> {
        let latest = self.conflict.take()?;
        let overwrite = choice == widgets::DialogButton::Primary;
        self.adopt(latest, overwrite);
        self.error = None;
        self.keep_editing();
        if overwrite { self.save() } else { None }
    }

    /// The open function's annotations arrived (the legacy read).
    pub fn loaded(&mut self, result: Result<FunctionAnnotations, String>) {
        self.loading = false;
        match result {
            Ok(annotation) => {
                if self.follows_current && self.open {
                    let name = annotation
                        .rename
                        .clone()
                        .filter(|name| !name.is_empty())
                        .unwrap_or_else(|| self.start.generated.clone());
                    self.refill(Prefill {
                        name,
                        generated: self.start.generated.clone(),
                        saved_name: annotation.rename.clone(),
                        comment: annotation.comment.clone(),
                        revision: Some(annotation.revision),
                    });
                }
                self.current = Some(annotation);
                if self.follows_current || !self.open {
                    self.error = None;
                }
            }
            Err(message) if self.follows_current || !self.open => self.error = Some(message),
            Err(_) => {}
        }
    }

    /// The save finished: close on success, keep the edit and show why
    /// otherwise.
    pub fn saved(&mut self, result: Result<(), String>) {
        self.saving = false;
        match result {
            Ok(()) => self.close(),
            Err(message) => {
                self.error = Some(message);
                self.refocus = true;
                self.focus_frames = FOCUS_FRAMES;
            }
        }
    }

    pub fn close(&mut self) {
        self.open = false;
        self.target = None;
        self.conflict = None;
        self.refresh = false;
        self.confirm_discard = false;
        self.follows_current = false;
        self.error = None;
    }

    /// The edit as it stands, if anything changed.
    fn save(&self) -> Option<AnnotationSave> {
        if self.conflict.is_some() || self.start.revision.is_none() {
            return None;
        }
        let target = self.target.clone()?;
        let rename = (self.fields.name() && self.rename != self.start.name)
            .then(|| self.rename.trim().to_owned());
        let comment = (self.fields.comment()
            && self.comment != self.start.comment.as_deref().unwrap_or_default())
        .then(|| self.comment.trim_end().to_owned());
        (rename.is_some() || comment.is_some()).then(|| AnnotationSave {
            target,
            rename,
            comment,
            start: self.start.clone(),
        })
    }

    /// Where the popup goes: under the anchor, else centred under the
    /// toolbar as a dialog.
    fn position(&self, ctx: &egui::Context, width: f32) -> (Pos2, Rect) {
        let content = ctx.content_rect();
        let top = widgets::chrome_bottom(ctx);
        let area = Rect::from_min_max(pos2(content.left(), top), content.max);
        let at = match self.anchor {
            Some(anchor) => anchor + vec2(-tokens::S4, tokens::ROW / 2.0 + tokens::S1),
            None => pos2(
                content.center().x - width / 2.0,
                top + tokens::DIALOG_TOP_GAP,
            ),
        };
        (at, area)
    }

    pub fn window(&mut self, ctx: &egui::Context) -> Option<AnnotationAction> {
        if !self.open || self.target.is_none() {
            return None;
        }
        let width = if self.fields.comment() {
            COMMENT_WIDTH
        } else {
            NAME_WIDTH
        };
        let (at, area) = self.position(ctx, width);
        let mut action = None;
        let mut close = false;
        egui::Window::new(self.title.clone())
            .id(Id::unique("annotation_editor"))
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .fixed_pos(at)
            .constrain_to(area)
            .min_width(width)
            .max_width(width)
            .show(ctx, |ui| {
                ui.set_width(width);
                self.escape(ui);
                if widgets::dialog_header(ui, &self.title.clone()) && !self.saving {
                    if self.dirty() {
                        self.confirm_discard = true;
                    } else {
                        close = true;
                    }
                }
                let submit = self.fields_ui(ui);
                self.status_ui(ui, &mut action);
                if self.confirm_discard {
                    ui.add_space(tokens::S2);
                    ui.label(text::caption("Discard the unsaved change?").color(palette().text));
                    match buttons(ui, "Keep Editing", "Discard", true) {
                        Some(widgets::DialogButton::Primary) => close = true,
                        Some(widgets::DialogButton::Cancel) => self.keep_editing(),
                        None => {}
                    }
                    return;
                }
                if let Some(latest) = &self.conflict {
                    if self.fields.name() && latest.saved_name != self.start.saved_name {
                        changed_elsewhere(ui, "Name", latest.saved_name.as_deref());
                    }
                    if self.fields.comment() && latest.comment != self.start.comment {
                        changed_elsewhere(ui, "Comment", latest.comment.as_deref());
                    }
                    // Enter in a field is never consent to overwrite.
                    if let Some(choice) = conflict_buttons(ui) {
                        action = self.resolve_conflict(choice).map(AnnotationAction::Save);
                    }
                    return;
                }
                let save = self.save();
                let pressed = ui
                    .add_enabled_ui(!self.saving, |ui| {
                        buttons(ui, "Cancel", "Save", save.is_some() && !self.saving)
                    })
                    .inner;
                match pressed {
                    Some(widgets::DialogButton::Cancel) if self.saving => {}
                    Some(widgets::DialogButton::Cancel) if self.dirty() => {
                        self.confirm_discard = true
                    }
                    Some(widgets::DialogButton::Cancel) => close = true,
                    Some(widgets::DialogButton::Primary) => {
                        action = save.map(AnnotationAction::Save)
                    }
                    None if submit && !self.saving => match save {
                        Some(save) => action = Some(AnnotationAction::Save(save)),
                        // Enter with nothing changed is OK: close.
                        None => close = !self.dirty(),
                    },
                    None => {}
                }
            });
        if close {
            self.close();
        }
        action
    }

    /// Escape: with changes, ask first (and a second Escape keeps
    /// editing); without, the dialog header closes the editor.
    fn escape(&mut self, ui: &mut Ui) {
        if !widgets::is_front_dialog(ui) || self.saving {
            return;
        }
        if self.confirm_discard {
            if ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape)) {
                self.keep_editing();
            }
        } else if self.dirty()
            && ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape))
        {
            self.confirm_discard = true;
        }
    }

    fn keep_editing(&mut self) {
        self.confirm_discard = false;
        self.refocus = true;
        self.focus_frames = FOCUS_FRAMES;
    }

    /// The name and comment fields. True when Enter was pressed in the
    /// name field.
    fn fields_ui(&mut self, ui: &mut Ui) -> bool {
        let mut submit = false;
        let editable = !self.saving && !self.confirm_discard;
        let first_is_name = self.fields.name();
        let code = text::code_font(ui.style());
        ui.add_enabled_ui(editable, |ui| {
            if self.fields.name() {
                if self.fields == EditorFields::Both {
                    widgets::subheader(ui, "Name");
                }
                let id = ui.make_persistent_id("name");
                self.focus_field(ui, id, first_is_name, editable, FieldText::Name);
                let field = ui.add(
                    TextEdit::singleline(&mut self.rename)
                        .id(id)
                        .font(code.clone())
                        .desired_width(f32::INFINITY),
                );
                self.focused(&field, first_is_name);
                submit = field.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
                if !self.start.generated.is_empty() && self.start.generated != self.rename {
                    ui.label(text::caption(format!(
                        "Empty restores {}",
                        text::display_label(&self.start.generated)
                    )));
                }
            }
            if self.fields.comment() {
                if self.fields == EditorFields::Both {
                    ui.add_space(tokens::S2);
                    widgets::subheader(ui, "Comment");
                }
                let id = ui.make_persistent_id("comment");
                self.focus_field(ui, id, !first_is_name, editable, FieldText::Comment);
                let field = ui.add(
                    TextEdit::multiline(&mut self.comment)
                        .id(id)
                        .font(code)
                        .desired_rows(COMMENT_ROWS)
                        .desired_width(f32::INFINITY),
                );
                self.focused(&field, !first_is_name);
                let save = KeyboardShortcut::new(Modifiers::COMMAND, Key::Enter);
                ui.label(text::caption(format!(
                    "{} saves · Enter adds a line",
                    text::key_hint(save)
                )));
            }
        });
        submit
    }

    /// Focus the first field (with its text selected when the editor just
    /// opened) once it can take the keyboard.
    fn focus_field(&mut self, ui: &Ui, id: Id, first: bool, editable: bool, which: FieldText) {
        // A window's first pass only measures (its widgets let go of focus).
        if !first || !editable || !(self.select_all || self.refocus) || ui.is_sizing_pass() {
            return;
        }
        if std::mem::take(&mut self.select_all) {
            let text = match which {
                FieldText::Name => &self.rename,
                FieldText::Comment => &self.comment,
            };
            let mut state = TextEditState::load(ui.ctx(), id).unwrap_or_default();
            state
                .cursor
                .set_char_range(Some(CCursorRange::select_all_str(text)));
            state.store(ui.ctx(), id);
        }
        // Keep asking (a few frames at most) until the field has it.
        self.refocus = self.focus_frames > 1;
        self.focus_frames = self.focus_frames.saturating_sub(1);
        ui.memory_mut(|memory| memory.request_focus(id));
    }

    /// The first field took the keyboard: stop asking for it.
    fn focused(&mut self, field: &egui::Response, first: bool) {
        if first && field.has_focus() && !self.select_all {
            self.refocus = false;
        }
    }

    /// Reading, saving and errors, under the fields.
    fn status_ui(&mut self, ui: &mut Ui, action: &mut Option<AnnotationAction>) {
        if self.saving || (self.open && self.start.revision.is_none() && self.error.is_none()) {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(text::caption(if self.saving {
                    "Saving… If the engine stops replying, use Restart Engine or Close anyway."
                } else {
                    "Reading…"
                }));
            });
        }
        let Some(error) = &self.error else {
            return;
        };
        let error = text::error_text(error);
        ui.horizontal_wrapped(|ui| {
            let label = ui.label(text::caption(&error.message).color(palette().bad));
            if let Some(detail) = &error.detail {
                label.on_hover_text(detail);
            }
            if !self.saving
                && self.conflict.is_none()
                && ui.add(widgets::small_action("Reload")).clicked()
            {
                *action = Some(AnnotationAction::Reload);
            }
        });
    }
}

pub(crate) fn changed_elsewhere(ui: &mut Ui, field: &str, value: Option<&str>) {
    let change = match value {
        Some(value) => format!(
            "{field} changed elsewhere to “{}”",
            text::display_label(value)
        ),
        None => format!("{field} removed elsewhere"),
    };
    ui.add(egui::Label::new(text::caption(&change).color(palette().warn)).truncate())
        .on_hover_text(change);
}

pub(crate) fn conflict_buttons(ui: &mut Ui) -> Option<widgets::DialogButton> {
    let height = 2.0 * tokens::S2 + tokens::HAIRLINE + ui.spacing().interact_size.y;
    ui.allocate_ui(vec2(ui.available_width(), height), |ui| {
        widgets::confirm_buttons(ui, "Reload", "Overwrite", true, false)
    })
    .inner
}

/// [`widgets::dialog_buttons`] in a row of its own height: its
/// right-to-left row would otherwise take all the height a window may
/// grow to.
fn buttons(
    ui: &mut Ui,
    cancel: &str,
    primary: &str,
    enabled: bool,
) -> Option<widgets::DialogButton> {
    let height = 2.0 * tokens::S2 + tokens::HAIRLINE + ui.spacing().interact_size.y;
    ui.allocate_ui(vec2(ui.available_width(), height), |ui| {
        widgets::dialog_buttons(ui, cancel, primary, enabled)
    })
    .inner
}

#[derive(Clone, Copy)]
enum FieldText {
    Name,
    Comment,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn editor(fields: EditorFields, name: &str, comment: Option<&str>) -> AnnotationEditor {
        let mut editor = AnnotationEditor::default();
        editor.open_for(
            AnnotationTarget::Local {
                function: 0x1000,
                name: name.into(),
            },
            fields,
            "Rename local v1".into(),
            Prefill {
                name: name.into(),
                generated: "v1".into(),
                comment: comment.map(str::to_owned),
                revision: Some(3),
                ..Default::default()
            },
            Some(pos2(200.0, 200.0)),
        );
        editor
    }

    fn key(key: Key, modifiers: Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    /// Run one frame with `events`; returns the editor's action.
    fn frame(
        ctx: &egui::Context,
        editor: &mut AnnotationEditor,
        events: Vec<egui::Event>,
    ) -> Option<AnnotationAction> {
        let mut action = None;
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1200.0, 800.0))),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            action = editor.window(ui.ctx());
        });
        output.textures_delta.clear();
        action
    }

    #[test]
    fn opens_prefilled_with_the_name_selected() {
        let ctx = egui::Context::default();
        let mut editor = editor(EditorFields::Name, "v1", None);
        frame(&ctx, &mut editor, vec![]);
        frame(&ctx, &mut editor, vec![]);
        assert_eq!(editor.name_text(), "v1");
        // Typing replaces the selected prefill.
        frame(&ctx, &mut editor, vec![egui::Event::Text("count".into())]);
        assert_eq!(editor.name_text(), "count");
        assert!(editor.dirty());
    }

    #[test]
    fn enter_saves_the_name() {
        let ctx = egui::Context::default();
        let mut editor = editor(EditorFields::Name, "v1", None);
        frame(&ctx, &mut editor, vec![]);
        frame(&ctx, &mut editor, vec![egui::Event::Text("count".into())]);
        let action = frame(&ctx, &mut editor, vec![key(Key::Enter, Modifiers::NONE)]);
        let Some(AnnotationAction::Save(save)) = action else {
            panic!("Enter did not save");
        };
        assert_eq!(save.rename.as_deref(), Some("count"));
        assert_eq!(save.comment, None);
        assert_eq!(save.start.revision, Some(3));
        // It stays open while saving; success closes it.
        editor.saving = true;
        assert!(editor.open);
        editor.saved(Ok(()));
        assert!(!editor.open);
    }

    #[test]
    fn a_failed_save_stays_open_with_the_error() {
        let mut editor = editor(EditorFields::Name, "v1", None);
        editor.saving = true;
        editor.saved(Err("annotate: v1 is not a local".into()));
        assert!(editor.open);
        assert_eq!(editor.error.as_deref(), Some("annotate: v1 is not a local"));
    }

    #[test]
    fn enter_without_changes_closes() {
        let ctx = egui::Context::default();
        let mut editor = editor(EditorFields::Name, "v1", None);
        frame(&ctx, &mut editor, vec![]);
        frame(&ctx, &mut editor, vec![]);
        let action = frame(&ctx, &mut editor, vec![key(Key::Enter, Modifiers::NONE)]);
        assert!(action.is_none());
        assert!(!editor.open);
    }

    #[test]
    fn command_enter_saves_the_comment_and_enter_adds_a_line() {
        let ctx = egui::Context::default();
        let mut editor = editor(EditorFields::Comment, "", Some("old"));
        frame(&ctx, &mut editor, vec![]);
        frame(&ctx, &mut editor, vec![egui::Event::Text("first".into())]);
        let action = frame(&ctx, &mut editor, vec![key(Key::Enter, Modifiers::NONE)]);
        assert!(action.is_none());
        frame(&ctx, &mut editor, vec![egui::Event::Text("second".into())]);
        assert_eq!(editor.comment_text(), "first\nsecond");
        let action = frame(&ctx, &mut editor, vec![key(Key::Enter, Modifiers::COMMAND)]);
        let Some(AnnotationAction::Save(save)) = action else {
            panic!("Command-Enter did not save");
        };
        assert_eq!(save.comment.as_deref(), Some("first\nsecond"));
        assert_eq!(save.rename, None);
    }

    #[test]
    fn escape_with_changes_asks_first() {
        let ctx = egui::Context::default();
        let mut editor = editor(EditorFields::Name, "v1", None);
        frame(&ctx, &mut editor, vec![]);
        frame(&ctx, &mut editor, vec![egui::Event::Text("count".into())]);
        frame(&ctx, &mut editor, vec![key(Key::Escape, Modifiers::NONE)]);
        assert!(editor.open, "a dirty Escape must not discard");
        assert!(editor.confirming_discard());
        // A second Escape keeps editing.
        frame(&ctx, &mut editor, vec![key(Key::Escape, Modifiers::NONE)]);
        assert!(editor.open && !editor.confirming_discard());
        assert_eq!(editor.name_text(), "count");
        // Escape, then Enter (Discard) closes.
        frame(&ctx, &mut editor, vec![key(Key::Escape, Modifiers::NONE)]);
        frame(&ctx, &mut editor, vec![]);
        frame(&ctx, &mut editor, vec![key(Key::Enter, Modifiers::NONE)]);
        assert!(!editor.open);
    }

    #[test]
    fn escape_without_changes_closes() {
        let ctx = egui::Context::default();
        let mut editor = editor(EditorFields::Name, "v1", None);
        frame(&ctx, &mut editor, vec![]);
        frame(&ctx, &mut editor, vec![key(Key::Escape, Modifiers::NONE)]);
        assert!(!editor.open);
    }

    #[test]
    fn a_second_writer_cannot_be_overwritten_by_enter_or_repeated_reads() {
        let ctx = egui::Context::default();
        let mut editor = editor(EditorFields::Both, "v1", Some("old"));
        frame(&ctx, &mut editor, vec![]);
        frame(&ctx, &mut editor, vec![egui::Event::Text("mine".into())]);
        let latest = Prefill {
            name: "their_name".into(),
            generated: "v1".into(),
            saved_name: Some("their_name".into()),
            comment: Some("their comment".into()),
            revision: Some(5),
        };
        editor.refill(latest.clone());
        editor.refill(latest.clone());
        // A slower response for an older revision cannot resolve the conflict.
        editor.refill(Prefill {
            revision: Some(4),
            ..Default::default()
        });
        assert_eq!(editor.name_text(), "mine");
        assert_eq!(editor.start.revision, Some(3));
        for modifiers in [Modifiers::NONE, Modifiers::COMMAND] {
            assert!(frame(&ctx, &mut editor, vec![key(Key::Enter, modifiers)]).is_none());
            assert!(editor.open && editor.dirty() && editor.save().is_none());
        }
        let write = editor
            .resolve_conflict(widgets::DialogButton::Primary)
            .unwrap();
        assert_eq!(write.start, latest);
        assert_eq!(write.rename.as_deref(), Some("mine"));
        assert_eq!(
            write.comment, None,
            "leave the other writer's comment alone"
        );
    }

    #[test]
    fn reload_accepts_a_remote_removal_and_other_fields_rebase_cleanly() {
        let mut editor = editor(EditorFields::Both, "v1", Some("old"));
        editor.follow_current();
        editor.comment = "mine".into();
        editor.loaded(Ok(FunctionAnnotations {
            rename: Some("their_name".into()),
            comment: Some("old".into()),
            revision: 4,
            ..Default::default()
        }));
        let write = editor.save().unwrap();
        assert_eq!(write.start.revision, Some(4));
        assert_eq!(write.rename, None);
        assert_eq!(write.comment.as_deref(), Some("mine"));
        editor.loaded(Ok(FunctionAnnotations {
            rename: Some("their_name".into()),
            comment: None,
            revision: 5,
            ..Default::default()
        }));
        assert!(editor.save().is_none());
        assert_eq!(editor.comment_text(), "mine");
        assert!(
            editor
                .resolve_conflict(widgets::DialogButton::Cancel)
                .is_none()
        );
        assert!(!editor.dirty());
        assert_eq!(editor.comment_text(), "");
        assert_eq!(editor.start.revision, Some(5));
    }

    #[test]
    fn a_slow_initial_read_never_permits_a_blind_write() {
        let ctx = egui::Context::default();
        let mut editor = editor(EditorFields::Name, "v1", None);
        editor.start.revision = None;
        frame(&ctx, &mut editor, vec![]);
        frame(&ctx, &mut editor, vec![egui::Event::Text("mine".into())]);
        assert!(frame(&ctx, &mut editor, vec![key(Key::Enter, Modifiers::NONE)]).is_none());
        assert!(editor.open && editor.dirty());
        assert!(editor.save().is_none());
    }

    #[test]
    fn refill_keeps_typed_text() {
        let mut editor = editor(EditorFields::Name, "v1", None);
        editor.refill(Prefill {
            name: "n".into(),
            revision: Some(4),
            ..Default::default()
        });
        assert_eq!(editor.name_text(), "n");
        editor.rename = "typed".into();
        editor.refill(Prefill {
            name: "m".into(),
            revision: Some(5),
            ..Default::default()
        });
        assert_eq!(editor.name_text(), "typed");
        assert_eq!(editor.save().unwrap().start.revision, Some(5));
    }
}
