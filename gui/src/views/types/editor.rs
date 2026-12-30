// theme-lint: 0
//! The declaration editor: C for structs, unions, enums and typedefs,
//! laid out live for the binary's ABI with `define_types` and `check`
//! (nothing stored), then stored with Save.
//!
//! The layout table shows each field's offset and size, the padding
//! between fields and at the end, and the total size and alignment.
//! Errors show inline with the engine's line, column and message; the
//! line is marked in the text and a click on the error puts the cursor
//! there. A name already defined differently asks before it is replaced
//! (editing a stored type replaces it).

use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::text::{CCursor, CCursorRange, LayoutJob, TextFormat};
use egui::text_edit::TextEditState;
use egui::{Color32, Galley, Id, Key, KeyboardShortcut, Modifiers, TextBuffer, TextEdit, Ui};

use super::Written;
use super::set_type::{self, SetTarget};
use crate::mcp::types::{
    ApplyStatus, DefineReply, DefineStatus, Diagnostic, LayoutRow, TypeKind, TypeLayout, TypeStep,
    bytes,
};
use crate::remote::Remote;
use crate::theme::{palette, text, tokens, widgets};
use crate::worker::Worker;
use crate::worker::types::TypeWrite;

/// The editor's size when it opens.
const SIZE: [f32; 2] = [560.0, 600.0];
/// Rows of the text field.
const ROWS: usize = 10;
/// Typing rests this long before the text is laid out again.
const CHECK_DELAY: Duration = Duration::from_millis(350);
/// How many frames the editor asks for focus until its field has it.
const FOCUS_FRAMES: u8 = 8;
/// Save (or Replace) from the declaration field.
const SAVE: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::Enter);
/// The text a new type starts from.
const TEMPLATE: &str = "struct name {\n    uint64_t field;\n};";

/// What the editor edits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditorMode {
    New,
    /// A stored definition (saved with replace).
    Edit {
        kind: TypeKind,
        name: String,
    },
}

/// The last layout: the text it is for, whether it replaces stored
/// names, and the engine's answer.
type Checked = ((String, bool), Result<DefineReply, String>);

/// What a save wrote.
struct Saved {
    define: TypeWrite<DefineReply>,
    applied: Option<(TypeWrite<crate::mcp::types::ApplyReply>, String)>,
    /// The apply that could not be sent after the types were stored.
    apply_error: Option<(String, String)>,
}

/// The declaration editor dialog.
#[derive(Default)]
pub struct TypeEditor {
    open: bool,
    binary_id: String,
    mode: Option<EditorMode>,
    text: String,
    original: String,
    /// When the text last changed, for the live layout.
    edited: Option<Instant>,
    check: Remote<Checked>,
    /// The text being laid out.
    checking: Option<String>,
    checked: Option<Checked>,
    save: Remote<Saved>,
    saving: bool,
    /// Names refused as defined differently: Save replaces them once
    /// confirmed.
    ask_replace: bool,
    save_error: Option<String>,
    /// Apply what is defined here once it is stored.
    then_apply: Option<SetTarget>,
    apply_too: bool,
    focus_frames: u8,
    /// Put the cursor at this character next frame (an error clicked).
    cursor_to: Option<usize>,
    confirm_discard: bool,
}

impl TypeEditor {
    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn mode(&self) -> Option<&EditorMode> {
        self.mode.as_ref()
    }

    /// Open on `text` (a stored definition's declaration, an inferred
    /// struct, or the template when empty).
    pub fn open(&mut self, binary_id: &str, mode: EditorMode, text: Option<String>) {
        self.check.cancel();
        self.save.cancel();
        let text = text.unwrap_or_else(|| TEMPLATE.to_owned());
        *self = Self {
            open: true,
            binary_id: binary_id.to_owned(),
            mode: Some(mode),
            original: text.clone(),
            text,
            // Laid out at once.
            edited: Some(Instant::now() - CHECK_DELAY),
            focus_frames: FOCUS_FRAMES,
            ..Self::default()
        };
    }

    /// Save also applies the first type defined.
    fn apply_wanted(&self) -> bool {
        self.apply_too && self.then_apply.is_some()
    }

    /// Apply the first type defined to `target` once it is stored.
    pub fn apply_to(&mut self, target: SetTarget) {
        self.then_apply = Some(target);
        self.apply_too = true;
    }

    pub fn close(&mut self) {
        self.check.cancel();
        self.save.cancel();
        self.open = false;
        self.saving = false;
    }

    /// Replace the text (a test, QA).
    pub fn set_text(&mut self, text: &str) {
        self.text = text.to_owned();
        self.changed();
    }

    fn changed(&mut self) {
        self.edited = Some(Instant::now());
        self.save_error = None;
    }

    pub(crate) fn dirty(&self) -> bool {
        self.open && self.text != self.original
    }

    pub(crate) fn saving(&self) -> bool {
        self.saving
    }

    /// Names defined differently are replaced (an edit, or confirmed).
    fn replacing(&self) -> bool {
        self.ask_replace || matches!(self.mode, Some(EditorMode::Edit { .. }))
    }

    /// What a layout is asked for now: the text and whether it replaces.
    fn key(&self) -> (String, bool) {
        (self.text.clone(), self.replacing())
    }

    /// The layout for the text as it is now, if one is in.
    pub fn layout(&self) -> Option<&DefineReply> {
        match &self.checked {
            Some(((text, _), Ok(reply))) if *text == self.text => Some(reply),
            _ => None,
        }
    }

    /// The newest layout, for whatever text it was for.
    fn last_layout(&self) -> Option<&Result<DefineReply, String>> {
        self.checked.as_ref().map(|(_, result)| result)
    }

    /// The first error of the layout for the current text.
    fn error(&self) -> Option<&Diagnostic> {
        self.layout()?.errors.first()
    }

    /// The struct, union, enum or typedef the text defines first.
    fn first_defined(&self) -> Option<String> {
        let layout = self.layout()?;
        let first = layout
            .types
            .iter()
            .find(|layout| layout.kind != TypeKind::Typedef);
        first
            .map(TypeLayout::title)
            .or_else(|| layout.types.first().map(|layout| layout.name.clone()))
    }

    /// Lay the text out again once typing rests.
    fn keep_checked(&mut self, ctx: &egui::Context, worker: &Worker) {
        if let Some(result) = self.check.poll() {
            self.checking = None;
            match result {
                Ok(checked) => self.checked = Some(checked),
                Err(message) => self.checked = Some((self.key(), Err(message))),
            }
        }
        // Replace was ticked or unticked: lay the text out again.
        if self.edited.is_none()
            && self.checking.is_none()
            && self.checked.as_ref().is_some_and(|((text, replace), _)| {
                *text == self.text && *replace != self.replacing()
            })
        {
            self.edited = Some(Instant::now() - CHECK_DELAY);
        }
        let Some(edited) = self.edited else {
            return;
        };
        let due = edited + CHECK_DELAY;
        let now = Instant::now();
        if now < due {
            ctx.request_repaint_after(due - now);
            return;
        }
        if self.checking.is_some() || self.text.trim().is_empty() {
            return;
        }
        self.edited = None;
        let key = self.key();
        if self
            .checked
            .as_ref()
            .is_some_and(|(checked, _)| *checked == key)
        {
            return;
        }
        self.checking = Some(key.0.clone());
        let binary_id = self.binary_id.clone();
        self.check.request(ctx, worker, move |worker, current| {
            let result = worker.check_types(&binary_id, &key.0, key.1, current);
            Ok((key, result))
        });
    }

    /// Store the text (Save).
    pub fn start(&mut self, ctx: &egui::Context, worker: &Worker) {
        if self.saving || self.text.trim().is_empty() {
            return;
        }
        self.saving = true;
        self.save_error = None;
        let replace = self.replacing();
        let text = self.text.clone();
        let binary_id = self.binary_id.clone();
        let apply = self
            .then_apply
            .clone()
            .filter(|_| self.apply_too)
            .zip(self.first_defined())
            .and_then(|(target, defined)| Some((target.clone(), target.type_for(&defined)?)));
        self.save.request(ctx, worker, move |worker, _| {
            let worker = &worker.for_write();
            let define = worker.define_types(&binary_id, &text, replace)?;
            let mut applied = None;
            let mut apply_error = None;
            if define.reply.status.stored()
                && let Some((target, ty)) = apply
            {
                // The types are stored whatever the apply does: a failed
                // apply is a warning on the stored write, never its loss.
                match set_type::apply(worker, &binary_id, &target, &ty, None) {
                    Ok((write, _)) => applied = Some((write, ty)),
                    Err(message) => apply_error = Some((ty, message)),
                }
            }
            Ok(Saved {
                define,
                applied,
                apply_error,
            })
        });
    }

    /// Take the save's answer: the types stored, or why not (shown in
    /// the editor, which stays open).
    pub(crate) fn poll_save(&mut self) -> Option<Written> {
        let result = self.save.poll()?;
        self.saving = false;
        let saved = match result {
            Ok(saved) => saved,
            Err(message) => {
                self.save_error = Some(message);
                return None;
            }
        };
        let reply = &saved.define.reply;
        if !reply.status.stored() {
            if reply.needs_replace() {
                self.ask_replace = true;
            }
            self.save_error = match reply.status {
                DefineStatus::Rejected if reply.blocked() => None,
                _ => Some(
                    reply
                        .message
                        .clone()
                        .unwrap_or_else(|| "The server did not store the types.".into()),
                ),
            };
            // The errors show as the layout of this text.
            self.checked = Some((self.key(), Ok(reply.clone())));
            return None;
        }
        let names: Vec<String> = reply.types.iter().map(TypeLayout::title).collect();
        let what = match names.as_slice() {
            [] => "the types".to_owned(),
            [one] => one.clone(),
            [first, rest @ ..] => format!(
                "{first} and {}",
                text::counted(rest.len(), "other", "others")
            ),
        };
        let verb = if reply.status == DefineStatus::Unchanged {
            "Kept"
        } else if matches!(self.mode, Some(EditorMode::Edit { .. })) || self.ask_replace {
            "Replaced"
        } else {
            "Defined"
        };
        let mut steps: Vec<TypeStep> = saved.define.steps;
        let mut revision = saved.define.revision;
        let mut notice = format!("{verb} {what}");
        let mut warning = None;
        let mut global = None;
        if let Some((write, ty)) = saved.applied
            && let Some(target) = &self.then_apply
        {
            notice = format!("{notice}; set {} to {ty}", target.shown());
            match write.reply.status {
                ApplyStatus::Applied | ApplyStatus::Unchanged => {}
                ApplyStatus::Partial => warning = Some(write.reply.explanation()),
                _ => {
                    warning = Some(format!(
                        "{} was not set to {ty}: {}",
                        target.shown(),
                        write.reply.explanation()
                    ))
                }
            }
            if let SetTarget::Global { address, .. } = target {
                global = Some(*address);
            }
            steps.extend(write.steps);
            revision = write.revision.or(revision);
        }
        if let Some((ty, message)) = saved.apply_error
            && let Some(target) = &self.then_apply
        {
            warning = Some(format!("{} was not set to {ty}: {message}", target.shown()));
        }
        if reply.skipped_layouts > 0 {
            let unreadable =
                crate::mcp::tools::malformed_rows(reply.skipped_layouts, "type layout");
            warning = Some(match warning {
                Some(other) => format!("{unreadable} {other}"),
                None => unreadable,
            });
        }
        self.open = false;
        Some(Written {
            binary_id: self.binary_id.clone(),
            label: format!("{verb} {what}"),
            steps,
            revision,
            notice,
            warning,
            global,
        })
    }

    fn title(&self) -> String {
        match &self.mode {
            Some(EditorMode::Edit { kind, name }) => format!("Edit {} {name}", kind.label()),
            _ => "New Type".to_owned(),
        }
    }

    /// The editor, once a frame.
    pub fn window(&mut self, ctx: &egui::Context, worker: &Worker) -> Option<Written> {
        let written = self.poll_save();
        if !self.open {
            return written;
        }
        self.keep_checked(ctx, worker);
        let title = self.title();
        let mut close = false;
        let mut start = false;
        widgets::dialog(title.clone())
            .id(Id::unique("zword.type_editor"))
            .resizable(true)
            .default_size(SIZE)
            .min_width(SIZE[0] * 0.75)
            .show(ctx, |ui| {
                self.escape(ui);
                if widgets::dialog_header(ui, &title) && !self.saving {
                    // × on unsaved text asks first, as Cancel and Escape do.
                    if self.dirty() && !self.confirm_discard {
                        self.confirm_discard = true;
                    } else {
                        close = true;
                    }
                }
                self.intro(ui);
                // Before the field, which would take it as a new line.
                let save_key = !self.confirm_discard
                    && widgets::is_front_dialog(ui)
                    && ui.input_mut(|input| input.consume_shortcut(&SAVE));
                self.text_field(ui);
                self.status(ui);
                let refused = self
                    .layout()
                    .is_some_and(|layout| !layout.refused.is_empty());
                // Applying what is defined needs the layout of this text
                // (it names the type to apply).
                let laid_out = !self.apply_wanted() || self.layout().is_some();
                let can = !self.saving
                    && !self.text.trim().is_empty()
                    && self.error().is_none()
                    && laid_out
                    && (!refused || self.replacing());
                let primary = if self.ask_replace { "Replace" } else { "Save" };
                // The layout scrolls in what the foot (the apply option and
                // the buttons) leaves.
                let buttons_height =
                    3.0 * tokens::S2 + tokens::HAIRLINE + tokens::INTERACT_H + tokens::S1;
                let option_height = if self.then_apply.is_some() {
                    tokens::INTERACT_H + tokens::S1
                } else {
                    0.0
                };
                // Asked to discard, the question takes a line over the foot.
                let question_height = if self.confirm_discard {
                    tokens::INTERACT_H + tokens::S1
                } else {
                    0.0
                };
                let room =
                    (ui.available_height() - buttons_height - option_height - question_height)
                        .max(0.0);
                egui::ScrollArea::vertical()
                    .id_salt("type_layout")
                    .auto_shrink([false, true])
                    .max_height(room)
                    .show(ui, |ui| self.layout_ui(ui));
                self.apply_option(ui);
                // The declaration stays in view while the foot asks whether
                // to discard it.
                if self.confirm_discard {
                    ui.label(text::ui("Discard the unsaved declaration?").color(palette().text));
                    let pressed = ui.scope(|ui| {
                        ui.set_max_height(buttons_height);
                        widgets::dialog_buttons(ui, "Keep Editing", "Discard", true)
                    });
                    match pressed.inner {
                        Some(widgets::DialogButton::Primary) => close = true,
                        Some(widgets::DialogButton::Cancel) => self.confirm_discard = false,
                        None => {}
                    }
                    return;
                }
                let buttons = ui.scope(|ui| {
                    ui.set_max_height(buttons_height);
                    widgets::dialog_buttons(ui, "Cancel", primary, can)
                });
                match buttons
                    .inner
                    .or(save_key.then_some(widgets::DialogButton::Primary))
                {
                    Some(widgets::DialogButton::Primary) if !can => {}
                    Some(widgets::DialogButton::Cancel) if self.dirty() => {
                        self.confirm_discard = true
                    }
                    Some(widgets::DialogButton::Cancel) => close = true,
                    Some(widgets::DialogButton::Primary) => start = true,
                    None => {}
                }
            });
        if start {
            self.start(ctx, worker);
        }
        // A save in flight is never dropped: its answer is the write Undo
        // takes back.
        if close && !self.saving {
            self.close();
        }
        written
    }

    /// Escape: with changes, ask first; without, the header closes it.
    fn escape(&mut self, ui: &mut Ui) {
        if !widgets::is_front_dialog(ui) || self.saving {
            return;
        }
        if self.confirm_discard {
            if ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape)) {
                self.confirm_discard = false;
            }
        } else if self.dirty()
            && ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape))
        {
            self.confirm_discard = true;
        }
    }

    fn intro(&self, ui: &mut Ui) {
        let abi = self
            .last_layout()
            .and_then(|result| result.as_ref().ok())
            .and_then(|reply| reply.abi.clone());
        let save = SAVE;
        let line = match abi {
            Some(abi) => format!(
                "C declarations, laid out for {abi} as you type. Nothing is stored until {}.",
                text::key_hint(save)
            ),
            None => format!(
                "C declarations, laid out as you type. Nothing is stored until {}.",
                text::key_hint(save)
            ),
        };
        ui.label(text::caption(line).color(palette().text_muted));
    }

    fn text_field(&mut self, ui: &mut Ui) {
        let id = ui.make_persistent_id("type_text");
        if self.focus_frames > 0 && !ui.is_sizing_pass() {
            self.focus_frames -= 1;
            ui.memory_mut(|memory| memory.request_focus(id));
        }
        if let Some(at) = self.cursor_to.take() {
            let mut state = TextEditState::load(ui.ctx(), id).unwrap_or_default();
            state
                .cursor
                .set_char_range(Some(CCursorRange::one(CCursor::new(at))));
            state.store(ui.ctx(), id);
            ui.memory_mut(|memory| memory.request_focus(id));
        }
        let error_line = self.error().and_then(|error| error.line);
        let font = text::code_font(ui.style());
        let mut layouter = |ui: &Ui, buffer: &dyn TextBuffer, wrap: f32| -> Arc<Galley> {
            let mut job = marked_job(buffer.as_str(), error_line, font.clone());
            job.wrap.max_width = wrap;
            ui.fonts_mut(|fonts| fonts.layout_job(job))
        };
        let response = ui.add_enabled(
            !self.saving && !self.confirm_discard,
            TextEdit::multiline(&mut self.text)
                .id(id)
                .code_editor()
                .desired_rows(ROWS)
                .desired_width(f32::INFINITY)
                .layouter(&mut layouter),
        );
        if response.has_focus() {
            self.focus_frames = 0;
        }
        if response.changed() {
            self.changed();
        }
    }

    /// Laying out, errors (a click puts the cursor there), warnings and
    /// the refusal that asks to replace.
    fn status(&mut self, ui: &mut Ui) {
        let mut jump = None;
        let pending = self.checking.is_some() || self.edited.is_some();
        match self
            .checked
            .as_ref()
            .map(|((text, _), result)| (text == &self.text, result))
        {
            _ if self.text.trim().is_empty() => {
                ui.label(
                    text::caption("Write a struct, union, enum or typedef.")
                        .color(palette().text_muted),
                );
            }
            Some((_, Err(message))) => {
                crate::overview::error_line(ui, message);
            }
            Some((current, Ok(reply))) => {
                for error in &reply.errors {
                    let line = format!("{} {}", text::BAD_GLYPH, error.text());
                    let response = ui
                        .add(
                            egui::Label::new(text::caption(line).color(palette().bad))
                                .sense(egui::Sense::click()),
                        )
                        .on_hover_text("Click to put the cursor there");
                    if response.clicked() {
                        jump = error.char_index(&self.text);
                    }
                }
                for warning in &reply.warnings {
                    ui.label(
                        text::caption(format!("{} {}", text::WARN_GLYPH, warning.text()))
                            .color(palette().warn),
                    );
                }
                for refused in &reply.refused {
                    ui.label(
                        text::caption(format!(
                            "{} {} {}: {}",
                            text::WARN_GLYPH,
                            refused.kind.label(),
                            refused.name,
                            refused.message
                        ))
                        .color(palette().warn),
                    );
                }
                if (reply.needs_replace() || self.ask_replace)
                    && !matches!(self.mode, Some(EditorMode::Edit { .. }))
                {
                    ui.horizontal(|ui| {
                        let mut replace = self.ask_replace;
                        if ui
                            .checkbox(&mut replace, text::caption("Replace the stored definition"))
                            .changed()
                        {
                            self.ask_replace = replace;
                        }
                    });
                }
                if !reply.prototypes.is_empty() || !reply.variables.is_empty() {
                    ui.label(
                        text::caption(
                            "Prototypes and variables are checked, not stored: apply them with Set Type… (Y).",
                        )
                        .color(palette().text_muted),
                    );
                }
                if reply.errors.is_empty() && reply.refused.is_empty() && current && !pending {
                    ui.label(
                        text::caption(format!(
                            "Laid out {}",
                            text::counted(reply.types.len(), "type", "types")
                        ))
                        .color(palette().ok),
                    );
                }
            }
            None => {}
        }
        if let Some(error) = &self.save_error {
            crate::overview::error_line(ui, error);
        }
        if pending || self.saving {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(text::caption(if self.saving {
                    "Saving…"
                } else {
                    "Laying out…"
                }));
            });
        }
        if jump.is_some() {
            self.cursor_to = jump;
        }
    }

    /// "Then set x0 to struct s *", when the editor was opened from Set
    /// Type.
    fn apply_option(&mut self, ui: &mut Ui) {
        let Some(target) = &self.then_apply else {
            return;
        };
        let ty = self
            .first_defined()
            .and_then(|defined| target.type_for(&defined));
        let label = match &ty {
            Some(ty) => format!("Then set {} to {ty}", target.shown()),
            None => format!("Then set {} to the type defined here", target.shown()),
        };
        ui.checkbox(&mut self.apply_too, text::caption(label));
    }

    /// The layout of every type in the text, from the last check.
    fn layout_ui(&self, ui: &mut Ui) {
        let Some(Ok(reply)) = self.last_layout() else {
            return;
        };
        let stale = self.layout().is_none();
        for (index, layout) in reply.types.iter().enumerate() {
            ui.add_space(tokens::S2);
            ui.horizontal(|ui| {
                ui.label(text::code_bold(layout.title()));
                ui.label(text::caption(layout.summary()).color(palette().text_muted));
            });
            match layout.kind {
                TypeKind::Struct | TypeKind::Union => field_table(ui, index, layout),
                TypeKind::Enum => enum_table(ui, index, layout),
                _ => {
                    if let Some(target) = &layout.target {
                        ui.label(text::code(format!("= {target}")).color(palette().text_muted));
                    }
                }
            }
        }
        if stale && !reply.types.is_empty() {
            ui.label(text::caption("Laid out before the last change.").color(palette().text_weak));
        }
    }
}

/// The text as a layout job in the code font, the line `marked` (1-based)
/// tinted as an error.
pub fn marked_job(source: &str, marked: Option<usize>, font: egui::FontId) -> LayoutJob {
    if source.is_empty() {
        // An empty field still has a line of the code font's height.
        return LayoutJob::simple(String::new(), font, palette().text, f32::INFINITY);
    }
    let mut job = LayoutJob::default();
    for (index, line) in source.split_inclusive('\n').enumerate() {
        let background = if marked == Some(index + 1) {
            palette().bad.gamma_multiply(0.25)
        } else {
            Color32::TRANSPARENT
        };
        job.append(
            line,
            0.0,
            TextFormat {
                font_id: font.clone(),
                color: palette().text,
                background,
                ..Default::default()
            },
        );
    }
    job
}

/// A struct's or union's fields: offset, size, name and type, with a row
/// for each gap.
fn field_table(ui: &mut Ui, index: usize, layout: &TypeLayout) {
    egui::Grid::new(("type_fields", index))
        .num_columns(4)
        .spacing([tokens::S5, tokens::S1])
        .show(ui, |ui| {
            for header in ["Offset", "Size", "Name", "Type"] {
                ui.label(text::caption(header).color(palette().text_muted));
            }
            ui.end_row();
            for row in layout.rows() {
                match row {
                    LayoutRow::Field {
                        index,
                        offset,
                        size,
                    } => {
                        let field = &layout.fields[index];
                        ui.label(text::code(text::addr(offset)));
                        let size = match (field.bits, size) {
                            (Some((bit, width)), _) => format!(":{width} at bit {bit}"),
                            (None, Some(size)) => text::addr(size),
                            (None, None) => String::new(),
                        };
                        ui.label(text::code(size).color(palette().text_muted));
                        ui.label(text::code(&field.name));
                        ui.label(text::code(&field.ty).color(palette().inferred_type));
                    }
                    LayoutRow::Padding { offset, size } => {
                        ui.label(text::code(text::addr(offset)).color(palette().text_weak));
                        ui.label(text::code(text::addr(size)).color(palette().text_weak));
                        ui.label(
                            text::caption(format!("padding, {}", bytes(size)))
                                .color(palette().text_weak),
                        );
                        ui.label("");
                    }
                }
                ui.end_row();
            }
        });
}

/// An enum's enumerators and their values.
fn enum_table(ui: &mut Ui, index: usize, layout: &TypeLayout) {
    egui::Grid::new(("type_enum", index))
        .num_columns(2)
        .spacing([tokens::S5, tokens::S1])
        .show(ui, |ui| {
            for header in ["Name", "Value"] {
                ui.label(text::caption(header).color(palette().text_muted));
            }
            ui.end_row();
            for (name, value) in &layout.enumerators {
                ui.label(text::code(name));
                ui.label(text::code(value.to_string()).color(palette().text_muted));
                ui.end_row();
            }
        });
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn checked(text: &str, reply: serde_json::Value) -> Checked {
        ((text.to_owned(), false), DefineReply::parse(&reply))
    }

    #[test]
    fn the_layout_follows_the_text_it_was_made_for() {
        let mut editor = TypeEditor::default();
        editor.open(
            "b",
            EditorMode::New,
            Some("struct s { uint64_t a; uint64_t b; };".into()),
        );
        assert!(editor.edited.is_some(), "laid out at once");
        assert!(editor.layout().is_none());
        let text = editor.text().to_owned();
        editor.checked = Some(checked(
            &text,
            json!({"status": "checked", "types": [
                {"kind": "struct", "name": "s", "size": 16, "align": 8, "fields": [
                    {"name": "a", "type": "uint64_t", "offset": 0, "size": 8},
                    {"name": "b", "type": "uint64_t", "offset": 8, "size": 8}]}]}),
        ));
        assert_eq!(editor.first_defined().as_deref(), Some("struct s"));
        assert!(editor.error().is_none());
        editor.set_text("struct s { uint64_t a; uint64_t b }");
        assert!(
            editor.layout().is_none(),
            "a change waits for its own layout"
        );
        assert!(editor.last_layout().is_some(), "the old one still shows");
        editor.checked = Some(checked(
            editor.text(),
            json!({"status": "rejected", "errors": [
                {"line": 1, "column": 35, "message": "expected ';' but found '}'"}]}),
        ));
        let error = editor.error().unwrap();
        assert_eq!(
            error.text(),
            "Line 1, column 35: expected ';' but found '}'"
        );
        assert_eq!(error.char_index(editor.text()), Some(34));
    }

    #[test]
    fn the_error_line_is_tinted() {
        let font = egui::FontId::monospace(tokens::CODE);
        let job = marked_job("struct a {\n  int x\n};", Some(2), font.clone());
        assert_eq!(job.sections.len(), 3);
        assert_eq!(job.sections[0].format.background, Color32::TRANSPARENT);
        assert_ne!(job.sections[1].format.background, Color32::TRANSPARENT);
        assert_eq!(job.text, "struct a {\n  int x\n};");
        let job = marked_job("a\n", Some(1), font);
        assert_eq!(job.sections.len(), 1);
        assert_ne!(job.sections[0].format.background, Color32::TRANSPARENT);
    }

    #[test]
    fn an_edit_replaces_and_a_new_type_asks_first() {
        let mut editor = TypeEditor::default();
        editor.open(
            "b",
            EditorMode::Edit {
                kind: TypeKind::Struct,
                name: "conn".into(),
            },
            Some("struct conn {\n    int fd;\n};".into()),
        );
        assert_eq!(editor.title(), "Edit struct conn");
        assert!(!editor.dirty());
        editor.set_text("struct conn {\n    int fd;\n    int flags;\n};");
        assert!(editor.dirty());
        editor.open("b", EditorMode::New, None);
        assert_eq!(editor.text(), TEMPLATE);
        assert_eq!(editor.title(), "New Type");
        editor.apply_to(SetTarget::Local {
            function: 0x10,
            identifier: "v1".into(),
            shown: "v1".into(),
        });
        assert!(editor.apply_too);
    }
}
