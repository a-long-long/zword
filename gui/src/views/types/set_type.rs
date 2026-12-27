// theme-lint: 0
//! Set Type… (Y): a C type for a pseudocode variable or parameter, a
//! prototype for a function, a type (and name) for a global, written with
//! `apply_type`. And a struct field's rename, written through the type
//! that declares it.
//!
//! A parameter is typed through its function's prototype, read from the
//! pseudocode header with that one parameter changed: the engine shows a
//! declared signature at every use (`p->b`) and at the callers, where a
//! variable type cannot always be scaled. The dialog says which prototype
//! it stores. When the engine rejects the prototype, the parameter is
//! typed as a variable instead.
//!
//! Applied closes the dialog. Partial (stored, but the pseudocode cannot
//! show it), rejected and failed answers stay in it with the engine's own
//! message.

use egui::text::CCursorRange;
use egui::text_edit::TextEditState;
use egui::{Id, Key, Modifiers, TextEdit, Ui};

use super::Written;
use crate::mcp::types::{
    ApplyReply, ApplyRequest, ApplyStatus, ApplyTarget, Prototype, TypeKind, TypeStep,
    is_identifier, is_inferred_name, rename_field,
};
use crate::remote::Remote;
use crate::theme::{palette, text, tokens, widgets};
use crate::worker::Worker;
use crate::worker::types::TypeWrite;

/// Width of the Set Type dialog.
const WIDTH: f32 = 440.0;
/// How many frames a dialog asks for focus until its field has it.
const FOCUS_FRAMES: u8 = 8;
/// Most stored types offered as one-click choices.
const CHOICES: usize = 6;

/// What Set Type applies to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetTarget {
    /// A function's prototype (its header, the function list).
    Signature {
        address: u64,
        name: String,
        /// The prototype it shows now, to start from.
        current: Option<String>,
    },
    /// A parameter, typed through the prototype read from the header.
    Parameter {
        function: u64,
        /// The identifier the engine generated (`x0`).
        identifier: String,
        /// The name the pseudocode shows (a rename).
        shown: String,
        prototype: Prototype,
    },
    /// A local, or a parameter without a readable header.
    Local {
        function: u64,
        identifier: String,
        shown: String,
    },
    Global {
        address: u64,
        name: String,
    },
}

impl SetTarget {
    /// The dialog's title.
    pub fn title(&self) -> String {
        match self {
            SetTarget::Signature { name, .. } => format!("Set Signature of {name}"),
            SetTarget::Parameter { shown, .. } | SetTarget::Local { shown, .. } => {
                format!("Set Type of {shown}")
            }
            SetTarget::Global { name, .. } => format!("Set Type of {name}"),
        }
    }

    /// The item and where it is, for the line under the title.
    pub fn describe(&self) -> String {
        match self {
            SetTarget::Signature { address, .. } => {
                format!("The prototype of the function at {}", text::addr(*address))
            }
            SetTarget::Parameter {
                function, shown, ..
            } => format!(
                "Parameter {shown} of the function at {}",
                text::addr(*function)
            ),
            SetTarget::Local {
                function, shown, ..
            } => format!(
                "Variable {shown} of the function at {}",
                text::addr(*function)
            ),
            SetTarget::Global { address, .. } => format!("The global at {}", text::addr(*address)),
        }
    }

    /// The name the item shows.
    pub fn shown(&self) -> &str {
        match self {
            SetTarget::Signature { name, .. } | SetTarget::Global { name, .. } => name,
            SetTarget::Parameter { shown, .. } | SetTarget::Local { shown, .. } => shown,
        }
    }

    /// The field holds a whole prototype (not a type).
    pub fn takes_prototype(&self) -> bool {
        matches!(self, SetTarget::Signature { .. })
    }

    /// A struct defined for this target is applied as a pointer to it (a
    /// variable) or as itself (a global).
    pub fn type_for(&self, defined: &str) -> Option<String> {
        match self {
            SetTarget::Signature { .. } => None,
            SetTarget::Global { .. } => Some(defined.to_owned()),
            _ => Some(format!("{defined} *")),
        }
    }

    /// The prototype stored for a parameter typed `ty`.
    pub fn prototype_for(&self, ty: &str) -> Option<String> {
        match self {
            SetTarget::Parameter {
                prototype, shown, ..
            } => Some(prototype.with_param_type(shown, ty)?.render()),
            _ => None,
        }
    }

    /// The `apply_type` calls for `text`, in order: a parameter's
    /// prototype first, then the parameter as a variable.
    pub fn requests(&self, text: &str, name: Option<&str>) -> Vec<ApplyRequest> {
        let text = text.trim().to_owned();
        let name = name.map(str::to_owned);
        match self {
            SetTarget::Signature { address, .. } => vec![ApplyRequest {
                target: ApplyTarget::Signature { address: *address },
                text,
                name: None,
            }],
            SetTarget::Parameter {
                function,
                identifier,
                ..
            } => {
                let variable = ApplyRequest {
                    target: ApplyTarget::Variable {
                        function: *function,
                        variable: identifier.clone(),
                    },
                    text: text.clone(),
                    name: None,
                };
                match self.prototype_for(&text) {
                    Some(prototype) => vec![
                        ApplyRequest {
                            target: ApplyTarget::Signature { address: *function },
                            text: prototype,
                            name: None,
                        },
                        variable,
                    ],
                    None => vec![variable],
                }
            }
            SetTarget::Local {
                function,
                identifier,
                ..
            } => vec![ApplyRequest {
                target: ApplyTarget::Variable {
                    function: *function,
                    variable: identifier.clone(),
                },
                text,
                name: None,
            }],
            SetTarget::Global { address, .. } => vec![ApplyRequest {
                target: ApplyTarget::Global { address: *address },
                text,
                name,
            }],
        }
    }

    /// The Undo label and the notice for an applied `text`.
    fn label(&self, text: &str) -> (String, String) {
        match self {
            SetTarget::Signature { name, .. } => (
                format!("Set Signature of {name}"),
                format!("Set the signature of {name}"),
            ),
            other => (
                format!("Set Type of {}", other.shown()),
                format!("Set the type of {} to {}", other.shown(), text.trim()),
            ),
        }
    }

    fn global(&self) -> Option<u64> {
        match self {
            SetTarget::Global { address, .. } => Some(*address),
            _ => None,
        }
    }
}

/// Apply `text` to `target`, trying each of its requests until one is not
/// rejected: the write and the request that made it.
pub fn apply(
    worker: &Worker,
    binary_id: &str,
    target: &SetTarget,
    text: &str,
    name: Option<&str>,
) -> Result<(TypeWrite<ApplyReply>, ApplyRequest), String> {
    let requests = target.requests(text, name);
    let last = requests.len().saturating_sub(1);
    for (index, request) in requests.into_iter().enumerate() {
        let write = worker.apply_type(binary_id, &request)?;
        if write.reply.status != ApplyStatus::Rejected || index == last {
            return Ok((write, request));
        }
    }
    Err("Nothing to apply.".into())
}

/// The write for an applied type, when the engine stored it.
pub fn written(
    binary_id: &str,
    target: &SetTarget,
    text: &str,
    write: &TypeWrite<ApplyReply>,
) -> Option<Written> {
    if !write.reply.status.stored() {
        return None;
    }
    let (label, notice) = target.label(text);
    let warning = match write.reply.status {
        ApplyStatus::Partial => Some(write.reply.explanation()),
        _ => None,
    };
    Some(Written {
        binary_id: binary_id.to_owned(),
        label,
        steps: write.steps.clone(),
        revision: write.revision,
        notice,
        warning,
        global: target.global(),
    })
}

/// What the Set Type dialog asks of the tab.
#[derive(Clone, Debug, PartialEq)]
pub enum SetTypeOutput {
    /// A type was stored.
    Written(Written),
    /// Open the declaration editor, applying what it defines here.
    Define(SetTarget),
}

/// The Set Type dialog.
#[derive(Default)]
pub struct SetTypeDialog {
    open: bool,
    binary_id: String,
    target: Option<SetTarget>,
    text: String,
    original: String,
    /// What the item is declared as now, and where that comes from.
    current: Option<String>,
    /// Stored types offered as choices (`struct conn`).
    choices: Vec<String>,
    apply: Remote<(TypeWrite<ApplyReply>, ApplyRequest)>,
    applying: bool,
    /// The engine's answer that kept the dialog open.
    answer: Option<ApplyReply>,
    /// The prototype the answer was for (a parameter typed through it).
    answered: Option<ApplyRequest>,
    error: Option<String>,
    focus_frames: u8,
    select_all: bool,
}

impl SetTypeDialog {
    pub(crate) fn dirty(&self) -> bool {
        self.open && self.text != self.original
    }

    pub(crate) fn saving(&self) -> bool {
        self.applying
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn target(&self) -> Option<&SetTarget> {
        self.target.as_ref()
    }

    /// The field's text (a test, a launch option).
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Open on `target`, starting from `current` (its type or prototype
    /// now), with `choices` of stored types.
    pub fn open(
        &mut self,
        binary_id: &str,
        target: SetTarget,
        current: Option<String>,
        choices: Vec<String>,
    ) {
        if self.dirty() || self.saving() {
            return;
        }
        self.apply.cancel();
        let text = match &target {
            SetTarget::Signature {
                current: Some(prototype),
                ..
            } => prototype.clone(),
            SetTarget::Signature { name, .. } => format!("void {name}(void)"),
            _ => current.clone().unwrap_or_default(),
        };
        *self = Self {
            open: true,
            binary_id: binary_id.to_owned(),
            target: Some(target),
            original: text.clone(),
            text,
            current,
            choices,
            focus_frames: FOCUS_FRAMES,
            select_all: true,
            ..Self::default()
        };
    }

    pub fn close(&mut self) {
        self.apply.cancel();
        self.open = false;
        self.applying = false;
    }

    /// The field's text replaced (a choice, a test).
    pub fn set_text(&mut self, text: &str) {
        self.text = text.to_owned();
        self.answer = None;
        self.error = None;
    }

    /// Start the write (Apply, Enter).
    pub fn start(&mut self, ctx: &egui::Context, worker: &Worker) {
        let Some(target) = self.target.clone() else {
            return;
        };
        if self.applying || self.text.trim().is_empty() {
            return;
        }
        self.applying = true;
        self.answer = None;
        self.error = None;
        let binary_id = self.binary_id.clone();
        let text = self.text.clone();
        // A global's name is the annotation Rename… (N) writes; the type's
        // own name field would not reach the Globals view or the Changes.
        self.apply.request(ctx, worker, move |worker, _| {
            apply(&worker.for_write(), &binary_id, &target, &text, None)
        });
    }

    /// Take the write's answer: the type stored (and whether the dialog
    /// stays open to show a partial answer).
    pub(crate) fn poll_save(&mut self) -> Option<Written> {
        let result = self.apply.poll()?;
        self.applying = false;
        let target = self.target.clone()?;
        match result {
            Ok((write, request)) => {
                let written = written(&self.binary_id, &target, &self.text, &write);
                match write.reply.status {
                    ApplyStatus::Applied | ApplyStatus::Unchanged => self.open = false,
                    _ => {
                        self.answer = Some(write.reply);
                        self.answered = Some(request);
                    }
                }
                written
            }
            Err(message) => {
                self.error = Some(message);
                None
            }
        }
    }

    /// The dialog, once a frame.
    pub fn window(&mut self, ctx: &egui::Context, worker: &Worker) -> Option<SetTypeOutput> {
        let written = self.poll_save().map(SetTypeOutput::Written);
        if !self.open {
            return written;
        }
        let Some(target) = self.target.clone() else {
            self.open = false;
            return written;
        };
        let mut output = written;
        let mut close = false;
        let mut start = false;
        widgets::dialog(target.title())
            .id(Id::unique("zword.set_type"))
            .min_width(WIDTH)
            .default_width(WIDTH)
            .show(ctx, |ui| {
                ui.set_width(WIDTH);
                if widgets::dialog_header(ui, &target.title()) {
                    close = true;
                }
                ui.label(text::caption(target.describe()).color(palette().text_muted));
                if let Some(current) = &self.current {
                    current_line(ui, current, target.takes_prototype());
                }
                ui.add_space(tokens::S2);
                let enter = self.fields(ui, &target);
                if !self.choices.is_empty() && !target.takes_prototype() {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(text::caption("Stored:").color(palette().text_muted));
                        for choice in self.choices.iter().take(CHOICES).cloned().collect::<Vec<_>>() {
                            let ty = target.type_for(&choice).unwrap_or(choice);
                            if ui.add(widgets::small_action(&ty)).clicked() {
                                self.set_text(&ty);
                            }
                        }
                    });
                }
                if let Some(prototype) = target.prototype_for(&self.text) {
                    ui.label(
                        text::caption(format!("Stored as the signature: {prototype}"))
                            .color(palette().text_muted),
                    )
                    .on_hover_text(
                        "A declared signature shows the parameter's type at every use and at the callers. If the engine rejects it, the parameter is typed as a variable.",
                    );
                }
                self.answer_ui(ui);
                ui.horizontal(|ui| {
                    if !target.takes_prototype()
                        && ui
                            .add_enabled(!self.applying, widgets::small_action("Define a Type…"))
                            .on_hover_text("Write a struct in C and apply it here")
                            .clicked()
                    {
                        output = Some(SetTypeOutput::Define(target.clone()));
                        close = true;
                    }
                    if self.applying {
                        ui.spinner();
                        ui.label(text::caption("Applying…"));
                    }
                });
                let can = !self.applying && !self.text.trim().is_empty();
                let cancel = if self.answer.as_ref().is_some_and(|a| a.status.stored()) {
                    "Close"
                } else {
                    "Cancel"
                };
                match buttons(ui, cancel, "Apply", can) {
                    Some(widgets::DialogButton::Cancel) => close = true,
                    Some(widgets::DialogButton::Primary) => start = true,
                    None if enter && can => start = true,
                    None => {}
                }
            });
        if start {
            self.start(ctx, worker);
        }
        // A write in flight is never dropped: its answer is what Undo
        // takes back and what the views read again.
        if close && !self.applying {
            self.close();
        }
        output
    }

    /// The type (or prototype) field and a global's name. True when Enter
    /// was pressed in a field.
    fn fields(&mut self, ui: &mut Ui, target: &SetTarget) -> bool {
        let code = text::code_font(ui.style());
        let label = if target.takes_prototype() {
            "Prototype"
        } else {
            "Type"
        };
        widgets::subheader(ui, label);
        let id = ui.make_persistent_id("set_type_text");
        self.focus(ui, id);
        let hint = if target.takes_prototype() {
            "int name(char *path, int flags)"
        } else {
            "struct conn *"
        };
        let field = ui.add_enabled(
            !self.applying,
            TextEdit::singleline(&mut self.text)
                .id(id)
                .font(code.clone())
                .hint_text(text::code(hint).color(palette().text_weak))
                .desired_width(f32::INFINITY),
        );
        if field.has_focus() && !self.select_all {
            self.focus_frames = 0;
        }
        if field.changed() {
            self.answer = None;
            self.error = None;
        }
        field.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter))
    }

    /// Focus the field (all selected) once it can take the keyboard.
    fn focus(&mut self, ui: &Ui, id: Id) {
        if self.focus_frames == 0 || ui.is_sizing_pass() {
            return;
        }
        if std::mem::take(&mut self.select_all) {
            let mut state = TextEditState::load(ui.ctx(), id).unwrap_or_default();
            state
                .cursor
                .set_char_range(Some(CCursorRange::select_all_str(&self.text)));
            state.store(ui.ctx(), id);
        }
        self.focus_frames -= 1;
        ui.memory_mut(|memory| memory.request_focus(id));
    }

    /// The answer that kept the dialog open, in the engine's words.
    fn answer_ui(&self, ui: &mut Ui) {
        if let Some(error) = &self.error {
            crate::overview::error_line(ui, error);
        }
        let Some(answer) = &self.answer else {
            return;
        };
        let color = match answer.status {
            ApplyStatus::Partial | ApplyStatus::Unchanged => palette().warn,
            _ => palette().bad,
        };
        let glyph = match answer.status {
            ApplyStatus::Partial => text::WARN_GLYPH,
            _ => text::BAD_GLYPH,
        };
        ui.add_space(tokens::S2);
        ui.label(
            text::caption(format!(
                "{glyph} {}: {}",
                answer.status.label(),
                answer.explanation()
            ))
            .color(color),
        );
        if answer.status == ApplyStatus::Partial {
            ui.label(
                text::caption(format!(
                    "The type is stored; Undo ({}) takes it back.",
                    crate::shortcuts::native(crate::shortcuts::UNDO)
                ))
                .color(palette().text_muted),
            );
        }
        if let Some(request) = &self.answered
            && let ApplyTarget::Variable { variable, .. } = &request.target
            && matches!(self.target, Some(SetTarget::Parameter { .. }))
        {
            ui.label(
                text::caption(format!(
                    "The engine rejected the prototype; {variable} was typed as a variable."
                ))
                .color(palette().text_muted),
            );
        }
    }
}

/// A dialog's button row at its own height (it lays out right to left,
/// which would otherwise take the rest of the window).
fn buttons(
    ui: &mut Ui,
    cancel: &str,
    primary: &str,
    enabled: bool,
) -> Option<widgets::DialogButton> {
    ui.scope(|ui| {
        ui.set_max_height(3.0 * tokens::S2 + tokens::HAIRLINE + tokens::INTERACT_H + tokens::S1);
        widgets::dialog_buttons(ui, cancel, primary, enabled)
    })
    .inner
}

/// "Now uint64_t" (or the prototype), marked Inferred when it names the
/// decompiler's own struct.
fn current_line(ui: &mut Ui, current: &str, prototype: bool) {
    ui.horizontal_wrapped(|ui| {
        let lead = if prototype { "Shown as" } else { "Now" };
        ui.label(text::caption(lead).color(palette().text_muted));
        ui.label(text::code(current));
        if let Some((_, name)) = crate::mcp::types::struct_name(current)
            && is_inferred_name(&name)
        {
            ui.label(text::caption("Inferred").color(palette().inferred)).on_hover_text(
                "The decompiler inferred this struct from the accesses in the code; it is not stored.",
            );
        }
    });
}

// ---- Field rename -------------------------------------------------------------

/// The decompiler's own struct a field belongs to: its block in the
/// pseudocode and the variable that points to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InferredStruct {
    pub block: String,
    pub function: u64,
    pub identifier: String,
    pub shown: String,
}

/// What a field rename edits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldTarget {
    pub kind: TypeKind,
    /// The struct's name.
    pub name: String,
    pub field: String,
    /// Set when the struct is the decompiler's, not a stored one.
    pub inferred: Option<InferredStruct>,
}

impl FieldTarget {
    /// The C text that defines the struct with the field renamed, under
    /// `struct_name` (an inferred struct is stored under a name of the
    /// user's).
    pub fn inferred_text(&self, struct_name: &str, new_field: &str) -> Option<String> {
        let inferred = self.inferred.as_ref()?;
        let keyword = self.kind.label();
        let opening = format!("{keyword} {} {{", self.name);
        let block = inferred
            .block
            .replacen(&opening, &format!("{keyword} {struct_name} {{"), 1);
        rename_field(&block, &self.field, new_field)
    }
}

/// The field rename dialog.
#[derive(Default)]
pub struct FieldRename {
    open: bool,
    binary_id: String,
    target: Option<FieldTarget>,
    new_name: String,
    /// The name an inferred struct is stored under.
    struct_name: String,
    save: Remote<(TypeWrite<()>, Option<String>)>,
    saving: bool,
    error: Option<String>,
    focus_frames: u8,
    select_all: bool,
}

impl FieldRename {
    pub(crate) fn dirty(&self) -> bool {
        self.open
            && self.target.as_ref().is_some_and(|target| {
                self.new_name != target.field || self.struct_name != target.name
            })
    }

    pub(crate) fn saving(&self) -> bool {
        self.saving
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn target(&self) -> Option<&FieldTarget> {
        self.target.as_ref()
    }

    pub fn open(&mut self, binary_id: &str, target: FieldTarget) {
        if self.dirty() || self.saving() {
            return;
        }
        self.save.cancel();
        *self = Self {
            open: true,
            binary_id: binary_id.to_owned(),
            new_name: target.field.clone(),
            struct_name: target.name.clone(),
            target: Some(target),
            focus_frames: FOCUS_FRAMES,
            select_all: true,
            ..Self::default()
        };
    }

    pub fn close(&mut self) {
        self.save.cancel();
        self.open = false;
        self.saving = false;
    }

    /// The new name typed (a test).
    pub fn set_name(&mut self, name: &str) {
        self.new_name = name.to_owned();
    }

    fn valid(&self) -> bool {
        let target = self.target.as_ref();
        is_identifier(self.new_name.trim())
            && target.is_some_and(|t| t.field != self.new_name.trim() || t.inferred.is_some())
            && (target.is_some_and(|t| t.inferred.is_none())
                || is_identifier(self.struct_name.trim()))
    }

    /// Start the write (Save).
    pub fn start(&mut self, ctx: &egui::Context, worker: &Worker) {
        let Some(target) = self.target.clone() else {
            return;
        };
        if self.saving || !self.valid() {
            return;
        }
        self.saving = true;
        self.error = None;
        let binary_id = self.binary_id.clone();
        let new_name = self.new_name.trim().to_owned();
        let struct_name = self.struct_name.trim().to_owned();
        self.save.request(ctx, worker, move |worker, current| {
            rename(
                &worker.for_write(),
                &binary_id,
                &target,
                &new_name,
                &struct_name,
                current,
            )
        });
    }

    pub(crate) fn poll_save(&mut self) -> Option<Written> {
        let result = self.save.poll()?;
        self.saving = false;
        let target = self.target.clone()?;
        match result {
            Ok((write, warning)) => {
                self.open = false;
                let new_name = self.new_name.trim();
                Some(Written {
                    binary_id: self.binary_id.clone(),
                    label: format!("Rename Field {}", target.field),
                    steps: write.steps,
                    revision: write.revision,
                    notice: format!(
                        "Renamed {}.{} to {new_name}",
                        if target.inferred.is_some() {
                            self.struct_name.trim()
                        } else {
                            &target.name
                        },
                        target.field
                    ),
                    warning,
                    global: None,
                })
            }
            Err(message) => {
                self.error = Some(message);
                None
            }
        }
    }

    /// The dialog, once a frame.
    pub fn window(&mut self, ctx: &egui::Context, worker: &Worker) -> Option<Written> {
        let written = self.poll_save();
        if !self.open {
            return written;
        }
        let Some(target) = self.target.clone() else {
            self.open = false;
            return written;
        };
        let title = format!("Rename Field {}", target.field);
        let mut close = false;
        let mut start = false;
        widgets::dialog(title.clone())
            .id(Id::unique("zword.field_rename"))
            .min_width(WIDTH)
            .default_width(WIDTH)
            .show(ctx, |ui| {
                ui.set_width(WIDTH);
                if widgets::dialog_header(ui, &title) {
                    close = true;
                }
                let code = text::code_font(ui.style());
                match &target.inferred {
                    None => {
                        ui.label(
                            text::caption(format!(
                                "A field of {} {}. The struct is stored again with the field renamed; every function that uses it shows the new name.",
                                target.kind.label(),
                                target.name
                            ))
                            .color(palette().text_muted),
                        );
                    }
                    Some(inferred) => {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(text::code(format!("{} {}", target.kind.label(), target.name)));
                            ui.label(text::caption("Inferred").color(palette().inferred));
                        });
                        ui.label(
                            text::caption(format!(
                                "The decompiler inferred this struct; it is not stored. Saving stores it under the name below with the field renamed, and sets {} to point to it.",
                                inferred.shown
                            ))
                            .color(palette().text_muted),
                        );
                        ui.add_space(tokens::S2);
                        widgets::subheader(ui, "Struct name");
                        ui.add_enabled(
                            !self.saving,
                            TextEdit::singleline(&mut self.struct_name)
                                .id(ui.make_persistent_id("field_struct"))
                                .font(code.clone())
                                .desired_width(f32::INFINITY),
                        );
                    }
                }
                ui.add_space(tokens::S2);
                widgets::subheader(ui, "Field name");
                let id = ui.make_persistent_id("field_name");
                if self.focus_frames > 0 && !ui.is_sizing_pass() {
                    if std::mem::take(&mut self.select_all) {
                        let mut state = TextEditState::load(ui.ctx(), id).unwrap_or_default();
                        state
                            .cursor
                            .set_char_range(Some(CCursorRange::select_all_str(&self.new_name)));
                        state.store(ui.ctx(), id);
                    }
                    self.focus_frames -= 1;
                    ui.memory_mut(|memory| memory.request_focus(id));
                }
                let field = ui.add_enabled(
                    !self.saving,
                    TextEdit::singleline(&mut self.new_name)
                        .id(id)
                        .font(code)
                        .desired_width(f32::INFINITY),
                );
                if field.has_focus() && !self.select_all {
                    self.focus_frames = 0;
                }
                let enter = field.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
                if !self.new_name.trim().is_empty() && !is_identifier(self.new_name.trim()) {
                    ui.label(text::caption("A field name is a C identifier.").color(palette().warn));
                }
                if let Some(error) = &self.error {
                    crate::overview::error_line(ui, error);
                }
                if self.saving {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(text::caption("Saving…"));
                    });
                }
                let can = !self.saving && self.valid();
                match buttons(ui, "Cancel", "Save", can) {
                    Some(widgets::DialogButton::Cancel) => close = true,
                    Some(widgets::DialogButton::Primary) => start = true,
                    None if enter && can => start = true,
                    None => {}
                }
                if widgets::is_front_dialog(ui)
                    && ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape))
                {
                    close = true;
                }
            });
        if start {
            self.start(ctx, worker);
        }
        if close && !self.saving {
            self.close();
        }
        written
    }
}

/// Rename a field through its type: a stored struct is read, renamed and
/// stored again (replacing it); an inferred one is stored under
/// `struct_name` and applied to its variable. The steps written and the
/// engine's warning, if the apply was partial.
fn rename(
    worker: &Worker,
    binary_id: &str,
    target: &FieldTarget,
    new_name: &str,
    struct_name: &str,
    current: &dyn Fn() -> bool,
) -> Result<(TypeWrite<()>, Option<String>), String> {
    let (text, replace) = match &target.inferred {
        None => {
            let row = worker
                .read_definition(binary_id, &target.name, current)?
                .ok_or_else(|| {
                    format!(
                        "{} {} is not a stored type, so its fields cannot be renamed here.",
                        target.kind.label(),
                        target.name
                    )
                })?;
            let decl = row
                .decl
                .ok_or("The server did not return its declaration.")?;
            let renamed = rename_field(&decl, &target.field, new_name).ok_or_else(|| {
                format!(
                    "{} {} has no field {}.",
                    target.kind.label(),
                    target.name,
                    target.field
                )
            })?;
            (renamed, true)
        }
        Some(_) => (
            target
                .inferred_text(struct_name, new_name)
                .ok_or_else(|| format!("The inferred struct has no field {}.", target.field))?,
            false,
        ),
    };
    let defined = worker.define_types(binary_id, &text, replace)?;
    if !defined.reply.status.stored() {
        let reason = defined
            .reply
            .errors
            .first()
            .map(|error| error.text())
            .or_else(|| {
                defined
                    .reply
                    .refused
                    .first()
                    .map(|r| format!("{} {}: {}", r.kind.label(), r.name, r.message))
            })
            .or(defined.reply.message.clone())
            .unwrap_or_else(|| "The server did not store the type.".into());
        return Err(reason);
    }
    let mut steps: Vec<TypeStep> = defined.steps;
    let mut revision = defined.revision;
    let mut warning = None;
    if let Some(inferred) = &target.inferred {
        let request = ApplyRequest {
            target: ApplyTarget::Variable {
                function: inferred.function,
                variable: inferred.identifier.clone(),
            },
            text: format!("{} {struct_name} *", target.kind.label()),
            name: None,
        };
        let applied = worker.apply_type(binary_id, &request)?;
        match applied.reply.status {
            ApplyStatus::Applied | ApplyStatus::Unchanged => {}
            ApplyStatus::Partial => warning = Some(applied.reply.explanation()),
            _ => {
                warning = Some(format!(
                    "The struct was stored, but {} was not set to it: {}",
                    inferred.shown,
                    applied.reply.explanation()
                ))
            }
        }
        steps.extend(applied.steps);
        revision = applied.revision.or(revision);
    }
    Ok((
        TypeWrite {
            reply: (),
            steps,
            revision,
        },
        warning,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parameter() -> SetTarget {
        SetTarget::Parameter {
            function: 0x1000007f4,
            identifier: "x0".into(),
            shown: "x0".into(),
            prototype: Prototype::parse("uint64_t sub_1000007f4(uint64_t x0, uint64_t x1) {")
                .unwrap(),
        }
    }

    #[test]
    fn a_parameter_is_typed_through_its_prototype_then_as_a_variable() {
        let target = parameter();
        let requests = target.requests(" struct s * ", None);
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].target,
            ApplyTarget::Signature {
                address: 0x1000007f4
            }
        );
        assert_eq!(
            requests[0].text,
            "uint64_t sub_1000007f4(struct s *x0, uint64_t x1)"
        );
        assert_eq!(
            requests[1].target,
            ApplyTarget::Variable {
                function: 0x1000007f4,
                variable: "x0".into()
            }
        );
        assert_eq!(requests[1].text, "struct s *");
        assert_eq!(target.title(), "Set Type of x0");
        assert_eq!(target.type_for("struct s").as_deref(), Some("struct s *"));
        let (label, notice) = target.label("struct s *");
        assert_eq!(label, "Set Type of x0");
        assert_eq!(notice, "Set the type of x0 to struct s *");
    }

    #[test]
    fn locals_globals_and_signatures_take_one_request() {
        let local = SetTarget::Local {
            function: 0x10,
            identifier: "v1".into(),
            shown: "count".into(),
        };
        let requests = local.requests("int", None);
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].target,
            ApplyTarget::Variable {
                function: 0x10,
                variable: "v1".into()
            }
        );
        let global = SetTarget::Global {
            address: 0x20,
            name: "g_20".into(),
        };
        let requests = global.requests("uint32_t", Some("f_reverse"));
        assert_eq!(requests[0].name.as_deref(), Some("f_reverse"));
        assert_eq!(global.type_for("struct s").as_deref(), Some("struct s"));
        assert_eq!(global.global(), Some(0x20));
        let signature = SetTarget::Signature {
            address: 0x30,
            name: "f".into(),
            current: None,
        };
        assert!(signature.takes_prototype());
        assert_eq!(signature.type_for("struct s"), None);
        assert_eq!(
            signature.requests("int f(void)", None)[0].text,
            "int f(void)"
        );
    }

    #[test]
    fn a_dialog_opens_on_what_the_item_shows() {
        let mut dialog = SetTypeDialog::default();
        dialog.open(
            "b",
            SetTarget::Global {
                address: 0x20,
                name: "g_20".into(),
            },
            Some("uint8_t".into()),
            vec!["struct s".into()],
        );
        assert!(dialog.is_open());
        assert_eq!(dialog.text(), "uint8_t");
        dialog.open(
            "b",
            SetTarget::Signature {
                address: 0x30,
                name: "f".into(),
                current: None,
            },
            None,
            Vec::new(),
        );
        assert_eq!(dialog.text(), "void f(void)");
    }

    #[test]
    fn a_write_in_flight_keeps_the_dialog() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let (worker, _events) = Worker::new(|| {});
        let mut dialog = SetTypeDialog::default();
        dialog.open(
            "b",
            SetTarget::Global {
                address: 0x20,
                name: "g_20".into(),
            },
            None,
            Vec::new(),
        );
        let frame = |dialog: &mut SetTypeDialog, escape: bool| {
            let mut input = egui::RawInput::default();
            if escape {
                input.events.push(egui::Event::Key {
                    key: Key::Escape,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                });
            }
            let mut output = ctx.run_ui(input, |ui| {
                dialog.window(ui.ctx(), &worker);
            });
            output.textures_delta.clear();
        };
        frame(&mut dialog, false);
        frame(&mut dialog, false);
        dialog.applying = true;
        // Escape (the header's close) while the write is out.
        frame(&mut dialog, true);
        assert!(dialog.is_open(), "its answer is still to be recorded");
        dialog.applying = false;
        frame(&mut dialog, true);
        assert!(!dialog.is_open());
    }

    #[test]
    fn written_records_a_stored_answer_and_its_partial_message() {
        let write = |status: ApplyStatus, message: Option<&str>| TypeWrite {
            reply: ApplyReply {
                status,
                message: message.map(str::to_owned),
                errors: Vec::new(),
                revision: Some(3),
                entry: None,
                shown: None,
            },
            steps: Vec::new(),
            revision: Some(3),
        };
        let target = parameter();
        let applied = written(
            "b",
            &target,
            "struct s *",
            &write(ApplyStatus::Applied, None),
        )
        .unwrap();
        assert_eq!(applied.warning, None);
        assert_eq!(applied.revision, Some(3));
        let partial = written(
            "b",
            &target,
            "struct s *",
            &write(ApplyStatus::Partial, Some("decompile does not show it")),
        )
        .unwrap();
        assert_eq!(
            partial.warning.as_deref(),
            Some("Decompile does not show it")
        );
        assert_eq!(
            written("b", &target, "x", &write(ApplyStatus::Rejected, None)),
            None
        );
    }

    #[test]
    fn an_inferred_struct_is_stored_under_a_new_name_with_the_field_renamed() {
        let target = FieldTarget {
            kind: TypeKind::Struct,
            name: "s_1000007f4_1".into(),
            field: "field_20".into(),
            inferred: Some(InferredStruct {
                block:
                    "struct s_1000007f4_1 {\n    uint8_t pad_0[0x20];\n    uint64_t field_20;\n};"
                        .into(),
                function: 0x1000007f4,
                identifier: "v1".into(),
                shown: "v1".into(),
            }),
        };
        let text = target.inferred_text("stat_times", "mtime").unwrap();
        assert_eq!(
            text,
            "struct stat_times {\n    uint8_t pad_0[0x20];\n    uint64_t mtime;\n};"
        );
        let mut dialog = FieldRename::default();
        dialog.open("b", target);
        assert!(dialog.valid(), "an inferred struct may keep the field name");
        dialog.set_name("not valid");
        assert!(!dialog.valid());
        dialog.set_name("mtime");
        dialog.struct_name = String::new();
        assert!(!dialog.valid(), "it needs a struct name");
    }
}
