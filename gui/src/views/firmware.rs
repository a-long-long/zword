// theme-lint: 0
//! The Open Firmware Image dialog: what the engine inferred from the image,
//! marked as inferred, and the architecture, load base and code ranges to
//! open it with.

use egui::{Context, Id, Key, Ui};

use crate::mcp::firmware::{ARCHS, Choice};
use crate::theme::{DARK, text, tokens, widgets};
use crate::worker::firmware::Probe;

const WIDTH: f32 = 26.0 * tokens::ROW;
/// The label column.
const LABEL_W: f32 = 7.0 * tokens::ROW;
pub const TITLE: &str = "Open Firmware Image";

/// What the user chose and typed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Form {
    /// One of [`ARCHS`]; `None` leaves it to the engine.
    pub arch: Option<&'static str>,
    pub base: String,
    pub code: String,
}

impl Form {
    /// The form filled with an earlier choice.
    pub fn of(choice: &Choice) -> Self {
        Self {
            arch: ARCHS
                .iter()
                .map(|arch| arch.id)
                .find(|id| choice.arch.as_deref() == Some(*id)),
            base: choice.base.clone().unwrap_or_default(),
            code: choice.code.join(" "),
        }
    }

    pub fn choice(&self, takes_code: bool) -> Choice {
        let code = if takes_code { self.code.as_str() } else { "" };
        Choice::typed(self.arch, &self.base, code)
    }

    /// Whether there is an architecture to open the image with.
    fn ready(&self, probe: &Probe) -> bool {
        self.arch.is_some() || probe.inspected.arch.is_some()
    }
}

/// What the dialog shows of its image.
pub struct Image<'a> {
    pub path: &'a std::path::Path,
    /// `None` while the engine reads it.
    pub probe: Option<&'a Result<Probe, String>>,
    /// The view is being made.
    pub opening: bool,
    /// Why the last try to open it failed, in the engine's words.
    pub error: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Cancel,
    Open,
}

pub fn show(ctx: &Context, form: &mut Form, image: &Image<'_>) -> Option<Action> {
    let mut action = None;
    widgets::dialog(TITLE)
        .id(Id::unique("zword.firmware"))
        .default_width(WIDTH)
        .show(ctx, |ui| {
            ui.set_width(WIDTH);
            action = contents(ui, form, image);
        });
    action
}

fn contents(ui: &mut Ui, form: &mut Form, image: &Image<'_>) -> Option<Action> {
    if widgets::dialog_header(ui, TITLE) {
        return Some(Action::Cancel);
    }
    ui.add_space(tokens::S2);
    let name = image.path.file_name().map_or_else(
        || image.path.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    ui.add(egui::Label::new(text::ui(text::display_label(&name))).truncate())
        .on_hover_text(text::display_label(&image.path.display().to_string()));
    ui.add_space(tokens::S3);
    let mut submit = false;
    let mut ready = false;
    match image.probe {
        None => {
            ui.label(text::caption(format!(
                "Reading the image{}",
                text::ELLIPSIS
            )));
        }
        Some(Err(message)) => {
            ui.label(text::ui(message).color(DARK.bad));
        }
        Some(Ok(probe)) => {
            inferred(ui, probe);
            ui.add_space(tokens::S3);
            submit = ui
                .add_enabled_ui(!image.opening, |ui| fields(ui, form, probe))
                .inner;
            ready = form.ready(probe) && !image.opening;
        }
    }
    if let Some(error) = image.error {
        ui.add_space(tokens::S3);
        let response = ui.label(text::ui(error).color(DARK.bad));
        response
            .widget_info(|| egui::WidgetInfo::labeled(egui::accesskit::Role::Alert, true, error));
    }
    let label = if image.opening { "Opening…" } else { "Open" };
    let height = 3.0 * tokens::S2 + tokens::HAIRLINE + tokens::ROW;
    let pressed = ui
        .allocate_ui(egui::vec2(ui.available_width(), height), |ui| {
            widgets::dialog_buttons(ui, "Cancel", label, ready)
        })
        .inner;
    match pressed {
        Some(widgets::DialogButton::Primary) => Some(Action::Open),
        Some(widgets::DialogButton::Cancel) => Some(Action::Cancel),
        None => (submit && ready).then_some(Action::Open),
    }
}

/// What the engine inferred, in the inferred colour.
fn inferred(ui: &mut Ui, probe: &Probe) {
    let read = &probe.inspected;
    ui.horizontal(|ui| {
        ui.label(text::subheader("Image"));
        if read.kind.is_some() || read.arch.is_some() {
            ui.label(text::caption("Inferred").color(DARK.inferred))
                .on_hover_text("Concluded from the image's bytes. The file does not declare it.");
        }
    });
    if let Some(format) = &read.file_format {
        row(ui, "File format", |ui| ui.label(text::ui(format)));
        if read.arch.is_none() {
            ui.label(text::ui(
                "The processor is not known. Choose the architecture.",
            ));
        }
    } else if read.kind.is_none() {
        ui.label(text::ui(
            "Nothing could be inferred. Choose the architecture and the load base.",
        ));
    }
    for (label, value) in [
        ("Format", read.kind.clone()),
        ("Architecture", read.arch.clone()),
        ("Load base", read.base.map(text::addr)),
        ("Confidence", read.confidence.clone()),
    ] {
        if let Some(value) = value {
            row(ui, label, |ui| {
                ui.label(text::code(value).color(DARK.inferred));
            });
        }
    }
    for line in read.evidence.iter().chain(&read.notes) {
        ui.add(egui::Label::new(text::caption(line)).wrap());
    }
}

/// A label column, then `value`.
fn row<R>(ui: &mut Ui, label: &str, value: impl FnOnce(&mut Ui) -> R) -> (Id, R) {
    ui.horizontal(|ui| {
        let label = ui
            .allocate_ui_with_layout(
                egui::vec2(LABEL_W, tokens::ROW),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_width(LABEL_W);
                    ui.label(text::ui(label))
                },
            )
            .inner
            .id;
        (label, value(ui))
    })
    .inner
}

/// The choices. True when Enter was pressed in a field.
fn fields(ui: &mut Ui, form: &mut Form, probe: &Probe) -> bool {
    let mut submit = false;
    let mut field = |ui: &mut Ui, label: &str, id: &str, value: &mut String, hint: &str| {
        let (label, response) = row(ui, label, |ui| {
            ui.add(
                egui::TextEdit::singleline(value)
                    .id_salt(id)
                    .font(text::code_font(ui.style()))
                    .hint_text(hint)
                    .desired_width(f32::INFINITY),
            )
        });
        let response = response.labelled_by(label);
        submit |= response.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
    };
    widgets::subheader(ui, "Open as");
    let leave = match &probe.inspected.arch {
        Some(arch) => format!("As inferred ({arch})"),
        None => "Choose an architecture".to_owned(),
    };
    let shown = |id: Option<&str>| {
        ARCHS
            .iter()
            .find(|arch| Some(arch.id) == id)
            .map_or(leave.as_str(), |arch| arch.label)
    };
    row(ui, "Architecture", |ui| {
        let combo = egui::ComboBox::from_id_salt("firmware_arch")
            .selected_text(text::ui(shown(form.arch)))
            .width(ui.available_width())
            .show_ui(ui, |ui| {
                if probe.inspected.arch.is_some() {
                    ui.selectable_value(&mut form.arch, None, text::ui(&leave));
                }
                for arch in ARCHS {
                    ui.selectable_value(&mut form.arch, Some(arch.id), text::ui(arch.label));
                }
            });
        combo.response.widget_info(|| {
            let mut info =
                egui::WidgetInfo::labeled(egui::accesskit::Role::ComboBox, true, "Architecture");
            info.current_text_value = Some(shown(form.arch).to_owned());
            info
        });
    });
    let hint = match probe.inspected.base {
        Some(base) => format!("{} (inferred)", text::addr(base)),
        None => "0x…".to_owned(),
    };
    field(ui, "Load base", "firmware_base", &mut form.base, &hint);
    note(ui, "The address of the file's first byte, hexadecimal.");
    if probe.takes_code {
        field(
            ui,
            "Code range (optional)",
            "firmware_code",
            &mut form.code,
            "0xSTART:0xEND",
        );
        note(
            ui,
            "Addresses that hold code, the end not included; separate several with spaces. \
             Everything else is data. Empty: the engine infers them.",
        );
    }
    submit
}

/// A remark under a field, in its column.
fn note(ui: &mut Ui, words: &str) {
    row(ui, "", |ui| {
        ui.add(egui::Label::new(text::caption(words)).wrap());
    });
}
