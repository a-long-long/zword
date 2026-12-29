// theme-lint: 0
//! The toolbar, the function heading, analysis controls and the centre
//! shown before a function is open: the file summary, the loading line and
//! the failure panel for a file the engine cannot analyze.
//!
//! - Every toolbar and heading action is `widgets::action_with_hint`: its
//!   shortcut on hover and, when disabled, why. Labels come from
//!   [`crate::labels`]. Back and Forward are green arrows
//!   (`widgets::nav_arrow`) with the same hints; a right-click or the ▾
//!   beside each lists its history, and a pick jumps there.
//! - A finished analysis is a CAPTION status, not a disabled button:
//!   "Analyzed · 131 complete · 2 partial".
//! - [`Tab::can_analyze`] says whether Analyze would start anything; the
//!   toolbar and the menus both read it.

use super::nav::{HISTORY_MENU, HistoryEntry};
use super::*;
use crate::labels;
use crate::theme::{palette, text, tokens, widgets};
use file_summary::{FailureAction, FileBytes};

/// Width of the analysis progress bar in the toolbar.
const PROGRESS_W: f32 = 150.0;

/// State of the toolbar, the heading and the pre-function centre, a field
/// of [`Tab`].
#[derive(Debug, Default)]
pub(super) struct HeadingState {
    /// Window commands asked for by this tab's panels (Show Log, Close
    /// Tab), taken by the app with [`Tab::take_commands`].
    commands: Vec<Command>,
    /// What View Bytes read from the failed file, and for which path.
    bytes: Option<(PathBuf, Result<FileBytes, String>)>,
}

/// "131 complete · 2 partial", with unsupported and failed counts only
/// when there are any.
pub(crate) fn totals_text([complete, partial, unsupported, failed]: [u64; 4]) -> String {
    if crate::i18n::is_chinese() {
        let mut text = format!(
            "{} 完整 · {} 部分",
            text::grouped(complete),
            text::grouped(partial)
        );
        if unsupported > 0 {
            text.push_str(&format!(" · {} 不支持", text::grouped(unsupported)));
        }
        if failed > 0 {
            text.push_str(&format!(" · {} 失败", text::grouped(failed)));
        }
        return text;
    }
    let mut text = format!(
        "{} complete · {} partial",
        text::grouped(complete),
        text::grouped(partial)
    );
    if unsupported > 0 {
        text.push_str(&format!(" · {} unsupported", text::grouped(unsupported)));
    }
    if failed > 0 {
        text.push_str(&format!(" · {} failed", text::grouped(failed)));
    }
    text
}

/// Every count, for the tooltip.
fn totals_tip([complete, partial, unsupported, failed]: [u64; 4]) -> String {
    if crate::i18n::is_chinese() {
        return format!(
            "{} 完整 · {} 部分 · {} 不支持 · {} 失败",
            text::grouped(complete),
            text::grouped(partial),
            text::grouped(unsupported),
            text::grouped(failed)
        );
    }
    format!(
        "{} complete · {} partial · {} unsupported · {} failed",
        text::grouped(complete),
        text::grouped(partial),
        text::grouped(unsupported),
        text::grouped(failed)
    )
}

/// The status after an analysis stopped, in one run: "Analyzed · 131
/// complete · 2 partial", "Analysis canceled · …", "Analysis paused · time
/// budget · …".
pub(crate) fn finished_text(reason: &str, totals: Option<[u64; 4]>) -> String {
    let mut text = if crate::i18n::is_chinese() {
        match reason {
            "finished" => "已分析".to_owned(),
            "cancelled" | "canceled" => "分析已取消".to_owned(),
            other => format!("分析已暂停 · {}", other.replace('_', " ")),
        }
    } else {
        match reason {
            "finished" => "Analyzed".to_owned(),
            "cancelled" | "canceled" => "Analysis canceled".to_owned(),
            other => format!("Analysis paused · {}", other.replace('_', " ")),
        }
    };
    if let Some(totals) = totals {
        text.push_str(" · ");
        text.push_str(&totals_text(totals));
    }
    text
}

/// A container format as people write it ("macho" is "Mach-O"); names
/// the engine adds later pass through.
pub(crate) fn format_name(format: &str) -> String {
    match format.to_ascii_lowercase().as_str() {
        "macho" | "mach-o" | "mach_o" => "Mach-O".to_owned(),
        "elf" => "ELF".to_owned(),
        "pe" | "pe32" => "PE".to_owned(),
        "pe32+" | "pe64" => "PE32+".to_owned(),
        "coff" => "COFF".to_owned(),
        "wasm" | "webassembly" => "WebAssembly".to_owned(),
        "dex" => "DEX".to_owned(),
        "jvm" | "class" => "JVM class".to_owned(),
        _ => format.to_owned(),
    }
}

/// Progress of a running analysis: "12 of 133 functions".
pub(crate) fn running_text(done: u64, total: u64) -> String {
    if crate::i18n::is_chinese() {
        return format!(
            "{} 个函数",
            text::progress(done as usize, Some(total as usize))
        );
    }
    format!(
        "{} functions",
        text::progress(done as usize, Some(total as usize))
    )
}

impl Tab {
    /// Why the document commands (Go to, Quick Open, Analyze) cannot run,
    /// or `None` when they can.
    fn document_unavailable(&self) -> Option<&'static str> {
        if self.failed() {
            return Some("Zword cannot analyze this file");
        }
        if self.binary_id().is_some() {
            return None;
        }
        if self.loading() || self.dormant.is_some() {
            Some("The file is still opening")
        } else if self.session.attached {
            Some("The session has no file open")
        } else {
            Some("No file is open")
        }
    }

    /// Why Analyze cannot start now, or `None` when it can.
    pub fn analyze_unavailable(&self) -> Option<&'static str> {
        if let Some(reason) = self.document_unavailable() {
            return Some(reason);
        }
        if self.analysis.is_some() {
            return Some("Analysis is running");
        }
        let finished = matches!(
            self.analysis_progress.as_ref().map(|p| &p.outcome),
            Some(Outcome::Finished(reason)) if reason == "finished"
        );
        if finished && self.analysis_error.is_none() {
            return Some("This file is analyzed");
        }
        None
    }

    /// Whether Analyze would start (or resume, or retry) an analysis: a
    /// file the engine opened, no analysis running and not already done.
    /// The toolbar's Analyze and the File menu's both follow it.
    pub fn can_analyze(&self) -> bool {
        self.analyze_unavailable().is_none()
    }

    /// Window commands this tab's panels asked for since the last call.
    pub fn take_commands(&mut self) -> Vec<Command> {
        std::mem::take(&mut self.heading.commands)
    }

    fn request(&mut self, ctx: &egui::Context, command: Command) {
        self.heading.commands.push(command);
        ctx.request_repaint();
    }

    /// Rows for the summary shown before a function is selected. Asks the
    /// engine once per binary for its format and architecture.
    pub(super) fn file_summary_rows(&mut self, ctx: &egui::Context) -> Vec<file_summary::Row> {
        use file_summary::{Row, Tone};
        let mut rows = Vec::new();
        let Some(binary) = self.state.binary.as_ref() else {
            return rows;
        };
        if let Some(id) = binary.binary_id.clone() {
            if let Some(result) = self.image_remote.poll()
                && let Some((for_id, _)) = &self.image_line
            {
                self.image_line = Some((for_id.clone(), result));
            }
            if self
                .image_line
                .as_ref()
                .is_none_or(|(for_id, _)| *for_id != id)
                && !binary.loading
                && self.firmware.is_none()
            {
                self.image_line = Some((id.clone(), Err(String::new())));
                let request = id.clone();
                self.image_remote
                    .request(ctx, &self.worker, move |worker, current| {
                        let reply = worker.call(
                            "inspect_artifact",
                            serde_json::json!({ "binary_id": request, "limit": 1 }),
                            current,
                        )?;
                        let summary = crate::overview::Summary::parse(&reply)?;
                        let format = summary.format.map(|format| format_name(&format));
                        let parts: Vec<String> = [format, summary.architecture]
                            .into_iter()
                            .flatten()
                            .collect();
                        Ok(if parts.is_empty() {
                            "Not reported".to_owned()
                        } else {
                            parts.join(" · ")
                        })
                    });
            }
        }
        let binary = self.state.binary.as_ref().expect("checked above");
        let format = match self.image_line.as_ref().map(|(_, result)| result) {
            // The image declares nothing: say what it was opened as.
            _ if self.firmware.is_some() => {
                Row::new("Format", "Raw firmware image").tip("Opened with Open Firmware Image…")
            }
            Some(Ok(line)) => Row::new("Format", line.clone()).tip("Observed by the engine"),
            Some(Err(error)) if !error.is_empty() => {
                let error = text::error_text(error);
                Row::new("Format", "Unavailable")
                    .tip(error.detail.unwrap_or(error.message))
                    .tone(Tone::Muted)
            }
            _ if self.image_remote.pending() => {
                Row::new("Format", format!("Reading{}", text::ELLIPSIS)).tone(Tone::Muted)
            }
            _ => Row::new("Format", "—").tone(Tone::Muted),
        };
        rows.push(format);
        if let Some(choice) = &self.firmware {
            rows.push(Row::new("Opened as", choice.describe()).tip(
                "Chosen when the image was opened, or inferred. The image does not declare it.",
            ));
        }
        if !self.session.attached
            && let Ok(meta) = std::fs::metadata(&binary.path)
            && meta.is_file()
        {
            rows.push(
                Row::new("Size", file_summary::size_label(meta.len()))
                    .tip(binary.path.display().to_string()),
            );
        }
        let functions = if binary.loading {
            Row::new(
                "Functions",
                format!(
                    "Listing{} {}",
                    text::ELLIPSIS,
                    text::grouped(binary.functions.len() as u64)
                ),
            )
            .tone(Tone::Muted)
        } else if let Some(error) = &binary.error {
            Row::new("Functions", "Not listed")
                .tip(file_summary::failure_reason(error))
                .tone(Tone::Bad)
        } else {
            let count = binary.total.unwrap_or(binary.functions.len());
            let mut row = Row::new(
                "Functions",
                format!(
                    "{} · {}",
                    text::counted(count, "function", "functions"),
                    text::sentence_case(&format!("{} index", binary.index_status().label()))
                ),
            );
            if !matches!(
                binary.index_status(),
                crate::mcp::tools::Status::Complete | crate::mcp::tools::Status::Missing
            ) || !binary.partial_reasons.is_empty()
                || !binary.index.warnings.is_empty()
            {
                row = row
                    .tip(crate::views::function_list::index_tip(binary))
                    .tone(Tone::Warn);
            }
            row
        };
        rows.push(functions);
        let (analysis, tone) = self.analysis_line();
        rows.push(Row::new("Analysis", analysis).tone(tone));
        rows.push(match self.agents_here {
            0 => Row::new("Agents", "None on this file").tone(Tone::Muted),
            n => Row::new("Agents", text::counted(n, "agent", "agents")),
        });
        if let Some(id) = &binary.binary_id {
            rows.push(
                Row::new("Binary ID", id.clone())
                    .tip(id.clone())
                    .tone(Tone::Muted)
                    .mono(),
            );
        }
        rows
    }

    /// The analysis in one line for the file summary, in the toolbar's
    /// words.
    fn analysis_line(&self) -> (String, file_summary::Tone) {
        use file_summary::Tone;
        if self.analysis.is_some() {
            return match self.analysis_progress.as_ref().and_then(|p| p.counts) {
                Some((done, total)) => (
                    if crate::i18n::is_chinese() {
                        format!("分析中 · {}", running_text(done, total))
                    } else {
                        format!("Analyzing · {}", running_text(done, total))
                    },
                    Tone::Normal,
                ),
                None => (
                    if crate::i18n::is_chinese() {
                        format!("准备分析{}", text::ELLIPSIS)
                    } else {
                        format!("Preparing analysis{}", text::ELLIPSIS)
                    },
                    Tone::Normal,
                ),
            };
        }
        if let Some(message) = &self.analysis_error {
            return (
                format!("Failed · {}", text::error_text(message).message),
                Tone::Bad,
            );
        }
        let Some(progress) = &self.analysis_progress else {
            return match &self.session.analysis_label {
                Some(label) => (text::sentence_case(label), Tone::Normal),
                None => (
                    if crate::i18n::is_chinese() {
                        "未分析".to_owned()
                    } else {
                        "Not analyzed".to_owned()
                    },
                    Tone::Muted,
                ),
            };
        };
        match &progress.outcome {
            Outcome::Finished(reason) => (
                finished_text(reason, progress.totals),
                if reason == "finished" {
                    Tone::Normal
                } else {
                    Tone::Warn
                },
            ),
            Outcome::Failed(message) => (
                format!("Failed · {}", text::error_text(message).message),
                Tone::Bad,
            ),
            Outcome::Running => (
                if crate::i18n::is_chinese() {
                    "分析中".to_owned()
                } else {
                    "Analyzing".to_owned()
                },
                Tone::Normal,
            ),
        }
    }

    pub(super) fn analysis_controls(&mut self, ui: &mut Ui) {
        if let Some(task) = &self.analysis {
            let stopping = self.analysis_cancelling.then_some("Stopping analysis");
            if widgets::action_with_hint(ui, labels::CANCEL_ANALYSIS, None, stopping).clicked() {
                self.analysis_cancelling = true;
                task.cancel();
            }
            let progress = self.analysis_progress.as_ref();
            if let Some((done, total)) = progress.and_then(|p| p.counts) {
                let words = if self.analysis_cancelling {
                    format!("Stopping analysis{}", text::ELLIPSIS)
                } else {
                    running_text(done, total)
                };
                let bar = ui.add(
                    egui::ProgressBar::new(done as f32 / total.max(1) as f32)
                        .desired_width(PROGRESS_W)
                        .text(text::caption(words).color(palette().text)),
                );
                if let Some(totals) = progress.and_then(|p| p.totals) {
                    bar.on_hover_text(totals_tip(totals));
                }
                if let Some(rate) = self.analysis_rate.per_second {
                    ui.label(text::caption(format!(
                        "{} functions/s",
                        text::grouped(rate)
                    )));
                }
            } else {
                ui.add(egui::Spinner::new().size(tokens::CAPTION));
                ui.label(text::caption(if self.analysis_cancelling {
                    format!("Stopping analysis{}", text::ELLIPSIS)
                } else {
                    format!("Preparing analysis{}", text::ELLIPSIS)
                }));
            }
            return;
        }
        let outcome = self.analysis_progress.as_ref().map(|p| &p.outcome);
        // A finished analysis is a status, not a disabled button.
        if self.analysis_error.is_none()
            && let Some(Outcome::Finished(reason)) = outcome
            && reason == "finished"
        {
            let totals = self.analysis_progress.as_ref().and_then(|p| p.totals);
            let status =
                ui.label(text::caption(finished_text(reason, totals)).color(palette().text));
            if let Some(totals) = totals {
                status.on_hover_text(totals_tip(totals));
            }
            return;
        }
        let label = match outcome {
            Some(_) => labels::RESUME_ANALYSIS,
            None if self.analysis_error.is_some() => labels::RETRY_ANALYSIS,
            None => labels::ANALYZE,
        };
        let reason = self.analyze_unavailable();
        if widgets::action_with_hint(ui, label, None, reason).clicked() && self.can_analyze() {
            self.start_analysis(ui.ctx());
        }
        let failed = |ui: &mut Ui, message: &str| {
            let error = text::error_text(message);
            ui.label(
                text::caption(format!("{} Analysis failed", text::BAD_GLYPH)).color(palette().bad),
            )
            .on_hover_text(match error.detail {
                Some(detail) => format!("{}\n{detail}", error.message),
                None => error.message,
            });
        };
        if let Some(message) = &self.analysis_error {
            failed(ui, message);
        } else if let Some(progress) = &self.analysis_progress {
            match &progress.outcome {
                Outcome::Finished(reason) => {
                    let status = ui.label(text::caption(finished_text(reason, progress.totals)));
                    if let Some(totals) = progress.totals {
                        status.on_hover_text(totals_tip(totals));
                    }
                }
                Outcome::Failed(message) => failed(ui, message),
                Outcome::Running => {}
            }
        }
    }

    /// The document's toolbar: history, go to, quick open and analysis.
    pub fn toolbar(&mut self, ui: &mut Ui) {
        self.history_arrow(ui, true);
        self.history_arrow(ui, false);
        let document = self.document_unavailable();
        if widgets::action_with_hint(ui, labels::GO_TO, Some(shortcuts::GO_TO), document).clicked()
        {
            self.open_go_to();
        }
        if widgets::action_with_hint(
            ui,
            labels::QUICK_OPEN,
            Some(shortcuts::QUICK_OPEN),
            document,
        )
        .clicked()
        {
            self.open_quick_open();
        }
        widgets::vrule(ui);
        self.analysis_controls(ui);
        if self.analysis.is_none()
            && self.analysis_progress.is_none()
            && let Some(label) = &self.session.analysis_label
        {
            ui.label(text::caption(text::sentence_case(label)));
        }
    }

    /// Back (`back`) or Forward: a green arrow, and a ▾ that lists the
    /// places it goes through (as a right-click on the arrow does).
    fn history_arrow(&mut self, ui: &mut Ui, back: bool) {
        let mac = shortcuts::is_mac();
        let (arrow, label, shortcut, reason, list) = if back {
            (
                widgets::Arrow::Back,
                labels::BACK,
                shortcuts::back(mac),
                "No earlier place in this tab",
                "Back History",
            )
        } else {
            (
                widgets::Arrow::Forward,
                labels::FORWARD,
                shortcuts::forward(mac),
                "No later place in this tab",
                "Forward History",
            )
        };
        let count = self.history_len(back);
        let mut depth = None;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            let response = widgets::nav_arrow(
                ui,
                arrow,
                label,
                Some(shortcut),
                (count == 0).then_some(reason),
            );
            if response.clicked() {
                depth = Some(1);
            }
            let this = &*self;
            egui::Popup::context_menu(&response).show(|ui| {
                depth = depth.or(history_menu(ui, &this.history_entries(back), count));
            });
            let chevron = widgets::nav_chevron(ui, list, count > 0);
            egui::Popup::menu(&chevron).show(|ui| {
                depth = depth.or(history_menu(ui, &this.history_entries(back), count));
            });
        });
        if let Some(depth) = depth {
            self.history_jump(back, depth);
        }
    }

    /// The centre of a tab without a binary ID: loading, a session
    /// waiting for its artifact, or a file the engine cannot analyze.
    pub(super) fn placeholder(&mut self, ui: &mut Ui) {
        if self.dormant.is_some() {
            file_summary::loading(ui, &format!("Opening{}", text::ELLIPSIS));
            return;
        }
        if self
            .state
            .binary
            .as_ref()
            .is_some_and(|binary| binary.loading)
        {
            file_summary::loading(ui, &format!("Listing functions{}", text::ELLIPSIS));
            return;
        }
        if let Some(raw) = self.state.binary.as_ref().and_then(|b| b.error.clone()) {
            self.failure_panel(ui, &raw);
            return;
        }
        if self.session.attached && self.session.id.is_some() {
            file_summary::loading(
                ui,
                &format!(
                    "Waiting for an artifact from this session{}",
                    text::ELLIPSIS
                ),
            );
            return;
        }
        egui::Frame::NONE
            .inner_margin(egui::Margin::same(tokens::S6 as i8))
            .show(ui, |ui| {
                ui.label(text::caption(if self.session.attached {
                    "Could not attach to the local session"
                } else {
                    "Nothing open in this tab"
                }));
            });
    }

    /// One panel for a file the engine cannot analyze.
    fn failure_panel(&mut self, ui: &mut Ui, raw: &str) {
        let path = self
            .state
            .binary
            .as_ref()
            .map(|binary| binary.path.clone())
            .filter(|_| !self.session.attached);
        let bytes_disabled = match &path {
            None => Some("This session's file is not on this computer"),
            Some(path) => match std::fs::metadata(path) {
                Ok(meta) if meta.len() == 0 => Some("The file is empty"),
                Ok(meta) if meta.is_file() => None,
                _ => Some("The file could not be read"),
            },
        };
        let bytes = self
            .heading
            .bytes
            .as_ref()
            .filter(|(for_path, _)| Some(for_path) == path.as_ref())
            .map(|(_, bytes)| bytes);
        let file = self.label();
        let firmware = path.is_some()
            && bytes_disabled.is_none()
            && (self.firmware.is_some() || crate::mcp::firmware::unknown_format(raw));
        let action = file_summary::failure(
            ui,
            &file_summary::Failure {
                file: &file,
                raw,
                bytes,
                bytes_disabled,
                firmware,
            },
        );
        match action {
            Some(FailureAction::ViewBytes) => {
                // The whole file, paged by offset, in place of this panel;
                // its first 4 KiB from disk when it has no digest.
                if !self.open_file_dump(ui.ctx())
                    && let Some(path) = path
                {
                    let read = file_summary::read_file_bytes(&path);
                    self.heading.bytes = Some((path, read));
                }
            }
            Some(FailureAction::HideBytes) => self.heading.bytes = None,
            Some(FailureAction::OpenFirmware) => self.ask_firmware = true,
            Some(FailureAction::ShowLog) => self.request(ui.ctx(), Command::ShowLog),
            Some(FailureAction::CloseTab) => self.request(ui.ctx(), Command::CloseTab),
            None => {}
        }
    }

    pub(super) fn function_header(&mut self, ui: &mut Ui) {
        let Some(view) = &self.state.view else {
            return;
        };
        let address = function_entry(view);
        let annotated_name = if let Some(annotation) = &self.details.annotation.current {
            annotation.rename.as_deref()
        } else {
            view.decompilation
                .as_ref()
                .and_then(|d| d.annotated_name.as_deref())
                .or_else(|| {
                    self.state
                        .function(address)
                        .and_then(|f| f.annotated_name.as_deref())
                })
        };
        let comment = if let Some(annotation) = &self.details.annotation.current {
            annotation.comment.as_deref()
        } else {
            view.decompilation
                .as_ref()
                .and_then(|d| d.annotated_comment.as_deref())
        };
        // The engine's name, demangled as the function list shows it; the
        // raw symbol on hover. Named after the entry, not the selected
        // address inside the function.
        let row = self.state.function(address);
        let raw_name = row
            .and_then(|f| f.name.clone())
            .or_else(|| view.decompilation.as_ref().and_then(|d| d.name.clone()));
        let name = match row {
            Some(row) => crate::mcp::tools::FunctionRow {
                annotated_name: None,
                ..row.clone()
            }
            .display_name(),
            None => raw_name
                .clone()
                .unwrap_or_else(|| format!("sub_{address:x}")),
        };
        let mut edit = false;
        let mut details = false;
        let mut revert_requested = false;
        let annotating = view.decompilation.is_none() && view.pseudocode_loading;
        egui::Panel::top("function_header").show(ui, |ui| {
            let toolbar = egui::vec2(ui.available_width(), ui.spacing().interact_size.y);
            ui.allocate_ui_with_layout(
                toolbar,
                egui::Layout::right_to_left(egui::Align::Center),
                |ui| {
                    details = widgets::action_with_hint(ui, labels::DETAILS, None, None).clicked();
                    let response = widgets::action_with_hint(
                        ui,
                        labels::ANNOTATE,
                        None,
                        annotating.then_some("The pseudocode is still loading"),
                    );
                    edit = response.clicked();
                    if let Some(comment) = comment {
                        response.on_hover_text(text::display_label(comment));
                    }
                    if self.session.id.is_some()
                        && widgets::action_with_hint(ui, labels::ASK_AGENT, None, None)
                            .on_hover_text("Copy a prompt about this function")
                            .clicked()
                        && let Some(prompt) = self.ask_agent_prompt()
                    {
                        ui.ctx().copy_text(prompt);
                        widgets::flash(ui.ctx(), "Prompt copied");
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        let display = text::display_label(annotated_name.unwrap_or(&name));
                        let mut title = text::title(&display);
                        if annotated_name.is_some() {
                            title = title.color(palette().comment);
                        }
                        let title = ui.add(egui::Label::new(title).truncate());
                        let raw = raw_name
                            .as_deref()
                            .filter(|raw| *raw != name)
                            .map(text::display_label);
                        let name = text::display_label(&name);
                        let tip = match (annotated_name.is_some(), raw) {
                            (true, Some(raw)) => {
                                format!("Rename annotation. Engine name {name} ({raw})")
                            }
                            (true, None) => format!("Rename annotation. Engine name {name}"),
                            (false, Some(raw)) => format!("{display}\nSymbol {raw}"),
                            (false, None) => display.to_owned(),
                        };
                        title.on_hover_text(tip);
                    });
                },
            );
            ui.horizontal(|ui| {
                ui.label(text::code(text::addr(address)).color(palette().observed));
                pseudocode::summary(ui, view);
                if let Some(revert) = &self.session.annotation_revert
                    && revert.selection == view.selection
                {
                    ui.label(text::caption("Agent edit"))
                        .on_hover_text(format!("Annotation revision {}", revert.revision));
                    revert_requested = ui
                        .add_enabled(
                            self.can_restore_previous(),
                            widgets::small_action(labels::RESTORE_PREVIOUS),
                        )
                        .on_disabled_hover_text("Finish the open annotation first")
                        .clicked();
                }
            });
            pseudocode::errors(ui, view);
        });
        if details {
            self.show_details = !self.show_details;
        }
        if edit {
            self.open_annotation_editor();
        }
        if revert_requested {
            self.restore_previous(address);
        }
    }
}

/// A history list: its places nearest first, each with its address; the
/// pick is how many steps away it is (1 is the next place).
fn history_menu(ui: &mut Ui, entries: &[HistoryEntry], count: usize) -> Option<usize> {
    let mut picked = None;
    for (index, entry) in entries.iter().enumerate() {
        let mut row = egui::Button::new(text::code(&entry.label));
        if let Some(address) = entry.address {
            row = row.shortcut_text(text::code_meta(text::addr(address)).color(palette().observed));
        }
        if ui.add(row).clicked() {
            picked = Some(index + 1);
            ui.close();
        }
    }
    if count > HISTORY_MENU {
        ui.label(
            text::caption(format!(
                "{} earlier places not listed",
                count - HISTORY_MENU
            ))
            .color(palette().text_muted),
        );
    }
    picked
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_job::Progress;

    fn tab() -> Tab {
        let ctx = egui::Context::default();
        Tab::new(&ctx, LaunchOptions::default())
    }

    fn failed_tab() -> Tab {
        let mut tab = tab();
        tab.state
            .begin_open(PathBuf::from("/nonexistent/notes.txt"), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.error = Some(
            "list_functions: Native analysis needs an ELF, PE, or Mach-O image or a view of \
             one: unrecognized input format"
                .into(),
        );
        tab
    }

    fn opened_tab() -> Tab {
        let mut tab = tab();
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.binary_id = Some("a".repeat(64));
        tab
    }

    fn finished(totals: [u64; 4]) -> Progress {
        Progress {
            sweep_id: "b".repeat(64),
            outcome: Outcome::Finished("finished".into()),
            counts: Some((133, 133)),
            totals: Some(totals),
            sample: None,
        }
    }

    fn texts(output: &egui::FullOutput) -> Vec<String> {
        output
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    fn draw(tab: &mut Tab, mut f: impl FnMut(&mut Tab, &mut Ui)) -> Vec<String> {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1200.0, 700.0),
            )),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input.clone(), |ui| f(tab, ui));
        output.textures_delta.clear();
        let mut output = ctx.run_ui(input, |ui| f(tab, ui));
        output.textures_delta.clear();
        texts(&output)
    }

    #[test]
    fn a_failed_file_has_no_instructions_to_select() {
        assert_eq!(
            tab().no_instructions_line(),
            "Select a function to see its instructions."
        );
        assert_eq!(
            failed_tab().no_instructions_line(),
            "No instructions: Zword cannot analyze this file."
        );
    }

    #[test]
    fn statuses_read_in_one_run() {
        assert_eq!(
            finished_text("finished", Some([131, 2, 0, 0])),
            "Analyzed · 131 complete · 2 partial"
        );
        assert_eq!(
            finished_text("cancelled", Some([12, 0, 1, 0])),
            "Analysis canceled · 12 complete · 0 partial · 1 unsupported"
        );
        assert_eq!(
            finished_text("time_budget", None),
            "Analysis paused · time budget"
        );
        assert_eq!(running_text(1200, 4500), "1,200 of 4,500 functions");
        assert_eq!(format_name("macho"), "Mach-O");
        assert_eq!(format_name("elf"), "ELF");
        assert_eq!(format_name("Something new"), "Something new");
    }

    #[test]
    fn a_firmware_view_says_what_it_was_opened_as() {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, crate::app::LaunchOptions::default());
        tab.state.begin_open("/images/flash.bin".into(), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.binary_id = Some("b".repeat(64));
        tab.firmware = Some(crate::mcp::firmware::Choice::typed(Some("arm"), "8000", ""));
        let rows = tab.file_summary_rows(&ctx);
        let value = |label: &str| &rows.iter().find(|row| row.label == label).unwrap().value;
        assert_eq!(value("Format"), "Raw firmware image");
        assert_eq!(value("Opened as"), "arm, load base 0x8000");
        // The engine is not asked for a format the image does not have.
        assert!(!tab.image_remote.pending());
    }

    #[test]
    fn a_failed_file_cannot_be_analyzed() {
        let tab = failed_tab();
        assert!(!tab.can_analyze());
        assert_eq!(
            tab.analyze_unavailable(),
            Some("Zword cannot analyze this file")
        );
        let mut opened = opened_tab();
        assert!(opened.can_analyze());
        opened.analysis_progress = Some(finished([131, 2, 0, 0]));
        assert!(!opened.can_analyze(), "already analyzed");
        opened.analysis_error = Some("boom".into());
        assert!(opened.can_analyze(), "a failed run can be retried");
        assert!(!self::tab().can_analyze(), "no file");
    }

    #[test]
    fn a_live_session_only_waits_until_an_artifact_arrives() {
        let mut tab = failed_tab();
        tab.session.attached = true;
        tab.session.id = Some("b".repeat(32));
        tab.state.binary.as_mut().unwrap().shown_name = Some("notes.txt".into());
        let shown = draw(&mut tab, |tab, ui| tab.placeholder(ui));
        assert!(
            shown.iter().any(|t| t == "Cannot analyze notes.txt"),
            "{shown:?}"
        );
        assert!(!shown.iter().any(|t| t.contains("Waiting")));
        tab.state.binary = None;
        let shown = draw(&mut tab, |tab, ui| tab.placeholder(ui));
        assert!(
            shown.iter().any(|t| t.contains("Waiting for an artifact")),
            "{shown:?}"
        );
    }

    #[test]
    fn the_failure_panel_is_one_panel_without_tool_names() {
        let mut tab = failed_tab();
        let shown = draw(&mut tab, |tab, ui| tab.placeholder(ui));
        assert!(
            shown.iter().any(|t| t == "Cannot analyze notes.txt"),
            "{shown:?}"
        );
        assert!(
            !shown.iter().any(|t| t.contains("list_functions")),
            "{shown:?}"
        );
        assert_eq!(
            shown
                .iter()
                .filter(|t| t.starts_with("Cannot analyze"))
                .count(),
            1
        );
    }

    #[test]
    fn the_failure_panel_asks_the_window_for_the_log_and_close() {
        let mut tab = failed_tab();
        let ctx = egui::Context::default();
        tab.request(&ctx, Command::ShowLog);
        tab.request(&ctx, Command::CloseTab);
        assert_eq!(
            tab.take_commands(),
            vec![Command::ShowLog, Command::CloseTab]
        );
        assert!(tab.take_commands().is_empty());
    }

    #[test]
    fn view_bytes_needs_a_file_with_bytes() {
        let dir = std::env::temp_dir().join(format!("zword-gui-heading-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notes.txt");
        std::fs::write(&path, b"plain text, not a binary\n").unwrap();
        let mut tab = failed_tab();
        tab.state.binary.as_mut().unwrap().path = path.clone();
        tab.heading.bytes = Some((path.clone(), file_summary::read_file_bytes(&path)));
        let shown = draw(&mut tab, |tab, ui| tab.placeholder(ui));
        assert!(
            shown.iter().any(|t| t.starts_with("00000000  70 6c 61 69")),
            "{shown:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn clicking_view_bytes_shows_the_dump() {
        let dir = std::env::temp_dir().join(format!("zword-gui-click-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notes.txt");
        std::fs::write(&path, b"plain text, not a binary\n").unwrap();
        let mut tab = failed_tab();
        tab.state.binary.as_mut().unwrap().path = path.clone();
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let screen = Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1200.0, 700.0),
        ));
        let frame = |tab: &mut Tab, events: Vec<egui::Event>| {
            let input = egui::RawInput {
                screen_rect: screen,
                events,
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| tab.placeholder(ui));
            output.textures_delta.clear();
            output
        };
        let output = frame(&mut tab, Vec::new());
        let at = output
            .shapes
            .iter()
            .find_map(|clipped| match &clipped.shape {
                egui::Shape::Text(shape) if shape.galley.text() == labels::VIEW_BYTES => {
                    Some(shape.pos + shape.galley.size() / 2.0)
                }
                _ => None,
            })
            .expect("View Bytes drawn");
        let button = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        frame(&mut tab, vec![egui::Event::PointerMoved(at)]);
        frame(&mut tab, vec![button(true)]);
        frame(&mut tab, vec![button(false)]);
        let output = frame(&mut tab, Vec::new());
        let shown = texts(&output);
        assert!(tab.heading.bytes.is_some(), "{shown:?}");
        assert!(shown.iter().any(|t| t == labels::HIDE_BYTES), "{shown:?}");
        assert!(
            !shown.iter().any(|t| t.contains("list_functions")),
            "{shown:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_loading_centre_says_what_it_waits_for() {
        let mut tab = tab();
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        let shown = draw(&mut tab, |tab, ui| tab.placeholder(ui));
        assert!(shown.iter().any(|t| t == "Listing functions…"), "{shown:?}");
    }

    #[test]
    fn the_toolbar_shows_a_finished_analysis_as_text() {
        let mut tab = opened_tab();
        tab.analysis_progress = Some(finished([131, 2, 0, 0]));
        let shown = draw(&mut tab, |tab, ui| tab.toolbar(ui));
        assert!(
            shown
                .iter()
                .any(|t| t == "Analyzed · 131 complete · 2 partial"),
            "{shown:?}"
        );
        assert!(!shown.iter().any(|t| t == labels::ANALYZE), "{shown:?}");
        for label in [labels::GO_TO, labels::QUICK_OPEN] {
            assert!(shown.iter().any(|t| t == label), "{label}: {shown:?}");
        }
        // Back and Forward are arrows, not words.
        for label in [labels::BACK, labels::FORWARD] {
            assert!(!shown.iter().any(|t| t == label), "{label}: {shown:?}");
        }
    }

    /// `main` at 0x1000 and `helper` at 0x2000, with `main+0x8`, then
    /// `helper`, then `main` again visited: three places Back goes to.
    fn travelled_tab() -> Tab {
        let mut tab = opened_tab();
        let binary = tab.state.binary.as_mut().unwrap();
        let row = |address, name: &str| crate::mcp::tools::FunctionRow {
            address,
            name: Some(name.into()),
            size: Some(0x20),
            ..Default::default()
        };
        binary.functions = vec![row(0x1000, "main"), row(0x2000, "helper")];
        tab.select(0x1000);
        tab.jump_to(0x1008, None);
        tab.select(0x2000);
        tab.select(0x1000);
        tab
    }

    /// The arrows painted in `output`, left to right: each one's bounds and
    /// colour (the ▾ beside each is narrower and left out).
    fn arrows(output: &egui::FullOutput) -> Vec<(egui::Rect, egui::Color32)> {
        let colours = [
            palette().nav_arrow,
            palette().nav_arrow_hover,
            palette().nav_arrow_pressed,
            palette().nav_arrow_disabled,
        ];
        let mut found: Vec<(egui::Rect, egui::Color32)> = output
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Path(path) if colours.contains(&path.fill) => {
                    Some((clipped.shape.visual_bounding_rect(), path.fill))
                }
                _ => None,
            })
            .filter(|(rect, _)| rect.height() >= 8.0)
            .collect();
        found.sort_by(|a, b| a.0.left().total_cmp(&b.0.left()));
        found
    }

    /// Frames of the toolbar at 1200 x 700, each with its events; the
    /// last frame's output.
    fn toolbar_frames(
        ctx: &egui::Context,
        tab: &mut Tab,
        frames: Vec<Vec<egui::Event>>,
    ) -> egui::FullOutput {
        let mut last = None;
        for events in frames {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1200.0, 700.0),
                )),
                events,
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                ui.horizontal(|ui| tab.toolbar(ui));
            });
            output.textures_delta.clear();
            last = Some(output);
        }
        last.unwrap()
    }

    fn click(at: egui::Pos2, button: egui::PointerButton) -> Vec<Vec<egui::Event>> {
        let press = |pressed| egui::Event::PointerButton {
            pos: at,
            button,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        vec![
            vec![egui::Event::PointerMoved(at)],
            vec![press(true)],
            vec![press(false)],
            vec![],
        ]
    }

    #[test]
    fn the_history_arrows_are_green_only_when_they_go_somewhere() {
        use egui::accesskit::Role;
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        ctx.enable_accesskit();
        let mut tab = opened_tab();
        let output = toolbar_frames(&ctx, &mut tab, vec![vec![], vec![]]);
        let painted = arrows(&output);
        assert_eq!(painted.len(), 2, "{painted:?}");
        assert!(
            painted
                .iter()
                .all(|(_, colour)| *colour == palette().nav_arrow_disabled),
            "{painted:?}"
        );
        // Square, one row high, Back left of Forward.
        let row = ctx.global_style().spacing.interact_size.y;
        for (rect, _) in &painted {
            assert!(rect.height() <= row && rect.width() <= row, "{rect:?}");
        }
        // Named for assistive technology, and disabled.
        let update = output.platform_output.accesskit_update.expect("tree");
        let buttons: Vec<(String, bool)> = update
            .nodes
            .iter()
            .filter(|(_, node)| node.role() == Role::Button)
            .map(|(_, node)| {
                (
                    node.label().unwrap_or_default().to_owned(),
                    node.is_disabled(),
                )
            })
            .collect();
        for name in [labels::BACK, labels::FORWARD] {
            assert!(
                buttons.contains(&(name.to_owned(), true)),
                "{name}: {buttons:?}"
            );
        }
        // A disabled arrow does nothing when clicked.
        let back = painted[0].0.center();
        let place = tab.current_location();
        toolbar_frames(&ctx, &mut tab, click(back, egui::PointerButton::Primary));
        assert!(tab.current_location() == place);

        // With history: Back is green and goes back; Forward then too.
        let mut tab = travelled_tab();
        let away = vec![egui::Event::PointerGone];
        let output = toolbar_frames(&ctx, &mut tab, vec![away.clone(), away]);
        let painted = arrows(&output);
        assert_eq!(painted[0].1, palette().nav_arrow);
        assert_eq!(painted[1].1, palette().nav_arrow_disabled);
        let update = output.platform_output.accesskit_update.expect("tree");
        assert!(update.nodes.iter().any(|(_, node)| {
            node.role() == Role::Button && node.label() == Some(labels::BACK) && !node.is_disabled()
        }));
        let back = painted[0].0.center();
        toolbar_frames(&ctx, &mut tab, click(back, egui::PointerButton::Primary));
        assert_eq!(tab.state.selected_function, Some(0x2000));
        assert_eq!(tab.history_len(false), 1);
        let output = toolbar_frames(&ctx, &mut tab, vec![vec![egui::Event::PointerGone]]);
        let painted = arrows(&output);
        assert!(
            [palette().nav_arrow, palette().nav_arrow_hover].contains(&painted[1].1),
            "Forward is green now: {painted:?}"
        );
    }

    #[test]
    fn the_hover_and_pressed_arrows_change_shade() {
        assert_eq!(
            widgets::nav_arrow_color(true, false, false),
            palette().nav_arrow
        );
        assert_eq!(
            widgets::nav_arrow_color(true, true, false),
            palette().nav_arrow_hover
        );
        assert_eq!(
            widgets::nav_arrow_color(true, true, true),
            palette().nav_arrow_pressed
        );
        for hovered in [false, true] {
            assert_eq!(
                widgets::nav_arrow_color(false, hovered, hovered),
                palette().nav_arrow_disabled
            );
        }
    }

    #[test]
    fn the_history_list_names_each_place_and_jumps_there() {
        let mut tab = travelled_tab();
        let labels: Vec<(String, Option<u64>)> = tab
            .history_entries(true)
            .into_iter()
            .map(|entry| (entry.label, entry.address))
            .collect();
        assert_eq!(
            labels,
            [
                ("helper".to_owned(), Some(0x2000)),
                ("main+0x8".to_owned(), Some(0x1008)),
                ("main".to_owned(), Some(0x1000)),
            ]
        );
        assert!(tab.history_entries(false).is_empty());
        // Two places back at once: Forward returns through both.
        tab.history_jump(true, 2);
        assert_eq!(tab.state.selected_function, Some(0x1000));
        assert!(tab.pending_instruction == Some(InstructionTarget::Address(0x1008)));
        let forward: Vec<String> = tab
            .history_entries(false)
            .into_iter()
            .map(|entry| entry.label)
            .collect();
        assert_eq!(forward, ["helper", "main"]);
        assert_eq!(tab.history_len(true), 1);
        // Past the end: nothing.
        tab.history_jump(false, 3);
        assert_eq!(tab.history_len(false), 2);
    }

    #[test]
    fn right_click_on_back_lists_the_history_and_a_pick_goes_there() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut tab = travelled_tab();
        let output = toolbar_frames(&ctx, &mut tab, vec![vec![], vec![]]);
        let back = arrows(&output)[0].0.center();
        let output = toolbar_frames(&ctx, &mut tab, click(back, egui::PointerButton::Secondary));
        let entry = output
            .shapes
            .iter()
            .find_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) if text.galley.text() == "main+0x8" => {
                    Some(clipped.shape.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("no history menu: {:?}", texts(&output)));
        assert!(texts(&output).iter().any(|t| t == "helper"));
        assert!(texts(&output).iter().any(|t| t == "0x2000"));
        toolbar_frames(&ctx, &mut tab, click(entry, egui::PointerButton::Primary));
        assert_eq!(tab.state.selected_function, Some(0x1000));
        assert!(tab.pending_instruction == Some(InstructionTarget::Address(0x1008)));
        assert_eq!(tab.history_len(false), 2);
        // The ▾ beside Forward lists the way back.
        let output = toolbar_frames(&ctx, &mut tab, vec![vec![]]);
        let forward = arrows(&output)[1].0;
        let chevron = egui::pos2(forward.right() + 6.0, forward.center().y);
        let output = toolbar_frames(&ctx, &mut tab, click(chevron, egui::PointerButton::Primary));
        let shown = texts(&output);
        assert!(shown.iter().any(|t| t == "helper"), "{shown:?}");
    }

    #[test]
    fn the_toolbar_offers_analyze_only_when_it_can_run() {
        let mut tab = failed_tab();
        let shown = draw(&mut tab, |tab, ui| tab.toolbar(ui));
        assert!(shown.iter().any(|t| t == labels::ANALYZE), "{shown:?}");
        assert!(!tab.can_analyze());
    }
}
