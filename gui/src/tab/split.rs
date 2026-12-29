// theme-lint: 0
//! Split views inside a tab: the inspector split top and bottom (View >
//! Split Inspector), each half with its own view, and a pinned pseudocode
//! view under the live one (View > Pin Pseudocode) that keeps its function
//! while the selection moves.
//!
//! Only one half of the inspector has the keys: its view is
//! `details.panel`, so the keys, the menus, Back and the reads that go by
//! `details.panel` all act on the half the user is working in. The other
//! half's view waits in [`InspectorSplit::other`]; a click in that half
//! swaps the two. The pinned view takes the keys when clicked or reached
//! with Tab (after the live pseudocode), and gives them back on Tab or a
//! click elsewhere.

use egui::{Key, Modifiers, Rect, pos2};

use super::input::CursorKey;
use super::panes::{Pane, Viewport, code_pane_header, plate_rows};
use super::*;
use crate::item_menu::{ItemAction, ItemTarget};
use crate::theme::{palette, text, tokens, widgets};

/// The shortest a half may get: its view tabs, a header and a few rows.
pub(super) const MIN_HALF: f32 = tokens::VIEW_TAB_H + tokens::HEADER_H + 4.0 * tokens::ROW;

/// The inspector split top and bottom.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct InspectorSplit {
    /// The view of the half without the keys.
    pub(super) other: DetailPanel,
    /// The keys are in the lower half (else in the upper one).
    pub(super) lower_focused: bool,
    /// The upper half's share of the inspector's height.
    pub(super) fraction: f32,
    /// The focused half's view when the split last drew, to tell which
    /// half a change of `details.panel` from elsewhere came from.
    shown: DetailPanel,
}

impl InspectorSplit {
    /// A split of an inspector showing `panel`: that view on top, with the
    /// keys, and its usual partner below (the bytes under the listing).
    pub(super) fn new(panel: DetailPanel) -> Self {
        Self {
            other: partner(panel),
            lower_focused: false,
            fraction: 0.5,
            shown: panel,
        }
    }

    /// Keep the two halves on different views after `details.panel` was
    /// set from elsewhere (a menu, Space, an Xrefs jump): the other half
    /// takes the view the focused half had.
    pub(super) fn settle(&mut self, panel: DetailPanel) {
        if self.other == panel {
            self.other = if self.shown != panel {
                self.shown
            } else {
                partner(panel)
            };
        }
        self.shown = panel;
    }
}

/// The view a new split shows beside `panel`.
pub(super) fn partner(panel: DetailPanel) -> DetailPanel {
    match panel {
        DetailPanel::Disassembly => DetailPanel::Hex,
        _ => DetailPanel::Disassembly,
    }
}

/// The heights of the upper and lower halves of `total` points, the upper
/// taking `fraction`. Each keeps `min` while there is room for both;
/// otherwise they share it evenly. Whole points, so rows do not blur.
pub(super) fn split_heights(total: f32, fraction: f32, min: f32) -> (f32, f32) {
    let total = total.max(0.0);
    let upper = if total < 2.0 * min {
        total / 2.0
    } else {
        let fraction = if fraction.is_finite() { fraction } else { 0.5 };
        (total * fraction).clamp(min, total - min)
    }
    .round();
    (upper, total - upper)
}

/// The rule between two halves of `whole`, `upper` points down, dragged
/// to move it. Called after both halves are drawn, so it wins the pointer
/// on its two points either side of the line.
pub(super) fn split_rule(ui: &mut Ui, whole: Rect, upper: f32, fraction: &mut f32, id_salt: &str) {
    let y = whole.top() + upper;
    let grip = Rect::from_x_y_ranges(whole.x_range(), (y - tokens::S1)..=(y + tokens::S1));
    let response = ui.interact(grip, ui.scope_id().with(id_salt), egui::Sense::drag());
    let active = response.hovered() || response.dragged();
    if active {
        ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeVertical);
    }
    if response.dragged()
        && let Some(pointer) = response.interact_pointer_pos()
        && whole.height() > 0.0
    {
        *fraction = ((pointer.y - whole.top()) / whole.height()).clamp(0.0, 1.0);
    }
    ui.painter().hline(
        whole.x_range(),
        y + tokens::HAIRLINE / 2.0,
        egui::Stroke::new(
            tokens::HAIRLINE,
            if active {
                palette().line_strong
            } else {
                palette().line
            },
        ),
    );
}

/// A press inside `rect` this frame.
fn pressed_in(ui: &Ui, rect: Rect) -> bool {
    ui.input(|input| {
        input.pointer.any_pressed()
            && input
                .pointer
                .press_origin()
                .or(input.pointer.latest_pos())
                .is_some_and(|origin| rect.contains(origin))
    })
}

/// The split inspector and the pinned pseudocode, saved with the
/// workspace so a relaunch brings them back.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq)]
pub(crate) struct SavedPanes {
    #[serde(default)]
    split: Option<SavedSplit>,
    #[serde(default)]
    pinned: Option<SavedPin>,
}

/// A split inspector: the half without the keys, which half has them, and
/// the upper half's share.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
struct SavedSplit {
    other: DetailPanel,
    lower_focused: bool,
    fraction: f32,
}

/// A pinned pseudocode view: its function, cursor line and height share.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
struct SavedPin {
    function: u64,
    line: Option<usize>,
    fraction: f32,
}

/// A pinned view restored from the workspace, waiting for its function's
/// pseudocode (read on its own, without opening the function).
#[derive(Default)]
pub(super) struct PinRestore {
    function: u64,
    line: Option<usize>,
    started: bool,
    remote: crate::remote::Remote<Box<crate::mcp::tools::Decompilation>>,
}

impl std::fmt::Debug for PinRestore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinRestore")
            .field("function", &self.function)
            .field("line", &self.line)
            .field("started", &self.started)
            .finish_non_exhaustive()
    }
}

/// A height share read from a saved file, kept inside what a rule allows.
fn saved_fraction(fraction: f32) -> f32 {
    if fraction.is_finite() {
        fraction.clamp(0.1, 0.9)
    } else {
        0.5
    }
}

/// A pseudocode view kept on one function.
#[derive(Debug)]
pub(super) struct PinnedPseudo {
    /// Its own copy of the function's pseudocode, cursor and scroll.
    pub(super) view: FunctionView,
    /// The function's name when it was pinned.
    pub(super) name: String,
    /// It has the keys (while the tab's focus is on the pseudocode).
    pub(super) focused: bool,
    /// The live pseudocode's share of the centre's height.
    pub(super) fraction: f32,
    /// Its rows last frame, for the keys and an editor's anchor.
    pub(super) viewport: Option<Viewport>,
    /// The word marked in it (a click on a token).
    pub(super) marked: Option<String>,
    /// Plate rows above its first line last frame.
    pub(super) plate_rows: usize,
}

impl Tab {
    /// Whether the inspector is split.
    pub fn inspector_split(&self) -> bool {
        self.panes.split.is_some()
    }

    /// Split the inspector top and bottom, or join it again (the half
    /// with the keys keeps its view).
    pub fn toggle_split_inspector(&mut self) {
        self.panes.split = match self.panes.split {
            Some(_) => None,
            None => Some(InspectorSplit::new(self.details.panel)),
        };
    }

    /// The inspector's views: one, or two halves when split.
    pub(super) fn inspector_views(&mut self, ui: &mut Ui) -> Option<inspection::Action> {
        let Some(mut split) = self.panes.split.take() else {
            let rect = Rect::everything_below(ui.max_rect().top());
            return self.inspector_half(ui, rect);
        };
        split.settle(self.details.panel);
        let whole = ui.available_rect_before_wrap();
        let (upper_h, lower_h) = split_heights(whole.height(), split.fraction, MIN_HALF);
        let upper = Rect::from_min_max(whole.min, pos2(whole.right(), whole.top() + upper_h));
        let lower = Rect::from_min_max(pos2(whole.left(), upper.bottom()), whole.max);
        let mut lower_action = None;
        egui::Panel::bottom("inspector_lower")
            .exact_size(lower_h)
            .frame(egui::Frame::NONE)
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.push_id("inspector_lower", |ui| {
                    lower_action = self.inspector_part(ui, &mut split, true, lower);
                });
            });
        // Each half's listing sets `panes.disasm` afresh; keep the one that
        // shows the disassembly.
        let lower_disasm = self.panes.disasm;
        // The upper half draws where the whole inspector did, so its
        // scroll places and caches carry over a split.
        let clip = ui.clip_rect();
        ui.set_clip_rect(clip.intersect(upper));
        let upper_action = self.inspector_part(ui, &mut split, false, upper);
        ui.set_clip_rect(clip);
        self.panes.disasm = self.panes.disasm.or(lower_disasm);
        split_rule(ui, whole, upper_h, &mut split.fraction, "inspector_split");
        split.shown = self.details.panel;
        self.panes.split = Some(split);
        upper_action.or(lower_action)
    }

    /// One half of a split inspector, in `rect`.
    fn inspector_part(
        &mut self,
        ui: &mut Ui,
        split: &mut InspectorSplit,
        lower: bool,
        rect: Rect,
    ) -> Option<inspection::Action> {
        if split.lower_focused == lower {
            let before = self.details.panel;
            let action = self.inspector_half(ui, rect);
            // Picking the other half's view swaps the two.
            if self.details.panel == split.other {
                split.other = before;
            }
            return action;
        }
        // The half without the keys: its view is `details.panel` while it
        // draws, with the tab's focus and the queued list keys set aside so
        // it draws unfocused and takes no key.
        std::mem::swap(&mut self.details.panel, &mut split.other);
        let before = self.details.panel;
        let focus = std::mem::replace(&mut self.panes.focus, Pane::Functions);
        let keys = std::mem::take(&mut self.input.list_keys);
        self.ensure_detail_requested();
        let action = self.inspector_half(ui, rect);
        // Its actions run while its view is the current one (a page of
        // references, a retry of the bytes).
        if let Some(action) = action {
            self.inspect_action(action);
        }
        if self.details.panel == split.other {
            split.other = before;
        }
        self.input.list_keys = keys;
        self.panes.focus = focus;
        std::mem::swap(&mut self.details.panel, &mut split.other);
        if pressed_in(ui, rect) {
            std::mem::swap(&mut self.details.panel, &mut split.other);
            split.lower_focused = lower;
            self.set_focus(Pane::Inspector);
        }
        None
    }

    /// The inspector's view tabs and view, from the top of `rect` to its
    /// bottom; the disassembly on the code background, edge to edge (the
    /// panel's whole width) under the tabs.
    fn inspector_half(&mut self, ui: &mut Ui, rect: Rect) -> Option<inspection::Action> {
        let surface = ui.painter().add(egui::Shape::Noop);
        let action = self.inspector(ui);
        if self.details.panel == DetailPanel::Disassembly {
            let outer = ui.clip_rect();
            let rect = Rect::from_x_y_ranges(
                outer.x_range(),
                (rect.top() + tokens::VIEW_TAB_H)..=rect.bottom().min(outer.bottom()),
            );
            ui.painter().set(
                surface,
                egui::Shape::rect_filled(rect, 0.0, palette().bg_code),
            );
        }
        action
    }

    /// Move the keys to `pane` (a click, or a key the tab handles); the
    /// pinned view loses them.
    pub(super) fn set_focus(&mut self, pane: Pane) {
        self.panes.focus = pane;
        if let Some(pinned) = &mut self.panes.pinned {
            pinned.focused = false;
        }
    }

    /// Whether a pinned pseudocode view is open.
    pub fn pinned_pseudocode(&self) -> bool {
        self.panes.pinned.is_some()
    }

    /// Whether the pinned view has the keys.
    pub fn pinned_has_keys(&self) -> bool {
        self.panes.focus == Pane::Pseudocode
            && self
                .panes
                .pinned
                .as_ref()
                .is_some_and(|pinned| pinned.focused)
    }

    /// Pin the open function's pseudocode under the live one, or close the
    /// pinned view. False when there is nothing to pin yet.
    pub fn toggle_pinned_pseudocode(&mut self) -> bool {
        if self.panes.pinned.take().is_some() {
            return true;
        }
        self.pin_open_function()
    }

    /// Pin the open function's pseudocode, in place of any pinned before
    /// (its height share is kept). False, and nothing changed, while there
    /// is no pseudocode to pin.
    pub(super) fn pin_open_function(&mut self) -> bool {
        let Some(view) = self.state.view.as_ref() else {
            return false;
        };
        let Some(decompilation) = view
            .decompilation
            .as_ref()
            .filter(|_| !view.pseudocode_loading)
        else {
            return false;
        };
        let mut pinned = FunctionView::default();
        pinned.selection = view.selection;
        pinned.address = view.address;
        pinned.decompilation = Some(decompilation.clone());
        pinned.instructions = view.instructions.clone();
        pinned.selected_line = view.selected_line;
        pinned.selected_instruction = view.selected_instruction;
        pinned.scroll_pseudo_to = view.selected_line;
        let entry = function_entry(view);
        let name = self
            .state
            .binary
            .as_ref()
            .map(|binary| function_name(binary, entry))
            .unwrap_or_else(|| format!("sub_{entry:x}"));
        let fraction = self.panes.pinned.as_ref().map_or(0.55, |old| old.fraction);
        self.panes.pinned = Some(PinnedPseudo {
            view: pinned,
            name,
            focused: false,
            fraction,
            viewport: None,
            marked: None,
            plate_rows: 0,
        });
        true
    }

    /// The split and the pinned view, to save with the workspace.
    pub(super) fn saved_panes(&self) -> SavedPanes {
        let split = self.panes.split.map(|split| SavedSplit {
            other: split.other,
            lower_focused: split.lower_focused,
            fraction: split.fraction,
        });
        let pinned = self.panes.pinned.as_ref().map(|pinned| SavedPin {
            function: function_entry(&pinned.view),
            line: pinned.view.selected_line,
            fraction: pinned.fraction,
        });
        SavedPanes { split, pinned }
    }

    /// Bring back a saved split and pinned view. The pinned function's
    /// pseudocode is read on its own ([`Self::poll_pin_restore`]); until
    /// it is in, the pinned view says it is decompiling.
    pub(super) fn restore_panes(&mut self, saved: SavedPanes) {
        self.panes.split = saved.split.map(|split| {
            let mut restored = InspectorSplit::new(self.details.panel);
            restored.other = split.other;
            restored.lower_focused = split.lower_focused;
            restored.fraction = saved_fraction(split.fraction);
            restored.settle(self.details.panel);
            restored
        });
        self.panes.pin_restore = None;
        self.panes.pinned = saved.pinned.map(|pin| {
            let name = self
                .state
                .binary
                .as_ref()
                .map(|binary| function_name(binary, pin.function))
                .unwrap_or_else(|| format!("sub_{:x}", pin.function));
            self.panes.pin_restore = Some(PinRestore {
                function: pin.function,
                line: pin.line,
                ..Default::default()
            });
            let mut view = FunctionView::default();
            view.address = pin.function;
            view.pseudocode_loading = true;
            PinnedPseudo {
                view,
                name,
                focused: false,
                fraction: saved_fraction(pin.fraction),
                viewport: None,
                marked: None,
                plate_rows: 0,
            }
        });
    }

    /// Read a restored pinned view's pseudocode, once, and show it with
    /// its saved cursor line. A pin the user closed or replaced meanwhile
    /// drops the read; a failed read closes the pinned view and says why.
    pub(super) fn poll_pin_restore(&mut self, ctx: &egui::Context) {
        let Some(restore) = self.panes.pin_restore.as_mut() else {
            return;
        };
        let still_wanted = self.panes.pinned.as_ref().is_some_and(|pinned| {
            pinned.view.decompilation.is_none() && pinned.view.address == restore.function
        });
        if !still_wanted {
            restore.remote.cancel();
            self.panes.pin_restore = None;
            return;
        }
        if !restore.started {
            let Some(binary_id) = self.state.binary.as_ref().and_then(|b| b.binary_id.clone())
            else {
                return;
            };
            if self.state.binary.as_ref().is_some_and(|b| b.loading) {
                return;
            }
            restore.started = true;
            let address = restore.function;
            restore
                .remote
                .request(ctx, &self.worker, move |worker, current| {
                    worker.read_pseudocode_again(binary_id, address, current)
                });
            return;
        }
        let Some(result) = restore.remote.poll() else {
            return;
        };
        let line = restore.line;
        self.panes.pin_restore = None;
        match result {
            Ok(decompilation) => {
                if let Some(pinned) = self.panes.pinned.as_mut() {
                    let lines = decompilation.lines.len();
                    pinned.view.decompilation = Some(*decompilation);
                    pinned.view.pseudocode_loading = false;
                    if let Some(line) = line.filter(|line| *line < lines) {
                        pinned.view.select_line(line);
                        pinned.view.scroll_pseudo_to = Some(line);
                    }
                }
            }
            Err(message) => {
                if let Some(pinned) = self.panes.pinned.take() {
                    self.state.activity.log(format!(
                        "The pinned pseudocode of {} was not restored ({message})",
                        self.pinned_name(&pinned)
                    ));
                }
            }
        }
    }

    /// The pinned view, at the bottom of the centre. Returns the live
    /// view's height share and the centre's rect for the rule between
    /// them, drawn once the live view is in ([`split_rule`]).
    pub(super) fn pinned_panel(&mut self, ui: &mut Ui) -> Option<(Rect, f32)> {
        let fraction = self.panes.pinned.as_ref()?.fraction;
        let whole = ui.available_rect_before_wrap();
        let (upper_h, lower_h) = split_heights(whole.height(), fraction, MIN_HALF);
        egui::Panel::bottom("pinned_pseudocode")
            .exact_size(lower_h)
            .frame(egui::Frame::NONE)
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.push_id("pinned_pseudocode", |ui| self.pinned_pane(ui));
            });
        Some((whole, upper_h))
    }

    /// The rule above the pinned view, after the live view drew.
    pub(super) fn pinned_rule(&mut self, ui: &mut Ui, whole: Rect, upper: f32) {
        if let Some(pinned) = &mut self.panes.pinned {
            split_rule(ui, whole, upper, &mut pinned.fraction, "pinned_split");
        }
    }

    fn pinned_pane(&mut self, ui: &mut Ui) {
        let rect = ui.max_rect();
        let focused = self.pinned_has_keys();
        let addr_width = self.addr_width();
        self.refresh_names_map();
        let Some(pinned) = self.panes.pinned.as_ref() else {
            return;
        };
        let entry = function_entry(&pinned.view);
        let lines = pinned
            .view
            .decompilation
            .as_ref()
            .map_or(0, |decompilation| decompilation.lines.len());
        let name = self.pinned_name(pinned);
        let meta = format!("{name} · {}", text::counted(lines, "line", "lines"));
        let open_hint = format!("Open {name} in the view above");
        let (unpin, open) = code_pane_header(ui, "Pinned", &meta, focused, |ui| {
            let unpin = ui
                .add(widgets::small_action("Unpin"))
                .on_hover_text("Close the pinned pseudocode")
                .clicked();
            let open = ui
                .add(widgets::small_action("Open"))
                .on_hover_text(open_hint)
                .clicked();
            (unpin, open)
        });
        if unpin {
            self.panes.pinned = None;
            return;
        }
        if open {
            self.jump_to(entry, Some(entry));
        }
        let Some(pinned) = self.panes.pinned.as_mut() else {
            return;
        };
        let notes =
            annotate::ListingContext::of(self.state.binary.as_ref(), &self.annotate, Some(entry));
        let plate = notes.plate().filter(|comment| !comment.trim().is_empty());
        let context = pseudocode::PseudoContext {
            names: Some(&self.panes.names.map),
            comments: Some(notes.comments()),
            plate,
            focused,
            addr_width,
            function_name: Some(&name),
        };
        pinned.plate_rows = plate_rows(plate.or_else(|| {
            pinned
                .view
                .decompilation
                .as_ref()?
                .annotated_comment
                .as_deref()
        }));
        pinned.viewport = Some(Viewport::of(ui, "pseudocode"));
        let action = pseudocode::lines_with(ui, &mut pinned.view, None, &context);
        pinned.marked = pseudocode::marked_token(ui);
        if pressed_in(ui, rect) {
            pinned.focused = true;
            self.panes.focus = Pane::Pseudocode;
        }
        match action {
            Some(pseudocode::PseudoAction::SelectLine(index)) => {
                if let Some(pinned) = self.panes.pinned.as_mut() {
                    pinned.view.select_line(index);
                }
            }
            Some(pseudocode::PseudoAction::Follow(address)) => self.follow_address(address),
            // The pinned view stays on its function: Step Into is the
            // live view's.
            Some(pseudocode::PseudoAction::Item(ItemAction::StepInto, _)) => {
                widgets::flash(
                    ui.ctx(),
                    "Step Into works in the live pseudocode; the pinned view stays put",
                );
            }
            Some(pseudocode::PseudoAction::Item(action, target)) => {
                self.item_action(ui.ctx(), action, target);
            }
            None => {}
        }
    }

    /// The pinned view's keys, taken before the tab's own: Tab moves into
    /// it after the live pseudocode and on to the inspector, Shift+Tab the
    /// other way. While it has the keys the cursor keys move its line and
    /// Space does nothing (the live view keeps its graph or pseudocode).
    pub fn pinned_keys(&mut self, ctx: &egui::Context) {
        let focus = self.panes.focus;
        let blocked = self.modal_open() || ctx.text_edit_focused();
        let overlay = egui::Popup::is_any_open(ctx) || window_open(ctx);
        let free = crate::shortcuts::panes_have_keys(ctx);
        let Some(pinned) = self.panes.pinned.as_mut() else {
            return;
        };
        if focus != Pane::Pseudocode {
            pinned.focused = false;
        }
        if blocked {
            return;
        }
        let shift = Modifiers::SHIFT;
        if !overlay {
            if pinned.focused {
                if take_key(ctx, Key::Tab, shift) {
                    // Back to the live pseudocode.
                    pinned.focused = false;
                    return;
                }
                if pressed_key(ctx, Key::Tab, Modifiers::NONE) {
                    // On to the inspector: the tab's own Tab moves on
                    // from the pseudocode.
                    pinned.focused = false;
                    return;
                }
            } else if focus == Pane::Pseudocode && take_key(ctx, Key::Tab, Modifiers::NONE) {
                pinned.focused = true;
                return;
            } else if focus == Pane::Inspector && take_key(ctx, Key::Tab, shift) {
                self.panes.focus = Pane::Pseudocode;
                pinned.focused = true;
                return;
            }
        }
        if !pinned.focused || !free {
            return;
        }
        if !ctx.egui_wants_keyboard_input() {
            take_key(ctx, Key::Space, Modifiers::NONE);
        }
        for (key, cursor) in [
            (Key::ArrowUp, CursorKey::Up),
            (Key::ArrowDown, CursorKey::Down),
            (Key::PageUp, CursorKey::PageUp),
            (Key::PageDown, CursorKey::PageDown),
            (Key::Home, CursorKey::Home),
            (Key::End, CursorKey::End),
        ] {
            while take_key(ctx, key, Modifiers::NONE) {
                step_pinned(ctx, pinned, cursor);
                ctx.memory_mut(|memory| memory.move_focus(egui::FocusDirection::None));
            }
        }
    }

    /// A menu command while the pinned view has the keys: Rename, Comment,
    /// Xrefs, Follow, Copy Line and Copy act on its cursor line, as they
    /// do on the live view's. False for any other command, or while the
    /// keys are elsewhere.
    pub fn pinned_command(&mut self, ctx: &egui::Context, command: Command) -> bool {
        if !self.pinned_has_keys() {
            return false;
        }
        let action = match command {
            Command::Rename => ItemAction::Rename,
            Command::Comment => ItemAction::Comment,
            Command::Xrefs => ItemAction::Xrefs,
            Command::Follow => ItemAction::Follow,
            Command::CopyLine | Command::Copy => ItemAction::CopyLine,
            _ => return false,
        };
        let Some(target) = self.pinned_item(action == ItemAction::CopyLine) else {
            return true;
        };
        match action {
            ItemAction::Rename | ItemAction::Comment => {
                let anchor = self.pinned_anchor(ctx);
                self.handle_item_at(action, &target, anchor);
            }
            ItemAction::Follow => match &target {
                ItemTarget::Function { .. }
                | ItemTarget::Name {
                    address: Some(_), ..
                } => self.item_action(ctx, ItemAction::Follow, target),
                _ => match self.pinned_call() {
                    Some(address) => self.follow_address(address),
                    None => widgets::flash(ctx, "Nothing to follow here"),
                },
            },
            other => self.item_action(ctx, other, target),
        }
        true
    }

    /// The item the keys act on in the pinned view: the marked word on the
    /// cursor line, else the line (`line_only` skips the word), else the
    /// pinned function.
    fn pinned_item(&self, line_only: bool) -> Option<ItemTarget> {
        let pinned = self.panes.pinned.as_ref()?;
        let view = &pinned.view;
        let entry = function_entry(view);
        let Some(line) = view.selected_line.and_then(|index| view.lines().get(index)) else {
            return Some(ItemTarget::Function {
                address: entry,
                name: self.pinned_name(pinned),
            });
        };
        let shown = shown_text(line);
        if !line_only
            && let Some(word) = pinned.marked.as_deref()
            && has_word(shown, word)
        {
            let names = Some(&self.panes.names.map);
            return Some(match pseudocode::follow_target(word, names) {
                Some(address) if address == entry || self.state.function(address).is_some() => {
                    ItemTarget::Function {
                        address,
                        name: word.to_owned(),
                    }
                }
                address => ItemTarget::Name {
                    address,
                    name: word.to_owned(),
                },
            });
        }
        Some(ItemTarget::Line {
            address: view
                .selected_instruction
                .or(line.source.as_ref().map(|span| span.address)),
            text: shown.trim().to_owned(),
        })
    }

    /// The first known name on the pinned cursor line that leads elsewhere
    /// (a call).
    fn pinned_call(&self) -> Option<u64> {
        let view = &self.panes.pinned.as_ref()?.view;
        let line = view
            .selected_line
            .and_then(|index| view.lines().get(index))?;
        let entry = function_entry(view);
        shown_text(line)
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter_map(|word| self.panes.names.map.get(word).copied())
            .find(|address| *address != entry)
    }

    /// The pinned function's name as the list shows it now (a rename made
    /// since it was pinned shows), else its name when pinned.
    fn pinned_name(&self, pinned: &PinnedPseudo) -> String {
        let entry = function_entry(&pinned.view);
        match self.state.binary.as_ref() {
            Some(binary) if self.state.function(entry).is_some() => function_name(binary, entry),
            _ => pinned.name.clone(),
        }
    }

    /// Under the pinned cursor row, for an editor opened by a key.
    fn pinned_anchor(&self, ctx: &egui::Context) -> Option<egui::Pos2> {
        let pinned = self.panes.pinned.as_ref()?;
        let row = pinned.view.selected_line? + pinned.plate_rows;
        Some(pinned.viewport?.row_rect(ctx, row)?.left_bottom())
    }
}

/// Move the pinned view's cursor line by `key`, scrolling it into view.
fn step_pinned(ctx: &egui::Context, pinned: &mut PinnedPseudo, key: CursorKey) {
    let plate = pinned.plate_rows;
    let viewport = pinned.viewport;
    let len = pinned.view.lines().len();
    let start = viewport.map_or(0, |viewport| viewport.first_row(ctx).saturating_sub(plate));
    let page = viewport.map_or(1, |viewport| viewport.page());
    let Some(line) = key.step(pinned.view.selected_line, start, len, page) else {
        return;
    };
    pinned.view.select_line(line);
    if !viewport.is_some_and(|viewport| viewport.shows(ctx, line + plate)) {
        pinned.view.scroll_pseudo_to = Some(line);
    }
}

/// Whether this frame has a press of `key` with exactly `modifiers`.
fn pressed_key(ctx: &egui::Context, key: Key, modifiers: Modifiers) -> bool {
    ctx.input(|input| {
        input.events.iter().any(|event| {
            matches!(event, egui::Event::Key { key: k, pressed: true, modifiers: m, .. }
                if *k == key && *m == modifiers)
        })
    })
}

/// Take one press of `key` with exactly `modifiers` (egui's own
/// `consume_key` ignores Shift when not asked for it).
fn take_key(ctx: &egui::Context, key: Key, modifiers: Modifiers) -> bool {
    ctx.input_mut(|input| {
        let found = input.events.iter().position(|event| {
            matches!(event, egui::Event::Key { key: k, pressed: true, modifiers: m, .. }
                if *k == key && *m == modifiers)
        });
        found.map(|index| input.events.remove(index)).is_some()
    })
}

/// A window (the Log, Details, a dialog) is on screen: it owns Tab.
fn window_open(ctx: &egui::Context) -> bool {
    ctx.memory(|memory| {
        let areas = memory.areas();
        memory
            .layer_ids()
            .any(|id| id.order == egui::Order::Middle && areas.is_visible(&id))
    })
}

/// The name the function list shows for the function at `entry`.
pub(super) fn function_name(binary: &crate::model::BinaryState, entry: u64) -> String {
    binary
        .functions
        .iter()
        .position(|function| function.address == entry)
        .map(|index| {
            let shown = binary.shown_name(index);
            if shown.is_empty() {
                binary.functions[index].display_name()
            } else {
                shown.to_owned()
            }
        })
        .unwrap_or_else(|| format!("sub_{entry:x}"))
}

/// A pseudocode line as shown: with the current names.
fn shown_text(line: &crate::mcp::tools::PseudoLine) -> &str {
    line.annotated_text.as_deref().unwrap_or(&line.text)
}

/// Whether `word` appears in `line` as a whole identifier.
fn has_word(line: &str, word: &str) -> bool {
    !word.is_empty()
        && line
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|part| part == word)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tools::{Decompilation, FunctionRow, Instruction, PseudoLine, SourceSpan};
    use crate::pane_layout::Fit;
    use egui::vec2;

    /// A tab that looks loaded, without a server: `main` (0x1000) open
    /// with three lines of pseudocode, and `helper` (0x2000) in the list.
    fn opened() -> Tab {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, LaunchOptions::default());
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.binary_id = Some("a".repeat(64));
        binary.functions = vec![
            FunctionRow {
                address: 0x1000,
                name: Some("main".into()),
                size: Some(0x20),
                ..Default::default()
            },
            FunctionRow {
                address: 0x2000,
                name: Some("helper".into()),
                size: Some(0x20),
                ..Default::default()
            },
        ];
        tab.select(0x1000);
        let view = tab.state.view.as_mut().unwrap();
        view.disasm_loading = false;
        view.instructions = (0..8)
            .map(|i| Instruction {
                address: 0x1000 + i * 4,
                size: 4,
                text: if i == 2 {
                    "bl 0x2000".into()
                } else {
                    "nop".into()
                },
                block: Some(0x1000),
                ..Default::default()
            })
            .collect();
        let span = |address| SourceSpan {
            address,
            size: 4,
            bytes: "1f2003d5".into(),
        };
        view.decompilation = Some(Decompilation {
            address: Some(0x1000),
            lines: vec![
                PseudoLine {
                    text: "int main(void) {".into(),
                    source: Some(span(0x1000)),
                    ..Default::default()
                },
                PseudoLine {
                    text: "    helper();".into(),
                    source: Some(span(0x1008)),
                    call_sites: vec![span(0x1008)],
                    ..Default::default()
                },
                PseudoLine {
                    text: "}".into(),
                    source: Some(span(0x101c)),
                    ..Default::default()
                },
            ],
            ..Default::default()
        });
        view.pseudocode_loading = false;
        tab
    }

    fn press(key: Key, modifiers: Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    /// One frame of the pinned view's keys, then the tab's own.
    fn keys(ctx: &egui::Context, tab: &mut Tab, events: Vec<egui::Event>) {
        let input = egui::RawInput {
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            tab.pinned_keys(ui.ctx());
            tab.handle_input(ui.ctx());
        });
        output.textures_delta.clear();
    }

    const SCREEN: Rect = Rect::from_min_max(pos2(0.0, 0.0), pos2(1000.0, 800.0));

    /// The texts `tab.panes_with` paints, with `events` as this frame's
    /// input.
    fn draw(ctx: &egui::Context, tab: &mut Tab, events: Vec<egui::Event>) -> Vec<(String, Rect)> {
        let input = egui::RawInput {
            screen_rect: Some(SCREEN),
            events,
            ..Default::default()
        };
        let fit = Fit::Shown {
            width: 400.0,
            max: 400.0,
        };
        let mut output = ctx.run_ui(input, |ui| {
            ui.push_id(("tab", tab.uid), |ui| tab.panes_with(ui, fit));
        });
        output.textures_delta.clear();
        output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) => Some((
                    text.galley.text().to_owned(),
                    Rect::from_min_size(text.pos, text.galley.size()),
                )),
                _ => None,
            })
            .collect()
    }

    fn click(at: egui::Pos2) -> Vec<egui::Event> {
        let button = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        vec![egui::Event::PointerMoved(at), button(true), button(false)]
    }

    #[test]
    fn halves_share_the_height_and_keep_their_minimum() {
        assert_eq!(split_heights(600.0, 0.5, 100.0), (300.0, 300.0));
        assert_eq!(split_heights(600.0, 0.05, 100.0), (100.0, 500.0));
        assert_eq!(split_heights(600.0, 0.99, 100.0), (500.0, 100.0));
        // Too small for both minimums: even halves.
        assert_eq!(split_heights(150.0, 0.9, 100.0), (75.0, 75.0));
        assert_eq!(split_heights(600.0, f32::NAN, 100.0), (300.0, 300.0));
        // Whole points.
        assert_eq!(split_heights(601.0, 1.0 / 3.0, 100.0), (200.0, 401.0));
    }

    #[test]
    fn the_two_halves_never_show_the_same_view() {
        let mut split = InspectorSplit::new(DetailPanel::Disassembly);
        assert_eq!(split.other, DetailPanel::Hex);
        assert!(!split.lower_focused);
        // Space put the graph in the focused half: the other keeps Hex.
        split.settle(DetailPanel::Graph);
        assert_eq!(split.other, DetailPanel::Hex);
        // A menu put Hex in the focused half: the other takes the graph.
        split.settle(DetailPanel::Hex);
        assert_eq!(split.other, DetailPanel::Graph);
        assert_eq!(partner(DetailPanel::Strings), DetailPanel::Disassembly);
    }

    #[test]
    fn a_split_inspector_shows_disassembly_and_hex_at_once() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut tab = opened();
        tab.toggle_split_inspector();
        assert!(tab.inspector_split());
        let mut texts = Vec::new();
        for _ in 0..3 {
            texts = draw(&ctx, &mut tab, Vec::new());
        }
        // Two rows of view tabs, one above the other, each marking its own
        // view: the listing on top, the bytes below. ("Disassembly" is
        // also the listing's pane title.)
        let tabs: Vec<f32> = texts
            .iter()
            .filter(|(text, _)| text == "References")
            .map(|(_, rect)| rect.top())
            .collect();
        assert_eq!(tabs.len(), 2, "{texts:?}");
        assert!((tabs[1] - tabs[0]).abs() > MIN_HALF, "{tabs:?}");
        assert!(
            texts.iter().any(|(text, _)| text.contains("nop")),
            "{texts:?}"
        );
        assert_eq!(tab.details.panel, DetailPanel::Disassembly);
        let split = tab.panes.split.unwrap();
        assert_eq!(split.other, DetailPanel::Hex);
        // The listing's rows are still where the keys find them.
        assert!(tab.panes.disasm.is_some());
        // A click in the lower half gives it the keys: Hex is now the
        // focused view, the listing waits above.
        tab.panes.focus = Pane::Pseudocode;
        let lower = pos2(900.0, 700.0);
        draw(&ctx, &mut tab, click(lower));
        assert_eq!(tab.details.panel, DetailPanel::Hex);
        assert_eq!(tab.panes.focus, Pane::Inspector);
        let split = tab.panes.split.unwrap();
        assert!(split.lower_focused);
        assert_eq!(split.other, DetailPanel::Disassembly);
        // Joining keeps the focused half's view.
        tab.toggle_split_inspector();
        assert!(!tab.inspector_split());
        assert_eq!(tab.details.panel, DetailPanel::Hex);
    }

    #[test]
    fn the_split_survives_a_zoom() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut tab = opened();
        tab.toggle_split_inspector();
        tab.panes.split.as_mut().unwrap().fraction = 0.25;
        ctx.set_zoom_factor(1.5);
        let mut texts = Vec::new();
        for _ in 0..3 {
            texts = draw(&ctx, &mut tab, Vec::new());
        }
        // Still two halves, the share unchanged.
        let tabs = texts
            .iter()
            .filter(|(text, _)| text == "References")
            .count();
        assert_eq!(tabs, 2, "{texts:?}");
        assert_eq!(tab.panes.split.unwrap().fraction, 0.25);
    }

    #[test]
    fn the_pinned_view_keeps_its_function_while_the_selection_moves() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut tab = opened();
        assert!(tab.toggle_pinned_pseudocode());
        assert!(tab.pinned_pseudocode());
        let mut texts = Vec::new();
        for _ in 0..2 {
            texts = draw(&ctx, &mut tab, Vec::new());
        }
        assert!(texts.iter().any(|(text, _)| text == "Pinned"), "{texts:?}");
        assert!(
            texts
                .iter()
                .any(|(text, _)| text.starts_with("main · 3 lines")),
            "{texts:?}"
        );
        // Another function: the pinned view stays on main.
        tab.select(0x2000);
        assert_eq!(tab.state.selected_function, Some(0x2000));
        let pinned = tab.panes.pinned.as_ref().unwrap();
        assert_eq!(function_entry(&pinned.view), 0x1000);
        assert_eq!(pinned.view.lines().len(), 3);
        // Unpinning closes it; with nothing decompiled there is nothing
        // to pin.
        assert!(tab.toggle_pinned_pseudocode());
        assert!(!tab.pinned_pseudocode());
        tab.state.view.as_mut().unwrap().decompilation = None;
        assert!(!tab.toggle_pinned_pseudocode());
        assert!(!tab.pinned_pseudocode());
    }

    #[test]
    fn the_pinned_view_takes_the_keys_only_when_focused() {
        let ctx = egui::Context::default();
        let mut tab = opened();
        tab.state.view.as_mut().unwrap().select_line(0);
        tab.toggle_pinned_pseudocode();
        tab.panes.focus = Pane::Pseudocode;
        // Not focused: Down moves the live view's line.
        keys(&ctx, &mut tab, vec![press(Key::ArrowDown, Modifiers::NONE)]);
        assert_eq!(tab.state.view.as_ref().unwrap().selected_line, Some(1));
        assert_eq!(
            tab.panes.pinned.as_ref().unwrap().view.selected_line,
            Some(0)
        );
        // Tab from the live pseudocode moves into the pinned view.
        keys(&ctx, &mut tab, vec![press(Key::Tab, Modifiers::NONE)]);
        assert!(tab.pinned_has_keys());
        assert_eq!(tab.panes.focus, Pane::Pseudocode);
        // Now Down and End move the pinned line only; Space leaves the
        // live view alone.
        keys(&ctx, &mut tab, vec![press(Key::ArrowDown, Modifiers::NONE)]);
        assert_eq!(
            tab.panes.pinned.as_ref().unwrap().view.selected_line,
            Some(1)
        );
        keys(&ctx, &mut tab, vec![press(Key::End, Modifiers::NONE)]);
        assert_eq!(
            tab.panes.pinned.as_ref().unwrap().view.selected_line,
            Some(2)
        );
        assert_eq!(tab.state.view.as_ref().unwrap().selected_line, Some(1));
        keys(&ctx, &mut tab, vec![press(Key::Space, Modifiers::NONE)]);
        assert!(!tab.panes.graph_main);
        // Tab moves on to the inspector; Shift+Tab comes back to the
        // pinned view, then to the live pseudocode.
        keys(&ctx, &mut tab, vec![press(Key::Tab, Modifiers::NONE)]);
        assert_eq!(tab.panes.focus, Pane::Inspector);
        assert!(!tab.pinned_has_keys());
        keys(&ctx, &mut tab, vec![press(Key::Tab, Modifiers::SHIFT)]);
        assert!(tab.pinned_has_keys());
        keys(&ctx, &mut tab, vec![press(Key::Tab, Modifiers::SHIFT)]);
        assert_eq!(tab.panes.focus, Pane::Pseudocode);
        assert!(!tab.pinned_has_keys());
        // A click elsewhere takes the keys from it.
        tab.panes.pinned.as_mut().unwrap().focused = true;
        tab.set_focus(Pane::Functions);
        assert!(!tab.pinned_has_keys());
    }

    #[test]
    fn the_ida_keys_act_on_the_pinned_cursor_line() {
        let ctx = egui::Context::default();
        let mut tab = opened();
        tab.refresh_names_map();
        tab.toggle_pinned_pseudocode();
        // Not focused: the commands are the live view's.
        assert!(!tab.pinned_command(&ctx, Command::Follow));
        let pinned = tab.panes.pinned.as_mut().unwrap();
        pinned.focused = true;
        pinned.view.select_line(1);
        tab.panes.focus = Pane::Pseudocode;
        // Copy takes the pinned line.
        let mut output = ctx.run_ui(Default::default(), |ui| {
            assert!(tab.pinned_command(ui.ctx(), Command::Copy));
        });
        output.textures_delta.clear();
        assert!(
            output
                .platform_output
                .commands
                .iter()
                .any(|command| matches!(
                    command,
                    egui::OutputCommand::CopyText(text) if text == "helper();"
                ))
        );
        // Enter follows the call on it: the live view opens helper.
        assert!(tab.pinned_command(&ctx, Command::Follow));
        assert_eq!(tab.state.selected_function, Some(0x2000));
        assert_eq!(
            function_entry(&tab.panes.pinned.as_ref().unwrap().view),
            0x1000
        );
        // A command the pinned view has no use for is the app's.
        assert!(!tab.pinned_command(&ctx, Command::GoToAddress));
        // The item is the line, or the marked word on it.
        tab.panes.pinned.as_mut().unwrap().marked = Some("helper".into());
        assert_eq!(
            tab.pinned_item(false),
            Some(ItemTarget::Function {
                address: 0x2000,
                name: "helper".into()
            })
        );
        assert_eq!(
            tab.pinned_item(true),
            Some(ItemTarget::Line {
                address: Some(0x1008),
                text: "helper();".into()
            })
        );
    }

    #[test]
    fn the_pinned_view_names_its_function_as_the_list_does_and_stays_with_its_file() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut tab = opened();
        assert!(tab.toggle_pinned_pseudocode());
        // Renamed after it was pinned: the header and its item follow.
        let binary = tab.state.binary.as_mut().unwrap();
        let rows = binary.functions.clone();
        binary.replace_functions(rows, None);
        tab.state
            .update_function_annotation(0x1000, Some("parse_args".into()));
        let mut texts = Vec::new();
        for _ in 0..2 {
            texts = draw(&ctx, &mut tab, Vec::new());
        }
        assert!(
            texts
                .iter()
                .any(|(text, _)| text.starts_with("parse_args · 3 lines")),
            "{texts:?}"
        );
        tab.panes.pinned.as_mut().unwrap().view.selected_line = None;
        assert_eq!(
            tab.pinned_item(false),
            Some(ItemTarget::Function {
                address: 0x1000,
                name: "parse_args".into()
            })
        );
        // Another file in this tab: the pin, made in the first, goes.
        tab.reset_open_view();
        assert!(!tab.pinned_pseudocode());
    }

    #[test]
    fn a_graph_window_click_acts_only_on_the_graph_it_was_made_in() {
        use crate::mcp::inspection::GraphDocument;
        let mut tab = opened();
        let mut document = GraphDocument::new(0x1000);
        document.blocks.push(crate::mcp::inspection::GraphBlock {
            address: 0x1000,
            instructions: tab.state.view.as_ref().unwrap().instructions.clone(),
            successors: Vec::new(),
        });
        tab.details.graph = Document::Ready(Ok(document));
        let (graph, _, _) = tab.graph_window_view().unwrap();
        let shown = std::sync::Arc::as_ptr(&graph) as usize;
        // A click made in another tab's graph (or this function's before):
        // nothing moves.
        tab.graph_window_pick(shown ^ 0x10, 0x1008);
        assert_eq!(tab.state.view.as_ref().unwrap().selected_instruction, None);
        // A click in the graph on show selects its instruction.
        tab.graph_window_pick(shown, 0x1008);
        assert_eq!(
            tab.state.view.as_ref().unwrap().selected_instruction,
            Some(0x1008)
        );
    }

    #[test]
    fn each_tab_keeps_its_own_split_and_pinned_view() {
        let first = opened();
        let mut second = opened();
        second.toggle_split_inspector();
        second.toggle_pinned_pseudocode();
        assert!(!first.inspector_split() && !first.pinned_pseudocode());
        assert!(second.inspector_split() && second.pinned_pseudocode());
        assert_ne!(first.uid, second.uid);
        let _ = vec2(0.0, 0.0);
    }
}
