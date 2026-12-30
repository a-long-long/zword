// theme-lint: 0
//! How a tab's width is shared between the code pane and the two side
//! panes: the function rail on the left and the inspector on the right.
//!
//! The code pane keeps at least [`tokens::MIN_CENTER`]. When the window is
//! too narrow for that, the side panes first shrink toward their minimum
//! widths, then fold to a thin strip (the inspector before the rail, unless
//! the user unfolded the inspector), and only then does the code pane get
//! narrower than that.
//!
//! The width of each side pane is the user's choice (the last drag on its
//! edge), kept here in egui's persisted memory rather than in egui's panel
//! state: a narrow window or a zoom shows a pane narrower for a while but
//! never overwrites the width the user chose.

use egui::containers::panel::PanelState;
use egui::{Id, Rect, Role, Sense, Ui, WidgetInfo, pos2, vec2};

use crate::rails::{self, Rail};
use crate::theme::{fonts, palette, tokens, widgets};

/// Width of a folded side pane: a strip with its name.
pub const FOLD_W: f32 = tokens::HEADER_H;
/// The function rail: wide enough for Address (16 digits), a whole
/// `sub_` name of a 64-bit image, Size and Status at the default code size.
pub const FUNCTIONS_DEFAULT: f32 = 420.0;
pub const FUNCTIONS_MIN: f32 = 208.0;
/// The inspector.
pub const INSPECTOR_DEFAULT: f32 = 400.0;
pub const INSPECTOR_MIN: f32 = 246.0;

/// What a side pane wants: the user's width and its narrowest.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Want {
    pub width: f32,
    pub min: f32,
}

/// How a side pane is shown this frame.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fit {
    /// Hidden by the user (View > Functions Sidebar or Inspector).
    Hidden,
    /// Folded to a [`FOLD_W`] strip so the code pane keeps its width.
    Folded,
    /// Shown `width` wide; a drag on its edge may widen it up to `max`.
    Shown { width: f32, max: f32 },
}

impl Fit {
    /// The width the pane takes from the tab.
    pub fn taken(self) -> f32 {
        match self {
            Fit::Hidden => 0.0,
            Fit::Folded => FOLD_W,
            Fit::Shown { width, .. } => width,
        }
    }
}

/// The side panes of one frame and the code pane's width between them.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Allocation {
    pub functions: Fit,
    pub inspector: Fit,
    pub centre: f32,
}

/// Share `total` points between the code pane and the side panes that are
/// shown (`None` is hidden). `keep` is the pane that folds last; while
/// `pinned` it stays open even when the code pane must get narrower than
/// [`tokens::MIN_CENTER`].
pub fn allocate(
    total: f32,
    functions: Option<Want>,
    inspector: Option<Want>,
    keep: Rail,
    pinned: bool,
) -> Allocation {
    let functions = functions.map(clean);
    let inspector = inspector.map(clean);
    let (kept, other) = match keep {
        Rail::Functions => (functions, inspector),
        Rail::Inspector => (inspector, functions),
    };
    let present = usize::from(kept.is_some()) + usize::from(other.is_some());
    // Open both; else fold the other one.
    let tries: [(Option<Want>, Option<Want>); 2] = [(kept, other), (kept, None)];
    let mut chosen = None;
    for (open_kept, open_other) in tries {
        let open = usize::from(open_kept.is_some()) + usize::from(open_other.is_some());
        let budget = total - FOLD_W * (present - open) as f32 - tokens::MIN_CENTER;
        if let Some(widths) = shrink(budget, open_kept, open_other) {
            chosen = Some((widths, open_kept.is_some(), open_other.is_some(), budget));
            break;
        }
    }
    let (widths, kept_open, other_open, budget) = match (chosen, kept) {
        (Some(chosen), _) => chosen,
        // Nothing fits beside the code pane: a pinned pane still shows,
        // at its narrowest; else both fold.
        (None, Some(want)) if pinned => ((Some(want.min), None), true, false, want.min),
        (None, _) => ((None, None), false, false, 0.0),
    };
    let fit = |want: Option<Want>, open: bool, width: Option<f32>, beside: Option<f32>| match want {
        None => Fit::Hidden,
        Some(_) if !open => Fit::Folded,
        Some(_) => {
            let width = width.unwrap_or(0.0);
            Fit::Shown {
                width,
                max: (budget - beside.unwrap_or(0.0)).max(width),
            }
        }
    };
    let kept_fit = fit(kept, kept_open, widths.0, widths.1);
    let other_fit = fit(other, other_open, widths.1, widths.0);
    let (functions, inspector) = match keep {
        Rail::Functions => (kept_fit, other_fit),
        Rail::Inspector => (other_fit, kept_fit),
    };
    Allocation {
        functions,
        inspector,
        centre: total - functions.taken() - inspector.taken(),
    }
}

fn clean(want: Want) -> Want {
    let min = want.min.max(0.0);
    Want {
        width: if want.width.is_finite() {
            want.width.max(min)
        } else {
            min
        },
        min,
    }
}

/// Widths of the open panes within `budget`: as wanted when they fit,
/// else each shrunk toward its minimum by the same share of its slack.
/// None when even the minimums do not fit.
fn shrink(budget: f32, a: Option<Want>, b: Option<Want>) -> Option<(Option<f32>, Option<f32>)> {
    let wants = [a, b];
    let min: f32 = wants.iter().flatten().map(|want| want.min).sum();
    let width: f32 = wants.iter().flatten().map(|want| want.width).sum();
    if min > budget {
        return None;
    }
    if width <= budget {
        return Some((a.map(|want| want.width), b.map(|want| want.width)));
    }
    let share = (budget - min) / (width - min);
    let shrunk = |want: Want| want.min + (want.width - want.min) * share;
    Some((a.map(shrunk), b.map(shrunk)))
}

// ---- Window state ----------------------------------------------------------

/// The user's widths, kept across launches.
#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct Widths {
    functions: f32,
    inspector: f32,
}

/// Which pane folds last, for this run only.
#[derive(Clone, Copy, Debug, Default)]
struct Folding {
    keep_inspector: bool,
    pinned: bool,
    /// Whether each pane was shown last frame, to notice it being shown.
    shown: Option<[bool; 2]>,
}

fn widths_id() -> Id {
    Id::unique("zword.pane_layout.widths")
}

fn folding_id() -> Id {
    Id::unique("zword.pane_layout.folding")
}

fn panel_salt(rail: Rail) -> &'static str {
    match rail {
        Rail::Functions => "function_rail",
        Rail::Inspector => "detail_inspector",
    }
}

fn widths(ctx: &egui::Context) -> Widths {
    ctx.data_mut(|data| data.get_persisted::<Widths>(widths_id()))
        .unwrap_or(Widths {
            functions: FUNCTIONS_DEFAULT,
            inspector: INSPECTOR_DEFAULT,
        })
}

/// The width the user chose for `rail`.
pub fn chosen_width(ctx: &egui::Context, rail: Rail) -> f32 {
    let widths = widths(ctx);
    match rail {
        Rail::Functions => widths.functions,
        Rail::Inspector => widths.inspector,
    }
}

/// Remember `width` as the user's width for `rail`.
pub fn choose_width(ctx: &egui::Context, rail: Rail, width: f32) {
    if !width.is_finite() {
        return;
    }
    let mut widths = widths(ctx);
    match rail {
        Rail::Functions => widths.functions = width.max(FUNCTIONS_MIN),
        Rail::Inspector => widths.inspector = width.max(INSPECTOR_MIN),
    }
    ctx.data_mut(|data| data.insert_persisted(widths_id(), widths));
}

fn folding(ctx: &egui::Context) -> Folding {
    ctx.data_mut(|data| data.get_temp::<Folding>(folding_id()))
        .unwrap_or_default()
}

/// Keep `rail` open when only one side pane fits (a click on its folded
/// strip, or showing it from the View menu). A pane the user folded by
/// dragging its edge opens again too.
pub fn unfold(ctx: &egui::Context, rail: Rail) {
    let mut state = folding(ctx);
    state.keep_inspector = rail == Rail::Inspector;
    state.pinned = true;
    ctx.data_mut(|data| data.insert_temp(folding_id(), state));
    set_user_folded(ctx, rail, false);
}

fn user_folded_id() -> Id {
    Id::unique("zword.pane_layout.user_folded")
}

fn rail_index(rail: Rail) -> usize {
    match rail {
        Rail::Functions => 0,
        Rail::Inspector => 1,
    }
}

/// Whether the user folded `rail` to its strip by dragging its edge past
/// the pane's minimum (kept across launches, as the widths are).
pub fn user_folded(ctx: &egui::Context, rail: Rail) -> bool {
    ctx.data_mut(|data| data.get_persisted::<[bool; 2]>(user_folded_id()))
        .unwrap_or_default()[rail_index(rail)]
}

fn set_user_folded(ctx: &egui::Context, rail: Rail, folded: bool) {
    if user_folded(ctx, rail) == folded {
        return;
    }
    let mut all = ctx
        .data_mut(|data| data.get_persisted::<[bool; 2]>(user_folded_id()))
        .unwrap_or_default();
    all[rail_index(rail)] = folded;
    ctx.data_mut(|data| data.insert_persisted(user_folded_id(), all));
}

/// This frame's allocation of `total` points. `inspector` is whether the
/// tab has an inspector at all (it has once a file is open).
pub fn plan(ctx: &egui::Context, total: f32, inspector: bool) -> Allocation {
    let shown = [
        rails::shown(ctx, Rail::Functions),
        inspector && rails::shown(ctx, Rail::Inspector),
    ];
    let mut state = folding(ctx);
    // A pane shown again from the menu is the one the user wants open.
    if let Some(before) = state.shown {
        if shown[1] && !before[1] {
            state.keep_inspector = true;
            state.pinned = true;
            set_user_folded(ctx, Rail::Inspector, false);
        } else if shown[0] && !before[0] {
            state.keep_inspector = false;
            state.pinned = true;
            set_user_folded(ctx, Rail::Functions, false);
        }
    }
    state.shown = Some(shown);
    // A pane the user folded takes only its strip; the other shares the
    // rest as if it were hidden.
    let user = [
        shown[0] && user_folded(ctx, Rail::Functions),
        shown[1] && user_folded(ctx, Rail::Inspector),
    ];
    let widths = widths(ctx);
    let functions = (shown[0] && !user[0]).then_some(Want {
        width: widths.functions,
        min: FUNCTIONS_MIN,
    });
    let inspector = (shown[1] && !user[1]).then_some(Want {
        width: widths.inspector,
        min: INSPECTOR_MIN,
    });
    // Both fit again: nothing needs to stay pinned.
    if total - FUNCTIONS_MIN - INSPECTOR_MIN >= tokens::MIN_CENTER {
        state.pinned = false;
    }
    let keep = if state.keep_inspector {
        Rail::Inspector
    } else {
        Rail::Functions
    };
    ctx.data_mut(|data| data.insert_temp(folding_id(), state));
    let strips = FOLD_W * user.iter().filter(|folded| **folded).count() as f32;
    let mut allocation = allocate(total - strips, functions, inspector, keep, state.pinned);
    if user[0] {
        allocation.functions = Fit::Folded;
    }
    if user[1] {
        allocation.inspector = Fit::Folded;
    }
    ctx.data_mut(|data| {
        data.insert_temp(
            folded_id(),
            [
                allocation.functions == Fit::Folded,
                allocation.inspector == Fit::Folded,
            ],
        );
    });
    allocation
}

fn folded_id() -> Id {
    Id::unique("zword.pane_layout.folded")
}

/// Whether the last [`plan`] folded `rail` to its strip: shown, but with
/// nothing in it to take the keys.
pub fn folded(ctx: &egui::Context, rail: Rail) -> bool {
    let folded = ctx
        .data(|data| data.get_temp::<[bool; 2]>(folded_id()))
        .unwrap_or_default();
    match rail {
        Rail::Functions => folded[0],
        Rail::Inspector => folded[1],
    }
}

// ---- Drawing ---------------------------------------------------------------

/// Show `rail`'s side panel in `ui` as `fit` says, with `add_contents` in
/// it when it is open. The open panel slides in and out when the user
/// shows or hides it; a drag on its edge sets the user's width.
pub fn side_panel(ui: &mut Ui, rail: Rail, fit: Fit, add_contents: impl FnOnce(&mut Ui)) {
    let ctx = ui.ctx().clone();
    let salt = panel_salt(rail);
    let min = match rail {
        Rail::Functions => FUNCTIONS_MIN,
        Rail::Inspector => INSPECTOR_MIN,
    };
    let panel = |salt: &'static str| match rail {
        Rail::Functions => egui::Panel::left(salt),
        Rail::Inspector => egui::Panel::right(salt),
    };
    let (width, max) = match fit {
        Fit::Folded => {
            panel(folded_salt(rail))
                .resizable(false)
                .exact_size(FOLD_W)
                .frame(egui::Frame::NONE.fill(palette().bg_panel))
                .show(ui, |ui| {
                    let by_user = user_folded(&ctx, rail);
                    if folded_strip(ui, rail, by_user).clicked() {
                        unfold(&ctx, rail);
                    }
                });
            return;
        }
        Fit::Shown { width, max } => (width, max),
        // Sliding out: at the width it had.
        Fit::Hidden => {
            let width = last_width(&ctx, rail).unwrap_or_else(|| chosen_width(&ctx, rail));
            (width, width.max(min))
        }
    };
    let id = ui.scope_id().with(salt);
    // egui sizes the panel from its stored state: set it to this frame's
    // width, so a narrow frame never becomes the panel's new size.
    let height = ui.available_height();
    ctx.data_mut(|data| {
        data.insert_persisted(
            id,
            PanelState {
                outer_rect: Rect::from_min_size(
                    ui.available_rect_before_wrap().min,
                    vec2(width, height),
                ),
            },
        );
    });
    let mut shown = fit != Fit::Hidden;
    let was_shown = shown;
    let response = panel(salt)
        .resizable(true)
        .size_range(min.min(max)..=max)
        .show_collapsible(ui, &mut shown, |ui| {
            // The contents get the panel's rect and never widen it: a row
            // wider than the panel is cut at its far edge. Widened, the
            // inspector (a right panel) would keep its right edge and move
            // its left one under the code pane, which then drew over the
            // first letters of its tabs and headings.
            let rect = ui.max_rect();
            ui.expand_to_include_rect(rect);
            let mut contents =
                ui.new_child(egui::UiBuilder::new().max_rect(rect).layout(*ui.layout()));
            add_contents(&mut contents);
        });
    if let Some(response) = response {
        let resize = ctx.read_response(id.with("__resize"));
        if resize.is_some_and(|resize| resize.dragged() || resize.drag_stopped()) && shown {
            choose_width(&ctx, rail, response.response.rect.width());
        }
        if was_shown {
            set_last_width(&ctx, rail, response.response.rect.width());
        }
    }
    if was_shown && !shown {
        // Dragged past its minimum: fold to a strip that opens it again,
        // rather than hiding it with nothing left to click.
        set_user_folded(&ctx, rail, true);
    } else if shown != was_shown {
        rails::set(&ctx, rail, shown);
    }
}

fn folded_salt(rail: Rail) -> &'static str {
    match rail {
        Rail::Functions => "function_rail_folded",
        Rail::Inspector => "detail_inspector_folded",
    }
}

fn last_width_id(rail: Rail) -> Id {
    Id::unique(("zword.pane_layout.last", panel_salt(rail)))
}

fn last_width(ctx: &egui::Context, rail: Rail) -> Option<f32> {
    ctx.data_mut(|data| data.get_temp::<f32>(last_width_id(rail)))
}

fn set_last_width(ctx: &egui::Context, rail: Rail, width: f32) {
    ctx.data_mut(|data| data.insert_temp(last_width_id(rail), width));
}

fn rail_name(rail: Rail) -> &'static str {
    match rail {
        Rail::Functions => "Functions",
        Rail::Inspector => "Inspector",
    }
}

/// The tooltip of a strip the user folded by dragging the pane's edge.
pub fn user_folded_hint(rail: Rail) -> String {
    format!("{} folded. Click to open it.", rail_name(rail))
}

/// The tooltip of a folded pane's strip.
pub fn folded_hint(rail: Rail) -> String {
    let other = match rail {
        Rail::Functions => "inspector",
        Rail::Inspector => "function list",
    };
    format!(
        "{} folded to keep the code readable. Click to open it; the {other} folds instead.",
        rail_name(rail)
    )
}

/// A folded pane: its name, read top to bottom, on a strip the height of
/// the tab; a click opens it.
fn folded_strip(ui: &mut Ui, rail: Rail, by_user: bool) -> egui::Response {
    let rect = ui.max_rect();
    let response = ui.interact(rect, ui.scope_id().with("fold"), Sense::click());
    let name = rail_name(rail);
    response.widget_info(|| WidgetInfo::labeled(Role::Button, true, format!("Open {name}")));
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        if response.hovered() {
            painter.rect_filled(rect, 0.0, palette().hover);
        }
        // The rule on the code pane's side.
        let edge = match rail {
            Rail::Functions => rect.right() - tokens::HAIRLINE / 2.0,
            Rail::Inspector => rect.left() + tokens::HAIRLINE / 2.0,
        };
        painter.vline(
            edge,
            rect.y_range(),
            egui::Stroke::new(tokens::HAIRLINE, palette().line),
        );
        let color = if response.hovered() {
            palette().text_strong
        } else {
            palette().text_muted
        };
        let glyph = match rail {
            Rail::Functions => "»",
            Rail::Inspector => "«",
        };
        painter.text(
            pos2(rect.center().x, rect.top() + tokens::HEADER_H / 2.0),
            egui::Align2::CENTER_CENTER,
            glyph,
            fonts::ui(),
            color,
        );
        // Turned a quarter clockwise: the text runs down, its top to the
        // right.
        let galley = painter.layout_no_wrap(name.to_owned(), fonts::caption(), color);
        let at = pos2(
            rect.center().x + galley.size().y / 2.0,
            rect.top() + tokens::HEADER_H + tokens::S2,
        );
        painter.add(
            egui::epaint::TextShape::new(at, galley, color).with_angle(std::f32::consts::FRAC_PI_2),
        );
    }
    widgets::focus_ring(ui, &response);
    response.on_hover_text(if by_user {
        user_folded_hint(rail)
    } else {
        folded_hint(rail)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn functions() -> Option<Want> {
        Some(Want {
            width: FUNCTIONS_DEFAULT,
            min: FUNCTIONS_MIN,
        })
    }

    fn inspector() -> Option<Want> {
        Some(Want {
            width: INSPECTOR_DEFAULT,
            min: INSPECTOR_MIN,
        })
    }

    fn width(fit: Fit) -> f32 {
        match fit {
            Fit::Shown { width, .. } => width,
            other => panic!("not shown: {other:?}"),
        }
    }

    #[test]
    fn a_wide_window_shows_both_at_the_chosen_widths() {
        let a = allocate(1440.0, functions(), inspector(), Rail::Functions, false);
        assert_eq!(width(a.functions), FUNCTIONS_DEFAULT);
        assert_eq!(width(a.inspector), INSPECTOR_DEFAULT);
        assert_eq!(a.centre, 1440.0 - FUNCTIONS_DEFAULT - INSPECTOR_DEFAULT);
        // Each may be dragged as wide as the code pane allows.
        let Fit::Shown { max, .. } = a.inspector else {
            unreachable!()
        };
        assert_eq!(max, 1440.0 - tokens::MIN_CENTER - FUNCTIONS_DEFAULT);
    }

    #[test]
    fn the_side_panes_shrink_before_the_code_pane() {
        // 1100: both fit at their minimums, not at their widths.
        let a = allocate(1100.0, functions(), inspector(), Rail::Functions, false);
        assert!((a.centre - tokens::MIN_CENTER).abs() < 0.01, "{a:?}");
        let (f, i) = (width(a.functions), width(a.inspector));
        assert!(f < FUNCTIONS_DEFAULT && f > FUNCTIONS_MIN);
        assert!(i < INSPECTOR_DEFAULT && i > INSPECTOR_MIN);
        assert!((f + i + a.centre - 1100.0).abs() < 0.01);
    }

    #[test]
    fn at_820_points_the_inspector_folds_and_the_code_keeps_420() {
        let a = allocate(820.0, functions(), inspector(), Rail::Functions, false);
        assert_eq!(a.inspector, Fit::Folded);
        assert!(matches!(a.functions, Fit::Shown { .. }));
        assert!(a.centre >= 420.0, "{a:?}");
        assert!(a.centre >= tokens::MIN_CENTER, "{a:?}");
        assert!((a.functions.taken() + FOLD_W + a.centre - 820.0).abs() < 0.01);
    }

    #[test]
    fn the_kept_pane_is_the_one_left_open() {
        let a = allocate(820.0, functions(), inspector(), Rail::Inspector, false);
        assert_eq!(a.functions, Fit::Folded);
        assert!(matches!(a.inspector, Fit::Shown { .. }));
        assert!(a.centre >= tokens::MIN_CENTER);
    }

    #[test]
    fn a_narrow_window_folds_both_unless_one_is_pinned() {
        let a = allocate(600.0, functions(), inspector(), Rail::Functions, false);
        assert_eq!((a.functions, a.inspector), (Fit::Folded, Fit::Folded));
        assert_eq!(a.centre, 600.0 - 2.0 * FOLD_W);
        let a = allocate(600.0, functions(), inspector(), Rail::Functions, true);
        assert_eq!(width(a.functions), FUNCTIONS_MIN);
        assert_eq!(a.inspector, Fit::Folded);
        assert_eq!(a.centre, 600.0 - FUNCTIONS_MIN - FOLD_W);
    }

    #[test]
    fn hidden_panes_take_nothing() {
        let a = allocate(1000.0, None, inspector(), Rail::Functions, false);
        assert_eq!(a.functions, Fit::Hidden);
        assert_eq!(width(a.inspector), INSPECTOR_DEFAULT);
        assert_eq!(a.centre, 1000.0 - INSPECTOR_DEFAULT);
        // Alone in 820 the inspector shrinks rather than fold.
        let a = allocate(820.0, None, inspector(), Rail::Functions, false);
        assert_eq!(width(a.inspector), 820.0 - tokens::MIN_CENTER);
        let a = allocate(820.0, None, None, Rail::Functions, false);
        assert_eq!(a.centre, 820.0);
    }

    #[test]
    fn the_chosen_width_survives_a_zoom() {
        let ctx = egui::Context::default();
        choose_width(&ctx, Rail::Inspector, 520.0);
        // Zoomed to 200%: a 1324 pt window is 662 pt wide.
        let zoomed = plan(&ctx, 662.0, true);
        assert_ne!(zoomed.inspector.taken(), 520.0);
        // Back at 100%: the inspector is as wide as the user left it.
        let back = plan(&ctx, 1440.0, true);
        assert_eq!(width(back.inspector), 520.0);
        assert_eq!(chosen_width(&ctx, Rail::Inspector), 520.0);
    }

    #[test]
    fn an_inspector_opened_while_zoomed_returns_to_its_width() {
        let ctx = egui::Context::default();
        choose_width(&ctx, Rail::Inspector, 400.0);
        // A 1324 pt window at 200%: both side panes fold; the user opens
        // the inspector from its strip, at what is left.
        assert_eq!(plan(&ctx, 662.0, true).inspector, Fit::Folded);
        unfold(&ctx, Rail::Inspector);
        let zoomed = plan(&ctx, 662.0, true);
        assert!(width(zoomed.inspector) < 400.0, "{zoomed:?}");
        // Back at 100%: the width the user chose, not the zoomed one.
        let back = plan(&ctx, 1324.0, true);
        assert_eq!(width(back.inspector), 400.0);
        assert_eq!(width(back.functions), FUNCTIONS_DEFAULT);
    }

    #[test]
    fn showing_a_pane_from_the_menu_keeps_it_open() {
        let ctx = egui::Context::default();
        plan(&ctx, 820.0, true);
        rails::set(&ctx, Rail::Inspector, false);
        plan(&ctx, 820.0, true);
        rails::set(&ctx, Rail::Inspector, true);
        let a = plan(&ctx, 820.0, true);
        assert!(matches!(a.inspector, Fit::Shown { .. }), "{a:?}");
        assert_eq!(a.functions, Fit::Folded);
        // A click on the folded rail opens it instead.
        unfold(&ctx, Rail::Functions);
        let a = plan(&ctx, 820.0, true);
        assert!(matches!(a.functions, Fit::Shown { .. }), "{a:?}");
        assert_eq!(a.inspector, Fit::Folded);
    }

    /// Runs `side_panel` for `rail` in a window `width` points wide.
    fn frame(ctx: &egui::Context, width: f32, fit: Fit, events: Vec<egui::Event>) -> Rect {
        let mut rect = Rect::NOTHING;
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(width, 600.0))),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            side_panel(ui, Rail::Inspector, fit, |ui| {
                // Panes fill their width (the panel is as wide as them).
                ui.allocate_space(vec2(ui.available_width(), 1.0));
                rect = ui.max_rect();
            });
        });
        output.textures_delta.clear();
        rect
    }

    #[test]
    fn the_panel_shows_its_allocated_width_and_keeps_the_chosen_one() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        choose_width(&ctx, Rail::Inspector, 500.0);
        // Narrow: shown at 300 although the user chose 500.
        for _ in 0..3 {
            frame(
                &ctx,
                900.0,
                Fit::Shown {
                    width: 300.0,
                    max: 300.0,
                },
                Vec::new(),
            );
        }
        let inner = frame(
            &ctx,
            900.0,
            Fit::Shown {
                width: 300.0,
                max: 300.0,
            },
            Vec::new(),
        );
        assert!((inner.width() - 300.0).abs() < 20.0, "{inner:?}");
        assert_eq!(chosen_width(&ctx, Rail::Inspector), 500.0);
        // Wide again: 500.
        let mut inner = Rect::NOTHING;
        for _ in 0..2 {
            inner = frame(
                &ctx,
                1400.0,
                Fit::Shown {
                    width: 500.0,
                    max: 900.0,
                },
                Vec::new(),
            );
        }
        assert!((inner.width() - 500.0).abs() < 20.0, "{inner:?}");
    }

    #[test]
    fn a_drag_on_the_edge_sets_the_chosen_width() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let fit = Fit::Shown {
            width: 400.0,
            max: 900.0,
        };
        for _ in 0..3 {
            frame(&ctx, 1400.0, fit, Vec::new());
        }
        // The inspector's left edge is at 1000; drag it to 900.
        let pointer = |x: f32| egui::Event::PointerMoved(pos2(x, 300.0));
        let button = |x: f32, pressed: bool| egui::Event::PointerButton {
            pos: pos2(x, 300.0),
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        frame(&ctx, 1400.0, fit, vec![pointer(1000.0)]);
        frame(&ctx, 1400.0, fit, vec![button(1000.0, true)]);
        frame(&ctx, 1400.0, fit, vec![pointer(950.0)]);
        frame(&ctx, 1400.0, fit, vec![pointer(900.0)]);
        frame(&ctx, 1400.0, fit, vec![button(900.0, false)]);
        frame(&ctx, 1400.0, fit, Vec::new());
        let chosen = chosen_width(&ctx, Rail::Inspector);
        assert!((chosen - 500.0).abs() < 2.0, "chosen {chosen}");
    }

    #[test]
    fn dragging_past_the_minimum_folds_to_a_strip_that_opens_again() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let fit = Fit::Shown {
            width: 400.0,
            max: 900.0,
        };
        for _ in 0..3 {
            frame(&ctx, 1400.0, fit, Vec::new());
        }
        // The inspector's left edge is at 1000; drag it to the right edge.
        let pointer = |x: f32| egui::Event::PointerMoved(pos2(x, 300.0));
        let button = |x: f32, pressed: bool| egui::Event::PointerButton {
            pos: pos2(x, 300.0),
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        frame(&ctx, 1400.0, fit, vec![pointer(1000.0)]);
        frame(&ctx, 1400.0, fit, vec![button(1000.0, true)]);
        for x in [1100.0, 1250.0, 1390.0] {
            frame(&ctx, 1400.0, fit, vec![pointer(x)]);
        }
        frame(&ctx, 1400.0, fit, vec![button(1390.0, false)]);
        // Still shown (View keeps its check), folded to the strip, and the
        // user's width is the one before the drag.
        assert!(rails::shown(&ctx, Rail::Inspector));
        assert!(user_folded(&ctx, Rail::Inspector));
        let a = plan(&ctx, 1400.0, true);
        assert_eq!(a.inspector, Fit::Folded);
        assert!(folded(&ctx, Rail::Inspector));
        assert_eq!(a.centre, 1400.0 - FOLD_W - width(a.functions));
        assert!(chosen_width(&ctx, Rail::Inspector) >= INSPECTOR_MIN);
        // A click on the strip opens it at the chosen width.
        unfold(&ctx, Rail::Inspector);
        let a = plan(&ctx, 1400.0, true);
        assert!(matches!(a.inspector, Fit::Shown { .. }), "{a:?}");
        // Hidden from the menu and shown again: open, not folded.
        set_user_folded(&ctx, Rail::Functions, true);
        rails::set(&ctx, Rail::Functions, false);
        plan(&ctx, 1400.0, true);
        rails::set(&ctx, Rail::Functions, true);
        let a = plan(&ctx, 1400.0, true);
        assert!(matches!(a.functions, Fit::Shown { .. }), "{a:?}");
        assert!(user_folded_hint(Rail::Inspector).starts_with("Inspector folded."));
    }

    #[test]
    fn folded_strips_name_their_pane() {
        assert!(folded_hint(Rail::Inspector).starts_with("Inspector folded"));
        assert!(folded_hint(Rail::Functions).contains("the inspector folds instead"));
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            side_panel(ui, Rail::Inspector, Fit::Folded, |_| {});
        });
        output.textures_delta.clear();
        assert!(output.shapes.iter().any(|shape| matches!(
            &shape.shape,
            egui::Shape::Text(text) if text.galley.text() == "Inspector" && text.angle != 0.0
        )));
    }
}
