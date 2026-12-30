// theme-lint: 0
//! The item menu contract: one context menu for every item a view shows
//! (an address, a function, a code line, a name, a string), with the same
//! entries, order and key hints everywhere.
//!
//! A view calls [`item_menu`] on the item's response and handles the
//! [`ItemAction`] it returns. A right-click returns [`ItemAction::Select`]
//! first (in the frame the menu opens), so the item is selected before an
//! entry is picked, as in IDA and Ghidra.
//!
//! The data-flow entries apply to identifiers in code (a name without an
//! address: a variable, a parameter). Which names are parameters of the
//! open function is published by the tab ([`set_parameters`]), so Values
//! Passed by Callers shows only on them.
//!
//! The code views open the menu with [`code_item_menu`]: the same entries
//! plus Copy Function, which copies the function the view shows, and Step
//! Into on a call: a call instruction, a pseudocode line that calls, or a
//! function the open one calls. Which addresses those are is published by
//! the tab ([`set_calls`]).

use egui::{Button, Key, KeyboardShortcut, Modifiers, Response, Ui};

use crate::shortcuts;
use crate::theme::{fonts, palette, text, tokens, widgets};

/// What was right-clicked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ItemTarget {
    /// A bare address (a listing column, a branch target, a hex offset).
    Address(u64),
    /// A function: its entry and name.
    Function { address: u64, name: String },
    /// A code line (pseudocode, disassembly, IR): its address if known and
    /// its text.
    Line { address: Option<u64>, text: String },
    /// An identifier (variable, global, symbol), with its address if any.
    Name { address: Option<u64>, name: String },
    /// A string in the binary.
    String { address: u64, text: String },
}

/// An entry of the item menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ItemAction {
    /// Select the item (sent on right-click, before the menu is used).
    Select,
    Follow,
    /// Step Into (F7): open the called function (code views, on calls).
    StepInto,
    /// Jump to Pseudocode (F5): the pseudocode of the function holding
    /// the item's address, on its line.
    Decompile,
    Rename,
    Comment,
    /// Set Type…: a variable's or global's type, a function's prototype
    /// (`apply_type`).
    SetType,
    Xrefs,
    /// Where Does This Come From: the value's sources (`value_origin`).
    ValueOrigin,
    /// Where Does It Go: the value's uses (`value_uses`).
    ValueUses,
    /// Values Passed by Callers: a parameter's argument at every direct
    /// call (`caller_args`).
    CallerArgs,
    CopyAddress,
    CopyLine,
    CopyName,
    /// Copy Function: the whole function as the code view shows it (code
    /// views only, [`MenuScope::Code`]).
    CopyFunction,
    Bookmark,
    OpenInHex,
    ShowInGraph,
    /// Create Function Here (`define_function`, stated by the user).
    DefineFunction,
    AskAgent,
}

impl ItemAction {
    /// Menu entries, in menu order (without [`ItemAction::Select`]).
    pub const ALL: [ItemAction; 19] = [
        ItemAction::Follow,
        ItemAction::StepInto,
        ItemAction::Decompile,
        ItemAction::Rename,
        ItemAction::Comment,
        ItemAction::SetType,
        ItemAction::Xrefs,
        ItemAction::ValueOrigin,
        ItemAction::ValueUses,
        ItemAction::CallerArgs,
        ItemAction::CopyAddress,
        ItemAction::CopyLine,
        ItemAction::CopyName,
        ItemAction::CopyFunction,
        ItemAction::Bookmark,
        ItemAction::OpenInHex,
        ItemAction::ShowInGraph,
        ItemAction::DefineFunction,
        ItemAction::AskAgent,
    ];

    /// The entry's label (Title Case; "…" when it asks for more input).
    pub fn label(self) -> &'static str {
        match self {
            ItemAction::Select => "Select",
            ItemAction::Follow => "Follow",
            ItemAction::StepInto => "Step Into",
            ItemAction::Decompile => "Jump to Pseudocode",
            ItemAction::Rename => "Rename…",
            ItemAction::Comment => "Comment…",
            ItemAction::SetType => "Set Type…",
            ItemAction::Xrefs => "Xrefs",
            ItemAction::ValueOrigin => "Where Does This Come From",
            ItemAction::ValueUses => "Where Does It Go",
            ItemAction::CallerArgs => "Values Passed by Callers",
            ItemAction::CopyAddress => "Copy Address",
            ItemAction::CopyLine => "Copy Line",
            ItemAction::CopyName => "Copy Name",
            ItemAction::CopyFunction => "Copy Function",
            ItemAction::Bookmark => "Bookmark",
            ItemAction::OpenInHex => "Open in Hex",
            ItemAction::ShowInGraph => "Show in Graph",
            ItemAction::DefineFunction => "Create Function Here",
            ItemAction::AskAgent => "Ask Agent About This",
        }
    }

    /// The key bound (or planned, for the IDA single keys) to the entry.
    pub fn shortcut(self) -> Option<KeyboardShortcut> {
        let key = |key| Some(KeyboardShortcut::new(Modifiers::NONE, key));
        match self {
            ItemAction::Follow => key(Key::Enter),
            ItemAction::StepInto => Some(shortcuts::STEP_INTO),
            ItemAction::Decompile => Some(shortcuts::DECOMPILE),
            ItemAction::Rename => key(Key::N),
            ItemAction::Comment => key(Key::Semicolon),
            ItemAction::SetType => Some(shortcuts::SET_TYPE),
            ItemAction::Xrefs => key(Key::X),
            ItemAction::CopyAddress => Some(KeyboardShortcut::new(
                Modifiers::COMMAND.plus(Modifiers::SHIFT),
                Key::C,
            )),
            ItemAction::Bookmark => Some(shortcuts::BOOKMARK),
            _ => None,
        }
    }

    /// A separator goes before these entries.
    fn starts_group(self) -> bool {
        matches!(
            self,
            ItemAction::ValueOrigin
                | ItemAction::CopyAddress
                | ItemAction::Bookmark
                | ItemAction::AskAgent
        )
    }
}

/// Where an item menu opens: a code view (pseudocode, disassembly) adds
/// the entries about the function it shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MenuScope {
    /// Any list, table or panel.
    #[default]
    Item,
    /// A code view: Copy Function too.
    Code,
}

impl ItemTarget {
    pub fn address(&self) -> Option<u64> {
        match self {
            ItemTarget::Address(address)
            | ItemTarget::Function { address, .. }
            | ItemTarget::String { address, .. } => Some(*address),
            ItemTarget::Line { address, .. } | ItemTarget::Name { address, .. } => *address,
        }
    }

    /// An identifier in code (a variable or parameter): a name without an
    /// address.
    pub fn variable(&self) -> Option<&str> {
        match self {
            ItemTarget::Name {
                address: None,
                name,
            } if !name.trim().is_empty() => Some(name.trim()),
            _ => None,
        }
    }

    /// The entries this target offers, in menu order.
    pub fn actions(&self) -> Vec<ItemAction> {
        self.actions_with(&[])
    }

    /// [`ItemTarget::actions`], knowing the open function's `parameters`
    /// (Values Passed by Callers shows on those only).
    pub fn actions_with(&self, parameters: &[String]) -> Vec<ItemAction> {
        self.actions_in(parameters, MenuScope::Item)
    }

    /// [`ItemTarget::actions_with`] in a menu opened in `scope`.
    pub fn actions_in(&self, parameters: &[String], scope: MenuScope) -> Vec<ItemAction> {
        self.actions_at(parameters, &[], scope)
    }

    /// [`ItemTarget::actions_in`], knowing the open function's `calls`
    /// (sorted; see [`set_calls`]): Step Into shows in a code view on an
    /// item at one of them.
    pub fn actions_at(
        &self,
        parameters: &[String],
        calls: &[u64],
        scope: MenuScope,
    ) -> Vec<ItemAction> {
        let has_address = self.address().is_some();
        let variable = self.variable();
        ItemAction::ALL
            .into_iter()
            .filter(|action| match action {
                ItemAction::Select => false,
                ItemAction::StepInto => {
                    scope == MenuScope::Code
                        && !matches!(self, ItemTarget::String { .. })
                        && self
                            .address()
                            .is_some_and(|address| calls.binary_search(&address).is_ok())
                }
                ItemAction::Follow
                | ItemAction::Xrefs
                | ItemAction::Comment
                | ItemAction::Bookmark
                | ItemAction::OpenInHex
                | ItemAction::CopyAddress => has_address,
                // Code at an address (a string is data: no function holds it).
                ItemAction::ShowInGraph | ItemAction::Decompile => {
                    has_address && !matches!(self, ItemTarget::String { .. })
                }
                ItemAction::ValueOrigin | ItemAction::ValueUses => variable.is_some(),
                ItemAction::CallerArgs => {
                    variable.is_some_and(|name| parameters.iter().any(|p| p == name))
                }
                // Code or bytes at an address: not a function already, not a
                // string.
                ItemAction::DefineFunction => {
                    has_address
                        && !matches!(
                            self,
                            ItemTarget::Function { .. } | ItemTarget::String { .. }
                        )
                }
                ItemAction::Rename => !matches!(self, ItemTarget::String { .. }),
                // A variable, a global or a function (an address is one
                // of the last two).
                ItemAction::SetType => matches!(
                    self,
                    ItemTarget::Function { .. } | ItemTarget::Name { .. } | ItemTarget::Address(_)
                ),
                ItemAction::CopyLine => {
                    matches!(
                        self,
                        ItemTarget::Line { .. }
                            | ItemTarget::String { .. }
                            | ItemTarget::Address(_)
                    )
                }
                ItemAction::CopyName => {
                    matches!(
                        self,
                        ItemTarget::Function { .. }
                            | ItemTarget::Name { .. }
                            | ItemTarget::Address(_)
                    )
                }
                ItemAction::CopyFunction => scope == MenuScope::Code,
                ItemAction::AskAgent => true,
            })
            .collect()
    }
}

/// Where the open function's parameter names are kept for the menus.
fn parameters_id() -> egui::Id {
    egui::Id::unique("zword.item_menu.parameters")
}

/// Publish the parameter names of the open function (empty without one),
/// for Values Passed by Callers.
pub fn set_parameters(ctx: &egui::Context, parameters: Vec<String>) {
    ctx.data_mut(|data| {
        if data.get_temp::<Vec<String>>(parameters_id()).as_ref() != Some(&parameters) {
            data.insert_temp(parameters_id(), parameters);
        }
    });
}

/// The parameter names [`set_parameters`] published.
pub fn parameters(ctx: &egui::Context) -> Vec<String> {
    ctx.data(|data| data.get_temp::<Vec<String>>(parameters_id()))
        .unwrap_or_default()
}

/// Where the open function's call addresses are kept for the menus.
fn calls_id() -> egui::Id {
    egui::Id::unique("zword.item_menu.calls")
}

/// Publish where Step Into applies in the open function (empty without
/// one): its call instructions, the first cited instruction of each
/// pseudocode line that calls, and the functions it calls directly.
pub fn set_calls(ctx: &egui::Context, mut calls: Vec<u64>) {
    calls.sort_unstable();
    calls.dedup();
    ctx.data_mut(|data| {
        if data.get_temp::<Vec<u64>>(calls_id()).as_ref() != Some(&calls) {
            data.insert_temp(calls_id(), calls);
        }
    });
}

/// The addresses [`set_calls`] published, sorted.
pub fn calls(ctx: &egui::Context) -> Vec<u64> {
    ctx.data(|data| data.get_temp::<Vec<u64>>(calls_id()))
        .unwrap_or_default()
}

/// The item menu on `response`: right-click selects first
/// ([`ItemAction::Select`]), then the picked entry is returned.
pub fn item_menu(response: &Response, target: &ItemTarget) -> Option<ItemAction> {
    item_menu_in(response, target, MenuScope::Item)
}

/// The item menu of a code row: [`item_menu`] with Copy Function.
pub fn code_item_menu(response: &Response, target: &ItemTarget) -> Option<ItemAction> {
    item_menu_in(response, target, MenuScope::Code)
}

/// The item menu on `response`, opened in `scope`.
pub fn item_menu_in(
    response: &Response,
    target: &ItemTarget,
    scope: MenuScope,
) -> Option<ItemAction> {
    let mut picked = None;
    // As wide as its entries: egui would size the menu to its 600 pt
    // default area when the item (a code row) is wider than that.
    egui::Popup::context_menu(response)
        .width(menu_width_in(&response.ctx, target, scope))
        .show(|ui| picked = menu_items_in(ui, target, scope));
    picked.or(response.secondary_clicked().then_some(ItemAction::Select))
}

/// The width of the item menu for `target`: its widest entry with its key
/// hint, plus button padding, menu margins and a gap.
pub fn menu_width(ctx: &egui::Context, target: &ItemTarget) -> f32 {
    menu_width_in(ctx, target, MenuScope::Item)
}

/// [`menu_width`] for a menu opened in `scope`.
pub fn menu_width_in(ctx: &egui::Context, target: &ItemTarget, scope: MenuScope) -> f32 {
    let measure = |text: String, font: egui::FontId| {
        ctx.fonts_mut(|f| f.layout_no_wrap(text, font, palette().text).size().x)
    };
    let widest = target
        .actions_at(&parameters(ctx), &calls(ctx), scope)
        .into_iter()
        .map(|action| {
            let hint = action.shortcut().map_or(0.0, |shortcut| {
                measure(text::key_hint(shortcut), fonts::caption())
            });
            measure(action.label().to_owned(), fonts::ui()) + hint
        })
        .fold(0.0, f32::max);
    let spacing = ctx.global_style().spacing.clone();
    widest + 2.0 * spacing.button_padding.x + spacing.menu_margin.sum().x + tokens::S6
}

/// The entries of the item menu, for a menu the caller opens itself.
pub fn menu_items(ui: &mut Ui, target: &ItemTarget) -> Option<ItemAction> {
    menu_items_in(ui, target, MenuScope::Item)
}

/// [`menu_items`] for a menu opened in `scope`.
pub fn menu_items_in(ui: &mut Ui, target: &ItemTarget, scope: MenuScope) -> Option<ItemAction> {
    let mut picked = None;
    let parameters = parameters(ui.ctx());
    let calls = calls(ui.ctx());
    for (index, action) in target
        .actions_at(&parameters, &calls, scope)
        .into_iter()
        .enumerate()
    {
        if index > 0 && action.starts_group() {
            widgets::rule(ui);
        }
        let mut button = Button::new(text::ui(action.label()));
        if let Some(shortcut) = action.shortcut() {
            button = button.shortcut_text(text::caption(text::key_hint(shortcut)));
        }
        if ui.add(button).clicked() {
            picked = Some(action);
            ui.close();
        }
    }
    picked
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The data-flow entries, which only identifiers in code offer.
    const FLOW: [ItemAction; 3] = [
        ItemAction::ValueOrigin,
        ItemAction::ValueUses,
        ItemAction::CallerArgs,
    ];

    #[test]
    fn an_address_offers_every_action_but_data_flow() {
        let actions = ItemTarget::Address(0x1000_07f4).actions();
        let expected: Vec<ItemAction> = ItemAction::ALL
            .into_iter()
            .filter(|action| {
                !FLOW.contains(action)
                    && !matches!(action, ItemAction::CopyFunction | ItemAction::StepInto)
            })
            .collect();
        assert_eq!(actions, expected);
        for action in ItemAction::ALL {
            assert!(!action.label().contains("..."), "{action:?}");
        }
    }

    #[test]
    fn variables_offer_data_flow_and_parameters_their_callers() {
        let x1 = ItemTarget::Name {
            address: None,
            name: "x1".into(),
        };
        assert_eq!(x1.variable(), Some("x1"));
        let local = x1.actions();
        assert!(local.contains(&ItemAction::ValueOrigin));
        assert!(local.contains(&ItemAction::ValueUses));
        assert!(!local.contains(&ItemAction::CallerArgs));
        assert!(!local.contains(&ItemAction::DefineFunction));
        let parameter = x1.actions_with(&["x0".into(), "x1".into()]);
        let flow: Vec<ItemAction> = parameter
            .iter()
            .copied()
            .filter(|action| FLOW.contains(action))
            .collect();
        assert_eq!(flow, FLOW, "in menu order");
        // A global (a name with an address) is not a variable.
        let global = ItemTarget::Name {
            address: Some(0x1000_c06c),
            name: "g_10000c06c".into(),
        };
        assert_eq!(global.variable(), None);
        assert!(!global.actions().contains(&ItemAction::ValueOrigin));
    }

    #[test]
    fn create_function_is_offered_on_code_and_bytes_only() {
        let offers = |target: ItemTarget| target.actions().contains(&ItemAction::DefineFunction);
        assert!(offers(ItemTarget::Address(0x10)));
        assert!(offers(ItemTarget::Line {
            address: Some(0x10),
            text: "ret".into(),
        }));
        assert!(offers(ItemTarget::Name {
            address: Some(0x10),
            name: "loc_10".into(),
        }));
        assert!(!offers(ItemTarget::Line {
            address: None,
            text: "}".into(),
        }));
        assert!(!offers(ItemTarget::Function {
            address: 0x10,
            name: "main".into(),
        }));
        assert!(!offers(ItemTarget::String {
            address: 0x10,
            text: "usage".into(),
        }));
    }

    #[test]
    fn published_parameters_reach_the_menu() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let x1 = ItemTarget::Name {
            address: None,
            name: "x1".into(),
        };
        let labels = |ctx: &egui::Context| {
            let mut out = ctx.run_ui(Default::default(), |ui| {
                menu_items(ui, &x1);
            });
            out.textures_delta.clear();
            out.shapes
                .iter()
                .filter_map(|clipped| match &clipped.shape {
                    egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                    _ => None,
                })
                .collect::<Vec<String>>()
        };
        assert!(!labels(&ctx).iter().any(|t| t == "Values Passed by Callers"));
        set_parameters(&ctx, vec!["x1".into()]);
        assert_eq!(parameters(&ctx), ["x1"]);
        let shown = labels(&ctx);
        assert!(shown.iter().any(|t| t == "Where Does This Come From"));
        assert!(shown.iter().any(|t| t == "Values Passed by Callers"));
    }

    #[test]
    fn copy_function_is_offered_in_code_views_only() {
        let line = ItemTarget::Line {
            address: Some(0x10),
            text: "ret".into(),
        };
        assert!(!line.actions().contains(&ItemAction::CopyFunction));
        let code = line.actions_in(&[], MenuScope::Code);
        // After the other copy entries, before Bookmark.
        let at = |action| code.iter().position(|a| *a == action).unwrap();
        assert!(at(ItemAction::CopyLine) < at(ItemAction::CopyFunction));
        assert_eq!(at(ItemAction::CopyFunction) + 1, at(ItemAction::Bookmark));
        // On any target in a code view, a word or a brace line too.
        for target in [
            ItemTarget::Line {
                address: None,
                text: "}".into(),
            },
            ItemTarget::Name {
                address: None,
                name: "v3".into(),
            },
        ] {
            assert!(
                target
                    .actions_in(&[], MenuScope::Code)
                    .contains(&ItemAction::CopyFunction)
            );
        }
        // The code menu draws it.
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut out = ctx.run_ui(Default::default(), |ui| {
            menu_items_in(ui, &line, MenuScope::Code);
        });
        out.textures_delta.clear();
        assert!(out.shapes.iter().any(|clipped| matches!(
            &clipped.shape,
            egui::Shape::Text(text) if text.galley.text() == "Copy Function"
        )));
    }

    #[test]
    fn jump_to_pseudocode_is_offered_on_addresses_rows_and_functions() {
        let offers = |target: ItemTarget| target.actions().contains(&ItemAction::Decompile);
        assert!(offers(ItemTarget::Address(0x10)));
        assert!(offers(ItemTarget::Function {
            address: 0x10,
            name: "main".into(),
        }));
        assert!(offers(ItemTarget::Line {
            address: Some(0x10),
            text: "ret".into(),
        }));
        assert!(!offers(ItemTarget::Line {
            address: None,
            text: "}".into(),
        }));
        assert!(!offers(ItemTarget::String {
            address: 0x10,
            text: "usage".into(),
        }));
        assert_eq!(
            text::key_hint_for(ItemAction::Decompile.shortcut().unwrap(), true),
            "F5"
        );
    }

    #[test]
    fn step_into_is_offered_on_calls_in_code_views_only() {
        let calls = [0x1008, 0x2000];
        let call = ItemTarget::Line {
            address: Some(0x1008),
            text: "bl 0x2000".into(),
        };
        let code = call.actions_at(&[], &calls, MenuScope::Code);
        // Right after Follow, with F7; then Jump to Pseudocode.
        assert_eq!(
            code[..3],
            [
                ItemAction::Follow,
                ItemAction::StepInto,
                ItemAction::Decompile
            ]
        );
        assert_eq!(
            text::key_hint_for(ItemAction::StepInto.shortcut().unwrap(), true),
            "F7"
        );
        // A callee's name in the code.
        let callee = ItemTarget::Function {
            address: 0x2000,
            name: "helper".into(),
        };
        assert!(
            callee
                .actions_at(&[], &calls, MenuScope::Code)
                .contains(&ItemAction::StepInto)
        );
        // Not a call, not a code view, or nothing published: no entry.
        let other = ItemTarget::Line {
            address: Some(0x100c),
            text: "ret".into(),
        };
        assert!(
            !other
                .actions_at(&[], &calls, MenuScope::Code)
                .contains(&ItemAction::StepInto)
        );
        assert!(
            !call
                .actions_at(&[], &calls, MenuScope::Item)
                .contains(&ItemAction::StepInto)
        );
        assert!(
            !call
                .actions_in(&[], MenuScope::Code)
                .contains(&ItemAction::StepInto)
        );
        // Drawn from the published calls.
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        set_calls(&ctx, vec![0x2000, 0x1008, 0x1008]);
        assert_eq!(super::calls(&ctx), [0x1008, 0x2000]);
        let mut out = ctx.run_ui(Default::default(), |ui| {
            menu_items_in(ui, &call, MenuScope::Code);
        });
        out.textures_delta.clear();
        assert!(out.shapes.iter().any(|clipped| matches!(
            &clipped.shape,
            egui::Shape::Text(text) if text.galley.text() == "Step Into"
        )));
    }

    #[test]
    fn targets_offer_only_what_applies() {
        let string = ItemTarget::String {
            address: 0x1000_11bc,
            text: "stdin".into(),
        };
        let actions = string.actions();
        assert!(actions.contains(&ItemAction::Xrefs));
        assert!(!actions.contains(&ItemAction::Rename));
        assert!(!actions.contains(&ItemAction::ShowInGraph));
        let line = ItemTarget::Line {
            address: None,
            text: "}".into(),
        };
        assert_eq!(
            line.actions(),
            [
                ItemAction::Rename,
                ItemAction::CopyLine,
                ItemAction::AskAgent
            ]
        );
    }

    #[test]
    fn labels_carry_the_planned_keys() {
        let mac = |action: ItemAction| {
            action
                .shortcut()
                .map(|shortcut| text::key_hint_for(shortcut, true))
        };
        assert_eq!(mac(ItemAction::Rename).as_deref(), Some("N"));
        assert_eq!(mac(ItemAction::Comment).as_deref(), Some(";"));
        assert_eq!(mac(ItemAction::Xrefs).as_deref(), Some("X"));
        assert_eq!(mac(ItemAction::Bookmark).as_deref(), Some("⌘D"));
        assert_eq!(mac(ItemAction::Follow).as_deref(), Some("↩"));
    }

    #[test]
    fn the_menu_is_as_wide_as_its_entries() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut width = 0.0;
        let mut out = ctx.run_ui(Default::default(), |ui| {
            width = menu_width(ui.ctx(), &ItemTarget::Address(0x10));
        });
        out.textures_delta.clear();
        // "Ask Agent About This" plus the "⇧⌘C" hint, far from egui's 600.
        assert!((120.0..320.0).contains(&width), "{width}");
    }

    #[test]
    fn the_menu_draws_every_entry() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut out = ctx.run_ui(Default::default(), |ui| {
            assert_eq!(menu_items(ui, &ItemTarget::Address(0x10)), None);
        });
        out.textures_delta.clear();
        let texts: Vec<String> = out
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        for action in ItemTarget::Address(0x10).actions() {
            assert!(
                texts.iter().any(|t| t == action.label()),
                "{action:?} {texts:?}"
            );
        }
    }
}
