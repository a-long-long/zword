// theme-lint: 0
//! The app's dialogs: Settings, Log, Keyboard Shortcuts, About and Help,
//! and the agent notice.

use egui::{Key, KeyboardShortcut, Modifiers};

use super::*;
use crate::theme::{palette, text, tokens, widgets};

impl ZwordApp {
    pub(super) fn help_windows(&mut self, ctx: &egui::Context, menus: &[menu::Menu]) {
        let mut close = false;
        let rows = shortcut_rows(menus);
        // Sized to its rows; scrolls only when the window is too short.
        let room = (ctx.content_rect().bottom()
            - widgets::chrome_bottom(ctx)
            - tokens::DIALOG_TOP_GAP
            - tokens::HEADER_H
            - tokens::STATUS_H
            - 2.0 * tokens::S6)
            .max(tokens::ROW * 6.0);
        widgets::dialog("Keyboard Shortcuts")
            .open(&mut self.show_shortcuts)
            // A fixed window keeps its default size as its room: give it
            // the whole height; it shrinks to the rows it has.
            .default_size(egui::vec2(
                tokens::ROW,
                room + tokens::HEADER_H + tokens::S6,
            ))
            .show(ctx, |ui| {
                close = widgets::dialog_header(ui, "Keyboard Shortcuts");
                // Menus side by side in columns as tall as the room, so
                // every row is in view; scrolls only in a tiny window.
                let columns = shortcut_columns(&rows, room);
                egui::ScrollArea::vertical()
                    .max_height(room)
                    .auto_shrink([true, true])
                    .show(ui, |ui| {
                        // Keep the last column clear of the scroll bar.
                        egui::Frame::NONE
                            .inner_margin(egui::Margin {
                                right: tokens::S5 as i8,
                                ..Default::default()
                            })
                            .show(ui, |ui| {
                                ui.horizontal_top(|ui| {
                                    for (index, column) in columns.iter().enumerate() {
                                        if index > 0 {
                                            ui.add_space(tokens::S6);
                                        }
                                        ui.vertical(|ui| shortcut_table(ui, index, column));
                                    }
                                });
                            });
                    });
            });
        self.show_shortcuts &= !close;
        let engine = self.tabs.get(self.active).and_then(Tab::engine);
        let mut close = false;
        widgets::dialog("About Zword")
            .open(&mut self.show_about)
            .show(ctx, |ui| {
                close = widgets::dialog_header(ui, "About Zword");
                ui.label(text::ui(crate::paths::TITLE));
                if let Some(info) = &engine {
                    ui.label(text::ui(format!("Engine {} {}", info.name, info.version)));
                }
                ui.label(text::caption(
                    "Talks to zword-mcp only; analyzed files are never executed.",
                ));
            });
        self.show_about &= !close;
        let mut close = false;
        widgets::dialog("Zword Help")
            .open(&mut self.show_help)
            .default_width(HELP_WIDTH)
            .show(ctx, |ui| {
                close = widgets::dialog_header(ui, "Zword Help");
                for (title, body) in HELP {
                    ui.label(text::header(*title));
                    ui.add(egui::Label::new(text::ui(*body)).wrap());
                    ui.add_space(tokens::S3);
                }
            });
        self.show_help &= !close;
    }

    /// Settings, log, help and about windows, and the agent notice.
    pub(super) fn dialogs(&mut self, ctx: &egui::Context, menus: &[menu::Menu]) {
        let mut open = self.show_settings;
        let overrides = settings::Overrides {
            server: self.options.server.as_deref(),
            store: self.options.store.as_deref(),
        };
        if let Some(settings::SettingsAction::Apply { restart: true }) =
            settings::window(ctx, &mut self.settings, overrides, &mut open)
        {
            self.apply_settings();
        }
        self.show_settings = open && self.show_settings;
        self.firmware_dialog(ctx);
        let mut log = self.show_log;
        match self.tabs.get(self.active) {
            Some(tab) => status_bar::log_window(ctx, &tab.state, &mut log),
            None => status_bar::log_window(ctx, &self.home, &mut log),
        }
        self.show_log = log;
        self.help_windows(ctx, menus);
        self.notice(ctx);
    }
}

/// One row of the Keyboard Shortcuts window.
#[derive(Clone, Debug, PartialEq)]
enum ShortcutRow {
    /// A menu's name, over its commands.
    Group(String),
    /// A command and its keys, as this platform writes them.
    Key(String, String),
}

/// Every menu command with a shortcut, by menu, then the keys that are
/// not menu commands. Keys are written by `shortcuts::native`.
fn shortcut_rows(menus: &[menu::Menu]) -> Vec<ShortcutRow> {
    fn walk(entries: &[menu::Entry], out: &mut Vec<ShortcutRow>) {
        for entry in entries {
            match entry {
                menu::Entry::Item(item) => {
                    if let Some(keys) = menu::keys_label(item, shortcuts::is_mac()) {
                        out.push(ShortcutRow::Key(item.label.clone(), keys));
                    }
                }
                menu::Entry::Submenu(_, entries) => walk(entries, out),
                _ => {}
            }
        }
    }
    let mut rows = Vec::new();
    for menu in menus {
        let mut items = Vec::new();
        walk(&menu.entries, &mut items);
        if !items.is_empty() {
            rows.push(ShortcutRow::Group(menu.title.clone()));
            rows.extend(items);
        }
    }
    let key = |modifiers, key| shortcuts::native(KeyboardShortcut::new(modifiers, key));
    rows.push(ShortcutRow::Group("Views and tabs".into()));
    rows.push(ShortcutRow::Key(
        "Toggle Graph".into(),
        key(Modifiers::NONE, Key::Space),
    ));
    // The tab's own keys (`tab/input.rs`): the focused pane takes the
    // cursor keys; in the function list they browse functions.
    rows.push(ShortcutRow::Key(
        "Next / Previous Pane".into(),
        format!(
            "{} / {}",
            key(Modifiers::NONE, Key::Tab),
            key(Modifiers::SHIFT, Key::Tab)
        ),
    ));
    rows.push(ShortcutRow::Key(
        "Move the Cursor in the Pane".into(),
        [
            Key::ArrowUp,
            Key::ArrowDown,
            Key::PageUp,
            Key::PageDown,
            Key::Home,
            Key::End,
        ]
        .map(|cursor| key(Modifiers::NONE, cursor))
        .join(" / "),
    ));
    rows.push(ShortcutRow::Key(
        "Back from a Followed Name".into(),
        key(Modifiers::NONE, Key::Escape),
    ));
    rows.push(ShortcutRow::Key(
        "Next / Previous Tab".into(),
        format!(
            "{} / {}",
            key(Modifiers::CTRL, Key::Tab),
            key(Modifiers::CTRL.plus(Modifiers::SHIFT), Key::Tab)
        ),
    ));
    rows
}

/// One row of the shortcut table: its height and the gap between rows.
const SHORTCUT_ROW: f32 = tokens::ROW + tokens::S1;

/// The rows split into columns at menu boundaries, each column at most
/// `room` tall (a menu taller than the room gets a column of its own).
fn shortcut_columns(rows: &[ShortcutRow], room: f32) -> Vec<Vec<ShortcutRow>> {
    let per_column = ((room / SHORTCUT_ROW).floor() as usize).max(1);
    let mut groups: Vec<Vec<ShortcutRow>> = Vec::new();
    for row in rows {
        match (row, groups.last_mut()) {
            (ShortcutRow::Key(..), Some(group)) => group.push(row.clone()),
            _ => groups.push(vec![row.clone()]),
        }
    }
    // A column's height in rows, with a blank row between its menus.
    let height = |column: &[ShortcutRow]| {
        let menus = column
            .iter()
            .filter(|row| matches!(row, ShortcutRow::Group(_)))
            .count();
        column.len() + menus.saturating_sub(1)
    };
    let mut columns: Vec<Vec<ShortcutRow>> = Vec::new();
    for group in groups {
        match columns.last_mut() {
            Some(column) if height(column) + 1 + group.len() <= per_column => column.extend(group),
            _ => columns.push(group),
        }
    }
    columns
}

fn shortcut_table(ui: &mut Ui, column: usize, rows: &[ShortcutRow]) {
    egui::Grid::new(("shortcut_table", column))
        .num_columns(2)
        .spacing([tokens::S6, SHORTCUT_ROW - tokens::ROW])
        .min_row_height(tokens::ROW)
        .show(ui, |ui| {
            for (index, row) in rows.iter().enumerate() {
                match row {
                    ShortcutRow::Group(title) => {
                        if index > 0 {
                            // A blank row between menus.
                            ui.label(text::caption(" "));
                            ui.end_row();
                        }
                        ui.label(text::subheader(title));
                        ui.label("");
                    }
                    ShortcutRow::Key(label, keys) => {
                        ui.label(text::ui(label));
                        let keys: RichText = text::ui(keys).color(palette().text_muted);
                        ui.label(keys);
                    }
                }
                ui.end_row();
            }
        });
}

/// The Help window's width; its prose wraps inside it.
const HELP_WIDTH: f32 = 460.0;

const HELP: &[(&str, &str)] = &[
    (
        "Open",
        "File > Open or drop files on the window. Zword copies each file into a private staging folder and imports the copy; the original is never executed.",
    ),
    (
        "Tabs",
        "Each file opens in its own tab. Group tabs and give them colors from the tab's context menu or Window > Tab Group / Tab Color. The Files sidebar lists every open file.",
    ),
    (
        "Navigate",
        "Pick a function on the left. The center shows pseudocode, the right inspector shows disassembly, references, strings, bytes, graph and the IR layers. Back and Forward follow your path.",
    ),
    (
        "Agents",
        "Attach to a local Zword session from File > Attach to Agent Session or the Agents panel. Renames, comments and navigation appear here. Ask Agent copies only a location prompt.",
    ),
    (
        "Evidence",
        "The status bar shows the evidence colors. Observed data includes bytes and metadata. Function boundaries, types and pseudocode can be inferred. Partial results can miss matches.",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcut_rows_use_the_native_notation() {
        let menus = menu::build(&MenuState {
            mac: shortcuts::is_mac(),
            document: true,
            ..Default::default()
        });
        let rows = shortcut_rows(&menus);
        assert!(
            rows.contains(&ShortcutRow::Key(
                "Open…".into(),
                shortcuts::native(shortcuts::OPEN)
            )),
            "{rows:?}"
        );
        let tab = shortcuts::native(KeyboardShortcut::new(Modifiers::CTRL, Key::Tab));
        assert!(rows.iter().any(
            |row| matches!(row, ShortcutRow::Key(label, keys) if label == "Next / Previous Tab" && keys.starts_with(&tab))
        ));
        // The pane keys, not the list-only arrows of before.
        let label_of = |row: &ShortcutRow| match row {
            ShortcutRow::Key(label, _) => Some(label.clone()),
            ShortcutRow::Group(_) => None,
        };
        let labels: Vec<String> = rows.iter().filter_map(label_of).collect();
        for wanted in [
            "Next / Previous Pane",
            "Move the Cursor in the Pane",
            "Back from a Followed Name",
        ] {
            assert!(labels.iter().any(|label| label == wanted), "{labels:?}");
        }
        assert!(
            !labels
                .iter()
                .any(|label| label == "Previous / Next Function")
        );
        // Each menu with shortcuts is a group, followed by its keys.
        assert!(matches!(rows.first(), Some(ShortcutRow::Group(_))));
        assert!(
            rows.windows(2)
                .all(|pair| !matches!(pair, [ShortcutRow::Group(_), ShortcutRow::Group(_)]))
        );
    }

    #[test]
    fn shortcut_columns_keep_every_row_and_split_at_menus() {
        let menus = menu::build(&MenuState {
            mac: true,
            document: true,
            ..Default::default()
        });
        let rows = shortcut_rows(&menus);
        // The IDA keys are listed, with their second keys.
        let keys = |wanted: &str| {
            rows.iter().find_map(|row| match row {
                ShortcutRow::Key(label, keys) if label == wanted => Some(keys.clone()),
                _ => None,
            })
        };
        let mac = shortcuts::is_mac();
        let written = |shortcut| shortcuts::label(shortcut, mac);
        assert_eq!(keys("Rename…"), Some(written(shortcuts::RENAME)));
        assert_eq!(
            keys("Comment…"),
            Some(format!(
                "{} or {}",
                written(shortcuts::COMMENT),
                written(shortcuts::COMMENT_ALT)
            ))
        );
        assert_eq!(
            keys("Show Bookmarks"),
            Some(written(shortcuts::SHOW_BOOKMARKS))
        );
        let room = 600.0;
        let columns = shortcut_columns(&rows, room);
        assert!(columns.len() > 1, "{} rows in one column", rows.len());
        let flat: Vec<ShortcutRow> = columns.iter().flatten().cloned().collect();
        assert_eq!(flat, rows, "every row once, in order");
        let per_column = (room / SHORTCUT_ROW).floor() as usize;
        for column in &columns {
            assert!(matches!(column.first(), Some(ShortcutRow::Group(_))));
            let groups = column
                .iter()
                .filter(|row| matches!(row, ShortcutRow::Group(_)))
                .count();
            // Rows plus the blank rows between menus fit the room.
            assert!(
                column.len() + groups - 1 <= per_column || groups == 1,
                "{column:?}"
            );
        }
    }
}
