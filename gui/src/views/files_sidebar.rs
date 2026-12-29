// theme-lint: 0
//! The Files sidebar (View > Files): every open tab as a tree, by tab
//! group or by folder, with a filter. Dense rows in the classic style: a
//! state column, the tag, the title (cut with "…"), agents. The active
//! file's row is scrolled into view whenever the active tab changes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use egui::{Align, Layout, Rect, Response, RichText, Role, Sense, Ui, UiBuilder, Vec2, WidgetInfo};
use egui::{pos2, vec2};

use super::tab_strip::{self, MenuTab, SESSION_GLYPH, StripAction, StripGroup, TabState};
use crate::tabset::{TagColor, paint_marker};
use crate::theme::widgets::{self, TabVariant};
use crate::theme::{fonts, palette, text, tokens};

#[derive(Clone, Debug, Default)]
pub struct FileRow {
    pub index: usize,
    pub label: String,
    pub path: Option<PathBuf>,
    pub active: bool,
    pub pinned: bool,
    pub color: Option<TagColor>,
    pub group: Option<u64>,
    pub agents: usize,
    pub unread: usize,
    pub state: TabState,
    /// [`TabState::note`] of `state` ("loading", "not loaded", "failed" or
    /// empty), kept for callers that read the old field.
    pub note: &'static str,
    /// Follows an agent session: marked with [`SESSION_GLYPH`].
    pub session: bool,
}

#[derive(Clone, Debug)]
pub struct FileGroup {
    pub id: u64,
    pub name: String,
    pub color: TagColor,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Arrange {
    #[default]
    Groups,
    Folders,
}

#[derive(Clone, Debug, PartialEq)]
pub enum FilesAction {
    Activate(usize),
    Close(usize),
    Arrange(Arrange),
    /// An entry of a row's tab menu, the same menu the tab strip shows.
    Tab(StripAction),
}

#[derive(Default)]
pub struct FilesState {
    pub filter: String,
    /// The active tab last frame: a change scrolls its row into view.
    last_active: Option<usize>,
    /// The active row is still to be scrolled into view (a list laid out
    /// for the first time can take a frame to scroll).
    revealing: bool,
    /// Where the active row and the list's viewport were drawn last
    /// frame.
    active_rect: Option<Rect>,
    viewport: Option<Rect>,
}

/// One section of the tree: a title, an optional colour, and its rows.
#[derive(Debug, PartialEq)]
pub struct Section {
    pub title: String,
    pub color: Option<TagColor>,
    pub rows: Vec<usize>,
}

fn matches(row: &FileRow, needle: &str) -> bool {
    needle.is_empty()
        || row.label.to_lowercase().contains(needle)
        || row
            .path
            .as_ref()
            .is_some_and(|path| path.display().to_string().to_lowercase().contains(needle))
}

/// Shorten a folder for display: the home folder becomes `~`.
pub fn folder_label(folder: &Path, home: Option<&Path>) -> String {
    if let Some(home) = home
        && let Ok(rest) = folder.strip_prefix(home)
    {
        return if rest.as_os_str().is_empty() {
            "~".to_owned()
        } else {
            format!("~/{}", rest.display())
        };
    }
    folder.display().to_string()
}

/// Arrange the rows (indices into `rows`) into sections.
pub fn sections(
    rows: &[FileRow],
    groups: &[FileGroup],
    arrange: Arrange,
    filter: &str,
    home: Option<&Path>,
) -> Vec<Section> {
    let needle = filter.trim().to_lowercase();
    let visible: Vec<usize> = (0..rows.len())
        .filter(|&i| matches(&rows[i], &needle))
        .collect();
    let mut out = Vec::new();
    match arrange {
        Arrange::Groups => {
            let pinned: Vec<usize> = visible
                .iter()
                .copied()
                .filter(|&i| rows[i].pinned)
                .collect();
            if !pinned.is_empty() {
                out.push(Section {
                    title: "Pinned".into(),
                    color: None,
                    rows: pinned,
                });
            }
            for group in groups {
                let members: Vec<usize> = visible
                    .iter()
                    .copied()
                    .filter(|&i| rows[i].group == Some(group.id))
                    .collect();
                if !members.is_empty() {
                    out.push(Section {
                        title: group.name.clone(),
                        color: Some(group.color),
                        rows: members,
                    });
                }
            }
            let rest: Vec<usize> = visible
                .iter()
                .copied()
                .filter(|&i| !rows[i].pinned && rows[i].group.is_none())
                .collect();
            if !rest.is_empty() {
                out.push(Section {
                    title: if out.is_empty() {
                        "Open".into()
                    } else {
                        "Ungrouped".into()
                    },
                    color: None,
                    rows: rest,
                });
            }
        }
        Arrange::Folders => {
            let mut folders: BTreeMap<String, Vec<usize>> = BTreeMap::new();
            for &i in &visible {
                let folder = rows[i]
                    .path
                    .as_deref()
                    .and_then(Path::parent)
                    .map_or_else(|| "Agent sessions".to_owned(), |f| folder_label(f, home));
                folders.entry(folder).or_default().push(i);
            }
            for (title, mut members) in folders {
                members.sort_by_key(|&i| rows[i].label.to_lowercase());
                out.push(Section {
                    title,
                    color: None,
                    rows: members,
                });
            }
        }
    }
    out
}

/// Draw the sidebar. A row's context menu is the strip's tab menu
/// ([`tab_strip::tab_menu`]); its picks come back as [`FilesAction::Tab`].
pub fn show(
    ui: &mut Ui,
    rows: &[FileRow],
    groups: &[FileGroup],
    arrange: Arrange,
    state: &mut FilesState,
) -> Vec<FilesAction> {
    show_with(ui, rows, groups, arrange, state, None)
}

/// [`show`], with the tab menu's picks going to `tab_actions` instead of
/// coming back as [`FilesAction::Tab`].
pub fn show_with(
    ui: &mut Ui,
    rows: &[FileRow],
    groups: &[FileGroup],
    arrange: Arrange,
    state: &mut FilesState,
    mut tab_actions: Option<&mut Vec<StripAction>>,
) -> Vec<FilesAction> {
    let mut actions = Vec::new();
    widgets::pane_header(ui, "Files", &text::grouped(rows.len() as u64));
    let arrangements = [(Arrange::Groups, "Groups"), (Arrange::Folders, "Folders")];
    if let Some(pick) =
        widgets::tab_row(ui, "files_arrange", TabVariant::Sub, &arrangements, arrange)
        && pick != arrange
    {
        actions.push(FilesAction::Arrange(pick));
    }
    ui.add_space(tokens::S2);
    ui.add(
        egui::TextEdit::singleline(&mut state.filter)
            .hint_text("Filter files")
            .desired_width(f32::INFINITY),
    );
    ui.add_space(tokens::S2);
    widgets::rule(ui);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let sections = sections(rows, groups, arrange, &state.filter, home.as_deref());
    let active = rows.iter().find(|row| row.active).map(|row| row.index);
    if active != state.last_active {
        state.revealing = active.is_some();
    }
    state.last_active = active;
    let reveal = state.revealing;
    let mut revealed = false;
    let menu_groups: Vec<StripGroup> = groups
        .iter()
        .map(|group| StripGroup {
            id: group.id,
            name: group.name.clone(),
            color: group.color,
            collapsed: false,
        })
        .collect();
    let labels: Vec<&str> = rows.iter().map(|row| row.label.as_str()).collect();
    let state_w = state_width(ui);
    let tags = rows.iter().any(|row| row.color.is_some());
    let mut active_rect = None;
    let output = egui::ScrollArea::vertical()
        .id_salt("files_sidebar")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if sections.is_empty() {
                ui.label(text::caption("No open file matches."));
            }
            for section in &sections {
                let holds_active = section.rows.iter().any(|&i| rows[i].active);
                let mut header = egui::CollapsingHeader::new(section_title(section))
                    .id_salt(("files_section", &section.title))
                    .default_open(true);
                if reveal && holds_active {
                    header = header.open(Some(true));
                }
                header.show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for &i in &section.rows {
                        let others: Vec<&str> = labels
                            .iter()
                            .enumerate()
                            .filter(|(other, _)| *other != i)
                            .map(|(_, label)| *label)
                            .collect();
                        let context = RowContext {
                            arrange,
                            state_w,
                            tags,
                            others: &others,
                            groups: &menu_groups,
                        };
                        let response = row(
                            ui,
                            &rows[i],
                            &context,
                            &mut actions,
                            tab_actions.as_deref_mut(),
                        );
                        if rows[i].active {
                            if reveal {
                                if ui.clip_rect().contains_rect(response.rect) {
                                    revealed = true;
                                } else {
                                    response.scroll_to_me_animation(
                                        Some(Align::Center),
                                        egui::style::ScrollAnimation::none(),
                                    );
                                }
                            }
                            active_rect = Some(response.rect);
                        }
                    }
                });
            }
        });
    state.active_rect = active_rect;
    state.viewport = Some(output.inner_rect);
    // Filtered out, or shown: nothing left to reveal.
    if revealed || active_rect.is_none() {
        state.revealing = false;
    }
    actions
}

/// Wide enough for "100%", the widest state.
fn state_width(ui: &Ui) -> f32 {
    ui.painter()
        .layout_no_wrap("100%".to_owned(), fonts::caption(), palette().text)
        .size()
        .x
        + tokens::S3
}

fn section_title(section: &Section) -> RichText {
    let title = text::subheader(format!(
        "{}  {}",
        section.title,
        text::grouped(section.rows.len() as u64)
    ));
    match section.color {
        Some(color) => title.color(color.color()),
        None => title,
    }
}

/// What every row of one frame shares.
struct RowContext<'a> {
    arrange: Arrange,
    /// The state column's width.
    state_w: f32,
    /// Whether any row has a tag (else there is no tag column).
    tags: bool,
    /// The other rows' titles, to tell this one apart from.
    others: &'a [&'a str],
    /// For the tab menu.
    groups: &'a [StripGroup],
}

fn row(
    ui: &mut Ui,
    row: &FileRow,
    context: &RowContext<'_>,
    actions: &mut Vec<FilesAction>,
    tab_actions: Option<&mut Vec<StripAction>>,
) -> Response {
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(vec2(width, tokens::ROW), Sense::click());
    let painter = ui.painter_at(rect);
    if row.active {
        painter.rect_filled(rect, 0.0, palette().select);
    } else if response.hovered() {
        painter.rect_filled(rect, 0.0, palette().hover);
    }
    let center_y = |height: f32| (rect.center().y - height / 2.0 + 0.5).round();
    // State column.
    let mut x = rect.left() + tokens::S1;
    let (glyph, glyph_color) = row.state.glyph();
    let galley = painter.layout_no_wrap(glyph, fonts::caption(), glyph_color);
    painter.galley(
        pos2(
            x + (context.state_w - galley.size().x) / 2.0,
            center_y(galley.size().y),
        ),
        galley,
        glyph_color,
    );
    x += context.state_w + tokens::S1;
    // Tag column, when any row has a tag.
    if context.tags {
        if let Some(color) = row.color {
            paint_marker(
                &painter,
                Rect::from_center_size(pos2(x + 4.0, rect.center().y), Vec2::splat(8.0)),
                color,
            );
        }
        x += 14.0;
    }
    let font = fonts::ui();
    if row.session {
        let galley =
            painter.layout_no_wrap(SESSION_GLYPH.to_owned(), font.clone(), palette().text_muted);
        let advance = galley.size().x + tokens::S1;
        painter.galley(
            pos2(x, center_y(galley.size().y)),
            galley,
            palette().text_muted,
        );
        x += advance;
    }
    // Right side: unread, agents, "Pinned" (by folder).
    let mut right = rect.right() - tokens::S2;
    if row.unread > 0 {
        painter.circle_filled(pos2(right - 2.5, rect.center().y), 2.5, palette().warn);
        right -= 5.0 + tokens::S2;
    }
    if row.agents > 0 {
        let label = text::grouped(row.agents as u64);
        let badge_w = painter
            .layout_no_wrap(label, fonts::caption(), palette().observed)
            .size()
            .x
            + 2.0 * tokens::S2;
        let badge = Rect::from_min_max(
            pos2(right - badge_w, rect.top()),
            pos2(right, rect.bottom()),
        );
        let mut child = ui.new_child(
            UiBuilder::new()
                .max_rect(badge)
                .layout(Layout::left_to_right(Align::Center)),
        );
        widgets::count_badge(&mut child, row.agents, palette().observed);
        right -= badge_w + tokens::S2;
    }
    if context.arrange == Arrange::Folders && row.pinned {
        let galley =
            painter.layout_no_wrap("Pinned".to_owned(), fonts::caption(), palette().text_muted);
        right -= galley.size().x;
        painter.galley(
            pos2(right, center_y(galley.size().y)),
            galley,
            palette().text_muted,
        );
        right -= tokens::S2;
    }
    // The title, cut with "…" (in the middle when another row would read
    // the same).
    let color = if row.active {
        palette().text_strong
    } else {
        palette().text
    };
    let room = (right - x).max(0.0);
    let shown = tab_strip::elide_label(&row.label, context.others, |candidate| {
        painter
            .layout_no_wrap(candidate.to_owned(), font.clone(), color)
            .size()
            .x
            <= room
    });
    let galley = painter.layout_no_wrap(shown, font, color);
    painter.galley(pos2(x, center_y(galley.size().y)), galley, color);
    widgets::focus_ring(ui, &response);
    let name = format!("{}, {}", row.label, row.state.describe());
    response.widget_info(|| WidgetInfo::selected(Role::ListItem, true, row.active, &name));
    let response = response.on_hover_ui(|ui| {
        ui.label(text::ui(row_tooltip(row)));
    });
    if response.clicked() {
        actions.push(FilesAction::Activate(row.index));
    }
    if response.middle_clicked() {
        actions.push(FilesAction::Close(row.index));
    }
    // The tab menu, as the strip shows it, so a tab offers the same
    // actions wherever it is listed; as wide as its entries (egui would
    // open it at its 600 pt default).
    let width = tab_menu_width(&response.ctx);
    egui::Popup::context_menu(&response)
        .width(width)
        .show(|ui| {
            let tab = MenuTab {
                index: row.index,
                pinned: row.pinned,
                color: row.color,
                group: row.group,
            };
            match tab_actions {
                Some(sink) => tab_strip::tab_menu(ui, tab, context.groups, sink),
                None => {
                    let mut picked = Vec::new();
                    tab_strip::tab_menu(ui, tab, context.groups, &mut picked);
                    actions.extend(picked.into_iter().map(FilesAction::Tab));
                }
            }
        });
    response
}

/// The width of the tab menu: its widest entry, the submenu arrow, button
/// padding, menu margins and a gap.
fn tab_menu_width(ctx: &egui::Context) -> f32 {
    let widest = [
        "Close Tab",
        "Close Other Tabs",
        "Unpin Tab",
        "Color",
        "Group",
    ]
    .into_iter()
    .map(|label| {
        ctx.fonts_mut(|f| {
            f.layout_no_wrap(label.to_owned(), fonts::ui(), palette().text)
                .size()
                .x
        })
    })
    .fold(0.0, f32::max);
    let spacing = ctx.global_style().spacing.clone();
    widest
        + spacing.icon_width
        + 2.0 * spacing.button_padding.x
        + spacing.menu_margin.sum().x
        + tokens::S6
}

/// The full path, then what else is known about the row.
fn row_tooltip(row: &FileRow) -> String {
    let mut tip = row
        .path
        .as_ref()
        .map_or_else(|| row.label.clone(), |path| path.display().to_string());
    if row.session {
        tip.push_str("\nFollows an agent session");
    }
    if row.state != TabState::Live {
        tip.push('\n');
        tip.push_str(&row.state.describe());
    }
    if row.agents > 0 {
        tip.push_str(&format!(
            "\n{} on this file",
            text::counted(row.agents, "agent", "agents")
        ));
    }
    if row.unread > 0 {
        tip.push_str(&format!(
            "\n{} since you last looked",
            text::counted(row.unread, "agent edit", "agent edits")
        ));
    }
    if let Some(color) = row.color {
        tip.push_str(&format!("\nTag: {}", color.label()));
    }
    if row.pinned {
        tip.push_str("\nPinned");
    }
    tip
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::Pos2;

    fn rows() -> Vec<FileRow> {
        let row = |index, path: &str, group, pinned| FileRow {
            index,
            label: Path::new(path)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            path: Some(PathBuf::from(path)),
            group,
            pinned,
            ..Default::default()
        };
        vec![
            row(0, "/home/me/bin/zip", None, true),
            row(1, "/home/me/bin/ls", Some(4), false),
            row(2, "/opt/fixtures/hier.exe", Some(4), false),
            row(3, "/opt/fixtures/arm.elf", None, false),
            FileRow {
                index: 4,
                label: "session 1a2b".into(),
                ..Default::default()
            },
        ]
    }

    fn groups() -> Vec<FileGroup> {
        vec![FileGroup {
            id: 4,
            name: "triage".into(),
            color: TagColor::Teal,
        }]
    }

    #[test]
    fn arranges_by_group() {
        let sections = sections(&rows(), &groups(), Arrange::Groups, "", None);
        let titles: Vec<_> = sections.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(titles, ["Pinned", "triage", "Ungrouped"]);
        assert_eq!(sections[1].rows, [1, 2]);
        assert_eq!(sections[1].color, Some(TagColor::Teal));
        assert_eq!(sections[2].rows, [3, 4]);
    }

    #[test]
    fn arranges_by_folder_and_filters() {
        let home = Path::new("/home/me");
        let sections = sections(&rows(), &groups(), Arrange::Folders, "", Some(home));
        let titles: Vec<_> = sections.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(titles, ["/opt/fixtures", "Agent sessions", "~/bin"]);
        // Sorted by name within a folder.
        assert_eq!(sections[0].rows, [3, 2]);
        assert_eq!(sections[2].rows, [1, 0]);
        // The filter matches names and folders, case-insensitively.
        let only = super::sections(&rows(), &groups(), Arrange::Folders, "FIXT", Some(home));
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].rows, [3, 2]);
        let none = super::sections(&rows(), &groups(), Arrange::Groups, "nothing", None);
        assert!(none.is_empty());
    }

    #[test]
    fn draws_hundreds_of_rows_without_actions() {
        let ctx = egui::Context::default();
        let mut state = FilesState::default();
        let rows: Vec<FileRow> = (0..300)
            .map(|index| FileRow {
                index,
                label: format!("file{index}"),
                path: Some(PathBuf::from(format!("/d{}/file{index}", index % 7))),
                agents: index % 3,
                unread: index % 5,
                color: (index % 4 == 0).then_some(TagColor::Red),
                ..Default::default()
            })
            .collect();
        for arrange in [Arrange::Groups, Arrange::Folders] {
            let mut actions = Vec::new();
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(300.0, 600.0))),
                    ..Default::default()
                },
                |ui| actions = show(ui, &rows, &[], arrange, &mut state),
            );
            out.textures_delta.clear();
            assert!(actions.is_empty());
        }
    }

    fn run(
        ctx: &egui::Context,
        rows: &[FileRow],
        state: &mut FilesState,
        events: Vec<egui::Event>,
        mut sink: Option<&mut Vec<StripAction>>,
    ) -> Vec<FilesAction> {
        let mut actions = Vec::new();
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(300.0, 400.0))),
                events,
                ..Default::default()
            },
            |ui| {
                actions = show_with(ui, rows, &[], Arrange::Folders, state, sink.as_deref_mut());
            },
        );
        out.textures_delta.clear();
        actions
    }

    fn many(active: usize) -> Vec<FileRow> {
        (0..300)
            .map(|index| FileRow {
                index,
                label: format!("file{index:03}"),
                path: Some(PathBuf::from(format!("/d/file{index:03}"))),
                active: index == active,
                state: if index == active {
                    TabState::Live
                } else {
                    TabState::Dormant
                },
                ..Default::default()
            })
            .collect()
    }

    fn revealed(state: &FilesState) -> bool {
        let (Some(row), Some(view)) = (state.active_rect, state.viewport) else {
            return false;
        };
        view.contains_rect(row)
    }

    #[test]
    fn the_active_row_scrolls_into_view_when_the_active_tab_changes() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut state = FilesState::default();
        let rows = many(250);
        for _ in 0..3 {
            run(&ctx, &rows, &mut state, Vec::new(), None);
        }
        assert!(revealed(&state), "{state:?}", state = state.active_rect);
        // Another tab becomes active (Ctrl+Tab, the strip): its row shows.
        let rows = many(3);
        for _ in 0..3 {
            run(&ctx, &rows, &mut state, Vec::new(), None);
        }
        assert!(revealed(&state), "{:?}", state.active_rect);
        let rows = many(299);
        for _ in 0..3 {
            run(&ctx, &rows, &mut state, Vec::new(), None);
        }
        assert!(revealed(&state), "{:?}", state.active_rect);
    }

    #[test]
    fn a_row_menu_can_be_the_tab_menu() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut state = FilesState::default();
        let rows = many(0);
        let mut sink = Vec::new();
        run(&ctx, &rows, &mut state, Vec::new(), Some(&mut sink));
        let row = state.active_rect.unwrap();
        let at = row.center();
        let press = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: Default::default(),
        };
        for events in [
            vec![egui::Event::PointerMoved(at)],
            vec![press(true)],
            vec![press(false)],
            vec![],
        ] {
            run(&ctx, &rows, &mut state, events, Some(&mut sink));
        }
        assert!(egui::Popup::is_any_open(&ctx));
        assert!(sink.is_empty());
    }

    /// Text drawn this frame, with where.
    fn texts(out: &egui::FullOutput) -> Vec<(String, Rect)> {
        out.shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some((
                    text.galley.text().to_owned(),
                    Rect::from_min_size(text.pos, text.galley.size()),
                )),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_row_menu_is_the_tab_menu_and_acts_as_it() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let rows = many(0);
        // The strip's menu for the same tab.
        let mut out = ctx.run_ui(Default::default(), |ui| {
            let tab = MenuTab {
                index: 0,
                pinned: false,
                color: None,
                group: None,
            };
            tab_strip::tab_menu(ui, tab, &[], &mut Vec::new());
        });
        out.textures_delta.clear();
        let strip: Vec<String> = texts(&out).into_iter().map(|(text, _)| text).collect();
        assert!(strip.contains(&"Close Other Tabs".to_owned()), "{strip:?}");

        let frame = |state: &mut FilesState, events: Vec<egui::Event>| {
            let mut actions = Vec::new();
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(300.0, 400.0))),
                    events,
                    ..Default::default()
                },
                |ui| actions = show(ui, &rows, &[], Arrange::Folders, state),
            );
            out.textures_delta.clear();
            (actions, texts(&out))
        };
        let mut state = FilesState::default();
        frame(&mut state, Vec::new());
        let at = state.active_rect.unwrap().center();
        let button = |at, button, pressed| egui::Event::PointerButton {
            pos: at,
            button,
            pressed,
            modifiers: Default::default(),
        };
        let mut shown = Vec::new();
        for events in [
            vec![egui::Event::PointerMoved(at)],
            vec![button(at, egui::PointerButton::Secondary, true)],
            vec![button(at, egui::PointerButton::Secondary, false)],
            vec![],
        ] {
            shown = frame(&mut state, events).1;
        }
        let labels: Vec<&str> = shown.iter().map(|(text, _)| text.as_str()).collect();
        for entry in &strip {
            assert!(
                labels.contains(&entry.as_str()),
                "{entry} not in {labels:?}"
            );
        }
        assert!(!labels.contains(&"Show Tab"), "{labels:?}");
        // Picking an entry acts on the row's tab, as in the strip.
        let (_, close_others) = shown
            .iter()
            .find(|(text, _)| text == "Close Other Tabs")
            .unwrap();
        let at = close_others.center();
        let mut picked = Vec::new();
        for events in [
            vec![egui::Event::PointerMoved(at)],
            vec![button(at, egui::PointerButton::Primary, true)],
            vec![button(at, egui::PointerButton::Primary, false)],
        ] {
            picked.extend(frame(&mut state, events).0);
        }
        assert_eq!(picked, [FilesAction::Tab(StripAction::CloseOthers(0))]);
    }

    #[test]
    fn rows_keep_the_old_note() {
        for (state, note) in [
            (TabState::Dormant, "not loaded"),
            (TabState::Loading, "loading"),
            (TabState::Failed, "failed"),
            (TabState::Live, ""),
        ] {
            assert_eq!(state.note(), note);
        }
    }
}
