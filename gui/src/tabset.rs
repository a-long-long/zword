// theme-lint: 0
//! Tab colors, groups and order, kept apart from the documents so the
//! rules can be tested without a window.

use egui::Color32;
use serde::{Deserialize, Serialize};

use crate::theme::palette::Tag;

/// What a tab carries besides its document: kept across relaunch and
/// across a release of its documents.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TabMeta {
    pub pinned: bool,
    pub color: Option<TagColor>,
    /// A [`Group`] ID.
    pub group: Option<u64>,
    /// Where the tab stood when it was closed, so Reopen Closed Tab puts it
    /// back there. Set only on closed tabs; never saved.
    #[serde(skip)]
    pub closed_at: Option<usize>,
}

/// Anything kept in tab order (the app's tabs; plain metas in tests).
pub trait Tabbed {
    fn meta(&self) -> &TabMeta;
    fn meta_mut(&mut self) -> &mut TabMeta;
}

impl Tabbed for TabMeta {
    fn meta(&self) -> &TabMeta {
        self
    }
    fn meta_mut(&mut self) -> &mut TabMeta {
        self
    }
}

/// A named, colored run of tabs (as in a browser's tab groups).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub id: u64,
    pub name: String,
    pub color: TagColor,
    #[serde(default)]
    pub collapsed: bool,
}

/// The groups of a tab set.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Groups {
    pub list: Vec<Group>,
    next: u64,
}

impl Groups {
    pub fn get(&self, id: u64) -> Option<&Group> {
        self.list.iter().find(|group| group.id == id)
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut Group> {
        self.list.iter_mut().find(|group| group.id == id)
    }

    /// A new group named "Group N" in the first color not in use.
    pub fn create(&mut self) -> u64 {
        self.next = self
            .next
            .max(self.list.iter().map(|g| g.id).max().unwrap_or(0))
            + 1;
        let color = TagColor::ALL
            .iter()
            .copied()
            .find(|color| self.list.iter().all(|group| group.color != *color))
            .unwrap_or(TagColor::ALL[self.list.len() % TagColor::ALL.len()]);
        let mut n = self.list.len() + 1;
        while self
            .list
            .iter()
            .any(|group| group.name == format!("Group {n}"))
        {
            n += 1;
        }
        self.list.push(Group {
            id: self.next,
            name: format!("Group {n}"),
            color,
            collapsed: false,
        });
        self.next
    }
}

/// The order that keeps every group's tabs together, at the place of its
/// first tab, as indices into `tabs`. Also forgets tabs' links to groups
/// that no longer exist, unpins grouped tabs and drops empty groups.
pub fn normalize<T: Tabbed>(tabs: &mut [T], groups: &mut Groups) -> Vec<usize> {
    for tab in tabs.iter_mut() {
        let meta = tab.meta_mut();
        if let Some(id) = meta.group {
            if groups.get(id).is_none() {
                meta.group = None;
            } else {
                meta.pinned = false;
            }
        }
    }
    groups
        .list
        .retain(|group| tabs.iter().any(|tab| tab.meta().group == Some(group.id)));
    // Pinned tabs first, then the rest with each group in one run.
    let mut order = Vec::with_capacity(tabs.len());
    let mut emitted = Vec::new();
    for pinned in [true, false] {
        for (index, tab) in tabs.iter().enumerate() {
            let meta = tab.meta();
            if meta.pinned != pinned {
                continue;
            }
            match meta.group {
                None => order.push(index),
                Some(id) if !emitted.contains(&id) => {
                    emitted.push(id);
                    order.extend(
                        tabs.iter()
                            .enumerate()
                            .filter(|(_, tab)| tab.meta().group == Some(id))
                            .map(|(i, _)| i),
                    );
                }
                Some(_) => {}
            }
        }
    }
    order
}

/// Reorder `items` by `order` (from [`normalize`]) and return where the
/// item at `active` went.
pub fn apply_order<T>(items: &mut Vec<T>, order: &[usize], active: usize) -> usize {
    let mut slots: Vec<Option<T>> = items.drain(..).map(Some).collect();
    for &index in order {
        if let Some(item) = slots[index].take() {
            items.push(item);
        }
    }
    order.iter().position(|&i| i == active).unwrap_or(0)
}

/// Put the tab at `index` into `group` (None: out of its group), next to
/// the group's other tabs. Returns the new order (see [`normalize`]).
pub fn set_group<T: Tabbed>(
    tabs: &mut [T],
    groups: &mut Groups,
    index: usize,
    group: Option<u64>,
) -> Vec<usize> {
    let previous = tabs[index].meta().group;
    // Place the others first, then put this tab at the edge of the group
    // it joins or leaves.
    tabs[index].meta_mut().group = None;
    if group.is_some() {
        tabs[index].meta_mut().pinned = false;
    }
    let mut order = normalize(tabs, groups);
    tabs[index].meta_mut().group = group;
    let Some(position) = order.iter().position(|&i| i == index) else {
        return order;
    };
    let edge = group.or(previous);
    if let Some(id) = edge {
        order.remove(position);
        let after = order
            .iter()
            .rposition(|&i| tabs[i].meta().group == Some(id))
            .map_or(position, |last| last + 1);
        order.insert(after.min(order.len()), index);
    }
    order
}

/// Pinned tabs come first.
pub fn pinned_count<T: Tabbed>(tabs: &[T]) -> usize {
    tabs.iter().take_while(|tab| tab.meta().pinned).count()
}

/// Where `to` may be for the tab at `from`: pinned tabs stay among the
/// pinned, others after them.
pub fn clamp_move<T: Tabbed>(tabs: &[T], from: usize, to: usize) -> usize {
    let pinned = pinned_count(tabs);
    if tabs[from].meta().pinned {
        to.min(pinned.saturating_sub(1))
    } else {
        to.clamp(pinned, tabs.len().saturating_sub(1))
    }
}

/// Move the tab at `from` to `to` (both indices into the current order).
/// Returns where it ended up.
pub fn move_tab<T: Tabbed>(tabs: &mut Vec<T>, from: usize, to: usize) -> usize {
    if from >= tabs.len() {
        return from;
    }
    let to = clamp_move(tabs, from, to.min(tabs.len() - 1));
    let tab = tabs.remove(from);
    tabs.insert(to, tab);
    to
}

/// Where the tab at `index` goes when its pin is toggled (computed before
/// the toggle): the end of the pinned run, or the first place after it.
pub fn pin_target<T: Tabbed>(tabs: &[T], index: usize) -> usize {
    pinned_count(tabs) - usize::from(tabs[index].meta().pinned)
}

/// Keep an index that pointed at `active` pointing at the same tab after
/// the tab at `from` moved to `to`.
pub fn follow(active: usize, from: usize, to: usize) -> usize {
    if active == from {
        to
    } else if from < active && to >= active {
        active - 1
    } else if from > active && to <= active {
        active + 1
    } else {
        active
    }
}

/// A color tag for a tab or a group. Each has a name and a distinct shape,
/// so a tag never depends on color alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TagColor {
    Red,
    Orange,
    Yellow,
    Green,
    Teal,
    Blue,
    Purple,
    /// Saved as "Grey" before the switch to American spelling.
    #[serde(alias = "Grey", alias = "grey", alias = "gray")]
    Gray,
}

/// The marker drawn next to a tag color.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    Square,
    Circle,
    TriangleUp,
    Diamond,
    TriangleDown,
    Bar,
    Cross,
    Ring,
}

impl TagColor {
    pub const ALL: [TagColor; 8] = [
        TagColor::Red,
        TagColor::Orange,
        TagColor::Yellow,
        TagColor::Green,
        TagColor::Teal,
        TagColor::Blue,
        TagColor::Purple,
        TagColor::Gray,
    ];

    /// Stable lower-case name (menu IDs, saved state).
    pub fn name(self) -> &'static str {
        match self {
            TagColor::Red => "red",
            TagColor::Orange => "orange",
            TagColor::Yellow => "yellow",
            TagColor::Green => "green",
            TagColor::Teal => "teal",
            TagColor::Blue => "blue",
            TagColor::Purple => "purple",
            TagColor::Gray => "gray",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            TagColor::Red => "Red",
            TagColor::Orange => "Orange",
            TagColor::Yellow => "Yellow",
            TagColor::Green => "Green",
            TagColor::Teal => "Teal",
            TagColor::Blue => "Blue",
            TagColor::Purple => "Purple",
            TagColor::Gray => "Gray",
        }
    }

    pub fn shape(self) -> Shape {
        match self {
            TagColor::Red => Shape::Square,
            TagColor::Orange => Shape::Circle,
            TagColor::Yellow => Shape::TriangleUp,
            TagColor::Green => Shape::Diamond,
            TagColor::Teal => Shape::TriangleDown,
            TagColor::Blue => Shape::Bar,
            TagColor::Purple => Shape::Cross,
            TagColor::Gray => Shape::Ring,
        }
    }

    /// The tag's color from the theme: at least 4.5:1 as text on the
    /// panels (see the test).
    pub fn color(self) -> Color32 {
        crate::theme::palette().tag(self.palette_tag())
    }

    fn palette_tag(self) -> Tag {
        match self {
            TagColor::Red => Tag::Red,
            TagColor::Orange => Tag::Orange,
            TagColor::Yellow => Tag::Yellow,
            TagColor::Green => Tag::Green,
            TagColor::Teal => Tag::Teal,
            TagColor::Blue => Tag::Blue,
            TagColor::Purple => Tag::Purple,
            TagColor::Gray => Tag::Grey,
        }
    }
}

/// Draw a tag's shape in `rect`.
pub fn paint_marker(painter: &egui::Painter, rect: egui::Rect, color: TagColor) {
    let fill = color.color();
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.42;
    let stroke = egui::Stroke::new(1.5, fill);
    match color.shape() {
        Shape::Square => {
            painter.rect_filled(
                egui::Rect::from_center_size(c, egui::vec2(r * 1.7, r * 1.7)),
                0.0,
                fill,
            );
        }
        Shape::Circle => {
            painter.circle_filled(c, r, fill);
        }
        Shape::TriangleUp | Shape::TriangleDown => {
            let s = if color.shape() == Shape::TriangleUp {
                1.0
            } else {
                -1.0
            };
            painter.add(egui::Shape::convex_polygon(
                vec![
                    c + egui::vec2(0.0, -r * s),
                    c + egui::vec2(r, r * s),
                    c + egui::vec2(-r, r * s),
                ],
                fill,
                egui::Stroke::NONE,
            ));
        }
        Shape::Diamond => {
            painter.add(egui::Shape::convex_polygon(
                vec![
                    c + egui::vec2(0.0, -r),
                    c + egui::vec2(r, 0.0),
                    c + egui::vec2(0.0, r),
                    c + egui::vec2(-r, 0.0),
                ],
                fill,
                egui::Stroke::NONE,
            ));
        }
        Shape::Bar => {
            painter.rect_filled(
                egui::Rect::from_center_size(c, egui::vec2(r * 0.9, r * 2.0)),
                0.0,
                fill,
            );
        }
        Shape::Cross => {
            painter.line_segment([c - egui::vec2(r, r), c + egui::vec2(r, r)], stroke);
            painter.line_segment([c - egui::vec2(r, -r), c + egui::vec2(r, -r)], stroke);
        }
        Shape::Ring => {
            painter.circle_stroke(c, r * 0.85, stroke);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metas(pins: &[bool]) -> Vec<TabMeta> {
        pins.iter()
            .map(|&pinned| TabMeta {
                pinned,
                ..Default::default()
            })
            .collect()
    }

    #[test]
    fn moves_keep_pinned_tabs_first() {
        let mut tabs = metas(&[true, true, false, false, false]);
        // An unpinned tab cannot go before the pinned ones.
        assert_eq!(move_tab(&mut tabs, 4, 0), 2);
        assert!(tabs[0].pinned && tabs[1].pinned && !tabs[2].pinned);
        // A pinned tab stays among the pinned.
        assert_eq!(move_tab(&mut tabs, 0, 4), 1);
        assert_eq!(pinned_count(&tabs), 2);
        assert_eq!(move_tab(&mut tabs, 2, 9), 4);
        assert_eq!(move_tab(&mut tabs, 9, 0), 9);
    }

    #[test]
    fn pinning_moves_to_the_pinned_edge() {
        let tabs = metas(&[true, false, false, false]);
        assert_eq!(pin_target(&tabs, 3), 1);
        let tabs = metas(&[true, true, false]);
        // An unpinned tab goes right after the pinned run.
        assert_eq!(pin_target(&tabs, 0), 1);
        assert_eq!(pin_target(&tabs, 1), 1);
    }

    fn ordered(tabs: &[TabMeta], order: &[usize]) -> Vec<Option<u64>> {
        order.iter().map(|&i| tabs[i].group).collect()
    }

    #[test]
    fn groups_stay_together() {
        let mut groups = Groups::default();
        let a = groups.create();
        let b = groups.create();
        assert_ne!(groups.get(a).unwrap().color, groups.get(b).unwrap().color);
        assert_eq!(groups.get(b).unwrap().name, "Group 2");
        let mut tabs = metas(&[true, false, false, false, false]);
        tabs[1].group = Some(a);
        tabs[3].group = Some(a);
        tabs[4].group = Some(b);
        let order = normalize(&mut tabs, &mut groups);
        assert_eq!(order, [0, 1, 3, 2, 4]);
        assert_eq!(
            ordered(&tabs, &order),
            [None, Some(a), Some(a), None, Some(b)]
        );
        // A pinned tab put in a group is unpinned and joins the run.
        let order = set_group(&mut tabs, &mut groups, 0, Some(b));
        assert!(!tabs[0].pinned);
        assert_eq!(order, [1, 3, 2, 4, 0]);
        // Leaving a group puts the tab right after it, even from its
        // middle.
        let mut moved = tabs.clone();
        apply_order(&mut moved, &order, 0);
        // moved: a, a, -, b, b
        let order = set_group(&mut moved, &mut groups, 0, None);
        assert_eq!(order, [1, 0, 2, 3, 4]);
        assert_eq!(
            ordered(&moved, &order),
            [Some(a), None, None, Some(b), Some(b)]
        );
    }

    #[test]
    fn empty_and_missing_groups_are_dropped() {
        let mut groups = Groups::default();
        let a = groups.create();
        let _unused = groups.create();
        let mut tabs = metas(&[false, false]);
        tabs[0].group = Some(a);
        tabs[1].group = Some(99);
        normalize(&mut tabs, &mut groups);
        assert_eq!(groups.list.len(), 1);
        assert_eq!(tabs[1].group, None);
        // IDs are not reused after a group goes away.
        let c = groups.create();
        assert!(c > a + 1);
    }

    #[test]
    fn active_index_follows_moves() {
        assert_eq!(follow(2, 2, 5), 5);
        assert_eq!(follow(3, 1, 4), 2);
        assert_eq!(follow(3, 5, 0), 4);
        assert_eq!(follow(3, 5, 4), 3);
    }

    #[test]
    fn palette_is_distinct_and_readable() {
        use crate::theme::{palette, palette::contrast};
        let mut shapes = Vec::new();
        let mut names = Vec::new();
        for color in TagColor::ALL {
            // Group headers and Files sections draw their names in it.
            for (surface, bg) in [("panel", palette().bg_panel), ("code", palette().bg_code)] {
                let ratio = contrast(color.color(), bg);
                assert!(ratio >= 4.5, "{color:?} on {surface}: {ratio:.2}");
            }
            assert!(!shapes.contains(&color.shape()), "{color:?} shape reused");
            assert!(!names.contains(&color.name()));
            shapes.push(color.shape());
            names.push(color.name());
        }
        // Red and Purple were below AA before.
        assert!(contrast(TagColor::Red.color(), palette().bg_panel) >= 4.5);
        assert!(contrast(TagColor::Purple.color(), palette().bg_panel) >= 4.5);
    }

    #[test]
    fn gray_reads_old_grey_saves() {
        for saved in ["\"Grey\"", "\"grey\"", "\"Gray\"", "\"gray\""] {
            let color: TagColor = serde_json::from_str(saved).unwrap();
            assert_eq!(color, TagColor::Gray, "{saved}");
        }
        assert_eq!(serde_json::to_string(&TagColor::Gray).unwrap(), "\"Gray\"");
        assert_eq!(TagColor::Gray.label(), "Gray");
    }

    #[test]
    fn the_close_place_is_never_saved() {
        let meta = TabMeta {
            pinned: true,
            closed_at: Some(4),
            ..Default::default()
        };
        let text = serde_json::to_string(&meta).unwrap();
        assert!(!text.contains("closed_at"), "{text}");
        let back: TabMeta = serde_json::from_str(&text).unwrap();
        assert!(back.pinned);
        assert_eq!(back.closed_at, None);
    }
}
