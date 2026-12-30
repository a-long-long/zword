// theme-lint: 0
//! The command catalogue and the menu bar: one definition, two renderers.
//!
//! Every [`Command`] has one label ([`Command::label`]) and one shortcut
//! ([`Command::shortcut`], plus an [`Command::alternate`] key for a few IDA
//! keys), so a command reads the same in the menus, the toolbar, hints and
//! the Keyboard Shortcuts window.
//!
//! [`build`] turns a snapshot of the app ([`MenuState`]) into menus of
//! [`Command`]s with labels, shortcuts and enabled state. On macOS
//! `menu_native` puts them in the system menu bar; elsewhere [`show`] draws
//! the same menus inside the window. Keyboard shortcuts come from the same
//! items ([`take_shortcuts`]), so a menu and its shortcut cannot disagree.

use egui::{Key, KeyboardShortcut, Modifiers, Ui};

use crate::i18n;
use crate::mcp::interop::Export;
use crate::shortcuts;
use crate::tabset::TagColor;
use crate::theme::widgets;
use crate::views::inspection::DetailPanel;

/// Everything a menu item or shortcut can ask the app to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Command {
    About,
    Settings,
    Quit,
    Open,
    /// Ask how to open a raw firmware image.
    OpenFirmware,
    OpenRecent(usize),
    CloseTab,
    CloseOtherTabs,
    ReopenClosedTab,
    /// A discovered session by [`session_key`] (not by list position:
    /// discovery reorders the list while a menu is open).
    AttachSession(u64),
    DetachSession,
    /// The open function's pseudocode, whole, as a `.c` file.
    SavePseudocode,
    /// Every function of the last finished analysis, as one `.c` file.
    SaveAllPseudocode,
    /// Stop the save that is running; nothing is written.
    CancelSave,
    /// Names, comments and types from an IDA or Ghidra export.
    ImportInterop,
    /// A Zword annotations export, merged into the saved annotations.
    ImportAnnotations,
    /// A PDB or DWARF file of the open binary.
    LoadDebugInfo,
    ExportAnnotations,
    /// The saved annotations as an IDA or Ghidra script, MAP, list or CSV.
    ExportInterop(Export),
    Analyze,
    CancelAnalysis,
    /// Name library functions from the stored signature sets.
    ApplySignatures,
    Undo,
    Redo,
    Cut,
    Copy,
    Paste,
    SelectAll,
    CopyAddress,
    /// Copy the line or instruction under the cursor.
    CopyLine,
    /// Copy the open function's pseudocode.
    CopyFunction,
    AskAgent,
    Annotate,
    /// IDA's N: rename the item under the cursor.
    Rename,
    /// IDA's ; and :: comment the item under the cursor.
    Comment,
    /// IDA's Y: set the type of the item under the cursor.
    SetType,
    Find,
    /// Find text in the focused code view.
    FindInView,
    Search,
    Bookmark,
    Pseudocode,
    Panel(DetailPanel),
    /// Show or hide the disassembly's opcode bytes column.
    ToggleOpcodeBytes,
    /// Swap the centre between the listing and the graph.
    GraphInMainView,
    /// Keep the open function's pseudocode under the live one, fixed.
    PinPseudocode,
    /// Show or hide the functions sidebar.
    ToggleFunctions,
    /// Show or hide the inspector.
    ToggleInspector,
    /// Split the inspector top and bottom, each half with its own view.
    SplitInspector,
    ToggleFiles,
    ToggleAgents,
    ShowLog,
    /// The Agents sidebar, the Log and the graph in their own windows.
    AgentsWindow,
    LogWindow,
    GraphWindow,
    ZoomIn,
    ZoomOut,
    ZoomReset,
    Back,
    Forward,
    /// IDA's Enter: follow the name or branch under the cursor.
    Follow,
    /// IDA's X: cross-references to the item under the cursor.
    Xrefs,
    /// F7: open the function the call under the cursor calls (static:
    /// nothing runs), a step in history.
    StepInto,
    /// F8: the cursor to the next statement or instruction.
    StepOver,
    /// F5: the pseudocode of the function at the cursor, on its line; in
    /// the pseudocode, decompile the function again.
    Decompile,
    /// Tab: between the disassembly and the pseudocode at the same place.
    ToggleCodeView,
    GoToAddress,
    QuickOpen,
    CommandPalette,
    ShowBookmarks,
    NextTab,
    PreviousTab,
    /// Cmd+1..8 select that tab, Cmd+9 the last one.
    TabNumber(usize),
    /// A tab by its ID ([`TabEntry::id`]), not by its place in the strip:
    /// tabs move and close while a menu is open.
    ActivateTab(u64),
    PinTab,
    TagColor(Option<TagColor>),
    NewGroup,
    /// A tab group by its ID.
    AddToGroup(u64),
    RemoveFromGroup,
    ToggleGroupCollapsed,
    CloseGroup,
    Shortcuts,
    Help,
}

const CMD: Modifiers = Modifiers::COMMAND;
const CMD_SHIFT: Modifiers = Modifiers::COMMAND.plus(Modifiers::SHIFT);
const CMD_ALT: Modifiers = Modifiers::COMMAND.plus(Modifiers::ALT);

const fn chord(modifiers: Modifiers, key: Key) -> Option<KeyboardShortcut> {
    Some(KeyboardShortcut::new(modifiers, key))
}

/// An inspector view's label, usable in constants.
const fn panel_label(panel: DetailPanel) -> &'static str {
    let mut index = 0;
    while index < DetailPanel::ALL.len() {
        if DetailPanel::ALL[index].0 as u8 == panel as u8 {
            return DetailPanel::ALL[index].1;
        }
        index += 1;
    }
    ""
}

impl Command {
    /// The command's one label (Title Case; "…" when it asks for more
    /// before it runs). Menus, toolbars and hints all use it; items that
    /// carry a value (a recent file, a tab, a session) show that value in
    /// their own entry, and this names the command itself.
    pub const fn label(self) -> &'static str {
        match self {
            Command::About => "About Zword",
            Command::Settings => "Settings…",
            Command::Quit => "Quit Zword",
            Command::Open => "Open…",
            Command::OpenFirmware => "Open Firmware Image…",
            Command::OpenRecent(_) => "Open Recent",
            Command::CloseTab => "Close Tab",
            Command::CloseOtherTabs => "Close Other Tabs",
            Command::ReopenClosedTab => "Reopen Closed Tab",
            Command::AttachSession(_) => "Attach to Agent Session",
            Command::DetachSession => "Detach Session",
            Command::SavePseudocode => "Save Pseudocode…",
            Command::SaveAllPseudocode => "Save All Pseudocode…",
            Command::CancelSave => "Cancel Saving",
            Command::ImportInterop => "Import from IDA/Ghidra…",
            Command::ImportAnnotations => "Import Annotations…",
            Command::LoadDebugInfo => "Load Debug Info (PDB/DWARF)…",
            Command::ExportAnnotations => "Export Annotations…",
            Command::ExportInterop(_) => "Export for IDA/Ghidra",
            Command::Analyze => "Analyze",
            Command::CancelAnalysis => "Cancel Analysis",
            Command::ApplySignatures => "Apply Library Signatures",
            Command::Undo => "Undo",
            Command::Redo => "Redo",
            Command::Cut => "Cut",
            Command::Copy => "Copy",
            Command::Paste => "Paste",
            Command::SelectAll => "Select All",
            Command::CopyAddress => "Copy Address",
            Command::CopyLine => "Copy Line",
            Command::CopyFunction => "Copy Function",
            Command::AskAgent => "Ask Agent",
            Command::Annotate => "Annotate…",
            Command::Rename => "Rename…",
            Command::Comment => "Comment…",
            Command::SetType => "Set Type…",
            Command::Find => "Filter Functions",
            Command::FindInView => "Find in View",
            Command::Search => "Search Bytes, Constants, Instructions",
            Command::Bookmark => "Bookmark",
            Command::Pseudocode => "Pseudocode",
            Command::Panel(panel) => panel_label(panel),
            Command::ToggleOpcodeBytes => "Opcode Bytes",
            Command::GraphInMainView => "Graph in Main View",
            Command::PinPseudocode => "Pin Pseudocode",
            Command::ToggleFunctions => "Functions Sidebar",
            Command::ToggleInspector => "Inspector",
            Command::SplitInspector => "Split Inspector",
            Command::ToggleFiles => "Files Sidebar",
            Command::ToggleAgents => "Agents",
            Command::ShowLog => "Show Log",
            Command::AgentsWindow => "Agents in Separate Window",
            Command::LogWindow => "Log in Separate Window",
            Command::GraphWindow => "Graph in Separate Window",
            Command::ZoomIn => "Zoom In",
            Command::ZoomOut => "Zoom Out",
            Command::ZoomReset => "Actual Size",
            Command::Back => "Back",
            Command::Forward => "Forward",
            Command::Follow => "Follow",
            Command::Xrefs => "Xrefs",
            Command::StepInto => "Step Into",
            Command::StepOver => "Step Over",
            Command::Decompile => "Decompile",
            Command::ToggleCodeView => "Toggle Disassembly/Pseudocode",
            Command::GoToAddress => "Go to Address…",
            Command::QuickOpen => "Quick Open…",
            Command::CommandPalette => "Command Palette…",
            Command::ShowBookmarks => "Show Bookmarks",
            Command::NextTab => "Next Tab",
            Command::PreviousTab => "Previous Tab",
            Command::TabNumber(_) => "Select Tab",
            Command::ActivateTab(_) => "Show Tab",
            Command::PinTab => "Pin Tab",
            Command::TagColor(_) => "Tab Color",
            Command::NewGroup => "New Group with Tab",
            Command::AddToGroup(_) => "Add to Group",
            Command::RemoveFromGroup => "Remove Tab from Group",
            Command::ToggleGroupCollapsed => "Collapse Group",
            Command::CloseGroup => "Close Group",
            Command::Shortcuts => "Keyboard Shortcuts",
            Command::Help => "Zword Help",
        }
    }

    /// The command's key on this platform (`mac`): shown in its menu item
    /// and hints, and read from the keyboard.
    pub fn shortcut(self, mac: bool) -> Option<KeyboardShortcut> {
        match self {
            Command::Settings => chord(CMD, Key::Comma),
            Command::Quit => chord(CMD, Key::Q),
            Command::Open => Some(shortcuts::OPEN),
            Command::CloseTab => Some(shortcuts::CLOSE_TAB),
            Command::ReopenClosedTab => chord(CMD_SHIFT, Key::T),
            Command::Undo => Some(shortcuts::UNDO),
            Command::Redo => Some(shortcuts::REDO),
            Command::Cut => chord(CMD, Key::X),
            Command::Copy => chord(CMD, Key::C),
            Command::Paste => chord(CMD, Key::V),
            Command::SelectAll => chord(CMD, Key::A),
            Command::CopyAddress => chord(CMD_SHIFT, Key::C),
            Command::Rename => Some(shortcuts::RENAME),
            Command::Comment => Some(shortcuts::COMMENT),
            Command::SetType => Some(shortcuts::SET_TYPE),
            Command::Find => Some(shortcuts::FIND),
            Command::Search => Some(shortcuts::SEARCH),
            Command::Bookmark => Some(shortcuts::BOOKMARK),
            Command::Panel(panel) => DetailPanel::ALL
                .iter()
                .position(|(p, _)| *p == panel)
                .and_then(panel_key)
                .map(|key| KeyboardShortcut::new(CMD_ALT, key)),
            Command::ToggleFunctions => chord(CMD_SHIFT, Key::L),
            Command::ToggleInspector => chord(CMD_SHIFT, Key::I),
            Command::ToggleFiles => chord(CMD_SHIFT, Key::E),
            Command::ToggleAgents => chord(CMD_SHIFT, Key::A),
            Command::ZoomIn => chord(CMD, Key::Equals),
            Command::ZoomOut => chord(CMD, Key::Minus),
            Command::ZoomReset => chord(CMD, Key::Num0),
            Command::Back => Some(shortcuts::back(mac)),
            Command::Forward => Some(shortcuts::forward(mac)),
            Command::Follow => Some(shortcuts::FOLLOW),
            Command::Xrefs => Some(shortcuts::XREFS),
            Command::StepInto => Some(shortcuts::STEP_INTO),
            Command::StepOver => Some(shortcuts::STEP_OVER),
            Command::Decompile => Some(shortcuts::DECOMPILE),
            Command::ToggleCodeView => Some(shortcuts::TOGGLE_CODE),
            Command::GoToAddress => Some(shortcuts::GO_TO),
            Command::QuickOpen => Some(shortcuts::QUICK_OPEN),
            Command::CommandPalette => Some(shortcuts::COMMAND_PALETTE),
            Command::ShowBookmarks => Some(shortcuts::SHOW_BOOKMARKS),
            Command::NextTab => chord(CMD_SHIFT, Key::CloseBracket),
            Command::PreviousTab => chord(CMD_SHIFT, Key::OpenBracket),
            Command::TabNumber(n) => chord(CMD, digit(n)),
            Command::Shortcuts => chord(CMD, Key::Slash),
            _ => None,
        }
    }

    /// A second key for the same command (IDA's G beside ⌘G, : beside ;).
    /// Read from the keyboard and listed in Keyboard Shortcuts; menus show
    /// only [`Self::shortcut`].
    pub fn alternate(self) -> Option<KeyboardShortcut> {
        match self {
            Command::GoToAddress => Some(shortcuts::GO_TO_ALT),
            Command::Comment => Some(shortcuts::COMMENT_ALT),
            _ => None,
        }
    }

    /// A stable string for native menu item IDs.
    pub fn id(self) -> String {
        match self {
            Command::OpenRecent(i) => format!("recent:{i}"),
            Command::AttachSession(i) => format!("attach:{i}"),
            Command::Panel(panel) => format!("panel:{}", panel.label()),
            Command::TabNumber(i) => format!("tabnumber:{i}"),
            Command::ActivateTab(i) => format!("tab:{i}"),
            Command::TagColor(color) => {
                format!("color:{}", color.map_or("none", TagColor::name))
            }
            Command::AddToGroup(i) => format!("group:{i}"),
            Command::ExportInterop(export) => format!("export:{}", export.id()),
            other => format!("{other:?}"),
        }
    }

    pub fn from_id(id: &str) -> Option<Command> {
        if let Some((kind, value)) = id.split_once(':') {
            let index = || value.parse::<usize>().ok();
            let key = || value.parse::<u64>().ok();
            return match kind {
                "recent" => index().map(Command::OpenRecent),
                "attach" => key().map(Command::AttachSession),
                "tabnumber" => index().filter(|&n| n > 0).map(Command::TabNumber),
                "tab" => key().map(Command::ActivateTab),
                "group" => key().map(Command::AddToGroup),
                "export" => Export::from_id(value)
                    .filter(|export| *export != Export::Annotations)
                    .map(Command::ExportInterop),
                "panel" => DetailPanel::ALL
                    .iter()
                    .find(|(_, label)| *label == value)
                    .map(|(panel, _)| Command::Panel(*panel)),
                "color" if value == "none" => Some(Command::TagColor(None)),
                "color" => TagColor::ALL
                    .iter()
                    .find(|color| color.name() == value)
                    .map(|color| Command::TagColor(Some(*color))),
                _ => None,
            };
        }
        SIMPLE.iter().copied().find(|command| command.id() == id)
    }
}

/// A session's menu key: the first 64 bits of its random ID.
pub fn session_key(session_id: &str) -> u64 {
    session_id
        .get(..16)
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .unwrap_or(0)
}

/// "ls — samples": the file name, then its folder, as macOS menus show
/// recent files.
pub fn recent_label(path: &str) -> String {
    let path = std::path::Path::new(path);
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    match path
        .parent()
        .and_then(|parent| parent.file_name())
        .map(|folder| folder.to_string_lossy().into_owned())
    {
        Some(folder) => format!("{name} — {folder}"),
        None => name,
    }
}

/// Commands without a payload, for [`Command::from_id`].
pub const SIMPLE: &[Command] = &[
    Command::About,
    Command::Settings,
    Command::Quit,
    Command::Open,
    Command::OpenFirmware,
    Command::CloseTab,
    Command::CloseOtherTabs,
    Command::ReopenClosedTab,
    Command::DetachSession,
    Command::SavePseudocode,
    Command::SaveAllPseudocode,
    Command::CancelSave,
    Command::ImportInterop,
    Command::ImportAnnotations,
    Command::LoadDebugInfo,
    Command::ExportAnnotations,
    Command::Analyze,
    Command::CancelAnalysis,
    Command::ApplySignatures,
    Command::Undo,
    Command::Redo,
    Command::Cut,
    Command::Copy,
    Command::Paste,
    Command::SelectAll,
    Command::CopyAddress,
    Command::CopyLine,
    Command::CopyFunction,
    Command::AskAgent,
    Command::Annotate,
    Command::Rename,
    Command::Comment,
    Command::SetType,
    Command::Find,
    Command::FindInView,
    Command::Search,
    Command::Bookmark,
    Command::Pseudocode,
    Command::ToggleOpcodeBytes,
    Command::GraphInMainView,
    Command::PinPseudocode,
    Command::ToggleFunctions,
    Command::ToggleInspector,
    Command::SplitInspector,
    Command::ToggleFiles,
    Command::ToggleAgents,
    Command::ShowLog,
    Command::AgentsWindow,
    Command::LogWindow,
    Command::GraphWindow,
    Command::ZoomIn,
    Command::ZoomOut,
    Command::ZoomReset,
    Command::Back,
    Command::Forward,
    Command::Follow,
    Command::Xrefs,
    Command::StepInto,
    Command::StepOver,
    Command::Decompile,
    Command::ToggleCodeView,
    Command::GoToAddress,
    Command::QuickOpen,
    Command::CommandPalette,
    Command::ShowBookmarks,
    Command::NextTab,
    Command::PreviousTab,
    Command::PinTab,
    Command::NewGroup,
    Command::RemoveFromGroup,
    Command::ToggleGroupCollapsed,
    Command::CloseGroup,
    Command::Shortcuts,
    Command::Help,
];

#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub command: Command,
    pub label: String,
    pub shortcut: Option<KeyboardShortcut>,
    /// A second key for the same command (keyboard and Keyboard Shortcuts
    /// only; the system menu shows one key).
    pub alternate: Option<KeyboardShortcut>,
    pub enabled: bool,
    /// `Some` for a check item.
    pub checked: Option<bool>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Entry {
    Item(Item),
    Separator,
    Submenu(String, Vec<Entry>),
    /// macOS application-menu items the system provides (Hide, Show All,
    /// Services, Minimize...). The in-window renderer skips them.
    System(SystemItem),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SystemItem {
    Services,
    Hide,
    HideOthers,
    ShowAll,
    Minimize,
    Zoom,
    BringAllToFront,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Menu {
    pub title: String,
    pub entries: Vec<Entry>,
}

/// One tab as the Window menu lists it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TabEntry {
    /// The tab's ID for [`Command::ActivateTab`].
    pub id: u64,
    pub label: String,
    pub active: bool,
}

/// What the menus need to know about the app this frame.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MenuState {
    /// macOS layout: an application menu, ⌘ labels.
    pub mac: bool,
    /// A modal dialog is open: document commands wait.
    pub modal: bool,
    /// A text field has the keyboard: the bare keys (N, X, ;, Enter) are
    /// its own, so their items carry no key (the system menu bar would
    /// take them from the field otherwise).
    pub typing: bool,
    /// The active tab has a binary with a store ID.
    pub document: bool,
    /// The active tab has a selected function.
    pub function: bool,
    /// The pseudocode or disassembly has the keys (`Tab::find_pane`): ⌘F
    /// finds in it, and the menus show ⌘F on Find in View rather than on
    /// Filter Functions.
    pub code_keys: bool,
    /// What Edit > Undo would take back on the active tab ("Rename"), from
    /// its history; `None` when there is nothing to undo.
    pub undo: Option<String>,
    /// What Edit > Redo would make again.
    pub redo: Option<String>,
    /// An import, export or library signature run is in flight.
    pub interop_busy: bool,
    /// The run in flight saves pseudocode: Cancel Saving stops it.
    pub saving: bool,
    pub back: bool,
    pub forward: bool,
    pub analysis_running: bool,
    /// The active tab's `Tab::can_analyze`: Analyze would start, resume or
    /// retry an analysis (the toolbar's Analyze follows the same answer).
    pub can_analyze: bool,
    /// The active tab is attached to a local session.
    pub attached: bool,
    /// The active tab can copy an "Ask Agent" prompt.
    pub ask_agent: bool,
    pub panel: Option<DetailPanel>,
    /// The disassembly shows its opcode bytes column.
    pub opcode_bytes: bool,
    /// The centre shows the graph in place of the pseudocode.
    pub graph_main: bool,
    /// A pinned pseudocode view is open under the live one.
    pub pinned_pseudocode: bool,
    /// The inspector is split top and bottom.
    pub split_inspector: bool,
    /// The Agents sidebar, the Log and the graph have their own windows.
    pub agents_window: bool,
    pub log_window: bool,
    pub graph_window: bool,
    pub functions_visible: bool,
    pub inspector_visible: bool,
    pub files_visible: bool,
    pub agents_visible: bool,
    /// The zoom factor (0 is read as 100%), for Zoom In and Out at the ends
    /// of the ladder.
    pub zoom: f32,
    pub recent: Vec<String>,
    /// Discovered local sessions, for Attach: [`session_key`] and label.
    pub sessions: Vec<(u64, String)>,
    /// Keys of the sessions this window's own tabs serve: listed under
    /// Attach, but not attachable.
    pub own_sessions: Vec<u64>,
    pub tabs: Vec<TabEntry>,
    pub closed_tabs: bool,
    pub active_pinned: bool,
    pub active_color: Option<TagColor>,
    /// Tab groups: ID and name, for "Add to Group".
    pub groups: Vec<(u64, String)>,
    /// The active tab's group: collapsed or not.
    pub active_group: Option<bool>,
}

impl MenuState {
    fn zoom(&self) -> f32 {
        if self.zoom > 0.0 { self.zoom } else { 1.0 }
    }
}

/// The Window menu lists at most this many tabs (the active tab always
/// among them); the Files sidebar has all.
pub const WINDOW_MENU_TABS: usize = 30;

/// The zoom levels View > Zoom In and Zoom Out step through.
pub const ZOOM_LADDER: [f32; 10] = [0.67, 0.75, 0.8, 0.9, 1.0, 1.1, 1.25, 1.5, 1.75, 2.0];

/// How close a zoom factor must be to a ladder level to be on it.
const ZOOM_NEAR: f32 = 0.005;

/// The next zoom level up (`larger`) or down from `current`. A level off
/// the ladder (an older build's 1.3) goes to the nearest one that way;
/// the ends stay where they are.
pub fn zoom_step(current: f32, larger: bool) -> f32 {
    if larger {
        ZOOM_LADDER
            .into_iter()
            .find(|&level| level > current + ZOOM_NEAR)
            .unwrap_or(ZOOM_LADDER[ZOOM_LADDER.len() - 1])
    } else {
        ZOOM_LADDER
            .into_iter()
            .rev()
            .find(|&level| level < current - ZOOM_NEAR)
            .unwrap_or(ZOOM_LADDER[0])
    }
}

/// Whether Zoom In (`larger`) or Zoom Out would change `current`.
pub fn can_zoom(current: f32, larger: bool) -> bool {
    let next = zoom_step(current, larger);
    if larger {
        next > current + ZOOM_NEAR
    } else {
        next < current - ZOOM_NEAR
    }
}

/// Cmd+Option+1..0 switch inspector panes.
fn panel_key(index: usize) -> Option<Key> {
    const KEYS: [Key; 10] = [
        Key::Num1,
        Key::Num2,
        Key::Num3,
        Key::Num4,
        Key::Num5,
        Key::Num6,
        Key::Num7,
        Key::Num8,
        Key::Num9,
        Key::Num0,
    ];
    KEYS.get(index).copied()
}

fn digit(n: usize) -> Key {
    [
        Key::Num1,
        Key::Num2,
        Key::Num3,
        Key::Num4,
        Key::Num5,
        Key::Num6,
        Key::Num7,
        Key::Num8,
        Key::Num9,
    ][n.clamp(1, 9) - 1]
}

struct Builder {
    entries: Vec<Entry>,
    mac: bool,
    typing: bool,
    code_keys: bool,
}

impl Builder {
    fn new(state: &MenuState) -> Self {
        Self {
            entries: Vec::new(),
            mac: state.mac,
            typing: state.typing,
            code_keys: state.code_keys,
        }
    }

    /// The command's key, unless it is a bare key and a field is typing.
    /// ⌘F sits on Find in View while a code pane has the keys, and on
    /// Filter Functions otherwise.
    fn key(&self, command: Command) -> Option<KeyboardShortcut> {
        let shortcut = match command {
            Command::Find if self.code_keys => None,
            Command::FindInView if self.code_keys => Some(shortcuts::FIND),
            _ => command.shortcut(self.mac),
        };
        shortcut.filter(|shortcut| !(self.typing && shortcuts::is_bare(*shortcut)))
    }

    fn push(&mut self, command: Command, label: String, enabled: bool, checked: Option<bool>) {
        let shortcut = self.key(command);
        self.entries.push(Entry::Item(Item {
            command,
            label: i18n::tr(&label).to_owned(),
            shortcut,
            alternate: command.alternate(),
            enabled,
            checked,
        }));
    }

    /// A catalogue command: its label and key.
    fn item(&mut self, command: Command, enabled: bool) -> &mut Self {
        self.push(command, command.label().to_owned(), enabled, None);
        self
    }

    /// A catalogue command as a check item.
    fn check(&mut self, command: Command, enabled: bool, checked: bool) -> &mut Self {
        self.push(command, command.label().to_owned(), enabled, Some(checked));
        self
    }

    /// An entry that names a value (a file, a tab, a session) rather than
    /// the command; no key.
    fn named(
        &mut self,
        command: Command,
        label: impl Into<String>,
        enabled: bool,
        checked: Option<bool>,
    ) -> &mut Self {
        self.entries.push(Entry::Item(Item {
            command,
            label: label.into(),
            shortcut: None,
            alternate: None,
            enabled,
            checked,
        }));
        self
    }

    fn separator(&mut self) -> &mut Self {
        if !matches!(self.entries.last(), None | Some(Entry::Separator)) {
            self.entries.push(Entry::Separator);
        }
        self
    }

    fn submenu(&mut self, title: impl Into<String>, entries: Vec<Entry>) -> &mut Self {
        let title = title.into();
        self.entries
            .push(Entry::Submenu(i18n::tr(&title).to_owned(), entries));
        self
    }

    fn system(&mut self, item: SystemItem) -> &mut Self {
        self.entries.push(Entry::System(item));
        self
    }

    fn done(mut self) -> Vec<Entry> {
        while matches!(self.entries.last(), Some(Entry::Separator)) {
            self.entries.pop();
        }
        self.entries
    }
}

/// The tabs the Window menu lists: the first [`WINDOW_MENU_TABS`], with
/// the active tab in the last place when it is further along.
fn window_tabs(tabs: &[TabEntry]) -> Vec<&TabEntry> {
    let mut listed: Vec<&TabEntry> = tabs.iter().take(WINDOW_MENU_TABS).collect();
    if let Some(active) = tabs.iter().skip(WINDOW_MENU_TABS).find(|tab| tab.active)
        && let Some(last) = listed.last_mut()
    {
        *last = active;
    }
    listed
}

/// The menus for this frame.
pub fn build(state: &MenuState) -> Vec<Menu> {
    let modal = state.modal;
    let doc = state.document && !modal;
    let function = state.function && !modal;
    let has_tab = !state.tabs.is_empty();
    let tab = has_tab && !modal;
    let mut menus = Vec::new();

    if state.mac {
        let mut app = Builder::new(state);
        app.item(Command::About, true)
            .separator()
            .item(Command::Settings, true)
            .separator()
            .system(SystemItem::Services)
            .separator()
            .system(SystemItem::Hide)
            .system(SystemItem::HideOthers)
            .system(SystemItem::ShowAll)
            .separator()
            .item(Command::Quit, true);
        menus.push(Menu {
            title: "Zword".into(),
            entries: app.done(),
        });
    }

    let mut file = Builder::new(state);
    file.item(Command::Open, !modal)
        .item(Command::OpenFirmware, !modal);
    let mut recent = Builder::new(state);
    for (index, path) in state.recent.iter().enumerate() {
        recent.named(Command::OpenRecent(index), recent_label(path), !modal, None);
    }
    if state.recent.is_empty() {
        recent.named(
            Command::OpenRecent(0),
            i18n::tr("No recent files").to_owned(),
            false,
            None,
        );
    }
    file.submenu(Command::OpenRecent(0).label(), recent.done());
    file.separator()
        .item(Command::CloseTab, tab)
        .item(Command::CloseOtherTabs, state.tabs.len() > 1 && !modal)
        .item(Command::ReopenClosedTab, state.closed_tabs && !modal)
        .separator();
    let mut sessions = Builder::new(state);
    for (key, label) in &state.sessions {
        // This window's own session is already here: not attachable.
        let own = state.own_sessions.contains(key);
        sessions.named(
            Command::AttachSession(*key),
            label.clone(),
            !modal && !own,
            None,
        );
    }
    if state.sessions.is_empty() {
        sessions.named(
            Command::AttachSession(0),
            i18n::tr("No active sessions").to_owned(),
            false,
            None,
        );
    }
    let interop = doc && !state.interop_busy;
    file.item(Command::SavePseudocode, interop && function)
        .item(
            Command::SaveAllPseudocode,
            interop && !state.analysis_running,
        )
        .item(Command::CancelSave, state.saving && !modal)
        .separator();
    file.item(Command::ImportInterop, interop)
        .item(Command::ImportAnnotations, interop)
        .item(Command::LoadDebugInfo, interop)
        .separator()
        .item(Command::ExportAnnotations, interop);
    let mut exports = Builder::new(state);
    for export in Export::INTEROP {
        exports.named(
            Command::ExportInterop(export),
            export.label(),
            interop,
            None,
        );
    }
    file.submenu(
        Command::ExportInterop(Export::IdaPython).label(),
        exports.done(),
    )
    .separator();
    file.submenu(Command::AttachSession(0).label(), sessions.done());
    file.item(Command::DetachSession, state.attached && !modal);
    if !state.mac {
        file.separator()
            .item(Command::Settings, true)
            .separator()
            .item(Command::Quit, true);
    }
    menus.push(Menu {
        title: i18n::tr("File").to_owned(),
        entries: file.done(),
    });

    let mut edit = Builder::new(state);
    // A focused text field takes Undo and Redo: they are its own then.
    // Otherwise they name the change they take on the active tab.
    for (command, next) in [(Command::Undo, &state.undo), (Command::Redo, &state.redo)] {
        let (label, enabled) = match next {
            _ if state.typing => (command.label().to_owned(), true),
            Some(next) => (
                format!("{} {}", i18n::tr(command.label()), i18n::tr(next)),
                !modal,
            ),
            None => (command.label().to_owned(), false),
        };
        edit.push(command, label, enabled, None);
    }
    edit.separator()
        .item(Command::Cut, state.typing)
        .item(Command::Copy, state.typing || tab)
        .item(Command::Paste, state.typing)
        .item(Command::SelectAll, state.typing)
        .separator()
        .item(Command::CopyAddress, function)
        .item(Command::CopyLine, function)
        .item(Command::CopyFunction, function)
        .separator()
        .item(Command::Rename, doc)
        .item(Command::Comment, doc)
        .item(Command::SetType, doc)
        .item(Command::Annotate, function)
        .item(Command::Bookmark, doc)
        .item(Command::AskAgent, function && state.ask_agent)
        .separator()
        .item(Command::Find, tab)
        .item(Command::FindInView, function)
        .item(Command::Search, doc);
    menus.push(Menu {
        title: i18n::tr("Edit").to_owned(),
        entries: edit.done(),
    });

    let mut view = Builder::new(state);
    view.item(Command::Pseudocode, function)
        .item(Command::Decompile, doc)
        .item(Command::ToggleCodeView, function)
        .separator();
    for (panel, _) in DetailPanel::ALL {
        view.check(Command::Panel(panel), tab, state.panel == Some(panel));
    }
    let zoom = state.zoom();
    view.separator()
        .check(Command::ToggleOpcodeBytes, tab, state.opcode_bytes)
        .check(Command::GraphInMainView, function, state.graph_main)
        .check(
            Command::PinPseudocode,
            function || state.pinned_pseudocode,
            state.pinned_pseudocode,
        )
        .separator()
        .check(Command::ToggleFunctions, true, state.functions_visible)
        .check(Command::ToggleInspector, true, state.inspector_visible)
        .check(Command::SplitInspector, tab, state.split_inspector)
        .check(Command::ToggleFiles, true, state.files_visible)
        .item(Command::ShowLog, true)
        .separator()
        .item(Command::ZoomIn, can_zoom(zoom, true))
        .item(Command::ZoomOut, can_zoom(zoom, false))
        .item(Command::ZoomReset, (zoom - 1.0).abs() > ZOOM_NEAR);
    menus.push(Menu {
        title: i18n::tr("View").to_owned(),
        entries: view.done(),
    });

    let mut go = Builder::new(state);
    go.item(Command::Back, state.back && !modal)
        .item(Command::Forward, state.forward && !modal)
        .separator()
        .item(Command::Follow, doc)
        .item(Command::Xrefs, doc)
        .separator()
        .item(Command::StepInto, function)
        .item(Command::StepOver, function)
        .separator()
        .item(Command::GoToAddress, doc)
        .item(Command::QuickOpen, doc)
        .item(Command::CommandPalette, doc)
        .item(Command::ShowBookmarks, doc)
        .separator()
        .item(Command::NextTab, state.tabs.len() > 1 && !modal)
        .item(Command::PreviousTab, state.tabs.len() > 1 && !modal);
    menus.push(Menu {
        title: i18n::tr("Go").to_owned(),
        entries: go.done(),
    });

    let mut analysis = Builder::new(state);
    analysis
        .item(
            Command::Analyze,
            doc && state.can_analyze && !state.analysis_running,
        )
        .item(Command::CancelAnalysis, state.analysis_running && !modal)
        .separator()
        .item(Command::ApplySignatures, interop);
    menus.push(Menu {
        title: i18n::tr("Analysis").to_owned(),
        entries: analysis.done(),
    });

    let mut window = Builder::new(state);
    if state.mac {
        window
            .system(SystemItem::Minimize)
            .system(SystemItem::Zoom)
            .separator();
    }
    window
        .check(Command::ToggleAgents, true, state.agents_visible)
        .check(Command::AgentsWindow, true, state.agents_window)
        .check(Command::LogWindow, true, state.log_window)
        .check(Command::GraphWindow, true, state.graph_window)
        .separator()
        .check(Command::PinTab, tab, state.active_pinned);
    let mut colors = Builder::new(state);
    colors.named(
        Command::TagColor(None),
        i18n::tr("None").to_owned(),
        has_tab,
        Some(state.active_color.is_none()),
    );
    for color in TagColor::ALL {
        colors.named(
            Command::TagColor(Some(color)),
            color.label(),
            has_tab,
            Some(state.active_color == Some(color)),
        );
    }
    window.submenu(Command::TagColor(None).label(), colors.done());
    let mut group = Builder::new(state);
    group.item(Command::NewGroup, tab).separator();
    for (id, name) in &state.groups {
        group.named(
            Command::AddToGroup(*id),
            if i18n::is_chinese() {
                format!("添加到“{name}”")
            } else {
                format!("Add to “{name}”")
            },
            tab,
            None,
        );
    }
    let grouped = state.active_group.is_some() && !modal;
    group
        .separator()
        .item(Command::RemoveFromGroup, grouped)
        .check(
            Command::ToggleGroupCollapsed,
            grouped,
            state.active_group == Some(true),
        )
        .item(Command::CloseGroup, grouped);
    window.submenu("Tab Group", group.done());
    window.separator();
    for n in 1..=9 {
        let label = if n == 9 {
            i18n::tr("Last Tab").to_owned()
        } else if i18n::is_chinese() {
            format!("标签页 {n}")
        } else {
            format!("Tab {n}")
        };
        let enabled = if n == 9 {
            has_tab
        } else {
            n <= state.tabs.len()
        };
        let command = Command::TabNumber(n);
        window.push(command, label, enabled && !modal, None);
    }
    if has_tab {
        window.separator();
    }
    for entry in window_tabs(&state.tabs) {
        window.named(
            Command::ActivateTab(entry.id),
            entry.label.clone(),
            !modal,
            Some(entry.active),
        );
    }
    if state.tabs.len() > WINDOW_MENU_TABS {
        window.named(
            Command::ToggleFiles,
            if i18n::is_chinese() {
                format!(
                    "文件侧栏中还有 {} 个标签页…",
                    state.tabs.len() - WINDOW_MENU_TABS
                )
            } else {
                format!(
                    "{} more in the Files sidebar…",
                    state.tabs.len() - WINDOW_MENU_TABS
                )
            },
            true,
            None,
        );
    }
    if state.mac {
        window.separator().system(SystemItem::BringAllToFront);
    }
    menus.push(Menu {
        title: i18n::tr("Window").to_owned(),
        entries: window.done(),
    });

    let mut help = Builder::new(state);
    help.item(Command::Help, true)
        .item(Command::Shortcuts, true);
    if !state.mac {
        help.separator().item(Command::About, true);
    }
    menus.push(Menu {
        title: i18n::tr("Help").to_owned(),
        entries: help.done(),
    });
    menus
}

/// Every item, depth first.
pub fn items(menus: &[Menu]) -> Vec<&Item> {
    fn walk<'a>(entries: &'a [Entry], out: &mut Vec<&'a Item>) {
        for entry in entries {
            match entry {
                Entry::Item(item) => out.push(item),
                Entry::Submenu(_, entries) => walk(entries, out),
                Entry::Separator | Entry::System(_) => {}
            }
        }
    }
    let mut out = Vec::new();
    for menu in menus {
        walk(&menu.entries, &mut out);
    }
    out
}

/// Text-editing shortcuts belong to the focused text field: the app never
/// takes them from egui's input.
fn text_editing(command: Command) -> bool {
    matches!(
        command,
        Command::Cut | Command::Copy | Command::Paste | Command::SelectAll
    )
}

/// Who has the keys this frame, for [`take_shortcuts`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Keys {
    /// A text field has the keyboard: bare keys, Undo and Redo are its
    /// own, and only Cmd chords reach the menus.
    pub typing: bool,
    /// The panes have the keys ([`shortcuts::panes_have_keys`]): bare keys
    /// fire only then.
    pub panes: bool,
}

impl Keys {
    /// Who has the keys in `ctx` now.
    pub fn of(ctx: &egui::Context) -> Self {
        Self {
            typing: ctx.text_edit_focused(),
            panes: shortcuts::panes_have_keys(ctx),
        }
    }

    /// Whether `shortcut` may fire for `command`.
    fn allow(self, shortcut: KeyboardShortcut) -> bool {
        !self.typing && (!shortcuts::is_bare(shortcut) || self.panes)
    }
}

/// Take this frame's shortcuts for enabled items from egui's input. Also
/// Ctrl+Tab / Ctrl+Shift+Tab for tabs and, on Windows and Linux, the
/// alternative history keys.
pub fn take_shortcuts(input: &mut egui::InputState, menus: &[Menu], keys: Keys) -> Vec<Command> {
    let mut commands = Vec::new();
    let all = items(menus);
    // Longer chords first, so Cmd+Shift+F is not read as Cmd+F.
    let mut entries: Vec<(&Item, KeyboardShortcut)> = all
        .iter()
        .filter(|item| item.enabled && !text_editing(item.command))
        .filter(|item| !matches!(item.command, Command::Back | Command::Forward))
        // Tab is the tab's own: it toggles the code views only while one
        // has the keys, and moves between the panes otherwise.
        .filter(|item| item.command != Command::ToggleCodeView)
        .flat_map(|item| {
            [item.shortcut, item.alternate]
                .into_iter()
                .flatten()
                .map(move |shortcut| (*item, shortcut))
        })
        .collect();
    entries.sort_by_key(|(_, shortcut)| {
        std::cmp::Reverse(
            u8::from(shortcut.modifiers.shift)
                + u8::from(shortcut.modifiers.alt)
                + u8::from(shortcut.modifiers.ctrl),
        )
    });
    let mut seen = std::collections::HashSet::new();
    for (item, shortcut) in entries {
        if !keys.allow(shortcut) {
            continue;
        }
        if input.consume_shortcut(&shortcut) && seen.insert(item.command) {
            commands.push(item.command);
            if shortcuts::is_bare(shortcut) {
                // The key's character too: the rename or comment editor
                // it opens this frame must not type it.
                input
                    .events
                    .retain(|event| !matches!(event, egui::Event::Text(_)));
            }
        }
    }
    let enabled = |command: Command| {
        all.iter()
            .any(|item| item.command == command && item.enabled)
    };
    let (back, forward) = shortcuts::take_history(input, shortcuts::is_mac(), keys.typing);
    if back && enabled(Command::Back) {
        commands.push(Command::Back);
    }
    if forward && enabled(Command::Forward) {
        commands.push(Command::Forward);
    }
    if keys.typing {
        return commands;
    }
    let tab = KeyboardShortcut::new(Modifiers::CTRL, Key::Tab);
    let back_tab = KeyboardShortcut::new(Modifiers::CTRL.plus(Modifiers::SHIFT), Key::Tab);
    if input.consume_shortcut(&back_tab) && enabled(Command::PreviousTab) {
        commands.push(Command::PreviousTab);
    } else if input.consume_shortcut(&tab) && enabled(Command::NextTab) {
        commands.push(Command::NextTab);
    }
    commands
}

/// Draw the menus inside the window (Windows and Linux). Returns the
/// command chosen this frame.
pub fn show(ui: &mut Ui, menus: &[Menu]) -> Option<Command> {
    let mut chosen = None;
    for menu in menus {
        ui.menu_button(&menu.title, |ui| {
            entries(ui, &menu.entries, &mut chosen);
        });
    }
    chosen
}

fn entries(ui: &mut Ui, list: &[Entry], chosen: &mut Option<Command>) {
    for entry in list {
        match entry {
            Entry::Item(item) => {
                let mut button = match item.checked {
                    Some(checked) => egui::Button::selectable(checked, item.label.as_str()),
                    None => egui::Button::new(item.label.as_str()),
                };
                if let Some(shortcut) = item.shortcut {
                    button = button.shortcut_text(shortcuts::native(shortcut));
                }
                if ui.add_enabled(item.enabled, button).clicked() {
                    *chosen = Some(item.command);
                    ui.close();
                }
            }
            Entry::Separator => widgets::rule(ui),
            Entry::Submenu(title, list) => {
                ui.menu_button(title, |ui| entries(ui, list, chosen));
            }
            Entry::System(_) => {}
        }
    }
}

/// The keys of an item as Keyboard Shortcuts lists them: "; or :". ⌘F
/// moves between Filter Functions and Find in View with the keys, so both
/// are listed with it whichever holds it now.
pub fn keys_label(item: &Item, mac: bool) -> Option<String> {
    let shortcut = item.shortcut.or(match item.command {
        Command::Find | Command::FindInView => Some(shortcuts::FIND),
        _ => None,
    })?;
    let primary = shortcuts::label(shortcut, mac);
    Some(match (item.command, item.alternate) {
        (Command::FindInView, _) => {
            if i18n::is_chinese() {
                format!("{primary}（代码窗格中）")
            } else {
                format!("{primary} in a code pane")
            }
        }
        (_, Some(alternate)) => {
            let alternate = shortcuts::label(alternate, mac);
            if i18n::is_chinese() {
                format!("{primary} 或 {alternate}")
            } else {
                format!("{primary} or {alternate}")
            }
        }
        (_, None) => primary,
    })
}

/// What Edit > Undo names for a change that wrote these annotation kinds:
/// "Type Change" for types, "Rename", "Comment", or "Annotation" for
/// both.
pub fn history_noun(kinds: &[&str]) -> &'static str {
    let name = |kind: &&str| kind.ends_with("_name");
    let comment = |kind: &&str| kind.ends_with("_comment");
    let ty = |kind: &&str| kind.starts_with("type.");
    if !kinds.is_empty() && kinds.iter().all(ty) {
        "Type Change"
    } else if !kinds.is_empty() && kinds.iter().all(name) {
        "Rename"
    } else if !kinds.is_empty() && kinds.iter().all(comment) {
        "Comment"
    } else {
        "Annotation"
    }
}

/// Every item with a shortcut, for Help > Keyboard Shortcuts: menu, label
/// and keys.
pub fn shortcut_table(menus: &[Menu], mac: bool) -> Vec<(String, String, String)> {
    let mut rows = Vec::new();
    for menu in menus {
        let mut list = Vec::new();
        fn walk<'a>(entries: &'a [Entry], out: &mut Vec<&'a Item>) {
            for entry in entries {
                match entry {
                    Entry::Item(item) => out.push(item),
                    Entry::Submenu(_, entries) => walk(entries, out),
                    _ => {}
                }
            }
        }
        walk(&menu.entries, &mut list);
        for item in list {
            if let Some(keys) = keys_label(item, mac) {
                rows.push((menu.title.clone(), item.label.clone(), keys));
            }
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(mac: bool) -> MenuState {
        MenuState {
            mac,
            document: true,
            function: true,
            back: true,
            can_analyze: true,
            undo: Some("Rename".into()),
            redo: Some("Comment".into()),
            recent: vec!["/tmp/a".into()],
            sessions: vec![(7, "Alpine · 0123abcd".into())],
            tabs: vec![
                TabEntry {
                    id: 11,
                    label: "ls".into(),
                    active: true,
                },
                TabEntry {
                    id: 12,
                    label: "zip".into(),
                    active: false,
                },
            ],
            groups: vec![(3, "libs".into())],
            ..Default::default()
        }
    }

    fn find(menus: &[Menu], command: Command) -> Item {
        items(menus)
            .into_iter()
            .find(|item| item.command == command)
            .cloned()
            .unwrap_or_else(|| panic!("{command:?} has no menu item"))
    }

    /// Every command without a value, and every inspector view.
    fn catalogue() -> Vec<Command> {
        let mut all = SIMPLE.to_vec();
        all.extend(DetailPanel::ALL.map(|(panel, _)| Command::Panel(panel)));
        all
    }

    #[test]
    fn recent_files_show_name_then_folder() {
        assert_eq!(recent_label("/tmp/qa/ls"), "ls — qa");
        assert_eq!(recent_label("/ls"), "ls");
    }

    #[test]
    fn mac_has_an_application_menu_and_others_do_not() {
        let titles = |mac| {
            build(&state(mac))
                .into_iter()
                .map(|menu| menu.title)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            titles(true),
            [
                "Zword", "File", "Edit", "View", "Go", "Analysis", "Window", "Help"
            ]
        );
        assert_eq!(
            titles(false),
            ["File", "Edit", "View", "Go", "Analysis", "Window", "Help"]
        );
        // Settings, Quit and About still exist off macOS.
        let menus = build(&state(false));
        for command in [Command::Settings, Command::Quit, Command::About] {
            find(&menus, command);
        }
    }

    #[test]
    fn every_command_has_an_item() {
        let menus = build(&state(true));
        for command in catalogue() {
            find(&menus, command);
        }
        find(&menus, Command::OpenRecent(0));
        find(&menus, Command::AttachSession(7));
        find(&menus, Command::ActivateTab(12));
        find(&menus, Command::TabNumber(9));
        find(&menus, Command::AddToGroup(3));
        for color in TagColor::ALL {
            find(&menus, Command::TagColor(Some(color)));
        }
        for export in Export::INTEROP {
            find(&menus, Command::ExportInterop(export));
        }
    }

    #[test]
    fn every_command_has_exactly_one_label() {
        let mut seen = std::collections::HashMap::new();
        for command in catalogue() {
            let label = command.label();
            assert!(!label.is_empty(), "{command:?}");
            assert!(!label.contains("..."), "{label}");
            if let Some(other) = seen.insert(label, command) {
                panic!("{other:?} and {command:?} share the label {label:?}");
            }
        }
        // The menus show that label and no other, on both platforms.
        for mac in [true, false] {
            let menus = build(&state(mac));
            for command in catalogue() {
                let labels: Vec<String> = items(&menus)
                    .into_iter()
                    .filter(|item| item.command == command)
                    .map(|item| item.label.clone())
                    .collect();
                assert!(
                    labels.iter().all(|label| label == command.label())
                        // The Window menu's overflow row points at the
                        // Files sidebar.
                        || command == Command::ToggleFiles
                        // Undo and Redo name the change they take.
                        || (matches!(command, Command::Undo | Command::Redo)
                            && labels
                                .iter()
                                .all(|label| label.starts_with(command.label()))),
                    "{command:?}: {labels:?}"
                );
            }
        }
        // Commands that carry a value name the command itself.
        assert_eq!(Command::OpenRecent(3).label(), "Open Recent");
        assert_eq!(Command::Panel(DetailPanel::Hex).label(), "Hex");
        assert_eq!(Command::Annotate.label(), "Annotate…");
        assert_eq!(Command::AskAgent.label(), "Ask Agent");
    }

    #[test]
    fn shortcuts_are_unique() {
        let menus = build(&state(true));
        let mut seen = std::collections::HashMap::new();
        for item in items(&menus) {
            for shortcut in [item.shortcut, item.alternate].into_iter().flatten() {
                if let Some(other) = seen.insert(shortcut, item.command) {
                    assert_eq!(other, item.command, "{shortcut:?} used twice");
                }
            }
        }
    }

    #[test]
    fn item_menu_keys_match_the_commands() {
        use crate::item_menu::ItemAction;
        for (action, command) in [
            (ItemAction::Follow, Command::Follow),
            (ItemAction::Rename, Command::Rename),
            (ItemAction::Comment, Command::Comment),
            (ItemAction::SetType, Command::SetType),
            (ItemAction::Xrefs, Command::Xrefs),
            (ItemAction::StepInto, Command::StepInto),
            (ItemAction::CopyAddress, Command::CopyAddress),
            (ItemAction::Bookmark, Command::Bookmark),
        ] {
            assert_eq!(action.shortcut(), command.shortcut(true), "{command:?}");
        }
    }

    #[test]
    fn ids_round_trip() {
        let menus = build(&state(true));
        for item in items(&menus) {
            assert_eq!(
                Command::from_id(&item.command.id()),
                Some(item.command),
                "{}",
                item.command.id()
            );
        }
        assert_eq!(Command::from_id("tab:x"), None);
        assert_eq!(Command::from_id("Nope"), None);
        assert_eq!(Command::from_id("Rename"), Some(Command::Rename));
    }

    #[test]
    fn enabled_state_follows_the_app() {
        let menus = build(&MenuState::default());
        for command in [
            Command::Cut,
            Command::Copy,
            Command::Paste,
            Command::SelectAll,
            Command::CloseTab,
            Command::Back,
            Command::GoToAddress,
            Command::QuickOpen,
            Command::Analyze,
            Command::CancelAnalysis,
            Command::DetachSession,
            Command::CopyAddress,
            Command::NextTab,
            Command::ReopenClosedTab,
            Command::Rename,
            Command::Follow,
            Command::ShowBookmarks,
            Command::CommandPalette,
            Command::ImportInterop,
            Command::ImportAnnotations,
            Command::LoadDebugInfo,
            Command::ExportAnnotations,
            Command::ExportInterop(Export::Csv),
            Command::ApplySignatures,
            // Nothing to undo, and no text field to take them.
            Command::Undo,
            Command::Redo,
        ] {
            assert!(!find(&menus, command).enabled, "{command:?}");
        }
        for command in [
            Command::Open,
            Command::OpenFirmware,
            Command::Settings,
            Command::Quit,
        ] {
            assert!(find(&menus, command).enabled, "{command:?}");
        }
        let menus = build(&state(true));
        assert!(find(&menus, Command::Back).enabled);
        assert!(!find(&menus, Command::Forward).enabled);
        assert!(find(&menus, Command::Analyze).enabled);
        assert!(find(&menus, Command::NextTab).enabled);
        assert!(find(&menus, Command::TabNumber(2)).enabled);
        assert!(!find(&menus, Command::TabNumber(3)).enabled);
        assert_eq!(find(&menus, Command::ActivateTab(11)).checked, Some(true));
        assert_eq!(find(&menus, Command::ActivateTab(12)).checked, Some(false));
        let running = build(&MenuState {
            analysis_running: true,
            ..state(true)
        });
        assert!(!find(&running, Command::Analyze).enabled);
        assert!(find(&running, Command::CancelAnalysis).enabled);
        let modal = build(&MenuState {
            modal: true,
            ..state(true)
        });
        for command in [
            Command::GoToAddress,
            Command::CloseTab,
            Command::Rename,
            Command::Comment,
            Command::Xrefs,
            Command::Follow,
        ] {
            assert!(!find(&modal, command).enabled, "{command:?}");
        }
        assert!(find(&modal, Command::Quit).enabled);
    }

    #[test]
    fn undo_and_redo_name_the_change_they_take() {
        let menus = build(&state(true));
        let undo = find(&menus, Command::Undo);
        assert_eq!(undo.label, "Undo Rename");
        assert!(undo.enabled);
        assert_eq!(undo.shortcut, Some(shortcuts::UNDO));
        assert_eq!(find(&menus, Command::Redo).label, "Redo Comment");
        // Nothing to redo: plain and disabled.
        let menus = build(&MenuState {
            redo: None,
            ..state(true)
        });
        let redo = find(&menus, Command::Redo);
        assert_eq!((redo.label.as_str(), redo.enabled), ("Redo", false));
        // A text field has the keys: its own undo, plain and enabled.
        let typing = build(&MenuState {
            typing: true,
            undo: None,
            redo: None,
            ..state(true)
        });
        for command in [Command::Undo, Command::Redo] {
            let item = find(&typing, command);
            assert_eq!(item.label, command.label());
            assert!(item.enabled, "{command:?}");
        }
        let typing = build(&MenuState {
            typing: true,
            ..state(true)
        });
        assert_eq!(find(&typing, Command::Undo).label, "Undo");
        // A dialog waits for its answer.
        let modal = build(&MenuState {
            modal: true,
            ..state(true)
        });
        assert!(!find(&modal, Command::Undo).enabled);
        assert_eq!(history_noun(&["function_name"]), "Rename");
        assert_eq!(history_noun(&["variable_name", "global_name"]), "Rename");
        assert_eq!(history_noun(&["address_comment"]), "Comment");
        assert_eq!(
            history_noun(&["type.struct", "type.variable"]),
            "Type Change"
        );
        assert_eq!(
            history_noun(&["function_name", "function_comment"]),
            "Annotation"
        );
        assert_eq!(history_noun(&[]), "Annotation");
    }

    #[test]
    fn cmd_f_sits_on_the_command_it_runs() {
        let lists = build(&state(true));
        assert_eq!(find(&lists, Command::Find).shortcut, Some(shortcuts::FIND));
        assert_eq!(find(&lists, Command::FindInView).shortcut, None);
        let code = build(&MenuState {
            code_keys: true,
            ..state(true)
        });
        assert_eq!(find(&code, Command::Find).shortcut, None);
        assert_eq!(
            find(&code, Command::FindInView).shortcut,
            Some(shortcuts::FIND)
        );
        let take = |menus: &[Menu]| take_shortcuts(&mut key_input(Key::F, CMD), menus, PANES);
        assert_eq!(take(&lists), [Command::Find]);
        assert_eq!(take(&code), [Command::FindInView]);
        // Keyboard Shortcuts and the palette name ⌘F on both, wherever it
        // sits now.
        for menus in [&lists, &code] {
            assert_eq!(
                keys_label(&find(menus, Command::Find), true).as_deref(),
                Some("⌘F")
            );
            assert_eq!(
                keys_label(&find(menus, Command::FindInView), true).as_deref(),
                Some("⌘F in a code pane")
            );
        }
    }

    #[test]
    fn interop_lives_in_file_and_signatures_in_analysis() {
        let menus = build(&state(true));
        let titles = |menu: &str| -> Vec<String> {
            fn walk(entries: &[Entry], out: &mut Vec<String>) {
                for entry in entries {
                    match entry {
                        Entry::Item(item) => out.push(item.label.clone()),
                        Entry::Submenu(title, entries) => {
                            out.push(format!("{title} ▸"));
                            walk(entries, out);
                        }
                        _ => {}
                    }
                }
            }
            let mut out = Vec::new();
            walk(
                &menus.iter().find(|m| m.title == menu).unwrap().entries,
                &mut out,
            );
            out
        };
        let file = titles("File");
        for label in [
            "Import from IDA/Ghidra…",
            "Import Annotations…",
            "Load Debug Info (PDB/DWARF)…",
            "Export Annotations…",
            "Export for IDA/Ghidra ▸",
            "IDAPython Script…",
            "Ghidra Script…",
        ] {
            assert!(file.iter().any(|l| l == label), "{label}: {file:?}");
        }
        assert!(!file.iter().any(|l| l == "Analyze"));
        assert_eq!(
            titles("Analysis"),
            ["Analyze", "Cancel Analysis", "Apply Library Signatures"]
        );
        for command in [Command::ImportInterop, Command::ApplySignatures] {
            assert!(find(&menus, command).enabled, "{command:?}");
        }
        // One run at a time.
        let busy = build(&MenuState {
            interop_busy: true,
            ..state(true)
        });
        for command in [
            Command::ImportInterop,
            Command::ImportAnnotations,
            Command::LoadDebugInfo,
            Command::ExportAnnotations,
            Command::ExportInterop(Export::IdaPython),
            Command::ApplySignatures,
        ] {
            assert!(!find(&busy, command).enabled, "{command:?}");
        }
        assert_eq!(
            Command::from_id("export:ghidra_script"),
            Some(Command::ExportInterop(Export::GhidraScript))
        );
        assert_eq!(Command::from_id("export:annotations"), None);
    }

    #[test]
    fn pseudocode_is_saved_from_file() {
        let on = |state: &MenuState, command| find(&build(state), command).enabled;
        let (one, all, cancel) = (
            Command::SavePseudocode,
            Command::SaveAllPseudocode,
            Command::CancelSave,
        );
        let ready = MenuState {
            function: true,
            analysis_running: false,
            ..state(true)
        };
        assert!(on(&ready, one) && on(&ready, all) && !on(&ready, cancel));
        let no_function = MenuState {
            function: false,
            ..ready.clone()
        };
        assert!(!on(&no_function, one) && on(&no_function, all));
        // The last finished analysis: not one that still runs.
        let analyzing = MenuState {
            analysis_running: true,
            ..ready.clone()
        };
        assert!(on(&analyzing, one) && !on(&analyzing, all));
        let saving = MenuState {
            interop_busy: true,
            saving: true,
            ..ready
        };
        assert!(!on(&saving, one) && !on(&saving, all) && on(&saving, cancel));
    }

    #[test]
    fn analyze_follows_the_tab_not_the_old_progress_check() {
        // A file Zword cannot analyze (`Tab::can_analyze` false) has a
        // disabled Analyze although a document is open.
        let menus = build(&MenuState {
            can_analyze: false,
            ..state(true)
        });
        assert!(!find(&menus, Command::Analyze).enabled);
    }

    #[test]
    fn zoom_items_stop_at_the_ends_of_the_ladder() {
        let at = |zoom| {
            let menus = build(&MenuState {
                zoom,
                ..state(true)
            });
            (
                find(&menus, Command::ZoomIn).enabled,
                find(&menus, Command::ZoomOut).enabled,
                find(&menus, Command::ZoomReset).enabled,
            )
        };
        assert_eq!(at(1.0), (true, true, false));
        assert_eq!(at(0.0), (true, true, false), "0 reads as 100%");
        assert_eq!(at(2.0), (false, true, true));
        assert_eq!(at(0.67), (true, false, true));
        assert_eq!(at(1.3), (true, true, true), "off the ladder");
        assert_eq!(at(3.0), (false, true, true));
    }

    #[test]
    fn zoom_ladder_round_trips_exactly() {
        let mut zoom = 1.0;
        let mut seen = vec![zoom];
        for larger in [true, true, false, false] {
            zoom = zoom_step(zoom, larger);
            seen.push(zoom);
        }
        assert_eq!(seen, [1.0, 1.1, 1.25, 1.1, 1.0]);
        // Every level, up to the top and down to the bottom, then held.
        let mut zoom = ZOOM_LADDER[0];
        for &level in &ZOOM_LADDER[1..] {
            zoom = zoom_step(zoom, true);
            assert_eq!(zoom, level);
        }
        assert_eq!(zoom_step(zoom, true), 2.0);
        assert!(!can_zoom(zoom, true));
        for &level in ZOOM_LADDER[..ZOOM_LADDER.len() - 1].iter().rev() {
            zoom = zoom_step(zoom, false);
            assert_eq!(zoom, level);
        }
        assert_eq!(zoom_step(zoom, false), 0.67);
        assert!(!can_zoom(zoom, false));
        // Off the ladder: to the nearest level in that direction.
        assert_eq!(zoom_step(1.3, true), 1.5);
        assert_eq!(zoom_step(1.3, false), 1.25);
        assert_eq!(zoom_step(3.0, false), 2.0);
        assert_eq!(zoom_step(0.5, true), 0.67);
    }

    #[test]
    fn labels_show_the_platform_glyphs() {
        let rows = shortcut_table(&build(&state(true)), true);
        let keys = |label: &str| {
            rows.iter()
                .find(|(_, l, _)| l == label)
                .map(|(_, _, keys)| keys.clone())
                .unwrap_or_else(|| panic!("{label} not listed: {rows:?}"))
        };
        assert_eq!(keys("Open…"), "⌘O");
        assert_eq!(keys("Settings…"), "⌘,");
        assert_eq!(keys("Show Bookmarks"), "⇧⌘D");
        assert_eq!(keys("Command Palette…"), "⇧⌘P");
        assert_eq!(keys("Rename…"), "N");
        assert_eq!(keys("Comment…"), "; or :");
        assert_eq!(keys("Xrefs"), "X");
        assert_eq!(keys("Follow"), "↩");
        assert_eq!(keys("Go to Address…"), "⌘G or G");
        assert_eq!(keys("Undo Rename"), "⌘Z");
        assert_eq!(keys("Redo Comment"), "⇧⌘Z");
        assert_eq!(keys("Filter Functions"), "⌘F");
        assert_eq!(keys("Find in View"), "⌘F in a code pane");
        assert!(rows.iter().all(|(_, _, keys)| !keys.contains("Cmd")));
        let rows = shortcut_table(&build(&state(false)), false);
        let ctrl_w = ["Ctrl", "W"].join("+");
        assert!(
            rows.iter()
                .any(|(_, label, keys)| label == "Close Tab" && *keys == ctrl_w)
        );
        let alt_left = ["Alt", "Left"].join("+");
        assert!(
            rows.iter()
                .any(|(_, label, keys)| label == "Back" && *keys == alt_left)
        );
    }

    #[test]
    fn a_typing_field_keeps_the_bare_keys_off_the_menus() {
        let typing = build(&MenuState {
            typing: true,
            ..state(true)
        });
        for command in [
            Command::Rename,
            Command::Comment,
            Command::Xrefs,
            Command::Follow,
            Command::StepInto,
            Command::StepOver,
        ] {
            let item = find(&typing, command);
            assert_eq!(item.shortcut, None, "{command:?}");
            assert!(item.enabled, "{command:?} is still in the menu");
        }
        // Cmd chords stay.
        assert_eq!(
            find(&typing, Command::GoToAddress).shortcut,
            Some(shortcuts::GO_TO)
        );
        let menus = build(&state(true));
        assert_eq!(
            find(&menus, Command::Rename).shortcut,
            Some(shortcuts::RENAME)
        );
    }

    fn tabs(count: u64, active: u64) -> Vec<TabEntry> {
        (0..count)
            .map(|i| TabEntry {
                id: 100 + i,
                label: format!("t{i}"),
                active: i == active,
            })
            .collect()
    }

    #[test]
    fn long_tab_lists_point_to_the_sidebar() {
        let mut many = state(true);
        many.tabs = tabs(40, 0);
        let menus = build(&many);
        let listed = items(&menus)
            .iter()
            .filter(|item| matches!(item.command, Command::ActivateTab(_)))
            .count();
        assert_eq!(listed, WINDOW_MENU_TABS);
        assert!(
            items(&menus)
                .iter()
                .any(|item| item.label.starts_with("10 more"))
        );
    }

    #[test]
    fn the_window_menu_at_36_tabs_lists_the_active_tab_checked() {
        let mut many = state(true);
        many.tabs = tabs(36, 33);
        let menus = build(&many);
        let listed: Vec<&Item> = items(&menus)
            .into_iter()
            .filter(|item| matches!(item.command, Command::ActivateTab(_)))
            .collect();
        assert_eq!(listed.len(), WINDOW_MENU_TABS);
        let active = listed
            .iter()
            .find(|item| item.command == Command::ActivateTab(133))
            .expect("the active tab is listed");
        assert_eq!(active.checked, Some(true));
        assert_eq!(active.label, "t33");
        assert_eq!(
            listed
                .iter()
                .filter(|item| item.checked == Some(true))
                .count(),
            1
        );
        // In order, the active tab last in place of the 30th.
        assert_eq!(listed[0].label, "t0");
        assert_eq!(listed[WINDOW_MENU_TABS - 2].label, "t28");
        assert!(
            items(&menus)
                .iter()
                .any(|item| item.label.starts_with("6 more"))
        );
    }

    #[test]
    fn the_windows_own_session_is_not_attachable() {
        let menus = build(&MenuState {
            sessions: vec![(7, "Alpine".into()), (8, "Zword (this window: ls)".into())],
            own_sessions: vec![8],
            ..state(true)
        });
        assert!(find(&menus, Command::AttachSession(7)).enabled);
        let own = find(&menus, Command::AttachSession(8));
        assert!(!own.enabled);
        assert!(own.label.contains("this window"));
    }

    fn key_input(key: Key, modifiers: Modifiers) -> egui::InputState {
        let raw = egui::RawInput {
            events: vec![egui::Event::Key {
                key,
                physical_key: Some(key),
                pressed: true,
                repeat: false,
                modifiers,
            }],
            ..Default::default()
        };
        egui::InputState::default().begin_pass(raw, false, 1.0, egui::InputOptions::default())
    }

    const PANES: Keys = Keys {
        typing: false,
        panes: true,
    };
    const TYPING: Keys = Keys {
        typing: true,
        panes: false,
    };

    #[test]
    fn shortcuts_dispatch_enabled_commands_once() {
        let menus = build(&state(true));
        let take =
            |key, modifiers, keys| take_shortcuts(&mut key_input(key, modifiers), &menus, keys);
        assert_eq!(take(Key::F, CMD_SHIFT, PANES), [Command::Search]);
        assert_eq!(take(Key::F, CMD, PANES), [Command::Find]);
        assert_eq!(take(Key::W, CMD, PANES), [Command::CloseTab]);
        assert!(take(Key::Num3, CMD, PANES).is_empty());
        assert_eq!(take(Key::Num2, CMD, PANES), [Command::TabNumber(2)]);
        assert_eq!(take(Key::Tab, Modifiers::CTRL, PANES), [Command::NextTab]);
        assert_eq!(take(Key::D, CMD_SHIFT, PANES), [Command::ShowBookmarks]);
        assert_eq!(take(Key::D, CMD, PANES), [Command::Bookmark]);
        assert_eq!(take(Key::P, CMD_SHIFT, PANES), [Command::CommandPalette]);
        assert_eq!(take(Key::Z, CMD_SHIFT, PANES), [Command::Redo]);
        assert_eq!(take(Key::Z, CMD, PANES), [Command::Undo]);
        // Copy and Select All stay with text fields and labels.
        assert!(take(Key::C, CMD, PANES).is_empty());
        assert!(take(Key::A, CMD, TYPING).is_empty());
        let disabled = build(&MenuState::default());
        let mut input = key_input(Key::G, CMD);
        assert!(take_shortcuts(&mut input, &disabled, PANES).is_empty());
    }

    #[test]
    fn ida_keys_fire_only_while_the_panes_have_the_keys() {
        let menus = build(&state(true));
        let take =
            |key, modifiers, keys| take_shortcuts(&mut key_input(key, modifiers), &menus, keys);
        assert_eq!(take(Key::N, Modifiers::NONE, PANES), [Command::Rename]);
        assert_eq!(take(Key::X, Modifiers::NONE, PANES), [Command::Xrefs]);
        assert_eq!(
            take(Key::Semicolon, Modifiers::NONE, PANES),
            [Command::Comment]
        );
        assert_eq!(
            take(Key::Colon, Modifiers::SHIFT, PANES),
            [Command::Comment]
        );
        assert_eq!(take(Key::G, Modifiers::NONE, PANES), [Command::GoToAddress]);
        assert_eq!(take(Key::Enter, Modifiers::NONE, PANES), [Command::Follow]);
        // The key's character goes with it: the editor N opens types nothing.
        let mut input = key_input(Key::N, Modifiers::NONE);
        input.events.push(egui::Event::Text("n".into()));
        assert_eq!(take_shortcuts(&mut input, &menus, PANES), [Command::Rename]);
        assert!(input.events.is_empty(), "{:?}", input.events);
        // ⌘X is Cut, the field's own: never Xrefs.
        assert!(take(Key::X, CMD, PANES).is_empty());
        // A text field has the keyboard: the keys are typed, not commands.
        for key in [Key::N, Key::X, Key::Semicolon, Key::G, Key::Enter] {
            assert!(take(key, Modifiers::NONE, TYPING).is_empty(), "{key:?}");
        }
        // Editing and application chords belong to the focused field.
        for key in [Key::Z, Key::P, Key::G, Key::D, Key::Q, Key::W, Key::Tab] {
            let mut input = key_input(key, CMD);
            assert!(
                take_shortcuts(&mut input, &menus, TYPING).is_empty(),
                "{key:?}"
            );
            assert!(input.key_pressed(key));
        }
        assert_eq!(take(Key::P, CMD, PANES), [Command::QuickOpen]);
        // A window or popup has the keys (not typing): still no bare keys.
        let elsewhere = Keys::default();
        for key in [Key::N, Key::X, Key::Semicolon, Key::G, Key::Enter] {
            assert!(take(key, Modifiers::NONE, elsewhere).is_empty(), "{key:?}");
        }
        // A modal: the document commands are disabled.
        let modal = build(&MenuState {
            modal: true,
            ..state(true)
        });
        let mut input = key_input(Key::N, Modifiers::NONE);
        assert!(take_shortcuts(&mut input, &modal, PANES).is_empty());
    }

    #[test]
    fn step_keys_are_in_go_and_stay_out_of_text_fields() {
        let menus = build(&state(true));
        let go = menus.iter().find(|menu| menu.title == "Go").unwrap();
        let commands: Vec<Command> = go
            .entries
            .iter()
            .filter_map(|entry| match entry {
                Entry::Item(item) => Some(item.command),
                _ => None,
            })
            .collect();
        let at = |command| commands.iter().position(|c| *c == command).unwrap();
        assert_eq!(at(Command::StepInto) + 1, at(Command::StepOver));
        assert!(at(Command::Xrefs) < at(Command::StepInto));
        assert_eq!(
            find(&menus, Command::StepInto).shortcut,
            Some(shortcuts::STEP_INTO)
        );
        assert_eq!(
            keys_label(&find(&menus, Command::StepOver), true).as_deref(),
            Some("F8")
        );
        let take =
            |key, modifiers, keys| take_shortcuts(&mut key_input(key, modifiers), &menus, keys);
        assert_eq!(take(Key::F7, Modifiers::NONE, PANES), [Command::StepInto]);
        assert_eq!(take(Key::F8, Modifiers::NONE, PANES), [Command::StepOver]);
        // A field typing, or a dialog or popup with the keys: nothing.
        for keys in [TYPING, Keys::default()] {
            assert!(take(Key::F7, Modifiers::NONE, keys).is_empty());
            assert!(take(Key::F8, Modifiers::NONE, keys).is_empty());
        }
        // No function open: disabled.
        let empty = build(&MenuState {
            function: false,
            ..state(true)
        });
        assert!(!find(&empty, Command::StepInto).enabled);
        let mut input = key_input(Key::F7, Modifiers::NONE);
        assert!(take_shortcuts(&mut input, &empty, PANES).is_empty());
    }

    #[test]
    fn f5_and_tab_are_in_view_and_stay_out_of_text_fields() {
        let menus = build(&state(true));
        let view = menus.iter().find(|menu| menu.title == "View").unwrap();
        let commands: Vec<Command> = view
            .entries
            .iter()
            .filter_map(|entry| match entry {
                Entry::Item(item) => Some(item.command),
                _ => None,
            })
            .collect();
        assert_eq!(
            commands[..3],
            [
                Command::Pseudocode,
                Command::Decompile,
                Command::ToggleCodeView
            ]
        );
        assert_eq!(
            keys_label(&find(&menus, Command::Decompile), true).as_deref(),
            Some("F5")
        );
        assert_eq!(
            keys_label(&find(&menus, Command::ToggleCodeView), false).as_deref(),
            Some("Tab")
        );
        assert_eq!(
            Command::from_id(&Command::ToggleCodeView.id()),
            Some(Command::ToggleCodeView)
        );
        let take =
            |key, modifiers, keys| take_shortcuts(&mut key_input(key, modifiers), &menus, keys);
        assert_eq!(take(Key::F5, Modifiers::NONE, PANES), [Command::Decompile]);
        // Tab is the tab's own (it moves between panes outside the code
        // views); Ctrl+Tab is still Next Tab.
        assert!(take(Key::Tab, Modifiers::NONE, PANES).is_empty());
        assert_eq!(take(Key::Tab, Modifiers::CTRL, PANES), [Command::NextTab]);
        for keys in [TYPING, Keys::default()] {
            assert!(take(Key::F5, Modifiers::NONE, keys).is_empty());
        }
        // While a field types, neither item carries its bare key.
        let typing = build(&MenuState {
            typing: true,
            ..state(true)
        });
        assert_eq!(find(&typing, Command::Decompile).shortcut, None);
        assert_eq!(find(&typing, Command::ToggleCodeView).shortcut, None);
    }

    #[test]
    fn a_focused_text_edit_reads_as_typing() {
        let ctx = egui::Context::default();
        let mut text = String::new();
        for _ in 0..3 {
            let mut output = ctx.run_ui(Default::default(), |ui| {
                ui.text_edit_singleline(&mut text).request_focus();
            });
            output.textures_delta.clear();
        }
        assert_eq!(
            Keys::of(&ctx),
            Keys {
                typing: true,
                panes: false
            }
        );
        let menus = build(&state(true));
        for key in [Key::N, Key::X, Key::Semicolon, Key::G, Key::F7, Key::F8] {
            let mut input = key_input(key, Modifiers::NONE);
            assert!(
                take_shortcuts(&mut input, &menus, Keys::of(&ctx)).is_empty(),
                "{key:?}"
            );
        }
    }
}
