// theme-lint: 0
//! Keyboard-first navigation over the current binary and its MCP indexes:
//! Quick Open (names, addresses, strings), Go to (an address expression,
//! checked against the segments) and the command palette (`>`).

mod commands;
mod index;
mod target;

mod results;
use results::*;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use std::ops::Range;

use egui::text::{CCursor, LayoutJob, TextFormat, TextWrapping};
use egui::text_selection::CCursorRange;
use egui::{
    Align, Color32, Context, FontId, Key, Modifiers, Response, Role, Sense, TextStyle, Ui,
    WidgetInfo, pos2, vec2,
};
use serde_json::{Value, json};

use crate::bookmarks::Bookmark;
use crate::mcp::client::McpClient;
use crate::mcp::tools::{
    FunctionRow, ReplyError, Status, StringPage, StringRow, hex, parse_address, reply_error,
    reply_message, string_arguments,
};
use crate::menu::{Command, TabEntry};
use crate::model::NameSource;
use crate::remote::Remote;
use crate::theme::widgets::{self, RowState};
use crate::theme::{fonts, palette, text, tokens};
use crate::views::{function_list, pseudocode};
use crate::worker::Worker;

pub use commands::{PaletteCommand, palette_commands};
use index::{Index, Symbol};
use target::{Expr, Place, Segments};

const RESULT_LIMIT: usize = 24;
/// Name matches listed under a Go to target.
const SUGGESTIONS: usize = 8;
/// The palette's widest width, in points.
const PICKER_WIDTH: f32 = 620.0;
/// Rows shown before the list scrolls.
const VISIBLE_ROWS: f32 = 18.0;
const DEBOUNCE: Duration = Duration::from_millis(220);
const SEARCH_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickOpenAction {
    Function {
        entry: u64,
        address: u64,
    },
    Bytes {
        address: u64,
        length: u64,
    },
    /// Data no function holds: its summary in the centre, its bytes in Hex
    /// (`Tab::open_data_at`).
    Data {
        address: u64,
    },
    /// A palette command, or a tab to show ([`Command::ActivateTab`]).
    Command(Command),
}

/// What the palette was opened for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    /// Quick Open: names, addresses and `str:` searches.
    #[default]
    Open,
    /// Go to Address: one address expression, checked before it is taken.
    GoTo,
}

/// A place visited before, as the empty palette lists it (newest first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recent {
    pub address: u64,
    /// The function shown there, if any.
    pub entry: Option<u64>,
    pub label: String,
}

/// What the tab lends the palette for one frame.
pub struct Places<'a> {
    pub generation: u64,
    pub binary_id: Option<&'a str>,
    pub functions: &'a [FunctionRow],
    /// Function and global names to addresses (the code views' map).
    pub names: Option<&'a HashMap<String, u64>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Query {
    Empty,
    Name(String),
    Address(u64),
    Strings(String),
    /// `>` and a filter over the menu commands.
    Commands(String),
    /// Go to's expression.
    GoTo(String),
    Invalid(&'static str),
}

impl Query {
    fn parse(input: &str, mode: Mode) -> Self {
        let input = input.trim();
        if let Some(filter) = input.strip_prefix('>') {
            return Self::Commands(filter.trim().to_owned());
        }
        if mode == Mode::GoTo {
            return match input {
                "" => Self::Empty,
                text => Self::GoTo(text.to_owned()),
            };
        }
        if let Some(text) = input.strip_prefix("str:") {
            let text = text.trim();
            return match text.len() {
                0 => Self::Invalid("Enter text after str:."),
                1..=256 => Self::Strings(text.to_owned()),
                _ => Self::Invalid("String searches allow up to 256 bytes."),
            };
        }
        if input.is_empty() {
            return Self::Empty;
        }
        let explicit = input
            .strip_prefix("0x")
            .or_else(|| input.strip_prefix("0X"));
        let bare_address = input.len() >= 4
            && input.bytes().all(|byte| byte.is_ascii_hexdigit())
            && input.bytes().any(|byte| byte.is_ascii_digit());
        if explicit.is_some() || bare_address {
            return u64::from_str_radix(explicit.unwrap_or(input), 16)
                .map(Self::Address)
                .unwrap_or(Self::Invalid("Enter a valid hexadecimal address."));
        }
        if input.len() > 512 {
            return Self::Invalid("Function searches allow up to 512 bytes.");
        }
        Self::Name(input.to_owned())
    }

    /// Whether the engine is asked too (Go to asks once it knows the
    /// address, see [`QuickOpen::remote_query`]).
    fn can_search(&self) -> bool {
        matches!(
            self,
            Self::Name(_) | Self::Address(_) | Self::Strings(_) | Self::GoTo(_)
        )
    }

    /// The typed text the rows highlight.
    fn term(&self) -> Option<String> {
        match self {
            Self::Name(term) | Self::Strings(term) | Self::Commands(term) => Some(term.clone()),
            Self::GoTo(text) => match target::parse(text) {
                Ok(Expr::Name { name, .. }) => Some(name),
                _ => None,
            },
            _ => None,
        }
    }
}

/// What a result row is; shown in the Kind column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HitKind {
    /// A function in the loaded list, by its entry.
    Function,
    /// A function from the engine's wider index (a remote name search).
    Index,
    /// An address inside a function's recovered body.
    Inside,
    /// A string from the engine's string index.
    String,
    /// Raw bytes at an address no function was confirmed to contain.
    Bytes,
    /// A mapped address no function holds.
    Data,
    Import,
    Export,
    Bookmark,
    /// A place visited before.
    Recent,
    /// An open tab (the Tabs group).
    Tab,
    /// A menu command (the palette).
    Command,
}

impl HitKind {
    fn label(self) -> &'static str {
        match self {
            HitKind::Function => "Function",
            HitKind::Index => "Index",
            HitKind::Inside => "Inside",
            HitKind::String => "String",
            HitKind::Bytes => "Bytes",
            HitKind::Data => "Data",
            HitKind::Import => "Import",
            HitKind::Export => "Export",
            HitKind::Bookmark => "Bookmark",
            HitKind::Recent => "Recent",
            HitKind::Tab => "Tab",
            HitKind::Command => "Command",
        }
    }

    /// The Kind column: empty for a loaded function (the common row), so
    /// the column names only what came from elsewhere.
    fn column(self) -> &'static str {
        match self {
            HitKind::Function => "",
            kind => kind.label(),
        }
    }

    fn describe(self) -> &'static str {
        match self {
            HitKind::Function => "A function in the loaded list",
            HitKind::Index => "A function from the engine's wider index",
            HitKind::Inside => "An instruction inside this function",
            HitKind::String => "A string in the file",
            HitKind::Bytes => "Bytes at this address",
            HitKind::Data => "Data no function holds",
            HitKind::Import => "An import, at the stub or slot it binds",
            HitKind::Export => "An export of this file",
            HitKind::Bookmark => "A bookmark",
            HitKind::Recent => "A place visited in this tab",
            HitKind::Tab => "An open tab",
            HitKind::Command => "A menu command",
        }
    }

    /// The order of kinds with the same rank in a name search: an exact
    /// tab name first, so typing a tab's name shows it.
    fn group(self) -> u8 {
        match self {
            HitKind::Tab => 0,
            HitKind::Function | HitKind::Index | HitKind::Inside => 1,
            HitKind::Import => 2,
            HitKind::Export => 3,
            HitKind::Bookmark => 4,
            _ => 5,
        }
    }
}

#[derive(Debug, Clone)]
struct Hit {
    kind: HitKind,
    /// The shown name ([`FunctionRow::display_name`]), the string text, or
    /// the action.
    title: String,
    /// Where a function's name comes from (its colour); None otherwise.
    source: Option<NameSource>,
    /// The row's address column; None for strings with no mapped address.
    address: Option<u64>,
    /// Offset of `address` from the function entry, for body hits.
    offset: Option<u64>,
    /// A string's file offset when it has no mapped address.
    file_offset: Option<u64>,
    /// The start (or address) is observed, not inferred.
    observed: bool,
    /// The engine row behind a function hit, kept to name it again when
    /// the loaded list changes.
    row: Option<FunctionRow>,
    tip: String,
    target: Option<QuickOpenAction>,
    /// The title is UI text (a command or a tab), not code.
    ui: bool,
    /// A command's keys, right-aligned before the Kind column.
    keys: Option<String>,
    /// A check command's state ("On" or "Off" after the title).
    checked: Option<bool>,
    /// The Kind column when it is not the kind's own word (a command's
    /// menu).
    column: Option<String>,
}

impl Hit {
    fn new(kind: HitKind, title: String, tip: String, target: Option<QuickOpenAction>) -> Self {
        Self {
            kind,
            title: text::display_label(&title),
            source: None,
            address: None,
            offset: None,
            file_offset: None,
            observed: false,
            row: None,
            tip: text::display_text(&tip, 1024, true),
            target,
            ui: false,
            keys: None,
            checked: None,
            column: None,
        }
    }

    fn function(row: &FunctionRow, address: u64, kind: HitKind, macho: bool) -> Self {
        let title = row.display_name_for(macho);
        let source = NameSource::of(row, None);
        let offset = address
            .checked_sub(row.address)
            .filter(|offset| *offset > 0);
        let mut tip = title.clone();
        if let Some(offset) = offset {
            tip = format!("{} is inside {title} (+0x{offset:x})", text::addr(address));
        }
        if let Some(raw) = row.name.as_deref().filter(|raw| *raw != title) {
            tip.push_str(&format!("\nSymbol {}", text::display_label(raw)));
        }
        tip.push_str(&format!("\n{}", source.describe()));
        if let Some(library) = &row.library {
            tip.push_str(&format!("\nImported from {library}"));
        }
        tip.push_str(&format!("\n{}", kind.describe()));
        Self {
            source: Some(source),
            address: Some(address),
            offset,
            observed: offset.is_some() || row.start_is_observed(),
            row: Some(row.clone()),
            ..Self::new(
                kind,
                title,
                tip,
                Some(QuickOpenAction::Function {
                    entry: row.address,
                    address,
                }),
            )
        }
    }

    fn unmapped_address(address: u64) -> Self {
        Self {
            address: Some(address),
            ..Self::new(
                HitKind::Bytes,
                "Read bytes".into(),
                format!("Read 64 bytes at {}", text::addr(address)),
                Some(QuickOpenAction::Bytes {
                    address,
                    length: 64,
                }),
            )
        }
    }

    fn string(row: StringRow) -> Self {
        let title: String = row
            .text
            .chars()
            .take(160)
            .map(|character| {
                if character.is_control() {
                    ' '
                } else {
                    character
                }
            })
            .collect();
        let title = text::display_label(&title);
        let tip = match row.address {
            Some(_) => title.clone(),
            None => "There is no mapped address for this string.".into(),
        };
        let target = row.address.map(|address| QuickOpenAction::Bytes {
            address,
            length: row.byte_length,
        });
        Self {
            address: row.address,
            file_offset: row.address.is_none().then_some(row.file_offset),
            observed: true,
            ..Self::new(HitKind::String, title, tip, target)
        }
    }

    /// A named place that is not a function row (an import, export,
    /// bookmark, recent place or Go to target) at `address`: the loaded
    /// function holding it, else data.
    fn place(
        kind: HitKind,
        title: String,
        address: u64,
        functions: &[FunctionRow],
        tip: String,
    ) -> Self {
        let entry = containing(functions, address);
        let target = match entry {
            Some(entry) => QuickOpenAction::Function { entry, address },
            None => QuickOpenAction::Data { address },
        };
        Self {
            address: Some(address),
            observed: true,
            ..Self::new(kind, title, tip, Some(target))
        }
    }

    fn symbol(symbol: &Symbol, functions: &[FunctionRow]) -> Self {
        let kind = if symbol.export {
            HitKind::Export
        } else {
            HitKind::Import
        };
        let mut tip = text::display_label(&symbol.name);
        if symbol.raw != symbol.name {
            tip.push_str(&format!("\nSymbol {}", text::display_label(&symbol.raw)));
        }
        if let Some(library) = &symbol.library {
            tip.push_str(&format!("\nFrom {}", text::display_label(library)));
        }
        tip.push_str(&format!("\n{}", kind.describe()));
        let mut hit = Self::place(kind, symbol.name.clone(), symbol.address, functions, tip);
        if symbol.data {
            hit.target = Some(QuickOpenAction::Data {
                address: symbol.address,
            });
        }
        hit
    }

    fn bookmark(bookmark: &Bookmark, functions: &[FunctionRow]) -> Self {
        let title = bookmark
            .label
            .as_deref()
            .map(text::display_label)
            .filter(|label| !label.trim().is_empty())
            .unwrap_or_else(|| text::addr(bookmark.address));
        let mut tip = title.clone();
        if let Some(note) = bookmark.note.as_deref().filter(|note| !note.is_empty()) {
            tip.push_str(&format!("\n{}", text::display_label(note)));
        }
        if let Some(by) = &bookmark.by {
            tip.push_str(&format!("\nBy {}", text::display_label(by)));
        }
        Self::place(HitKind::Bookmark, title, bookmark.address, functions, tip)
    }

    fn recent(recent: &Recent) -> Self {
        let target = match recent.entry {
            Some(entry) => QuickOpenAction::Function {
                entry,
                address: recent.address,
            },
            None => QuickOpenAction::Data {
                address: recent.address,
            },
        };
        Self {
            address: Some(recent.address),
            observed: true,
            ..Self::new(
                HitKind::Recent,
                recent.label.clone(),
                format!("{}\n{}", recent.label, HitKind::Recent.describe()),
                Some(target),
            )
        }
    }

    fn tab(tab: &TabEntry) -> Self {
        let tip = if tab.active {
            format!("{}\nThis tab", tab.label)
        } else {
            format!("Show the tab {}", tab.label)
        };
        Self {
            ui: true,
            ..Self::new(
                HitKind::Tab,
                tab.label.clone(),
                tip,
                Some(QuickOpenAction::Command(Command::ActivateTab(tab.id))),
            )
        }
    }

    fn command(command: &PaletteCommand) -> Self {
        let tip = if command.enabled {
            format!("{} > {}", command.menu, command.label)
        } else {
            format!("{} > {}\nNot available now", command.menu, command.label)
        };
        let target = command
            .enabled
            .then_some(QuickOpenAction::Command(command.command));
        Self {
            ui: true,
            keys: command.keys.clone(),
            checked: command.checked,
            column: Some(command.menu.clone()),
            ..Self::new(HitKind::Command, command.label.clone(), tip, target)
        }
    }

    /// The Kind column's text.
    fn column(&self) -> &str {
        self.column.as_deref().unwrap_or(self.kind.column())
    }

    /// Name a function hit from the loaded list when it is there, so a
    /// remote hit reads exactly as the function list does ("strcoll" by
    /// name and by an address inside it).
    fn resolve(&mut self, functions: &[FunctionRow], macho: bool) {
        let (Some(QuickOpenAction::Function { entry, address }), Some(row)) =
            (self.target, self.row.as_ref())
        else {
            return;
        };
        let loaded = functions
            .binary_search_by_key(&entry, |row| row.address)
            .ok()
            .map(|index| &functions[index]);
        let row = loaded.unwrap_or(row).clone();
        *self = Hit::function(&row, address, self.kind, macho);
    }
}

/// Whether the loaded functions belong to a Mach-O image.
fn is_macho(functions: &[FunctionRow]) -> bool {
    functions.iter().any(FunctionRow::is_macho)
}

/// The entry of the loaded function at `address`: its entry, or one whose
/// known size covers it.
fn containing(functions: &[FunctionRow], address: u64) -> Option<u64> {
    let index = functions
        .partition_point(|function| function.address <= address)
        .checked_sub(1)?;
    let function = &functions[index];
    (function.address == address
        || function
            .size
            .is_some_and(|size| address - function.address < size))
    .then_some(function.address)
}

#[derive(Default)]
struct SearchResult {
    rows: Vec<Hit>,
    notice: Option<String>,
}

struct SearchReply {
    revision: u64,
    result: Result<SearchResult, String>,
}

/// Where Go to's expression leads.
#[derive(Debug, Clone, PartialEq)]
enum Resolution {
    /// The segments are still being read.
    Pending,
    Ok(Goal),
    Err(String),
}

/// A checked Go to target.
#[derive(Debug, Clone, PartialEq)]
struct Goal {
    address: u64,
    /// Where the address is, when the segments are known.
    place: Option<Place>,
    /// What the expression named, if it was a name ("strcoll",
    /// "sub_1000007f4+0x10").
    named: Option<(String, HitKind)>,
}

/// The binary-wide lists, per binary.
#[derive(Default)]
struct Sources {
    binary: Option<(u64, String)>,
    /// None until read; an error leaves addresses unchecked.
    index: Option<Result<Index, String>>,
    index_remote: Remote<Index>,
    bookmarks: Vec<Bookmark>,
    bookmarks_remote: Remote<Vec<Bookmark>>,
    /// Read the bookmarks again (each time the palette opens).
    bookmarks_wanted: bool,
    no_key_prefix: Arc<AtomicBool>,
    recent: Vec<Recent>,
    tabs: Vec<TabEntry>,
    commands: Vec<PaletteCommand>,
    /// Bumped whenever any list changes, so the rows are made again.
    revision: u64,
}

impl Sources {
    fn select_binary(&mut self, generation: u64, binary_id: Option<&str>) {
        let binary = binary_id.map(|id| (generation, id.to_owned()));
        if self.binary == binary {
            return;
        }
        self.binary = binary;
        self.index = None;
        self.index_remote.cancel();
        self.bookmarks.clear();
        self.bookmarks_remote.cancel();
        self.bookmarks_wanted = true;
        self.revision += 1;
    }

    /// Take answers, and ask for what is missing while the palette is open.
    fn poll(&mut self, ctx: &Context, worker: &Worker, open: bool) {
        if let Some(result) = self.index_remote.poll() {
            self.index = Some(result);
            self.revision += 1;
        }
        if let Some(result) = self.bookmarks_remote.poll() {
            // A failed read keeps the last list.
            if let Ok(bookmarks) = result {
                self.bookmarks = bookmarks;
            }
            self.revision += 1;
        }
        let Some((_, id)) = self.binary.clone().filter(|_| open) else {
            return;
        };
        if self.index.is_none() && !self.index_remote.pending() {
            let binary_id = id.clone();
            self.index_remote
                .request(ctx, worker, move |worker, current| {
                    index::load(worker, &binary_id, current)
                });
        }
        if std::mem::take(&mut self.bookmarks_wanted) {
            let no_key_prefix = Arc::clone(&self.no_key_prefix);
            self.bookmarks_remote
                .request(ctx, worker, move |worker, current| {
                    index::bookmarks(worker, &id, &no_key_prefix, current)
                });
        }
    }

    fn loading(&self) -> bool {
        self.binary.is_some() && self.index.is_none()
    }

    /// Why the imports, exports or segments are missing or short.
    fn notes(&self) -> &[String] {
        match &self.index {
            Some(Ok(index)) => &index.notes,
            _ => &[],
        }
    }

    fn symbols(&self) -> &[Symbol] {
        match &self.index {
            Some(Ok(index)) => &index.symbols,
            _ => &[],
        }
    }

    /// The segments to check an address against: Err while they are read,
    /// Ok(None) when there are none to check.
    fn segments(&self) -> Result<Option<&Segments>, ()> {
        match &self.index {
            Some(Ok(index)) => Ok(index.segments.as_ref()),
            Some(Err(_)) => Ok(None),
            None if self.binary.is_some() => Err(()),
            None => Ok(None),
        }
    }

    /// The address `name` stands for: a function or global, an import or
    /// export, a bookmark label, or a generated name (`sub_…`, `loc_…`);
    /// exact first, then ignoring case.
    fn lookup(&self, name: &str, places: &Places<'_>) -> Option<(u64, HitKind)> {
        let macho = is_macho(places.functions);
        let functions = || {
            places.functions.iter().flat_map(move |row| {
                let bare = row
                    .name
                    .as_deref()
                    .filter(|_| macho)
                    .and_then(|name| name.strip_prefix('_'));
                [
                    Some(row.display_name()),
                    row.name.clone(),
                    bare.map(str::to_owned),
                ]
                .into_iter()
                .flatten()
                .map(move |name| (name, row.address, HitKind::Function))
            })
        };
        let symbols = || {
            self.symbols().iter().flat_map(|symbol| {
                let kind = if symbol.export {
                    HitKind::Export
                } else {
                    HitKind::Import
                };
                [
                    (symbol.name.clone(), symbol.address, kind),
                    (symbol.raw.clone(), symbol.address, kind),
                ]
            })
        };
        let bookmarks = || {
            self.bookmarks.iter().filter_map(|bookmark| {
                Some((bookmark.label.clone()?, bookmark.address, HitKind::Bookmark))
            })
        };
        if let Some(address) = places.names.and_then(|names| names.get(name)) {
            let kind = if containing(places.functions, *address) == Some(*address) {
                HitKind::Function
            } else {
                HitKind::Data
            };
            return Some((*address, kind));
        }
        let exact = functions()
            .chain(symbols())
            .chain(bookmarks())
            .find(|(candidate, ..)| candidate == name);
        if let Some((_, address, kind)) = exact {
            return Some((address, kind));
        }
        if let Some(address) = pseudocode::follow_target(name, None) {
            return Some((address, HitKind::Function));
        }
        functions()
            .chain(symbols())
            .chain(bookmarks())
            .find(|(candidate, ..)| candidate.eq_ignore_ascii_case(name))
            .map(|(_, address, kind)| (address, kind))
    }

    /// Where Go to's `input` leads, checked against the segments.
    fn resolve(&self, input: &str, places: &Places<'_>) -> Resolution {
        let segments = self.segments();
        let (address, named) = match target::parse(input) {
            Err(message) => return Resolution::Err(message),
            Ok(Expr::Address(address)) => (address, None),
            Ok(Expr::Offset(offset)) => match segments {
                Err(()) => return Resolution::Pending,
                Ok(None) => {
                    return Resolution::Err(
                        "This file has no segment table to map a file offset.".into(),
                    );
                }
                Ok(Some(segments)) => match segments.address_of_offset(offset) {
                    Ok(address) => (address, None),
                    Err(message) => return Resolution::Err(message),
                },
            },
            Ok(Expr::Name { name, delta, hex }) => {
                let (base, kind) = match self.lookup(&name, places) {
                    Some(found) => found,
                    None => match hex {
                        Some(address) => (address, HitKind::Data),
                        None if self.loading() => return Resolution::Pending,
                        None => {
                            return Resolution::Err(format!(
                                "Nothing is named \u{201c}{name}\u{201d}: no function, import, export or bookmark."
                            ));
                        }
                    },
                };
                let Some(address) = target::displace(base, delta) else {
                    return Resolution::Err(format!("{name}{delta:+#x} is below address 0."));
                };
                let named = (hex != Some(base) || kind != HitKind::Data).then(|| {
                    let shown = match delta {
                        0 => name.clone(),
                        _ if delta < 0 => format!("{name}-{:#x}", -delta),
                        _ => format!("{name}+{delta:#x}"),
                    };
                    (shown, kind)
                });
                (address, named)
            }
        };
        match segments {
            Err(()) => Resolution::Pending,
            Ok(Some(segments)) => match segments.place(address) {
                Ok(place) => Resolution::Ok(Goal {
                    address,
                    place: Some(place),
                    named,
                }),
                Err(message) => Resolution::Err(message),
            },
            Ok(None) => Resolution::Ok(Goal {
                address,
                place: None,
                named,
            }),
        }
    }
}

pub struct QuickOpen {
    open: bool,
    focus: bool,
    mode: Mode,
    input: String,
    query: Query,
    generation: u64,
    binary_id: Option<String>,
    /// What the local rows were made from: the function count, the
    /// sources' revision and the names' revision.
    local_key: Option<(usize, u64, u64)>,
    /// The function list's revision the local rows were named at.
    names_revision: u64,
    local: Vec<Hit>,
    /// Go to's target, made with the local rows.
    resolution: Option<Resolution>,
    /// Enter was pressed on a Go to target still being checked.
    enter_waiting: bool,
    /// Why Enter did not go anywhere; cleared by the next edit.
    error: Option<String>,
    remote: Option<Result<SearchResult, String>>,
    /// The remote rows still need naming from the loaded list.
    remote_fresh: bool,
    queued_at: Option<Instant>,
    in_flight: Option<u64>,
    selected: usize,
    revision: Arc<AtomicU64>,
    send: Sender<SearchReply>,
    receive: Receiver<SearchReply>,
    sources: Sources,
}

impl Default for QuickOpen {
    fn default() -> Self {
        let (send, receive) = mpsc::channel();
        Self {
            open: false,
            focus: false,
            mode: Mode::Open,
            input: String::new(),
            query: Query::Empty,
            generation: 0,
            binary_id: None,
            local_key: None,
            names_revision: 0,
            local: Vec::new(),
            resolution: None,
            enter_waiting: false,
            error: None,
            remote: None,
            remote_fresh: false,
            queued_at: None,
            in_flight: None,
            selected: 0,
            revision: Arc::default(),
            send,
            receive,
            sources: Sources::default(),
        }
    }
}

impl QuickOpen {
    /// Open as Quick Open.
    pub fn open(&mut self) {
        self.open_as(Mode::Open, "");
    }

    /// Open as Go to Address.
    pub fn open_go_to(&mut self) {
        self.open_as(Mode::GoTo, "");
    }

    /// Open as the command palette: Quick Open with `>` typed.
    pub fn open_commands(&mut self) {
        self.open_as(Mode::Open, ">");
    }

    /// Open in `mode` with `input` typed, the cursor after it. An open
    /// palette switches to the new mode.
    fn open_as(&mut self, mode: Mode, input: &str) {
        if !self.open || self.mode != mode || self.input != input {
            self.mode = mode;
            self.input = input.to_owned();
            self.query = Query::parse(input, mode);
            self.invalidate();
        }
        if !self.open {
            self.sources.bookmarks_wanted = true;
        }
        self.open = true;
        self.focus = true;
    }

    pub fn close(&mut self) {
        if self.open {
            self.open = false;
            self.invalidate();
        }
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    /// Follow the function list's names (`BinaryState::revision`): a
    /// rename keeps the count, so the rows are ranked and named again.
    pub fn sync_names(&mut self, revision: u64) {
        if self.names_revision != revision {
            self.names_revision = revision;
            self.local_key = None;
        }
    }

    /// The places visited before, newest first, for the empty palette.
    pub fn set_recent(&mut self, recent: Vec<Recent>) {
        if self.sources.recent != recent {
            self.sources.recent = recent;
            self.sources.revision += 1;
        }
    }

    /// The palette's commands and the window's tabs, as the app has them
    /// this frame.
    pub fn set_palette(&mut self, commands: Vec<PaletteCommand>, tabs: Vec<TabEntry>) {
        if self.sources.commands != commands || self.sources.tabs != tabs {
            self.sources.commands = commands;
            self.sources.tabs = tabs;
            self.sources.revision += 1;
        }
    }

    /// Stand in for the segment read in tests: `summary`'s segments,
    /// nothing else.
    #[cfg(test)]
    pub(crate) fn set_segments_for_test(
        &mut self,
        generation: u64,
        binary_id: &str,
        summary: &crate::overview::Summary,
    ) {
        let index = Index {
            segments: Some(Segments::from_summary(summary)),
            ..Index::default()
        };
        self.set_index_for_test(generation, binary_id, index, Vec::new());
    }

    /// Stand in for the binary-wide reads in tests.
    #[cfg(test)]
    fn set_index_for_test(
        &mut self,
        generation: u64,
        binary_id: &str,
        index: Index,
        bookmarks: Vec<Bookmark>,
    ) {
        self.sources.select_binary(generation, Some(binary_id));
        self.sources.index = Some(Ok(index));
        self.sources.bookmarks = bookmarks;
        self.sources.bookmarks_wanted = false;
        self.sources.revision += 1;
    }

    fn invalidate(&mut self) {
        self.revision.fetch_add(1, Ordering::Relaxed);
        self.local_key = None;
        self.local.clear();
        self.resolution = None;
        self.enter_waiting = false;
        self.error = None;
        self.remote = None;
        self.queued_at = self.query.can_search().then(Instant::now);
        self.selected = 0;
    }

    fn receive(&mut self) {
        while let Ok(reply) = self.receive.try_recv() {
            self.in_flight = None;
            if self.open && self.revision.load(Ordering::Relaxed) == reply.revision {
                self.remote = Some(reply.result);
                self.remote_fresh = true;
            }
        }
    }

    /// What the engine is asked: the query, or for Go to the address of a
    /// checked target no loaded function holds (to find its function).
    /// None while Go to's target is not known yet, or needs no search.
    fn remote_query(&self) -> Option<Query> {
        match &self.query {
            Query::GoTo(_) => match &self.resolution {
                Some(Resolution::Ok(goal))
                    if self.local.first().is_some_and(|hit| {
                        matches!(hit.target, Some(QuickOpenAction::Data { .. }))
                    }) =>
                {
                    Some(Query::Address(goal.address))
                }
                _ => None,
            },
            Query::Address(_) if self.error.is_some() => None,
            query => Some(query.clone()),
        }
    }

    /// One read in flight per palette. An obsolete read cannot schedule a
    /// continuation or overwrite newer rows.
    fn try_search(&mut self, ctx: &Context, worker: &Worker) {
        let (Some(queued_at), Some(binary_id)) = (self.queued_at, self.binary_id.as_ref()) else {
            return;
        };
        if self.in_flight.is_some() {
            return;
        }
        if matches!(self.query, Query::Address(_)) && !self.local.is_empty() {
            self.queued_at = None;
            return;
        }
        if matches!(self.query, Query::GoTo(_))
            && matches!(self.resolution, None | Some(Resolution::Pending))
        {
            // Wait for the target before asking about it.
            return;
        }
        let Some(query) = self.remote_query() else {
            self.queued_at = None;
            return;
        };
        let elapsed = queued_at.elapsed();
        if elapsed < DEBOUNCE {
            ctx.request_repaint_after(DEBOUNCE - elapsed);
            return;
        }
        self.queued_at = None;
        let Some(client) = worker.client() else {
            self.remote = Some(Err("The analysis server is unavailable.".into()));
            return;
        };
        let binary_id = binary_id.clone();
        let revision = Arc::clone(&self.revision);
        let active = revision.load(Ordering::Relaxed);
        let send = self.send.clone();
        let ctx = ctx.clone();
        match std::thread::Builder::new()
            .name("zword-quick-open".into())
            .spawn(move || {
                let current = || revision.load(Ordering::Relaxed) == active;
                let result = search_remote(&client, &binary_id, &query, current);
                let _ = send.send(SearchReply {
                    revision: active,
                    result,
                });
                ctx.request_repaint();
            }) {
            Ok(_) => self.in_flight = Some(active),
            Err(error) => self.remote = Some(Err(format!("Could not start search: {error}"))),
        }
    }

    /// The header: what the palette is doing now.
    fn title(&self) -> &'static str {
        let label = match (&self.query, self.mode) {
            (Query::Commands(_), _) => Command::CommandPalette.label(),
            (_, Mode::GoTo) => Command::GoToAddress.label(),
            (_, Mode::Open) => Command::QuickOpen.label(),
        };
        label.trim_end_matches('…')
    }

    fn hint(&self) -> &'static str {
        match self.mode {
            Mode::GoTo => "Address, name, name+0x10, or off and a file offset",
            Mode::Open => "Name, 0x address, str:text, or > for commands",
        }
    }

    /// Make the local rows (and Go to's target) again when what they come
    /// from changed.
    fn refresh_local(&mut self, places: &Places<'_>) {
        let key = (
            places.functions.len(),
            self.sources.revision,
            self.names_revision,
        );
        if self.local_key == Some(key) {
            return;
        }
        self.local_key = Some(key);
        self.remote_fresh = true;
        self.resolution = match &self.query {
            Query::GoTo(input) => Some(self.sources.resolve(input, places)),
            _ => None,
        };
        if let (Query::Address(address), Ok(Some(segments))) =
            (&self.query, self.sources.segments())
        {
            self.error = segments.place(*address).err();
        }
        self.local = local_hits(
            places.functions,
            &self.query,
            &self.sources,
            self.resolution.as_ref(),
        );
    }

    pub fn show(
        &mut self,
        ctx: &Context,
        places: Places<'_>,
        worker: &Worker,
    ) -> Option<QuickOpenAction> {
        if self.generation != places.generation || self.binary_id.as_deref() != places.binary_id {
            self.generation = places.generation;
            self.binary_id = places.binary_id.map(str::to_owned);
            self.invalidate();
        }
        self.sources
            .select_binary(places.generation, places.binary_id);
        self.sources.poll(ctx, worker, self.open);
        self.receive();
        if !self.open {
            return None;
        }
        let mut action = None;
        let mut escape = false;
        let modal = egui::Modal::new(egui::Id::unique("quick_open")).show(ctx, |ui| {
            let width = ui.ctx().viewport_rect().width().min(PICKER_WIDTH) - 2.0 * tokens::S5;
            ui.set_width(width.max(1.0));
            let move_up =
                ui.input_mut(|input| input.count_and_consume_key(Modifiers::NONE, Key::ArrowUp));
            let move_down =
                ui.input_mut(|input| input.count_and_consume_key(Modifiers::NONE, Key::ArrowDown));
            let mut enter = ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Enter));
            escape = ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape));
            ui.label(text::header(self.title()));
            widgets::rule(ui);
            let hint = self.hint();
            let mut output = egui::TextEdit::singleline(&mut self.input)
                .font(TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .hint_text(text::caption(hint))
                .char_limit(512)
                .show(ui);
            if std::mem::take(&mut self.focus) {
                output.response.request_focus();
                // Typed text stays; the cursor goes after it (">").
                let end = CCursor::new(self.input.chars().count());
                output
                    .state
                    .cursor
                    .set_char_range(Some(CCursorRange::one(end)));
                output.state.store(ui.ctx(), output.response.id);
            }
            if output.response.changed() {
                let query = Query::parse(&self.input, self.mode);
                if query != self.query {
                    self.query = query;
                    self.invalidate();
                }
                self.error = None;
            }
            self.refresh_local(&places);
            if std::mem::take(&mut self.remote_fresh)
                && let Some(Ok(remote)) = self.remote.as_mut()
            {
                let macho = is_macho(places.functions);
                for hit in &mut remote.rows {
                    hit.resolve(places.functions, macho);
                }
            }
            self.try_search(ctx, worker);
            let rows = self.rows();
            if self.enter_waiting
                && matches!(
                    self.resolution,
                    Some(Resolution::Ok(_) | Resolution::Err(_))
                )
            {
                self.enter_waiting = false;
                enter = true;
            }
            let prior = self.selected.min(rows.len().saturating_sub(1));
            self.selected = prior
                .saturating_add(move_down)
                .saturating_sub(move_up)
                .min(rows.len().saturating_sub(1));
            if enter {
                action = self.enter(&rows);
            }
            let scroll_to_selection = prior != self.selected;
            let layout = RowLayout::new(ui, &rows, &self.query);
            egui::ScrollArea::vertical()
                .max_height(tokens::ROW * VISIBLE_ROWS)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for (index, hit) in rows.iter().enumerate() {
                        let response = result_row(ui, hit, index == self.selected, &layout);
                        if response.clicked() && hit.target.is_some() {
                            action = hit.target;
                        }
                        if scroll_to_selection && index == self.selected {
                            response.scroll_to_me(Some(Align::Center));
                        }
                    }
                });
            self.status_line(ui, rows.is_empty());
        });
        if escape || modal.should_close() || action.is_some() {
            self.close();
        }
        action
    }

    /// Enter: the selected row; in Go to, the target itself, which is
    /// checked first (an address no segment maps goes nowhere and adds no
    /// history, it says why instead).
    fn enter(&mut self, rows: &[Hit]) -> Option<QuickOpenAction> {
        if let Query::GoTo(_) = self.query {
            match &self.resolution {
                Some(Resolution::Pending) | None if self.selected == 0 => {
                    self.enter_waiting = true;
                    return None;
                }
                Some(Resolution::Err(message)) if rows.is_empty() => {
                    self.error = Some(message.clone());
                    return None;
                }
                _ => {}
            }
        }
        if let Query::Address(_) = self.query
            && self.error.is_some()
        {
            return None;
        }
        rows.get(self.selected).and_then(|hit| hit.target)
    }

    /// The rows: the local ones, then what the engine added. In Go to, the
    /// target (named from the engine when no loaded function holds it),
    /// then names that start like it.
    fn rows(&self) -> Vec<Hit> {
        if let Query::GoTo(_) = self.query {
            let mut rows = self.local.clone();
            if let (Some(first), Some(Ok(remote))) = (rows.first_mut(), self.remote.as_ref())
                && matches!(first.target, Some(QuickOpenAction::Data { .. }))
                && let Some(found) = remote
                    .rows
                    .iter()
                    .find(|hit| matches!(hit.target, Some(QuickOpenAction::Function { .. })))
            {
                *first = found.clone();
            }
            return rows;
        }
        if let Query::Address(_) = self.query
            && self.error.is_some()
        {
            return Vec::new();
        }
        combined_hits(&self.local, self.remote.as_ref())
    }

    fn status_line(&self, ui: &mut Ui, empty: bool) {
        let muted = |ui: &mut Ui, message: &str| {
            ui.label(text::caption(message));
        };
        let bad = |ui: &mut Ui, message: &str| {
            let error = text::error_text(message);
            let label = ui.label(text::caption(&error.message).color(palette().bad));
            if let Some(detail) = error.detail {
                label.on_hover_text(detail);
            }
        };
        if let Some(error) = &self.error {
            bad(ui, error);
            return;
        }
        if let Query::Invalid(message) = self.query {
            muted(ui, message);
            return;
        }
        if self.binary_id.is_none() && empty && !matches!(self.query, Query::Commands(_)) {
            muted(ui, "Open a binary to search.");
            return;
        }
        if self.enter_waiting {
            muted(ui, "Checking the address against the segments…");
            return;
        }
        match &self.query {
            Query::Commands(_) if empty => muted(ui, "No matching commands."),
            Query::Commands(_) => {}
            Query::Empty if empty => muted(
                ui,
                match self.mode {
                    Mode::GoTo => target::EMPTY,
                    Mode::Open => "No recent places or bookmarks.",
                },
            ),
            Query::GoTo(_) if empty => match &self.resolution {
                Some(Resolution::Pending) | None => muted(ui, "Reading the segments…"),
                Some(Resolution::Err(message)) => muted(ui, message),
                Some(Resolution::Ok(_)) => {}
            },
            _ if self.queued_at.is_some()
                || self.in_flight == Some(self.revision.load(Ordering::Relaxed)) =>
            {
                muted(ui, "Searching…");
            }
            _ => match &self.remote {
                Some(Err(message)) if !matches!(self.query, Query::GoTo(_)) => bad(ui, message),
                Some(Ok(result)) if result.notice.is_some() => {
                    let notice = result.notice.as_deref().unwrap_or_default();
                    muted(ui, &with_notes(notice, self.sources.notes()));
                }
                _ if empty => muted(ui, &with_notes("No matches.", self.sources.notes())),
                _ if matches!(self.query, Query::Name(_)) && self.sources.loading() => {
                    muted(ui, "Reading imports, exports and bookmarks…");
                }
                _ if !self.sources.notes().is_empty() => {
                    muted(ui, &with_notes("", self.sources.notes()));
                }
                _ => {}
            },
        }
    }
}

/// `line`, then why the binary-wide lists are short ("Only the first
/// exports are searched."), so a capped search says so.
fn with_notes(line: &str, notes: &[String]) -> String {
    std::iter::once(line)
        .chain(notes.iter().map(String::as_str))
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Column geometry shared by every row of one frame: the address column
/// fits the widest address in the results (zero-padded to its digits),
/// the Kind column the widest kind, the keys column the widest keys, and
/// the typed text to highlight.
struct RowLayout {
    digits: usize,
    address_width: f32,
    keys_width: f32,
    kind_width: f32,
    name_term: Option<String>,
    address_term: Option<String>,
}

impl RowLayout {
    fn new(ui: &Ui, rows: &[Hit], query: &Query) -> Self {
        let digits = rows
            .iter()
            .filter_map(|hit| hit.address)
            .map(|address| text::addr_col(address, 1).len())
            .max()
            .unwrap_or(1);
        let code = text::code_font(ui.style());
        let caption = fonts::caption();
        let width = |text: String, font: &FontId| {
            ui.painter()
                .layout_no_wrap(text, font.clone(), palette().text)
                .size()
                .x
        };
        let address_width = rows
            .iter()
            .map(|hit| width(address_text(hit, digits), &code))
            .fold(0.0, f32::max);
        let keys_width = rows
            .iter()
            .filter_map(|hit| hit.keys.clone())
            .map(|keys| width(keys, &caption))
            .fold(0.0, f32::max);
        let kind_width = rows
            .iter()
            .map(|hit| width(hit.column().to_owned(), &caption))
            .fold(0.0, f32::max);
        let address_term = match query {
            Query::Address(address) => Some(format!("{address:x}")),
            _ => None,
        };
        Self {
            digits,
            address_width,
            keys_width,
            kind_width,
            name_term: query.term(),
            address_term,
        }
    }
}

fn address_text(hit: &Hit, digits: usize) -> String {
    match (hit.address, hit.file_offset) {
        (Some(address), _) => text::addr_col(address, digits),
        (None, Some(offset)) => text::offset(offset),
        (None, None) => String::new(),
    }
}

/// The colour of a row's title: a function name in its provenance colour
/// (as in the function list), a string as a literal, a command or tab as
/// UI text.
fn title_color(hit: &Hit) -> Color32 {
    if hit.target.is_none() {
        return palette().text_disabled;
    }
    match (hit.kind, hit.source) {
        (_, Some(source)) => function_list::name_color(source),
        (HitKind::String, None) => palette().literal,
        _ if hit.ui => palette().text,
        (
            HitKind::Import | HitKind::Export | HitKind::Bookmark | HitKind::Recent | HitKind::Data,
            None,
        ) => palette().code_text,
        _ => palette().text_muted,
    }
}

/// The byte range of the first case-insensitive match of `term` in `text`,
/// on char boundaries.
fn match_range(text: &str, term: &str) -> Option<Range<usize>> {
    let term: Vec<char> = term.chars().flat_map(char::to_lowercase).collect();
    if term.is_empty() {
        return None;
    }
    text.char_indices().find_map(|(start, _)| {
        let mut wanted = term.iter();
        let mut end = start;
        for (index, character) in text[start..].char_indices() {
            for lower in character.to_lowercase() {
                if wanted.next() != Some(&lower) {
                    return None;
                }
            }
            end = start + index + character.len_utf8();
            if wanted.len() == 0 {
                return Some(start..end);
            }
        }
        (wanted.len() == 0).then_some(start..end)
    })
}

/// A text run with the matched part in the bold face, `text_strong`, on
/// the `highlight` fill (no fill on the selected row, which is already
/// lit).
fn append_highlighted(
    job: &mut LayoutJob,
    text: &str,
    matched: Option<Range<usize>>,
    plain: TextFormat,
    selected: bool,
) {
    let Some(range) = matched else {
        job.append(text, 0.0, plain);
        return;
    };
    let bold = if plain.font_id.family == fonts::ui().family {
        fonts::sans_semibold_family()
    } else {
        fonts::mono_bold_family()
    };
    let strong = TextFormat {
        font_id: FontId::new(plain.font_id.size, bold),
        color: palette().text_strong,
        background: if selected {
            Color32::TRANSPARENT
        } else {
            palette().highlight
        },
        ..plain.clone()
    };
    job.append(&text[..range.start], 0.0, plain.clone());
    job.append(&text[range.clone()], 0.0, strong);
    job.append(&text[range.end..], 0.0, plain);
}

fn code_format(style: &egui::Style, color: Color32) -> TextFormat {
    TextFormat {
        font_id: text::code_font(style),
        color,
        valign: Align::BOTTOM,
        ..Default::default()
    }
}

fn ui_format(color: Color32) -> TextFormat {
    TextFormat {
        font_id: fonts::ui(),
        color,
        valign: Align::BOTTOM,
        ..Default::default()
    }
}

/// The address column: CODE, `observed` (or `inferred` for an inferred
/// start), the typed address digits highlighted.
fn address_job(style: &egui::Style, hit: &Hit, layout: &RowLayout, selected: bool) -> LayoutJob {
    let shown = address_text(hit, layout.digits);
    let color = match (hit.address, hit.observed) {
        (None, _) => palette().text_muted,
        (Some(_), true) => palette().observed,
        (Some(_), false) => palette().inferred,
    };
    let matched = layout
        .address_term
        .as_deref()
        .filter(|_| hit.address.is_some())
        .and_then(|term| shown.rfind(term).map(|start| start..start + term.len()));
    let mut job = LayoutJob::default();
    append_highlighted(
        &mut job,
        &shown,
        matched,
        code_format(style, color),
        selected,
    );
    job
}

/// The name column: CODE in the provenance colour (UI text for commands
/// and tabs), the typed text highlighted, "+0x8" after a body hit's name
/// and "On" or "Off" after a check command; cut with "…" at `width`.
fn name_job(
    style: &egui::Style,
    hit: &Hit,
    layout: &RowLayout,
    selected: bool,
    width: f32,
) -> LayoutJob {
    let matched = layout
        .name_term
        .as_deref()
        .and_then(|term| match_range(&hit.title, term));
    let format = |color| {
        if hit.ui {
            ui_format(color)
        } else {
            code_format(style, color)
        }
    };
    let mut job = LayoutJob::default();
    append_highlighted(
        &mut job,
        &hit.title,
        matched,
        format(title_color(hit)),
        selected,
    );
    if let Some(offset) = hit.offset {
        job.append(&format!("+0x{offset:x}"), 0.0, format(palette().text_muted));
    }
    if let Some(checked) = hit.checked {
        let state = if checked { "On" } else { "Off" };
        let format = TextFormat {
            font_id: fonts::caption(),
            ..format(palette().text_muted)
        };
        job.append(state, tokens::S4, format);
    }
    job.wrap = TextWrapping {
        max_width: width.max(0.0),
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    job
}

/// One result row at the ROW pitch: address, name, keys and kind columns,
/// painted with the `select` fill when it is the keyboard row and `hover`
/// under the pointer.
fn result_row(ui: &mut Ui, hit: &Hit, selected: bool, layout: &RowLayout) -> Response {
    let enabled = hit.target.is_some();
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), tokens::ROW), sense);
    if ui.is_rect_visible(rect) {
        let painter = ui.painter_at(rect);
        widgets::code_row(
            &painter,
            rect,
            RowState {
                selected,
                hovered: enabled && response.hovered(),
                ..Default::default()
            },
        );
        let style = ui.style();
        let left = rect.left() + tokens::CELL_PAD_X;
        let name_left = if layout.address_width > 0.0 {
            left + layout.address_width + tokens::S5
        } else {
            left
        };
        let kind_left = rect.right() - tokens::CELL_PAD_X - layout.kind_width;
        let keys_left = if layout.keys_width > 0.0 {
            kind_left - tokens::S5 - layout.keys_width
        } else {
            kind_left
        };
        let address = painter.layout_job(address_job(style, hit, layout, selected));
        let name_width = keys_left - tokens::S5 - name_left;
        let name = painter.layout_job(name_job(style, hit, layout, selected, name_width));
        let kind = painter.layout_no_wrap(
            hit.column().to_owned(),
            fonts::caption(),
            palette().text_muted,
        );
        let top = (rect.center().y - name.size().y / 2.0).round();
        let bottom = top + name.size().y;
        painter.galley(pos2(left, top), address, palette().text);
        painter.galley(pos2(name_left, top), name, palette().text);
        let caption_top = |height: f32| (bottom - height).round();
        if let Some(keys) = &hit.keys {
            let color = if enabled {
                palette().text_muted
            } else {
                palette().text_disabled
            };
            let keys = painter.layout_no_wrap(keys.clone(), fonts::caption(), color);
            // Right-aligned, as a menu writes its keys.
            let x = keys_left + layout.keys_width - keys.size().x;
            painter.galley(pos2(x, caption_top(keys.size().y)), keys, color);
        }
        painter.galley(
            pos2(kind_left, caption_top(kind.size().y)),
            kind,
            palette().text_muted,
        );
    }
    let label = match hit.kind {
        HitKind::Command => [
            Some(hit.title.as_str()),
            hit.keys.as_deref(),
            Some(hit.column()),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" "),
        _ => format!(
            "{} {} {}",
            address_text(hit, layout.digits),
            hit.title,
            hit.kind.label()
        ),
    };
    response.widget_info(|| WidgetInfo::selected(Role::ListBoxOption, enabled, selected, &label));
    ui.ctx()
        .accesskit_node_builder(response.id, |node| node.set_selected(selected));
    response.on_hover_text(&hit.tip)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The local rows for `input` typed into Quick Open, with nothing but
    /// the function list.
    fn local(functions: &[FunctionRow], input: &str) -> Vec<Hit> {
        local_hits(
            functions,
            &Query::parse(input, Mode::Open),
            &Sources::default(),
            None,
        )
    }

    fn places(functions: &[FunctionRow]) -> Places<'_> {
        Places {
            generation: 1,
            binary_id: None,
            functions,
            names: None,
        }
    }

    fn function(address: u64, name: &str, annotation: Option<&str>) -> FunctionRow {
        FunctionRow::parse(&json!({
            "address": hex(address), "name": name, "annotation": { "name": annotation },
        }))
        .unwrap()
    }

    #[test]
    fn quick_open_bounds_tooltips_and_escapes_raw_symbols() {
        let row = function(16, &"line\n\u{202e}break".repeat(4096), Some("mine"));
        let hit = Hit::function(&row, 16, HitKind::Function, false);
        assert_eq!(hit.title, "mine");
        assert!(hit.tip.contains(r"Symbol line\u{a}\u{202e}break"));
        assert!(hit.tip.chars().count() <= 1025);
        assert!(!hit.tip.contains('\u{202e}'));
    }

    #[test]
    fn local_names_rank_exact_prefix_then_substring_and_keep_annotations() {
        let functions = [
            function(0x1000, "MyTarget", None),
            function(0x2000, "TargetOther", None),
            function(0x3000, "old", Some("Target")),
        ];
        let result = local(&functions, "target");
        assert_eq!(
            result
                .iter()
                .map(|hit| hit.title.as_str())
                .collect::<Vec<_>>(),
            ["Target", "TargetOther", "MyTarget"]
        );
        assert_eq!(
            local(&functions, "0x2000")[0].target,
            Some(QuickOpenAction::Function {
                entry: 0x2000,
                address: 0x2000
            })
        );
        assert!(local(&functions, "0x2001").is_empty());
        assert_eq!(
            Query::parse("str:  main ", Mode::Open),
            Query::Strings("main".into())
        );
    }

    #[test]
    fn address_navigation_requires_reported_body_or_exact_entry() {
        let sweep = json!({
            "status": "partial",
            "functions": [
                { "address": "0x1000", "address_match": "body", "instruction_address": "0x1002" },
                { "address": "0x2000", "address_match": "entry" },
                { "address": "0x1002", "address_match": "body" },
                { "address": "0x1003", "address_match": "body", "instruction_address": "0x1004" }
            ]
        });
        let rows = confirmed_sweep_hits(&sweep, 0x1003);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].target,
            Some(QuickOpenAction::Function {
                entry: 0x1000,
                address: 0x1002
            })
        );
        let location = |kind| {
            json!({
                "status": "partial", "address": "0x1003", "match": kind,
                "function": { "address": "0x1000", "extent": "next_start" }
            })
        };
        assert!(confirmed_address_hit(&location("unresolved"), 0x1003).is_none());
        assert!(confirmed_address_hit(&location("body"), 0x1004).is_none());
        assert_eq!(
            confirmed_address_hit(&location("body"), 0x1003)
                .unwrap()
                .target,
            Some(QuickOpenAction::Function {
                entry: 0x1000,
                address: 0x1003
            })
        );
    }

    #[test]
    fn partial_remote_search_does_not_replace_local_names_or_apply_old_rows() {
        let mut palette = QuickOpen::default();
        palette.open();
        palette.query = Query::parse("main", Mode::Open);
        palette.invalidate();
        let old = palette.revision.load(Ordering::Relaxed);
        palette.invalidate();
        let current = palette.revision.load(Ordering::Relaxed);
        palette.local = local(&[function(0x4000, "Main", None)], "main");
        palette
            .send
            .send(SearchReply {
                revision: old,
                result: Err("old request".into()),
            })
            .unwrap();
        palette.receive();
        assert!(palette.remote.is_none());
        palette
            .send
            .send(SearchReply {
                revision: current,
                result: parse_sweep_names(&json!({ "status": "sweep_not_prepared" })),
            })
            .unwrap();
        palette.receive();
        assert_eq!(
            combined_hits(&palette.local, palette.remote.as_ref()).len(),
            1
        );
        assert!(
            palette
                .remote
                .unwrap()
                .unwrap()
                .notice
                .unwrap()
                .contains("Analyze")
        );
    }

    #[test]
    fn a_capped_index_says_so_after_the_status() {
        let notes = vec!["Only the first exports are searched.".to_owned()];
        assert_eq!(
            with_notes("Partial index.", &notes),
            "Partial index. Only the first exports are searched."
        );
        assert_eq!(
            with_notes("", &notes),
            "Only the first exports are searched."
        );
        assert_eq!(with_notes("No matches.", &[]), "No matches.");
    }

    #[test]
    fn modal_accepts_arrows_enter_and_escape() {
        let mut palette = QuickOpen::default();
        let context = Context::default();
        let (worker, _) = Worker::new(|| {});
        let rows = [
            function(0x1000, "Alpha", None),
            function(0x2000, "Beta", None),
        ];
        let key = |key| egui::Event::Key {
            key,
            physical_key: Some(key),
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        };
        let run = |palette: &mut QuickOpen, events| {
            let mut action = None;
            let mut output = context.run_ui(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ui| {
                    action = palette.show(ui.ctx(), places(&rows), &worker);
                },
            );
            // No renderer here: drop the font atlas upload on purpose.
            output.textures_delta.clear();
            action
        };
        palette.open();
        assert!(run(&mut palette, Vec::new()).is_none());
        assert!(run(&mut palette, vec![key(Key::ArrowDown)]).is_none());
        assert_eq!(
            run(&mut palette, vec![key(Key::Enter)]),
            Some(QuickOpenAction::Function {
                entry: 0x2000,
                address: 0x2000
            })
        );
        assert!(!palette.is_open());
        palette.open();
        assert!(run(&mut palette, Vec::new()).is_none());
        assert!(run(&mut palette, vec![key(Key::Escape)]).is_none());
        assert!(!palette.is_open());
    }

    #[test]
    fn a_rename_that_keeps_the_count_renames_the_rows() {
        let ctx = Context::default();
        let mut palette = QuickOpen::default();
        let mut rows = vec![
            function(0x1000, "alpha", None),
            function(0x2000, "beta", None),
        ];
        palette.open();
        palette.input = "r2_".into();
        palette.query = Query::parse("r2_", Mode::Open);
        palette.sync_names(1);
        run_palette(&ctx, &mut palette, &rows, Vec::new());
        assert!(palette.local.is_empty());
        rows[1].annotated_name = Some("r2_beta".into());
        palette.sync_names(2);
        run_palette(&ctx, &mut palette, &rows, Vec::new());
        assert_eq!(palette.local.len(), 1);
        assert_eq!(palette.local[0].title, "r2_beta");
    }

    /// The ls rows around the strcoll import stub, as list_functions
    /// reports them.
    fn ls_functions() -> Vec<FunctionRow> {
        [
            json!({ "address": "0x1000046e0", "confidence": "runtime_table", "evidence": ["macho_function_starts"], "size": 24 }),
            json!({
                "address": "0x1000046f8", "confidence": "runtime_table", "evidence": ["import_thunk"],
                "import_thunk": true, "library": "/usr/lib/libSystem.B.dylib", "name": "_strcoll", "size": 16,
            }),
        ]
        .iter()
        .filter_map(FunctionRow::parse)
        .collect()
    }

    fn run_palette(
        ctx: &Context,
        palette: &mut QuickOpen,
        rows: &[FunctionRow],
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let (worker, _) = Worker::new(|| {});
        let mut output = ctx.run_ui(
            egui::RawInput {
                events,
                ..Default::default()
            },
            |ui| {
                palette.show(ui.ctx(), places(rows), &worker);
            },
        );
        output.textures_delta.clear();
        output
    }

    #[test]
    fn strcoll_by_name_and_by_an_address_inside_it_show_the_same_name() {
        let functions = ls_functions();
        let by_name = local(&functions, "strcoll");
        assert_eq!(by_name[0].title, "strcoll");
        assert_eq!(by_name[0].source, Some(NameSource::Import));
        assert_eq!(by_name[0].kind, HitKind::Function);
        // The engine's sweep row for an address inside the stub carries no
        // name (find_functions containing 0x100004700 on ls).
        let sweep = json!({
            "status": "partial",
            "functions": [{
                "address": "0x1000046f8", "address_match": "body", "confidence": "runtime_table",
                "evidence": [{ "kind": "macho_symbol_stub" }], "instruction_address": "0x100004700",
            }]
        });
        let mut by_address = confirmed_sweep_hits(&sweep, 0x100004700);
        assert_eq!(by_address[0].title, "sub_1000046f8", "before naming");
        by_address[0].resolve(&functions, is_macho(&functions));
        assert_eq!(by_address[0].title, by_name[0].title);
        assert_eq!(by_address[0].kind, HitKind::Inside);
        // The Kind column names remote rows only.
        assert_eq!(by_address[0].kind.column(), "Inside");
        assert_eq!(by_name[0].kind.column(), "");
        assert_eq!(by_address[0].offset, Some(8));
        assert_eq!(by_address[0].address, Some(0x100004700));
        // Not loaded: function_at names it, and the Mach-O underscore goes.
        let located = json!({
            "status": "partial", "address": "0x100004700", "match": "body",
            "function": {
                "address": "0x1000046f8", "import_thunk": true, "evidence": ["import_thunk"],
                "library": "/usr/lib/libSystem.B.dylib", "name": "_strcoll",
            }
        });
        let mut hit = confirmed_address_hit(&located, 0x100004700).unwrap();
        hit.resolve(&[], false);
        assert_eq!(hit.title, "strcoll");
        // A terse index row of a Mach-O binary loses the underscore too.
        let index = parse_sweep_names(&json!({
            "status": "complete", "functions": [{ "address": "0x2000", "name": "_qsort" }]
        }))
        .unwrap();
        let mut hit = index.rows[0].clone();
        assert_eq!(hit.kind, HitKind::Index);
        hit.resolve(&functions, true);
        assert_eq!(hit.title, "qsort");
    }

    #[test]
    fn the_typed_text_is_highlighted_in_the_name_and_address() {
        assert_eq!(match_range("strcoll", "COLL"), Some(3..7));
        assert_eq!(match_range("Größe", "SSE"), None);
        assert_eq!(match_range("Größe", "ÖSS"), None);
        assert_eq!(match_range("GRÖßE", "öße"), Some(2..7));
        assert_eq!(match_range("strcoll", "x"), None);
        assert_eq!(match_range("ab", "abc"), None);
        let ctx = Context::default();
        crate::theme::install(&ctx);
        let functions = ls_functions();
        let rows = local(&functions, "coll");
        let mut job = None;
        let mut address = None;
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            let layout = RowLayout::new(ui, &rows, &Query::parse("coll", Mode::Open));
            job = Some(name_job(ui.style(), &rows[0], &layout, false, 400.0));
            let layout = RowLayout::new(ui, &rows, &Query::parse("1000046f8", Mode::Open));
            address = Some(address_job(ui.style(), &rows[0], &layout, false));
        });
        output.textures_delta.clear();
        let job = job.unwrap();
        let lit: Vec<_> = job
            .sections
            .iter()
            .filter(|section| section.format.background == crate::theme::palette().highlight)
            .collect();
        assert_eq!(lit.len(), 1);
        let range = |section: &egui::text::LayoutSection| {
            section.byte_range.start.0..section.byte_range.end.0
        };
        assert_eq!(&job.text[range(lit[0])], "coll");
        assert_eq!(lit[0].format.font_id.family, fonts::mono_bold_family());
        assert_eq!(lit[0].format.color, crate::theme::palette().text_strong);
        let plain = &job.sections[0];
        assert_eq!(&job.text[range(plain)], "str");
        assert_eq!(
            plain.format.color,
            crate::theme::palette().text,
            "a file symbol in `text`"
        );
        assert_eq!(plain.format.font_id, text::code_font(&ctx.global_style()));
        assert_eq!(plain.format.font_id.size, tokens::CODE);
        let address = address.unwrap();
        assert_eq!(address.text, "1000046f8");
        assert!(
            address
                .sections
                .iter()
                .any(|section| section.format.background == crate::theme::palette().highlight)
        );
    }

    #[test]
    fn the_address_column_pads_to_the_widest_result() {
        let ctx = Context::default();
        crate::theme::install(&ctx);
        let rows = [
            Hit::function(
                &function(0x1000, "a", None),
                0x1000,
                HitKind::Function,
                false,
            ),
            Hit::function(
                &function(0x100004700, "b", None),
                0x100004700,
                HitKind::Function,
                false,
            ),
        ];
        let mut digits = 0;
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            digits = RowLayout::new(ui, &rows, &Query::Empty).digits;
        });
        output.textures_delta.clear();
        assert_eq!(digits, 9);
        assert_eq!(address_text(&rows[0], digits), "000001000");
    }

    #[test]
    fn the_keyboard_row_reports_selected_and_paints_the_select_fill() {
        let ctx = Context::default();
        crate::theme::install(&ctx);
        ctx.enable_accesskit();
        let rows = [
            function(0x1000, "Alpha", None),
            function(0x2000, "Beta", None),
            function(0x3000, "Gamma", None),
        ];
        let mut palette = QuickOpen::default();
        palette.open();
        run_palette(&ctx, &mut palette, &rows, Vec::new());
        let down = egui::Event::Key {
            key: Key::ArrowDown,
            physical_key: Some(Key::ArrowDown),
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        };
        let output = run_palette(&ctx, &mut palette, &rows, vec![down]);
        assert_eq!(palette.selected, 1);
        let update = output.platform_output.accesskit_update.expect("tree");
        let options: Vec<(String, Option<bool>)> = update
            .nodes
            .iter()
            .filter(|(_, node)| node.role() == Role::ListBoxOption)
            .map(|(_, node)| {
                (
                    node.label().unwrap_or_default().to_owned(),
                    node.is_selected(),
                )
            })
            .collect();
        assert_eq!(options.len(), 3, "{options:?}");
        assert_eq!(
            options
                .iter()
                .filter(|(_, selected)| *selected == Some(true))
                .map(|(label, _)| label.as_str())
                .collect::<Vec<_>>(),
            ["2000 Beta Function"]
        );
        let fills: Vec<egui::Rect> = output
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Rect(rect)
                    if rect.fill == crate::theme::palette().select
                        && (rect.rect.height() - tokens::ROW).abs() < 0.01 =>
                {
                    Some(rect.rect)
                }
                _ => None,
            })
            .collect();
        assert_eq!(fills.len(), 1, "one select fill: {fills:?}");
        // Beta's name is painted inside the filled row.
        let beta = output
            .shapes
            .iter()
            .find_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) if text.galley.text() == "Beta" => Some(text.pos),
                _ => None,
            })
            .expect("Beta painted");
        assert!(fills[0].y_range().contains(beta.y), "{fills:?} {beta:?}");
    }

    #[test]
    fn live_quick_open_searches_where_before_and_after_sweep_preparation() {
        use crate::worker::{Event, ServerSettings};
        let (Ok(mcp), Ok(store), Ok(sample)) = (
            std::env::var("ZWORD_GUI_QUICK_MCP"),
            std::env::var("ZWORD_GUI_QUICK_STORE"),
            std::env::var("ZWORD_GUI_QUICK_SAMPLE"),
        ) else {
            return;
        };
        let (worker, events) = Worker::new(|| {});
        let generation = worker.open(
            ServerSettings {
                executable: mcp.into(),
                store: store.into(),
                jobs: None,
                debug: None,
            },
            sample.into(),
        );
        let mut id = None;
        loop {
            match events.recv_timeout(Duration::from_secs(30)).unwrap() {
                Event::FunctionsPage {
                    generation: g,
                    page,
                } if g == generation => id = id.or(page.binary_id),
                Event::FunctionsDone { generation: g, .. } if g == generation => break,
                Event::FunctionsFailed { message, .. } => panic!("{message}"),
                _ => {}
            }
        }
        {
            let client = worker.client().unwrap();
            let id = id.unwrap();
            let name =
                search_remote(&client, &id, &Query::parse("where", Mode::Open), || true).unwrap();
            assert!(name.notice.unwrap().contains("Analyze"));
            let address = search_remote(
                &client,
                &id,
                &Query::parse("0x140001014", Mode::Open),
                || true,
            )
            .unwrap();
            assert_eq!(
                address.rows.first().unwrap().target,
                Some(QuickOpenAction::Function {
                    entry: 0x140001010,
                    address: 0x140001014
                })
            );
            let strings =
                search_remote(&client, &id, &Query::parse("str:where", Mode::Open), || {
                    true
                })
                .unwrap();
            assert!(
                strings
                    .rows
                    .iter()
                    .any(|hit| hit.title.to_lowercase().contains("where"))
            );
            let prepared = client.call_tool(
                "prepare_sweep",
                json!({ "binary_id": id, "max_candidates": 512, "max_instructions": 32768, "max_scan_bytes": 262144 }),
                Duration::from_secs(30),
            ).unwrap();
            assert!(prepared["sweep_id"].is_string());
            let indexed =
                search_remote(&client, &id, &Query::parse("where", Mode::Open), || true).unwrap();
            assert_eq!(indexed.notice.as_deref(), Some("Partial index."));
            let from_sweep = search_remote(
                &client,
                &id,
                &Query::parse("0x140001010", Mode::Open),
                || true,
            )
            .unwrap();
            assert_eq!(
                from_sweep.rows.first().unwrap().target,
                Some(QuickOpenAction::Function {
                    entry: 0x140001010,
                    address: 0x140001010
                })
            );
        }
        worker.stop_server();
    }

    fn key(key: Key) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: Some(key),
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        }
    }

    /// Frames of `palette` over `functions` for binary "b" with `names`,
    /// each with its events; the last action.
    fn frames(
        ctx: &Context,
        palette: &mut QuickOpen,
        functions: &[FunctionRow],
        names: Option<&HashMap<String, u64>>,
        steps: Vec<Vec<egui::Event>>,
    ) -> Option<QuickOpenAction> {
        let (worker, _) = Worker::new(|| {});
        let mut action = None;
        for events in steps {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ui| {
                    let places = Places {
                        generation: 1,
                        binary_id: Some("b"),
                        functions,
                        names,
                    };
                    action = palette.show(ui.ctx(), places, &worker).or(action);
                },
            );
            output.textures_delta.clear();
        }
        action
    }

    /// ls around sort_compare and the strcoll stub.
    fn ls_rows() -> Vec<FunctionRow> {
        let mut rows = vec![
            FunctionRow {
                address: 0x1_0000_07f4,
                annotated_name: Some("sort_compare".into()),
                size: Some(0x10),
                ..Default::default()
            },
            FunctionRow {
                address: 0x1_0000_0804,
                size: Some(0x20),
                ..Default::default()
            },
        ];
        rows.extend(ls_functions());
        rows
    }

    fn ls_palette() -> QuickOpen {
        let mut palette = QuickOpen::default();
        palette.set_index_for_test(
            1,
            "b",
            Index {
                segments: Some(target::tests::ls_segments()),
                symbols: vec![
                    Symbol {
                        export: false,
                        name: "strcoll".into(),
                        raw: "_strcoll".into(),
                        address: 0x1_0000_46f8,
                        library: Some("/usr/lib/libSystem.B.dylib".into()),
                        data: false,
                    },
                    Symbol {
                        export: true,
                        name: "__mh_execute_header".into(),
                        raw: "__mh_execute_header".into(),
                        address: 0x1_0000_0000,
                        library: None,
                        data: false,
                    },
                ],
                notes: Vec::new(),
            },
            vec![Bookmark {
                address: 0x1_0000_c02c,
                label: Some("sort_order".into()),
                note: None,
                by: Some("user".into()),
            }],
        );
        palette
    }

    fn typed(text: &str) -> Vec<egui::Event> {
        vec![egui::Event::Text(text.into())]
    }

    #[test]
    fn go_to_takes_names_imports_and_expressions_and_checks_segments() {
        let ctx = Context::default();
        crate::theme::install(&ctx);
        let rows = ls_rows();
        let names: HashMap<String, u64> = [("sort_compare".to_owned(), 0x1_0000_07f4)].into();
        let names = Some(&names);
        let mut palette = ls_palette();
        let go = |palette: &mut QuickOpen, input: &str| {
            palette.open_go_to();
            frames(
                &ctx,
                palette,
                &rows,
                names,
                vec![vec![], typed(input), vec![key(Key::Enter)]],
            )
        };
        // The import's stub by its shown name.
        assert_eq!(
            go(&mut palette, "strcoll"),
            Some(QuickOpenAction::Function {
                entry: 0x1_0000_46f8,
                address: 0x1_0000_46f8,
            })
        );
        assert!(!palette.is_open());
        // A generated name with a displacement: sub_100000804's entry.
        assert_eq!(
            go(&mut palette, "sub_1000007f4+0x10"),
            Some(QuickOpenAction::Function {
                entry: 0x1_0000_0804,
                address: 0x1_0000_0804,
            })
        );
        // A name with an offset into its function.
        assert_eq!(
            go(&mut palette, "sort_compare+8"),
            Some(QuickOpenAction::Function {
                entry: 0x1_0000_07f4,
                address: 0x1_0000_07fc,
            })
        );
        // Data no function holds: its summary, by a bookmark's label.
        assert_eq!(
            go(&mut palette, "sort_order"),
            Some(QuickOpenAction::Data {
                address: 0x1_0000_c02c
            })
        );
        // A file offset is loaded at its segment's address.
        assert_eq!(
            go(&mut palette, "off 0x7f4"),
            Some(QuickOpenAction::Function {
                entry: 0x1_0000_07f4,
                address: 0x1_0000_07f4,
            })
        );
        // An address no segment maps goes nowhere; the palette says why
        // and stays open.
        assert_eq!(go(&mut palette, "0x1"), None);
        assert!(palette.is_open());
        assert_eq!(
            palette.error.as_deref(),
            Some("0x1 is in __PAGEZERO, which maps no accessible memory.")
        );
        // Editing clears the error.
        frames(&ctx, &mut palette, &rows, names, vec![typed("0")]);
        assert_eq!(palette.error, None);
        palette.close();
        assert_eq!(go(&mut palette, "0x100009000"), None);
        assert_eq!(
            palette.error.as_deref(),
            Some("0x100009000 is not in a mapped segment.")
        );
        palette.close();
        assert_eq!(go(&mut palette, "nothing_here"), None);
        assert!(palette.error.as_deref().unwrap().contains("nothing_here"));
    }

    #[test]
    fn go_to_waits_for_the_segments_before_taking_an_address() {
        let ctx = Context::default();
        let rows = ls_rows();
        let mut palette = QuickOpen::default();
        palette.open_go_to();
        palette.input = "0x1000007f4".into();
        palette.query = Query::parse(&palette.input, Mode::GoTo);
        // Binary "b" with no server: its index is asked for in this first
        // frame and answered (with an error) later, so Enter waits.
        let action = frames(&ctx, &mut palette, &rows, None, vec![vec![key(Key::Enter)]]);
        assert_eq!(action, None);
        assert!(palette.enter_waiting);
        assert!(palette.is_open());
        // Once the read is answered (here: no segment table), the waiting
        // Enter goes on.
        let mut action = None;
        for _ in 0..200 {
            action = frames(&ctx, &mut palette, &rows, None, vec![vec![]]);
            if action.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            action,
            Some(QuickOpenAction::Function {
                entry: 0x1_0000_07f4,
                address: 0x1_0000_07f4,
            })
        );
    }

    #[test]
    fn quick_open_checks_addresses_too() {
        let ctx = Context::default();
        let rows = ls_rows();
        let mut palette = ls_palette();
        palette.open();
        let action = frames(
            &ctx,
            &mut palette,
            &rows,
            None,
            vec![vec![], typed("0x1"), vec![key(Key::Enter)]],
        );
        assert_eq!(action, None);
        assert!(palette.rows().is_empty());
        assert!(palette.error.is_some());
    }

    #[test]
    fn names_cover_imports_exports_bookmarks_and_tabs_with_a_kind() {
        let ctx = Context::default();
        let rows = ls_rows();
        let mut palette = ls_palette();
        palette.set_palette(
            Vec::new(),
            vec![
                TabEntry {
                    id: 1,
                    label: "ls".into(),
                    active: true,
                },
                TabEntry {
                    id: 2,
                    label: "cat".into(),
                    active: false,
                },
            ],
        );
        palette.open();
        frames(&ctx, &mut palette, &rows, None, vec![vec![], typed("_mh")]);
        let hits = palette.rows();
        assert_eq!(hits[0].title, "__mh_execute_header");
        assert_eq!(hits[0].column(), "Export");
        palette.close();
        palette.open();
        frames(&ctx, &mut palette, &rows, None, vec![vec![], typed("sort")]);
        let hits = palette.rows();
        let kinds: Vec<(&str, &str)> = hits
            .iter()
            .map(|hit| (hit.title.as_str(), hit.column()))
            .collect();
        assert_eq!(kinds, [("sort_compare", ""), ("sort_order", "Bookmark")]);
        // strcoll is a loaded function and an import at the same stub: one
        // row.
        palette.close();
        palette.open();
        frames(
            &ctx,
            &mut palette,
            &rows,
            None,
            vec![vec![], typed("strcoll")],
        );
        assert_eq!(palette.rows().len(), 1);
        // Typing a tab's name shows that tab.
        palette.close();
        palette.open();
        let action = frames(
            &ctx,
            &mut palette,
            &rows,
            None,
            vec![vec![], typed("cat"), vec![key(Key::Enter)]],
        );
        assert_eq!(
            action,
            Some(QuickOpenAction::Command(Command::ActivateTab(2)))
        );
    }

    #[test]
    fn the_empty_palette_lists_recent_places_and_bookmarks() {
        let ctx = Context::default();
        let rows = ls_rows();
        let mut palette = ls_palette();
        palette.set_recent(vec![Recent {
            address: 0x1_0000_07fc,
            entry: Some(0x1_0000_07f4),
            label: "sort_compare+0x8".into(),
        }]);
        palette.open();
        frames(&ctx, &mut palette, &rows, None, vec![vec![]]);
        let hits = palette.rows();
        let listed: Vec<(&str, &str)> = hits
            .iter()
            .map(|hit| (hit.title.as_str(), hit.column()))
            .collect();
        assert_eq!(
            listed,
            [("sort_compare+0x8", "Recent"), ("sort_order", "Bookmark")]
        );
        assert_eq!(
            hits[0].target,
            Some(QuickOpenAction::Function {
                entry: 0x1_0000_07f4,
                address: 0x1_0000_07fc
            })
        );
    }

    fn catalogue() -> Vec<PaletteCommand> {
        let state = crate::menu::MenuState {
            mac: true,
            document: true,
            function: true,
            inspector_visible: true,
            functions_visible: true,
            ..Default::default()
        };
        palette_commands(&crate::menu::build(&state), true)
    }

    #[test]
    fn the_palette_lists_every_command_with_its_keys_and_runs_one() {
        let ctx = Context::default();
        crate::theme::install(&ctx);
        let rows = ls_rows();
        let commands = catalogue();
        let mut palette = QuickOpen::default();
        palette.set_palette(commands.clone(), Vec::new());
        palette.open_commands();
        assert_eq!(palette.input, ">");
        frames(&ctx, &mut palette, &rows, None, vec![vec![]]);
        assert_eq!(palette.title(), "Command Palette");
        let hits = palette.rows();
        assert_eq!(hits.len(), commands.len());
        assert!(
            hits.iter()
                .all(|hit| hit.kind == HitKind::Command && hit.ui)
        );
        let inspector = hits
            .iter()
            .find(|hit| hit.title == "Inspector")
            .expect("Inspector listed");
        assert_eq!(inspector.keys.as_deref(), Some("⇧⌘I"));
        assert_eq!(inspector.column(), "View");
        assert_eq!(inspector.checked, Some(true));
        // "toggle inspector" finds it first, and Enter runs it.
        let action = frames(
            &ctx,
            &mut palette,
            &rows,
            None,
            vec![typed("toggle inspector"), vec![key(Key::Enter)]],
        );
        assert_eq!(
            action,
            Some(QuickOpenAction::Command(Command::ToggleInspector))
        );
        // A disabled command is listed, but Enter does nothing with it.
        let mut disabled = commands.clone();
        for command in &mut disabled {
            command.enabled = command.command != Command::Back;
        }
        palette.set_palette(disabled, Vec::new());
        palette.open_commands();
        let action = frames(
            &ctx,
            &mut palette,
            &rows,
            None,
            vec![vec![], typed("back"), vec![key(Key::Enter)]],
        );
        assert_eq!(action, None);
        assert_eq!(palette.rows()[0].title, "Back");
        assert_eq!(palette.rows()[0].target, None);
        // ">" in Quick Open switches to the commands.
        palette.close();
        palette.open();
        frames(
            &ctx,
            &mut palette,
            &rows,
            None,
            vec![vec![], typed(">zoom")],
        );
        assert_eq!(palette.title(), "Command Palette");
        assert!(
            palette
                .rows()
                .iter()
                .all(|hit| hit.title.to_lowercase().contains("zoom"))
        );
    }

    #[test]
    fn command_filters_rank_starts_words_and_letters() {
        assert_eq!(command_rank("Inspector", "insp"), Some(0));
        assert_eq!(command_rank("Toggle Inspector", "insp"), Some(1));
        assert_eq!(command_rank("Close Other Tabs", "her"), Some(2));
        assert_eq!(command_rank("Toggle Inspector", "tgi"), Some(3));
        assert_eq!(command_rank("Zoom In", "xyz"), None);
    }

    #[test]
    fn command_rows_put_their_keys_before_the_menu() {
        let ctx = Context::default();
        crate::theme::install(&ctx);
        ctx.enable_accesskit();
        let rows = ls_rows();
        let mut palette = QuickOpen::default();
        palette.set_palette(catalogue(), Vec::new());
        palette.open_commands();
        frames(&ctx, &mut palette, &rows, None, vec![vec![]]);
        let mut output = ctx.run_ui(
            egui::RawInput {
                events: typed("inspector"),
                ..Default::default()
            },
            |ui| {
                let (worker, _) = Worker::new(|| {});
                palette.show(ui.ctx(), places(&rows), &worker);
            },
        );
        output.textures_delta.clear();
        let text = |wanted: &str| {
            output
                .shapes
                .iter()
                .find_map(|clipped| match &clipped.shape {
                    egui::Shape::Text(text) if text.galley.text().starts_with(wanted) => {
                        Some((text.pos, text.galley.clone()))
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{wanted} painted"))
        };
        let (name, galley) = text("Inspector");
        let (keys, _) = text("⇧⌘I");
        let (menu, _) = text("View");
        assert!(
            name.x < keys.x && keys.x < menu.x,
            "{name:?} {keys:?} {menu:?}"
        );
        // The command reads as UI text, not code.
        assert_eq!(
            galley.job.sections[0].format.font_id.family,
            fonts::ui().family
        );
        let update = output.platform_output.accesskit_update.expect("tree");
        assert!(update.nodes.iter().any(|(_, node)| {
            node.role() == Role::ListBoxOption && node.label() == Some("Inspector ⇧⌘I View")
        }));
    }
}
