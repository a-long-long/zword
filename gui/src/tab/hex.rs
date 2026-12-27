// theme-lint: 0
//! The Hex view's state and reads: the dump's layout and page cache, the
//! selected bytes, clicks back to code, Go to, data locations in the
//! centre, and the View Bytes fallback for files that did not parse.

use std::ops::Range;
use std::sync::mpsc::{self, Receiver, Sender};

use super::panes::Pane;
use super::*;
use crate::remote::Remote;
use crate::theme::{palette, text, tokens, widgets};
use crate::views::hex::{
    self as dump, DataFacts, DataSummary, DumpInput, DumpMemory, HexSource, Layout, MAX_IN_FLIGHT,
    PageCache, PageKey, PageReply, Space,
};

/// State of the Hex view, a field of [`Tab`].
pub(super) struct HexState {
    /// The binary (or failed file) the dump shows, with its generation.
    source: Option<(u64, HexSource)>,
    /// Bumped with the source, so answers for an older one are dropped.
    epoch: u64,
    layout: Option<Result<Layout, String>>,
    layout_remote: Remote<Layout>,
    cache: PageCache,
    send: Sender<PageReply>,
    receive: Receiver<PageReply>,
    /// The inspector's dump and the centre's (a file that did not parse).
    panel: DumpMemory,
    centre: DumpMemory,
    /// Bring this address into view once the layout is known.
    scroll_to: Option<u64>,
    /// The cursor of a file dump (it has no instructions to select).
    file_cursor: Option<u64>,
    go_to: String,
    go_to_error: Option<String>,
    data: Option<DataState>,
    /// The centre shows a failed file's bytes.
    file_open: bool,
}

struct DataState {
    address: u64,
    remote: Remote<DataFacts>,
    facts: Option<Result<DataFacts, String>>,
}

impl Default for HexState {
    fn default() -> Self {
        let (send, receive) = mpsc::channel();
        Self {
            source: None,
            epoch: 0,
            layout: None,
            layout_remote: Remote::default(),
            cache: PageCache::default(),
            send,
            receive,
            panel: DumpMemory::default(),
            centre: DumpMemory::default(),
            scroll_to: None,
            file_cursor: None,
            go_to: String::new(),
            go_to_error: None,
            data: None,
            file_open: false,
        }
    }
}

pub(super) struct HexRead {
    pub(super) range: ByteRange,
    pub(super) request: u64,
    pub(super) result: Option<Result<HexBytes, String>>,
}

fn digest_hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Which dump is drawn.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Panel,
    Centre,
}

impl Tab {
    /// Show `bytes` in the Hex view, with history. Inside the open function
    /// the function stays; inside another, that one opens at the address;
    /// outside every function the centre shows the data location.
    ///
    /// A range of [`ByteRange::PREVIEW_LENGTH`] is what callers ask for when
    /// they know no length (Go to, Follow): it selects just the byte.
    pub(super) fn show_bytes(&mut self, mut bytes: ByteRange) {
        if bytes.length == ByteRange::PREVIEW_LENGTH {
            bytes.length = 1;
        }
        let function = self.containing_function(bytes.address);
        let location = match function {
            Some(function) if Some(function) == self.state.selected_function => Location {
                bytes: Some(bytes),
                panel: DetailPanel::Hex,
                ..self.current_location()
            },
            Some(function) => Location {
                function: Some(function),
                instruction: (bytes.address != function)
                    .then_some(InstructionTarget::Address(bytes.address)),
                bytes: Some(bytes),
                panel: DetailPanel::Hex,
            },
            None => Location {
                function: None,
                instruction: None,
                bytes: Some(bytes),
                panel: DetailPanel::Hex,
            },
        };
        self.navigate(location);
    }

    /// The bytes the Hex view selects: the ones asked for, else the
    /// selected instruction's, else the function entry's.
    pub(super) fn active_bytes(&self) -> Option<ByteRange> {
        if let Some(bytes) = self.details.hex_override {
            return Some(bytes);
        }
        let view = self.state.view.as_ref()?;
        let size_at = |address| {
            view.exact_instruction(address)
                .map(|ins| ins.size)
                .or_else(|| {
                    view.cited()
                        .iter()
                        .find(|span| span.address == address)
                        .map(|span| span.size)
                })
        };
        let Some(address) = view.selected_instruction else {
            return Some(ByteRange::new(
                view.address,
                size_at(view.address).unwrap_or(1),
            ));
        };
        Some(ByteRange::new(
            address,
            size_at(address).unwrap_or(ByteRange::PREVIEW_LENGTH as u64),
        ))
    }

    /// Select `range` in the dump: read its page and bring it into view.
    pub(super) fn load_hex(&mut self, range: ByteRange) {
        if self.hex_source().is_none() {
            return;
        }
        let request = self.next_data_request();
        self.hex.cache.retry_failed();
        self.hex.scroll_to = Some(range.address);
        self.details.hex = Some(HexRead {
            range,
            request,
            result: None,
        });
    }

    fn hex_source(&self) -> Option<(u64, HexSource)> {
        let binary = self.state.binary.as_ref()?;
        if let Some(id) = &binary.binary_id {
            return Some((binary.generation, HexSource::Image(id.clone())));
        }
        if !binary.loading
            && binary.error.is_some()
            && !self.session.attached
            && let Some(digest) = &binary.source_digest
        {
            return Some((binary.generation, HexSource::File(digest_hex(digest))));
        }
        None
    }

    /// Follow the open binary, take page answers and ask for the layout.
    fn hex_sync(&mut self, ctx: &egui::Context) {
        let source = self.hex_source();
        if self.hex.source != source {
            let state = &mut self.hex;
            state.epoch += 1;
            state.source = source;
            state.layout = None;
            state.layout_remote.cancel();
            state.cache = PageCache::default();
            state.panel = DumpMemory::default();
            state.centre = DumpMemory::default();
            state.file_cursor = None;
            state.go_to_error = None;
            state.data = None;
            state.file_open = false;
        }
        while let Ok(reply) = self.hex.receive.try_recv() {
            if reply.epoch == self.hex.epoch {
                self.hex.cache.finish(reply.key, reply.result);
            }
        }
        let Some((_, source)) = &self.hex.source else {
            return;
        };
        if let Some(result) = self.hex.layout_remote.poll() {
            self.hex.layout = Some(result);
        }
        if self.hex.layout.is_none() && !self.hex.layout_remote.pending() {
            let source = source.clone();
            self.hex
                .layout_remote
                .request(ctx, &self.worker, move |worker, current| {
                    worker.hex_layout(&source, current)
                });
        }
    }

    /// Read the pages `pages` that are not cached, a few at a time, and
    /// keep them as the most recently shown.
    fn hex_request(&mut self, pages: &[PageKey]) {
        let state = &mut self.hex;
        let (Some((_, source)), Some(Ok(layout))) = (&state.source, &state.layout) else {
            return;
        };
        for &key in pages {
            if state.cache.in_flight() >= MAX_IN_FLIGHT {
                break;
            }
            if state.cache.get(key).is_none() {
                state.cache.begin(key);
                self.worker
                    .read_hex_page(source, layout, key, state.epoch, state.send.clone());
            }
        }
        state.cache.touch(pages);
    }

    /// The rows to read for a dump showing `rows`: those, then a screen's
    /// worth either side.
    fn hex_pages(layout: &Layout, rows: Range<usize>) -> Vec<PageKey> {
        let mut pages = layout.pages_for_rows(rows.clone());
        let ahead = rows.end..(rows.end + tokens::PREFETCH_ROWS).min(layout.rows());
        let behind = rows.start.saturating_sub(tokens::PREFETCH_ROWS)..rows.start;
        for key in layout
            .pages_for_rows(ahead)
            .into_iter()
            .chain(layout.pages_for_rows(behind))
        {
            if !pages.contains(&key) {
                pages.push(key);
            }
        }
        pages
    }

    /// Fill the inspector's read of the selected bytes from the cache.
    fn hex_fill_read(&mut self) {
        let Some(read) = self
            .details
            .hex
            .as_mut()
            .filter(|read| read.result.is_none())
        else {
            return;
        };
        read.result = match &self.hex.layout {
            Some(Ok(layout)) => self.hex.cache.range_bytes(layout, read.range),
            Some(Err(error)) => Some(Err(error.clone())),
            None => None,
        };
    }

    /// The Hex view in the inspector.
    pub(super) fn hex_panel(&mut self, ui: &mut Ui) -> Option<inspection::Action> {
        self.hex_sync(ui.ctx());
        let Some((_, source)) = self.hex.source.clone() else {
            widgets::empty_state(ui, "Open a binary to see its bytes.", None);
            return None;
        };
        let file = matches!(source, HexSource::File(_));
        let selected = if file {
            self.hex.file_cursor.map(|cursor| ByteRange::new(cursor, 1))
        } else {
            self.active_bytes()
        };
        if let Some(range) = selected {
            let in_layout = self
                .hex
                .layout
                .as_ref()
                .and_then(|layout| layout.as_ref().ok()?.page_of(range.address));
            if let Some(key) = in_layout {
                self.hex_request(&[key]);
            }
        }
        self.hex_header(ui, selected, file);
        self.hex_body(ui, Place::Panel, selected);
        self.hex_fill_read();
        None
    }

    fn hex_header(&mut self, ui: &mut Ui, selected: Option<ByteRange>, file: bool) {
        let layout = self
            .hex
            .layout
            .as_ref()
            .and_then(|layout| layout.as_ref().ok());
        let mut meta = vec!["Observed".to_owned()];
        if file {
            meta.push("file offsets".into());
        }
        if let (Some(range), Some(layout)) = (selected, layout) {
            if layout.space == Space::Address {
                meta.push(format!(
                    "{} at {}",
                    text::counted(range.length, "byte", "bytes"),
                    text::addr(range.address)
                ));
                if let Some(offset) = layout.file_offset_of(range.address) {
                    meta.push(text::offset(offset));
                }
            } else {
                meta.push(format!("off 0x{:x}", range.address));
            }
        }
        let mut submit = false;
        let (_, edit) = widgets::pane_header_with(ui, "Hex", &meta.join(" · "), false, |ui| {
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.hex.go_to)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(tokens::S6 * 9.0)
                    .hint_text("Go to…"),
            );
            submit = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            edit
        });
        let edit = edit.on_hover_text(if file {
            "A file offset in hex. Enter goes there."
        } else {
            "An address in hex, or off and a file offset (off 0x1c000). Enter goes there."
        });
        if edit.changed() {
            self.hex.go_to_error = None;
        }
        if submit {
            let target = dump::parse_target(&self.hex.go_to).and_then(|target| match layout {
                Some(layout) => layout.resolve(target),
                None => Err("The segments are still being read.".into()),
            });
            match target {
                Ok(address) => {
                    self.hex.go_to_error = None;
                    self.hex.go_to.clear();
                    self.hex.scroll_to = Some(address);
                    self.hex_select(address);
                }
                Err(error) => {
                    self.hex.go_to_error = Some(error);
                    edit.request_focus();
                }
            }
        }
        if let Some(error) = &self.hex.go_to_error {
            ui.label(text::caption(error).color(palette().bad));
        }
    }

    /// The layout's state, then the dump.
    fn hex_body(&mut self, ui: &mut Ui, place: Place, selected: Option<ByteRange>) {
        let layout = match &self.hex.layout {
            None => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(text::caption("Reading the segment table…"));
                });
                return;
            }
            Some(Err(error)) => {
                let error = text::error_text(error);
                let shown = ui.label(text::caption(&error.message).color(palette().bad));
                if let Some(detail) = &error.detail {
                    shown.on_hover_text(detail);
                }
                if ui.add(widgets::small_action("Retry")).clicked() {
                    self.hex.layout = None;
                }
                return;
            }
            Some(Ok(layout)) => layout.clone(),
        };
        let memory = match place {
            Place::Panel => &self.hex.panel,
            Place::Centre => &self.hex.centre,
        };
        let shown = Self::hex_pages(&layout, memory.visible.clone());
        if let Some(error) = self.hex.cache.failure(&shown) {
            let error = text::error_text(error);
            let mut retry = false;
            ui.horizontal(|ui| {
                let line = ui.label(
                    text::caption(format!(
                        "{} Some bytes could not be read: {}",
                        text::BAD_GLYPH,
                        error.message
                    ))
                    .color(palette().bad),
                );
                if let Some(detail) = &error.detail {
                    line.on_hover_text(detail);
                }
                retry = ui.add(widgets::small_action("Retry")).clicked();
            });
            if retry {
                self.hex.cache.retry_failed();
            }
        }
        let scroll_to = self.hex.scroll_to;
        let focused = self.panes.focus
            == match place {
                Place::Panel => Pane::Inspector,
                Place::Centre => Pane::Pseudocode,
            };
        let state = &mut self.hex;
        let memory = match place {
            Place::Panel => &mut state.panel,
            Place::Centre => &mut state.centre,
        };
        let output = dump::dump(
            ui,
            DumpInput {
                id: if place == Place::Panel {
                    "panel"
                } else {
                    "centre"
                },
                layout: &layout,
                cache: &state.cache,
                selected: selected.map(|range| range.address..range.address + range.length as u64),
                scroll_to,
                focused,
            },
            memory,
        );
        if output.scrolled {
            self.hex.scroll_to = None;
        }
        let pages = Self::hex_pages(&layout, output.rows);
        self.hex_request(&pages);
        if let Some(address) = output.clicked {
            self.hex_select(address);
        }
        match output.item {
            Some((crate::item_menu::ItemAction::Select, target)) => {
                if let Some(address) = target.address() {
                    self.hex_select(address);
                }
            }
            Some((action, target)) => self.item_action(ui.ctx(), action, target),
            None => {}
        }
    }

    /// A click (or Go to) on a byte: select the instruction holding it, or
    /// open the function holding it, or show the data location.
    fn hex_select(&mut self, address: u64) {
        if matches!(self.hex_source(), Some((_, HexSource::File(_)))) {
            self.hex.file_cursor = Some(address);
            return;
        }
        if let Some(view) = &mut self.state.view
            && let Some(instruction) = view.instructions.iter().find(|instruction| {
                address
                    .checked_sub(instruction.address)
                    .is_some_and(|delta| delta < instruction.size.max(1))
            })
        {
            let start = instruction.address;
            view.select_instruction(start);
            view.scroll_disasm_to = Some(start);
            self.details.hex_override = None;
            self.pending_instruction = None;
            return;
        }
        let here = ByteRange::new(address, 1);
        match self.containing_function(address) {
            Some(function) if Some(function) == self.state.selected_function => {
                if self
                    .state
                    .view
                    .as_ref()
                    .is_some_and(|view| view.disasm_loading)
                {
                    self.details.hex_override = None;
                    self.pending_instruction = Some(InstructionTarget::Address(address));
                } else {
                    // Bytes of the function that decode as no instruction.
                    self.details.hex_override = Some(here);
                }
            }
            Some(function) => self.navigate(Location {
                function: Some(function),
                instruction: (address != function).then_some(InstructionTarget::Address(address)),
                bytes: None,
                panel: DetailPanel::Hex,
            }),
            // Moving about one data location is not a step in history.
            None if self.state.selected_function.is_none()
                && self.details.hex_override.is_some() =>
            {
                self.details.hex_override = Some(here);
            }
            None => self.open_data_at(address),
        }
    }

    /// The centre, when the Hex view owns it: a data location's summary
    /// in place of stale code, or a failed file's bytes. False when the
    /// centre shows what it always does.
    pub(super) fn hex_centre(&mut self, ui: &mut Ui) -> bool {
        match self.hex_source() {
            Some((_, HexSource::File(_))) => {
                self.hex_sync(ui.ctx());
                if self.hex.file_open {
                    let mut close = false;
                    let layout = self
                        .hex
                        .layout
                        .as_ref()
                        .and_then(|layout| layout.as_ref().ok());
                    dump::file_header(ui, layout, &mut close);
                    let selected = self.hex.file_cursor.map(|cursor| ByteRange::new(cursor, 1));
                    self.hex_body(ui, Place::Centre, selected);
                    self.hex.file_open &= !close;
                    return true;
                }
                // The failure panel offers View Bytes, which opens this
                // dump ([`Tab::open_file_dump`]).
                false
            }
            Some((_, HexSource::Image(_)))
                if self.state.view.is_none() && self.state.selected_function.is_none() =>
            {
                let Some(range) = self.details.hex_override else {
                    return false;
                };
                self.hex_sync(ui.ctx());
                let summary = self.data_summary(ui.ctx(), range.address);
                dump::data_summary(ui, &summary);
                let executable = summary
                    .permissions
                    .as_deref()
                    .is_some_and(|permissions| permissions.contains('x'));
                self.define_offer(ui, range.address, executable);
                true
            }
            _ => false,
        }
    }

    /// Show a failed file's bytes by offset in the centre. False when the
    /// file has no digest to read it by (the caller reads its start from
    /// disk instead).
    pub(super) fn open_file_dump(&mut self, ctx: &egui::Context) -> bool {
        if !matches!(self.hex_source(), Some((_, HexSource::File(_)))) {
            return false;
        }
        self.hex_sync(ctx);
        self.hex.file_open = true;
        true
    }

    /// What is known of the data at `address`: the segment and section
    /// tables now, the engine's description once it answers.
    fn data_summary(&mut self, ctx: &egui::Context, address: u64) -> DataSummary {
        if let Some(binary_id) = self.binary_id().map(str::to_owned)
            && self
                .hex
                .data
                .as_ref()
                .is_none_or(|data| data.address != address)
        {
            let mut remote = Remote::default();
            remote.request(ctx, &self.worker, move |worker, current| {
                worker.resolve_data(&binary_id, address, current)
            });
            self.hex.data = Some(DataState {
                address,
                remote,
                facts: None,
            });
        }
        let facts = self.hex.data.as_mut().and_then(|data| {
            if let Some(result) = data.remote.poll() {
                data.facts = Some(result);
            }
            data.facts.clone()
        });
        let layout = self
            .hex
            .layout
            .as_ref()
            .and_then(|layout| layout.as_ref().ok());
        let segment = layout.and_then(|layout| layout.segment_of(address));
        DataSummary {
            address,
            segment: segment.map(|segment| segment.name.clone()),
            permissions: segment
                .map(|segment| segment.permissions.clone())
                .filter(|permissions| !permissions.is_empty()),
            section: layout
                .and_then(|layout| layout.section_of(address))
                .map(|section| section.name.clone()),
            file_offset: layout.and_then(|layout| layout.file_offset_of(address)),
            facts,
        }
    }
}

/// Hooks for item menus and Go to.
impl Tab {
    /// Show the bytes at `address` in the Hex view, with history.
    pub(crate) fn open_hex(&mut self, address: u64) {
        self.show_bytes(ByteRange::new(address, 1));
    }

    /// Show data at `address` (a global or string outside any function):
    /// its summary in the centre in place of code, its bytes selected in
    /// the Hex view, with history.
    pub(crate) fn open_data_at(&mut self, address: u64) {
        self.navigate(Location {
            function: None,
            instruction: None,
            bytes: Some(ByteRange::new(address, 1)),
            panel: DetailPanel::Hex,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tools::FunctionRow;

    /// A tab that looks loaded, without a server: `main` at 0x1000 (0x20
    /// bytes) and `helper` at 0x2000 (0x10 bytes).
    fn loaded() -> Tab {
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
                size: Some(0x10),
                ..Default::default()
            },
        ];
        tab
    }

    #[test]
    fn bytes_outside_every_function_are_a_data_location() {
        let mut tab = loaded();
        tab.select(0x1000);
        assert_eq!(tab.state.selected_function, Some(0x1000));
        tab.show_bytes(ByteRange::new(0x9000, 8));
        assert_eq!(tab.state.selected_function, None, "no stale function");
        assert!(tab.state.view.is_none());
        assert_eq!(tab.details.panel, DetailPanel::Hex);
        assert_eq!(tab.details.hex_override, Some(ByteRange::new(0x9000, 8)));
        assert_eq!(tab.back.len(), 1);
        tab.history(true);
        assert_eq!(tab.state.selected_function, Some(0x1000));

        // Inside the open function: the function stays.
        tab.show_bytes(ByteRange::new(0x1008, 4));
        assert_eq!(tab.state.selected_function, Some(0x1000));
        assert_eq!(tab.details.hex_override.map(|r| r.address), Some(0x1008));
        // Inside another: that one opens at the address.
        tab.show_bytes(ByteRange::new(0x2004, 4));
        assert_eq!(tab.state.selected_function, Some(0x2000));
        assert!(tab.pending_instruction == Some(InstructionTarget::Address(0x2004)));
    }

    #[test]
    fn open_data_at_shows_a_data_location_with_history() {
        let mut tab = loaded();
        tab.select(0x1000);
        // Even an address a function holds reads as data when asked so.
        tab.open_data_at(0x1004);
        assert_eq!(tab.state.selected_function, None);
        assert_eq!(tab.details.hex_override, Some(ByteRange::new(0x1004, 1)));
        assert_eq!(tab.details.panel, DetailPanel::Hex);
        tab.open_hex(0x3000);
        assert_eq!(tab.details.hex_override, Some(ByteRange::new(0x3000, 1)));
        assert_eq!(tab.back.len(), 2);
    }

    #[test]
    fn clicking_a_byte_selects_its_function_or_data() {
        let mut tab = loaded();
        tab.select(0x1000);
        // A byte inside another function opens it at that byte.
        tab.hex_select(0x2008);
        assert_eq!(tab.state.selected_function, Some(0x2000));
        assert!(tab.pending_instruction == Some(InstructionTarget::Address(0x2008)));
        assert_eq!(tab.details.panel, DetailPanel::Hex);
        assert_eq!(tab.back.len(), 1);
        // A byte outside every function: the data location.
        tab.hex_select(0x5000);
        assert_eq!(tab.state.selected_function, None);
        assert_eq!(tab.details.hex_override, Some(ByteRange::new(0x5000, 1)));
        assert_eq!(tab.back.len(), 2);
        // Moving about the data is not a step in history.
        tab.hex_select(0x5010);
        assert_eq!(tab.details.hex_override, Some(ByteRange::new(0x5010, 1)));
        assert_eq!(tab.back.len(), 2);
    }

    #[test]
    fn a_failed_file_is_dumped_by_offset() {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, LaunchOptions::default());
        tab.state.begin_open(PathBuf::from("/nonexistent/blob"), 1);
        assert!(tab.hex_source().is_none(), "nothing while it loads");
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.error = Some("Native analysis needs an ELF, PE, or Mach-O image".into());
        binary.source_digest = Some([0xab; 32]);
        let Some((1, HexSource::File(id))) = tab.hex_source() else {
            panic!("a failed file is read by its digest");
        };
        assert_eq!(id, "ab".repeat(32));
        tab.hex_select(0x40);
        assert_eq!(tab.hex.file_cursor, Some(0x40));
        assert!(tab.active_bytes().is_none());
        // The failure panel's View Bytes opens the dump in the centre.
        assert!(!tab.hex.file_open);
        assert!(tab.open_file_dump(&ctx));
        assert!(tab.hex.file_open);
    }

    #[test]
    fn the_selected_read_fills_from_the_cache() {
        let mut tab = loaded();
        tab.hex.source = tab.hex_source();
        let layout = Layout::new(
            Space::Address,
            vec![dump::Region {
                name: "__TEXT".into(),
                start: 0x1000,
                len: 0x2000,
                mem_len: 0x2000,
                file_offset: Some(0),
                permissions: "r-x".into(),
            }],
            vec![],
        );
        tab.hex.layout = Some(Ok(layout));
        tab.load_hex(ByteRange::new(0x1004, 4));
        assert_eq!(tab.hex.scroll_to, Some(0x1004));
        tab.hex_fill_read();
        assert!(
            tab.details.hex.as_ref().unwrap().result.is_none(),
            "page not read yet"
        );
        let key = PageKey {
            region: 0,
            index: 0,
        };
        tab.hex.cache.begin(key);
        tab.hex.cache.finish(
            key,
            Ok(dump::PageBytes {
                start: 0x1000,
                bytes: (0..=255).cycle().take(4096).collect(),
                file_offset: Some(0),
                source_index: 0,
            }),
        );
        tab.hex_fill_read();
        let read = tab.details.hex.as_ref().unwrap();
        let bytes = read.result.as_ref().unwrap().as_ref().unwrap();
        assert_eq!(bytes.bytes, vec![4, 5, 6, 7]);
        assert_eq!(bytes.file_offset, 4);
    }
}
