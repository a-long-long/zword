// theme-lint: 0
//! The Hex view: a virtualised dump of the file-backed bytes of every
//! mapped segment (or of the whole file by offset, for a file that did not
//! parse), read in 4 KiB pages as rows come into view; and the centre
//! summary of a data location.
//!
//! Everything here is pure state and painting. Reads go through
//! `worker/hex.rs`; `tab/hex.rs` joins the two.

use std::collections::HashMap;
use std::ops::Range;

use egui::text::{LayoutJob, TextFormat};
use egui::{Color32, FontId, Key, Modifiers, Rect, Sense, Stroke, Ui, UiBuilder, pos2, vec2};

use super::inspection::{Action, ByteRange};
use crate::item_menu::{ItemAction, ItemTarget, item_menu};
use crate::mcp::tools::HexBytes;
use crate::theme::{fonts, palette, text, tokens, widgets};

/// Bytes per row.
pub const COLUMNS: u64 = 16;
/// Bytes per read: the engine's largest page.
pub const PAGE: u64 = 4096;
/// Pages a tab keeps (1 MiB of a 4 KiB page each is 256; a screen needs two).
pub const MAX_PAGES: usize = 64;
/// Page reads in flight at once.
pub const MAX_IN_FLIGHT: usize = 4;

/// Where a dump's bytes come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HexSource {
    /// A parsed image, by its binary ID: segments by address.
    Image(String),
    /// A file by its SHA-256 (it did not parse): bytes by offset.
    File(String),
}

impl HexSource {
    pub fn id(&self) -> &str {
        match self {
            HexSource::Image(id) | HexSource::File(id) => id,
        }
    }
}

/// What the dump's coordinates are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Space {
    /// Virtual addresses of a mapped image (`read_native_bytes`).
    Address,
    /// File offsets of the file as it is (`read_artifact_bytes`).
    FileOffset,
}

/// One run of file-backed bytes: a segment, or the whole file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    pub name: String,
    pub start: u64,
    /// Bytes the file backs.
    pub len: u64,
    /// Bytes the region spans in memory (zero fill past `len`).
    pub mem_len: u64,
    pub file_offset: Option<u64>,
    /// "r-x", or empty when unknown.
    pub permissions: String,
}

impl Region {
    pub fn end(&self) -> u64 {
        self.start.saturating_add(self.len)
    }

    fn mem_end(&self) -> u64 {
        self.start.saturating_add(self.mem_len.max(self.len))
    }
}

/// A section by address, for naming a location ("__DATA,__data").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionSpan {
    pub name: String,
    pub start: u64,
    pub size: u64,
    pub kind: Option<String>,
}

/// One row of the dump.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    /// The band that names a region.
    Header(usize),
    /// Sixteen bytes from `base` (16-aligned; cells outside the region
    /// are blank).
    Bytes { region: usize, base: u64 },
}

/// A 4 KiB block of a region: bytes `start + index * PAGE` onwards.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct PageKey {
    pub region: usize,
    pub index: u64,
}

/// The regions in address order, and the rows they make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    pub space: Space,
    pub regions: Vec<Region>,
    /// Segments that map memory but have no bytes in the file.
    pub unbacked: Vec<Region>,
    pub sections: Vec<SectionSpan>,
    /// The first row (its header) of each region.
    first_rows: Vec<usize>,
    total_rows: usize,
    /// Hex digits of the address column.
    pub addr_width: usize,
}

fn align_down(value: u64) -> u64 {
    value - value % COLUMNS
}

fn byte_rows(region: &Region) -> u64 {
    let first = align_down(region.start);
    let last = region.end().saturating_sub(1);
    (align_down(last) - first) / COLUMNS + 1
}

impl Layout {
    /// The dump of `regions`: empty ones and those without bytes are left
    /// out (kept for naming), overlaps are cut to the earlier region.
    pub fn new(space: Space, mut regions: Vec<Region>, sections: Vec<SectionSpan>) -> Self {
        regions.sort_by_key(|region| region.start);
        let mut kept: Vec<Region> = Vec::new();
        let mut unbacked = Vec::new();
        for mut region in regions {
            if let Some(previous) = kept.last()
                && region.start < previous.end()
            {
                let cut = previous.end() - region.start;
                region.start = previous.end();
                region.len = region.len.saturating_sub(cut);
                region.mem_len = region.mem_len.saturating_sub(cut);
                region.file_offset = region.file_offset.map(|offset| offset + cut);
            }
            if region.len == 0 {
                if region.mem_len > 0 {
                    unbacked.push(region);
                }
                continue;
            }
            kept.push(region);
        }
        let mut first_rows = Vec::with_capacity(kept.len());
        let mut total = 0usize;
        for region in &kept {
            first_rows.push(total);
            total = total.saturating_add(1 + byte_rows(region) as usize);
        }
        let highest = kept
            .iter()
            .chain(&unbacked)
            .map(|region| region.mem_end().saturating_sub(1))
            .max()
            .unwrap_or(0);
        let addr_width = match space {
            Space::Address => text::addr_width(highest),
            Space::FileOffset => format!("{highest:x}").len().max(8),
        };
        Self {
            space,
            regions: kept,
            unbacked,
            sections,
            first_rows,
            total_rows: total,
            addr_width,
        }
    }

    /// The whole file by offset.
    pub fn file(total_bytes: u64) -> Self {
        Self::new(
            Space::FileOffset,
            vec![Region {
                name: "File".into(),
                start: 0,
                len: total_bytes,
                mem_len: total_bytes,
                file_offset: Some(0),
                permissions: String::new(),
            }],
            Vec::new(),
        )
    }

    pub fn rows(&self) -> usize {
        self.total_rows
    }

    pub fn is_empty(&self) -> bool {
        self.regions.is_empty()
    }

    pub fn row(&self, index: usize) -> Option<Row> {
        if index >= self.total_rows {
            return None;
        }
        let region = self.first_rows.partition_point(|&first| first <= index) - 1;
        let within = index - self.first_rows[region];
        Some(match within {
            0 => Row::Header(region),
            n => Row::Bytes {
                region,
                base: align_down(self.regions[region].start) + (n as u64 - 1) * COLUMNS,
            },
        })
    }

    /// The file-backed region holding `address`.
    pub fn region_of(&self, address: u64) -> Option<usize> {
        let index = self
            .regions
            .partition_point(|region| region.start <= address)
            .checked_sub(1)?;
        (address < self.regions[index].end()).then_some(index)
    }

    /// The byte row holding `address`.
    pub fn row_of(&self, address: u64) -> Option<usize> {
        let region = self.region_of(address)?;
        let start = align_down(self.regions[region].start);
        Some(self.first_rows[region] + 1 + ((align_down(address) - start) / COLUMNS) as usize)
    }

    /// The page holding `address`.
    pub fn page_of(&self, address: u64) -> Option<PageKey> {
        let region = self.region_of(address)?;
        Some(PageKey {
            region,
            index: (address - self.regions[region].start) / PAGE,
        })
    }

    /// The bytes a page covers.
    pub fn page_span(&self, key: PageKey) -> Range<u64> {
        let Some(region) = self.regions.get(key.region) else {
            return 0..0;
        };
        let start = region.start.saturating_add(key.index.saturating_mul(PAGE));
        start.min(region.end())..start.saturating_add(PAGE).min(region.end())
    }

    /// The pages rows `rows` show, in order, each once.
    pub fn pages_for_rows(&self, rows: Range<usize>) -> Vec<PageKey> {
        let mut pages = Vec::new();
        for index in rows {
            let Some(Row::Bytes { region, base }) = self.row(index) else {
                continue;
            };
            let span = &self.regions[region];
            let first = base.max(span.start);
            let last = (base + COLUMNS).min(span.end()) - 1;
            for address in [first, last] {
                if let Some(key) = self.page_of(address)
                    && pages.last() != Some(&key)
                    && !pages.contains(&key)
                {
                    pages.push(key);
                }
            }
        }
        pages
    }

    /// The file offset of `address`, when the file backs it.
    pub fn file_offset_of(&self, address: u64) -> Option<u64> {
        let region = &self.regions[self.region_of(address)?];
        Some(region.file_offset? + (address - region.start))
    }

    /// The address a file offset is mapped at.
    pub fn address_of_offset(&self, offset: u64) -> Option<u64> {
        self.regions.iter().find_map(|region| {
            let start = region.file_offset?;
            (offset >= start && offset - start < region.len).then(|| region.start + offset - start)
        })
    }

    /// The segment (file-backed or not) mapping `address`.
    pub fn segment_of(&self, address: u64) -> Option<&Region> {
        self.regions
            .iter()
            .chain(&self.unbacked)
            .find(|region| address >= region.start && address < region.mem_end())
    }

    /// The section holding `address`.
    pub fn section_of(&self, address: u64) -> Option<&SectionSpan> {
        self.sections
            .iter()
            .find(|section| address >= section.start && address - section.start < section.size)
    }
}

// ---- Pages -----------------------------------------------------------------

/// The bytes one page read returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageBytes {
    pub start: u64,
    pub bytes: Vec<u8>,
    pub file_offset: Option<u64>,
    pub source_index: u32,
}

/// A page read's answer, for the cache that asked (`epoch`).
#[derive(Debug)]
pub struct PageReply {
    pub epoch: u64,
    pub key: PageKey,
    pub result: Result<PageBytes, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Page {
    Loading,
    Ready(PageBytes),
    Failed(String),
}

/// What is known of one byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteState {
    Ready(u8),
    Loading,
    Failed,
    /// Outside every region, or past the end of a short read.
    Missing,
}

/// Pages by key, with the least recently shown dropped past [`MAX_PAGES`].
#[derive(Debug, Default)]
pub struct PageCache {
    pages: HashMap<PageKey, (Page, u64)>,
    tick: u64,
}

impl PageCache {
    pub fn get(&self, key: PageKey) -> Option<&Page> {
        self.pages.get(&key).map(|(page, _)| page)
    }

    pub fn len(&self) -> usize {
        self.pages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pages.is_empty()
    }

    pub fn in_flight(&self) -> usize {
        self.pages
            .values()
            .filter(|(page, _)| *page == Page::Loading)
            .count()
    }

    /// Mark `key` as being read.
    pub fn begin(&mut self, key: PageKey) {
        self.tick += 1;
        self.pages.insert(key, (Page::Loading, self.tick));
    }

    pub fn finish(&mut self, key: PageKey, result: Result<PageBytes, String>) {
        let Some((page, _)) = self.pages.get_mut(&key) else {
            return;
        };
        *page = match result {
            Ok(bytes) => Page::Ready(bytes),
            Err(error) => Page::Failed(error),
        };
    }

    /// Mark pages as shown now, then drop the oldest past the limit.
    pub fn touch(&mut self, keys: &[PageKey]) {
        self.tick += 1;
        for key in keys {
            if let Some((_, used)) = self.pages.get_mut(key) {
                *used = self.tick;
            }
        }
        while self.pages.len() > MAX_PAGES {
            let oldest = self
                .pages
                .iter()
                .filter(|(_, (page, _))| *page != Page::Loading)
                .min_by_key(|(_, (_, used))| *used)
                .map(|(key, _)| *key);
            match oldest {
                Some(key) => self.pages.remove(&key),
                None => break,
            };
        }
    }

    /// Forget failed pages so they are read again.
    pub fn retry_failed(&mut self) {
        self.pages
            .retain(|_, (page, _)| !matches!(page, Page::Failed(_)));
    }

    /// The first failure among `keys`.
    pub fn failure(&self, keys: &[PageKey]) -> Option<&str> {
        keys.iter().find_map(|key| match self.get(*key) {
            Some(Page::Failed(error)) => Some(error.as_str()),
            _ => None,
        })
    }

    pub fn byte(&self, layout: &Layout, address: u64) -> ByteState {
        let Some(key) = layout.page_of(address) else {
            return ByteState::Missing;
        };
        match self.get(key) {
            Some(Page::Ready(page)) => address
                .checked_sub(page.start)
                .and_then(|delta| page.bytes.get(delta as usize))
                .map_or(ByteState::Missing, |&byte| ByteState::Ready(byte)),
            Some(Page::Failed(_)) => ByteState::Failed,
            Some(Page::Loading) | None => ByteState::Loading,
        }
    }

    /// The bytes of `range` once every one is read, as the inspector's
    /// [`HexBytes`]; an error once one of their pages failed.
    pub fn range_bytes(
        &self,
        layout: &Layout,
        range: ByteRange,
    ) -> Option<Result<HexBytes, String>> {
        let Some(region) = layout.region_of(range.address) else {
            return Some(Err(format!(
                "{} is not in a file-backed segment.",
                text::addr(range.address)
            )));
        };
        let end = range
            .address
            .saturating_add(range.length as u64)
            .min(layout.regions[region].end());
        let mut bytes = Vec::with_capacity((end - range.address) as usize);
        for address in range.address..end {
            match self.byte(layout, address) {
                ByteState::Ready(byte) => bytes.push(byte),
                ByteState::Loading => return None,
                ByteState::Failed => {
                    let key = layout.page_of(address)?;
                    return Some(Err(self.failure(&[key]).unwrap_or_default().to_owned()));
                }
                ByteState::Missing => break,
            }
        }
        let key = layout.page_of(range.address)?;
        let Some(Page::Ready(page)) = self.get(key) else {
            return None;
        };
        if bytes.is_empty() {
            return Some(Err(format!(
                "The file has no bytes at {}.",
                text::addr(range.address)
            )));
        }
        Some(Ok(HexBytes {
            address: range.address,
            file_offset: page.file_offset.unwrap_or(0) + (range.address - page.start),
            source_index: page.source_index,
            requested_length: range.length,
            bytes,
        }))
    }
}

// ---- Byte colours ----------------------------------------------------------

/// How a byte is coloured: zero bytes dimmed, printable ASCII brighter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteClass {
    Zero,
    Printable,
    Other,
}

pub fn byte_class(byte: u8) -> ByteClass {
    match byte {
        0 => ByteClass::Zero,
        0x20..=0x7e => ByteClass::Printable,
        _ => ByteClass::Other,
    }
}

pub fn byte_color(class: ByteClass) -> Color32 {
    match class {
        ByteClass::Zero => palette().text_weak,
        ByteClass::Printable => palette().code_text,
        ByteClass::Other => palette().observed_bytes,
    }
}

// ---- Columns ---------------------------------------------------------------

/// Character columns of a row: address, two spaces, sixteen "xx " cells
/// with one more space after the eighth, a space, then sixteen ASCII cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Columns {
    pub addr_width: usize,
}

impl Columns {
    pub fn hex(self, index: usize) -> usize {
        self.addr_width + 2 + 3 * index + usize::from(index >= 8)
    }

    pub fn ascii(self, index: usize) -> usize {
        self.hex(15) + 4 + index
    }

    pub fn chars(self) -> usize {
        self.ascii(15) + 1
    }

    /// The byte under character column `column`, in the hex or ASCII cells.
    pub fn byte_at(self, column: usize) -> Option<usize> {
        if column >= self.ascii(0) {
            let index = column - self.ascii(0);
            return (index < COLUMNS as usize).then_some(index);
        }
        (0..COLUMNS as usize).find(|&index| {
            let start = self.hex(index);
            column >= start && column < start + 2
        })
    }
}

// ---- Go to -----------------------------------------------------------------

/// A Go to entry: an address (or, in a file dump, an offset) in hex, or a
/// file offset as "off 0x…".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Address(u64),
    Offset(u64),
}

pub fn parse_target(input: &str) -> Result<Target, String> {
    let input = input.trim();
    let lower = input.to_ascii_lowercase();
    let (offset, digits) = match lower
        .strip_prefix("offset")
        .or_else(|| lower.strip_prefix("off"))
    {
        Some(rest) => (true, rest.trim()),
        None => (false, lower.as_str()),
    };
    let digits = digits.strip_prefix("0x").unwrap_or(digits);
    if digits.is_empty() {
        return Err("Enter an address, or off and a file offset.".into());
    }
    let value = u64::from_str_radix(digits, 16)
        .map_err(|_| "Enter a hexadecimal address or offset.".to_owned())?;
    Ok(if offset {
        Target::Offset(value)
    } else {
        Target::Address(value)
    })
}

impl Layout {
    /// Where a Go to entry lands in this dump.
    pub fn resolve(&self, target: Target) -> Result<u64, String> {
        let address = match (self.space, target) {
            (Space::FileOffset, Target::Address(value) | Target::Offset(value)) => value,
            (Space::Address, Target::Address(address)) => address,
            (Space::Address, Target::Offset(offset)) => self
                .address_of_offset(offset)
                .ok_or_else(|| format!("No segment maps file offset 0x{offset:x}."))?,
        };
        if self.region_of(address).is_none() {
            return Err(match self.space {
                Space::Address => {
                    format!("{} is not in a file-backed segment.", text::addr(address))
                }
                Space::FileOffset => format!("Offset 0x{address:x} is past the end of the file."),
            });
        }
        Ok(address)
    }
}

// ---- The dump --------------------------------------------------------------

/// What a dump remembers between frames.
#[derive(Clone, Debug, Default)]
pub struct DumpMemory {
    pub scroll_x: f32,
    pub offset_y: f32,
    pub viewport: f32,
    /// Rows wholly in view last frame.
    pub visible: Range<usize>,
    /// Page keys take effect while the pointer is over the dump, or after
    /// a click in it until a click elsewhere (and always while its pane
    /// has the keyboard).
    pub keyboard: bool,
}

/// What the dump shows this frame.
pub struct DumpInput<'a> {
    pub id: &'a str,
    pub layout: &'a Layout,
    pub cache: &'a PageCache,
    /// Bytes drawn selected (the selected instruction, the cursor).
    pub selected: Option<Range<u64>>,
    /// Bring this address into view when it is not.
    pub scroll_to: Option<u64>,
    /// The dump's pane has the keyboard: the page keys scroll it.
    pub focused: bool,
}

#[derive(Debug, Default)]
pub struct DumpOutput {
    /// Rows drawn this frame.
    pub rows: Range<usize>,
    pub clicked: Option<u64>,
    /// The scroll target was applied (or cannot be).
    pub scrolled: bool,
    /// An item menu entry picked on a mapped byte (Select on the
    /// right-click).
    pub item: Option<(ItemAction, ItemTarget)>,
}

struct Metrics {
    font: FontId,
    advance: f32,
    row_height: f32,
    columns: Columns,
}

impl Metrics {
    fn new(ui: &mut Ui, layout: &Layout) -> Self {
        let font = text::code_font(ui.style());
        let advance = ui.fonts_mut(|fonts| fonts.glyph_width(&font, '0'));
        Self {
            font,
            advance,
            row_height: widgets::code_row_height(ui),
            columns: Columns {
                addr_width: layout.addr_width,
            },
        }
    }

    fn x(&self, column: usize) -> f32 {
        tokens::S2 + column as f32 * self.advance
    }

    fn width(&self) -> f32 {
        self.x(self.columns.chars()) + tokens::S4
    }

    fn cell(&self, row: Rect, column: usize, chars: usize) -> Rect {
        Rect::from_x_y_ranges(
            row.left() + self.x(column)..=row.left() + self.x(column + chars),
            row.y_range(),
        )
    }
}

/// The column header over a dump, aligned to its columns and shifted with
/// its horizontal scroll: CAPTION in text_muted over a 1px rule.
fn column_band(ui: &mut Ui, metrics: &Metrics, scroll_x: f32) {
    let width = ui.available_width();
    let (band, _) = ui.allocate_exact_size(vec2(width, tokens::ROW), Sense::hover());
    ui.painter().rect_filled(band, 0.0, palette().bg_faint);
    let columns = metrics.columns;
    let mut cells = vec![("Address".to_owned(), 0, columns.addr_width)];
    cells
        .extend((0..COLUMNS as usize).map(|index| (format!("{index:02x}"), columns.hex(index), 2)));
    cells.push(("ASCII".to_owned(), columns.ascii(0), COLUMNS as usize));
    for (index, (label, column, chars)) in cells.into_iter().enumerate() {
        let left = band.left() - scroll_x + metrics.x(column);
        let cell =
            Rect::from_x_y_ranges(left..=left + chars as f32 * metrics.advance, band.y_range());
        if !cell.intersects(band) {
            continue;
        }
        let mut child = ui.new_child(
            UiBuilder::new()
                .max_rect(cell)
                .layout(egui::Layout::left_to_right(egui::Align::Center)),
        );
        child.set_clip_rect(band.intersect(ui.clip_rect()));
        widgets::column_header(&mut child, &label, index, None, false);
    }
    widgets::rule(ui);
}

fn region_job(layout: &Layout, region: &Region, metrics: &Metrics) -> LayoutJob {
    let range = match layout.space {
        Space::Address => format!(
            "{}–{}",
            text::addr(region.start),
            text::addr(region.mem_end())
        ),
        Space::FileOffset => format!("0x{:x}–0x{:x}", region.start, region.end()),
    };
    let mut meta = vec![range];
    if !region.permissions.is_empty() {
        meta.insert(0, region.permissions.clone());
    }
    if layout.space == Space::Address
        && let Some(offset) = region.file_offset
    {
        meta.push(text::offset(offset));
    }
    meta.push(text::counted(region.len as usize, "byte", "bytes"));
    if region.mem_len > region.len {
        meta.push(format!(
            "{} zero fill",
            text::counted((region.mem_len - region.len) as usize, "byte", "bytes")
        ));
    }
    let meta = format!("  {}", meta.join("  "));
    text::baseline_job(&[
        (&region.name, metrics.font.clone(), palette().text_strong),
        (&meta, fonts::code_meta(), palette().text_muted),
    ])
}

fn append(job: &mut LayoutJob, text: &str, font: &FontId, color: Color32) {
    job.append(
        text,
        0.0,
        TextFormat {
            font_id: font.clone(),
            color,
            ..Default::default()
        },
    );
}

fn bytes_job(
    layout: &Layout,
    cache: &PageCache,
    region: &Region,
    base: u64,
    metrics: &Metrics,
) -> LayoutJob {
    let font = &metrics.font;
    let mut job = LayoutJob::default();
    let address = match layout.space {
        Space::Address => text::addr_col(base, layout.addr_width),
        Space::FileOffset => format!("{base:0width$x}", width = layout.addr_width),
    };
    append(&mut job, &address, font, palette().observed);
    append(&mut job, "  ", font, palette().code_text);
    let mut ascii: Vec<(char, Color32)> = Vec::with_capacity(COLUMNS as usize);
    for index in 0..COLUMNS {
        let address = base + index;
        let state = if address < region.start || address >= region.end() {
            ByteState::Missing
        } else {
            cache.byte(layout, address)
        };
        let (cell, glyph, color, glyph_color) = match state {
            ByteState::Ready(byte) => {
                let class = byte_class(byte);
                let glyph = if class == ByteClass::Printable {
                    char::from(byte)
                } else {
                    '.'
                };
                let glyph_color = if class == ByteClass::Printable {
                    palette().code_text
                } else {
                    palette().text_weak
                };
                (format!("{byte:02x}"), glyph, byte_color(class), glyph_color)
            }
            ByteState::Failed => (
                "??".into(),
                '?',
                palette().text_disabled,
                palette().text_disabled,
            ),
            ByteState::Loading | ByteState::Missing => (
                "  ".into(),
                ' ',
                palette().text_disabled,
                palette().text_disabled,
            ),
        };
        append(&mut job, &cell, font, color);
        append(&mut job, if index == 7 { "  " } else { " " }, font, color);
        ascii.push((glyph, glyph_color));
    }
    append(&mut job, " ", font, palette().code_text);
    for (glyph, color) in ascii {
        append(&mut job, glyph.encode_utf8(&mut [0; 4]), font, color);
    }
    job
}

/// Scroll by a page or to an end with the keyboard. A page is the rows
/// in view less one, and the offset lands on a row edge, so the top row
/// is never cut after paging.
fn key_scroll(ui: &Ui, memory: &DumpMemory, row_height: f32, total: f32) -> Option<f32> {
    let page = page_offset(memory.viewport, row_height);
    ui.input_mut(|input| {
        if input.consume_key(Modifiers::NONE, Key::PageDown) {
            Some(memory.offset_y + page)
        } else if input.consume_key(Modifiers::NONE, Key::PageUp) {
            Some(memory.offset_y - page)
        } else if input.consume_key(Modifiers::NONE, Key::Home) {
            Some(0.0)
        } else if input.consume_key(Modifiers::NONE, Key::End) {
            Some(total)
        } else {
            None
        }
    })
    .map(|offset| snap_offset(offset, row_height, total, memory.viewport))
}

/// The scroll distance of one page: whole rows, one kept in view.
fn page_offset(viewport: f32, row_height: f32) -> f32 {
    ((viewport / row_height).floor() - 1.0).max(1.0) * row_height
}

/// `offset` on a row edge, inside the scroll range.
fn snap_offset(offset: f32, row_height: f32, total: f32, viewport: f32) -> f32 {
    let snapped = (offset / row_height).round() * row_height;
    snapped.clamp(0.0, (total - viewport).max(0.0))
}

/// The dump: a column header, then every row of `layout` on `bg_code`,
/// virtualised. Returns the rows drawn and a clicked byte.
pub fn dump(ui: &mut Ui, input: DumpInput<'_>, memory: &mut DumpMemory) -> DumpOutput {
    let layout = input.layout;
    let metrics = Metrics::new(ui, layout);
    let mut output = DumpOutput::default();
    column_band(ui, &metrics, memory.scroll_x);
    let total = layout.rows() as f32 * metrics.row_height;
    let mut scroll = egui::ScrollArea::both()
        .id_salt(("hex_dump", input.id))
        .auto_shrink([false, false]);
    if let Some(address) = input.scroll_to {
        output.scrolled = true;
        if let Some(row) = layout.row_of(address)
            && !(memory.visible.contains(&row) && memory.visible.len() > 1)
        {
            // A third down, with its region's header in view when close.
            let target = (row as f32 * metrics.row_height - ui.available_height() / 3.0).max(0.0);
            scroll = scroll.vertical_scroll_offset(target);
        }
    }
    let body = ui.available_rect_before_wrap();
    let pointer_in = ui.rect_contains_pointer(body);
    if ui.input(|i| i.pointer.primary_pressed()) && !pointer_in {
        memory.keyboard = false;
    }
    if (pointer_in || memory.keyboard || input.focused)
        && !ui.ctx().egui_wants_keyboard_input()
        && let Some(offset) = key_scroll(ui, memory, metrics.row_height, total)
    {
        scroll = scroll.vertical_scroll_offset(offset);
    }
    let width = metrics.width();
    let shown = widgets::code_frame().show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        scroll.show_rows(ui, metrics.row_height, layout.rows(), |ui, rows| {
            let width = ui.available_width().max(width);
            ui.set_min_width(width);
            for index in rows.clone() {
                let (rect, response) =
                    ui.allocate_exact_size(vec2(width, metrics.row_height), Sense::click());
                if !ui.is_rect_visible(rect) {
                    continue;
                }
                match layout.row(index) {
                    Some(Row::Header(region)) => {
                        let painter = ui.painter();
                        painter.rect_filled(rect, 0.0, palette().bg_faint);
                        if index > 0 {
                            painter.hline(
                                rect.x_range(),
                                rect.top() + 0.5,
                                Stroke::new(tokens::HAIRLINE, palette().line),
                            );
                        }
                        let galley = ui.painter().layout_job(region_job(
                            layout,
                            &layout.regions[region],
                            &metrics,
                        ));
                        let y = rect.center().y - galley.size().y / 2.0;
                        ui.painter().galley(
                            pos2(rect.left() + metrics.x(0), y),
                            galley,
                            palette().code_text,
                        );
                    }
                    Some(Row::Bytes { region, base }) => {
                        let span = &layout.regions[region];
                        let pointer = response.hover_pos().and_then(|pos| {
                            let column =
                                ((pos.x - rect.left() - metrics.x(0)) / metrics.advance).floor();
                            (column >= 0.0)
                                .then(|| metrics.columns.byte_at(column as usize))
                                .flatten()
                                .map(|index| base + index as u64)
                                .filter(|&address| address >= span.start && address < span.end())
                        });
                        let painter = ui.painter();
                        widgets::code_row(
                            painter,
                            rect,
                            widgets::RowState {
                                hovered: response.hovered(),
                                ..Default::default()
                            },
                        );
                        let fills: Vec<Option<Color32>> = (0..COLUMNS)
                            .map(|index| {
                                let address = base + index;
                                let inside = address >= span.start && address < span.end();
                                if inside
                                    && input
                                        .selected
                                        .as_ref()
                                        .is_some_and(|selected| selected.contains(&address))
                                {
                                    Some(palette().select)
                                } else if pointer == Some(address) {
                                    Some(palette().highlight)
                                } else {
                                    None
                                }
                            })
                            .collect();
                        for (index, fill) in fills.iter().enumerate() {
                            let Some(fill) = *fill else {
                                continue;
                            };
                            // A run of selected bytes is one band, gaps included.
                            let joined = fills.get(index + 1) == Some(&Some(fill));
                            let chars = if joined {
                                metrics.columns.hex(index + 1) - metrics.columns.hex(index)
                            } else {
                                2
                            };
                            let hex = metrics.cell(rect, metrics.columns.hex(index), chars);
                            let ascii = metrics.cell(rect, metrics.columns.ascii(index), 1);
                            painter.rect_filled(hex, 0.0, fill);
                            painter.rect_filled(ascii, 0.0, fill);
                        }
                        let job = bytes_job(layout, input.cache, span, base, &metrics);
                        let galley = ui.painter().layout_job(job);
                        let y = rect.center().y - galley.size().y / 2.0;
                        ui.painter().galley(
                            pos2(rect.left() + metrics.x(0), y),
                            galley,
                            palette().code_text,
                        );
                        let response = match pointer {
                            Some(address) => {
                                let mut tip = text::addr(address);
                                if layout.space == Space::Address
                                    && let Some(offset) = layout.file_offset_of(address)
                                {
                                    tip = format!("{tip} · {}", text::offset(offset));
                                }
                                if let ByteState::Failed = input.cache.byte(layout, address)
                                    && let Some(key) = layout.page_of(address)
                                    && let Some(error) = input.cache.failure(&[key])
                                {
                                    tip = format!("{tip}\n{}", text::error_text(error).message);
                                }
                                response.on_hover_text(tip)
                            }
                            None => response,
                        };
                        if response.clicked()
                            && let Some(address) = pointer
                        {
                            output.clicked = Some(address);
                            memory.keyboard = true;
                        }
                        // The item menu on a mapped byte, its target fixed
                        // when it opens (the pointer then moves into it).
                        if layout.space == Space::Address {
                            let key = response.id.with("hex-menu-target");
                            if response.secondary_clicked()
                                && let Some(address) = pointer
                            {
                                ui.data_mut(|d| d.insert_temp(key, address));
                            }
                            if let Some(address) = ui.data(|d| d.get_temp::<u64>(key)).or(pointer) {
                                let target = ItemTarget::Address(address);
                                if let Some(picked) = item_menu(&response, &target) {
                                    output.item = Some((picked, target));
                                }
                            }
                        }
                    }
                    None => {}
                }
            }
            rows
        })
    });
    let scrolled = shown.inner;
    output.rows = scrolled.inner;
    memory.scroll_x = scrolled.state.clamped_offset().x;
    memory.offset_y = scrolled.state.clamped_offset().y;
    memory.viewport = scrolled.inner_rect.height();
    let first = (memory.offset_y / metrics.row_height).ceil() as usize;
    let last = ((memory.offset_y + memory.viewport) / metrics.row_height).floor() as usize;
    memory.visible = first..last.max(first).min(layout.rows());
    output
}

// ---- The inspector's 64-byte preview (kept for older callers) --------------

/// One read of `range` as a small dump (the signature older callers use;
/// the tab shows the whole image with [`dump`]).
pub fn hex(
    ui: &mut Ui,
    range: Option<ByteRange>,
    bytes: Option<&Result<HexBytes, String>>,
) -> Option<Action> {
    let Some(range) = range else {
        widgets::empty_state(ui, "Select an instruction or mapped string.", None);
        return None;
    };
    let bytes = match bytes {
        None => {
            ui.spinner();
            return None;
        }
        Some(Err(message)) => {
            let error = text::error_text(message);
            let shown = ui.label(text::caption(&error.message).color(palette().bad));
            if let Some(detail) = &error.detail {
                shown.on_hover_text(detail);
            }
            return ui
                .add(widgets::small_action("Retry"))
                .clicked()
                .then_some(Action::RetryHex);
        }
        Some(Ok(bytes)) => bytes,
    };
    let layout = Layout::new(
        Space::Address,
        vec![Region {
            name: "Bytes".into(),
            start: bytes.address,
            len: bytes.bytes.len() as u64,
            mem_len: bytes.bytes.len() as u64,
            file_offset: Some(bytes.file_offset),
            permissions: String::new(),
        }],
        Vec::new(),
    );
    let mut cache = PageCache::default();
    let key = PageKey {
        region: 0,
        index: 0,
    };
    cache.begin(key);
    cache.finish(
        key,
        Ok(PageBytes {
            start: bytes.address,
            bytes: bytes.bytes.clone(),
            file_offset: Some(bytes.file_offset),
            source_index: bytes.source_index,
        }),
    );
    widgets::pane_header(
        ui,
        "Hex",
        &format!("Observed · {}", text::offset(bytes.file_offset)),
    );
    let mut memory = DumpMemory::default();
    dump(
        ui,
        DumpInput {
            id: "preview",
            layout: &layout,
            cache: &cache,
            selected: Some(range.address..range.address + range.length as u64),
            scroll_to: None,
            focused: false,
        },
        &mut memory,
    );
    None
}

// ---- A data location in the centre -----------------------------------------

/// What is known of a data location: observed table facts from the
/// layout, and the engine's `resolve_data` answer when it has one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DataFacts {
    pub mapped: Option<bool>,
    pub section: Option<String>,
    pub segment: Option<String>,
    pub symbol: Option<String>,
    pub symbol_offset: u64,
    /// The symbol's end is inferred from the next name.
    pub symbol_inferred: bool,
    pub library: Option<String>,
    pub kind: Option<String>,
    pub value: Option<String>,
    pub bytes: Option<String>,
    pub file_offset: Option<u64>,
    pub partial: bool,
}

impl DataFacts {
    /// Parse a `resolve_data` reply.
    pub fn parse(reply: &serde_json::Value) -> Result<Self, String> {
        use crate::mcp::tools::{Status, parse_address, reply_message};
        let status = Status::parse(&reply["status"]);
        if !status.has_answer() && reply["mapped"].is_null() {
            return Err(reply_message(
                reply,
                "The server did not resolve this address.",
            ));
        }
        let text = |value: &serde_json::Value| value.as_str().map(str::to_owned);
        let symbol = &reply["symbol"];
        let pointee = &reply["pointee"];
        let value = match pointee["kind"].as_str() {
            Some("pointer") => {
                let to = &pointee["to"];
                let target = text(&to["name"])
                    .or_else(|| parse_address(&to["address"]).map(crate::theme::text::addr))
                    .or_else(|| text(&to["text"]).map(|text| format!("\"{text}\"")));
                Some(match (target, text(&to["kind"])) {
                    (Some(target), Some(kind)) => format!("Pointer to {kind} {target}"),
                    (Some(target), None) => format!("Pointer to {target}"),
                    (None, _) => text(&pointee["raw"])
                        .map(|raw| format!("Pointer {raw}"))
                        .unwrap_or_else(|| "Pointer".into()),
                })
            }
            Some("number") => text(&pointee["hex"]).map(|hex| format!("Number {hex}")),
            Some("text") | Some("c_string") => {
                text(&pointee["text"]).map(|text| format!("Text \"{text}\""))
            }
            Some("zero_fill") => Some("Zero fill".into()),
            Some(other) => Some(crate::theme::text::sentence_case(&other.replace('_', " "))),
            None => None,
        };
        Ok(Self {
            mapped: reply["mapped"].as_bool(),
            section: text(&reply["section"]),
            segment: text(&reply["segment"]),
            symbol: text(&symbol["name"]),
            symbol_offset: symbol["offset_in_symbol"].as_u64().unwrap_or(0),
            symbol_inferred: symbol["extent"].as_str() == Some("next_name"),
            library: text(&symbol["library"]),
            kind: text(&reply["kind"]),
            value,
            bytes: text(&reply["bytes"]["hex"]).map(|hex| spaced(&hex)),
            file_offset: reply["bytes"]["file_offset"].as_u64(),
            partial: status == Status::Partial,
        })
    }
}

/// "500000002e" as "50 00 00 00 2e".
fn spaced(hex: &str) -> String {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| String::from_utf8_lossy(pair).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The centre's summary of a data location.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DataSummary {
    pub address: u64,
    /// From the image's own tables.
    pub segment: Option<String>,
    /// The segment's "rw-".
    pub permissions: Option<String>,
    pub section: Option<String>,
    pub file_offset: Option<u64>,
    /// None while the engine is asked; its answer or why there is none.
    pub facts: Option<Result<DataFacts, String>>,
}

impl DataSummary {
    pub fn section_name(&self) -> Option<String> {
        self.section
            .clone()
            .or_else(|| {
                self.facts
                    .as_ref()
                    .and_then(|facts| facts.as_ref().ok()?.section.clone())
            })
            .or_else(|| self.segment.clone())
    }

    fn facts(&self) -> Option<&DataFacts> {
        self.facts.as_ref()?.as_ref().ok()
    }

    pub fn mapped(&self) -> bool {
        self.segment.is_some() || self.facts().and_then(|facts| facts.mapped) == Some(true)
    }

    /// "nearest g_flags+0x8", or None when no symbol is near.
    pub fn nearest(&self) -> Option<String> {
        let facts = self.facts()?;
        let name = facts.symbol.as_ref()?;
        Some(if facts.symbol_offset > 0 {
            format!("{name}+0x{:x}", facts.symbol_offset)
        } else {
            name.clone()
        })
    }

    /// "in __DATA,__data · nearest _flags": the line under the title.
    pub fn place(&self) -> String {
        let mut parts = Vec::new();
        match self.section_name() {
            Some(section) => parts.push(format!("in {section}")),
            None if self.facts.is_some() && !self.mapped() => {
                parts.push("not mapped by any segment".into());
            }
            None => {}
        }
        if let Some(nearest) = self.nearest() {
            parts.push(format!("nearest {nearest}"));
        }
        parts.join(" · ")
    }
}

/// Paint the centre's data summary: TITLE "Data at 0x…", where it lies,
/// then labelled observed and inferred rows.
pub fn data_summary(ui: &mut Ui, summary: &DataSummary) {
    widgets::pane_header(ui, "Data", "Not code: no pseudocode at this address");
    egui::Frame::NONE
        .inner_margin(egui::Margin::same(tokens::S5 as i8))
        .show(ui, |ui| {
            ui.label(text::title(format!(
                "Data at {}",
                text::addr(summary.address)
            )));
            let place = summary.place();
            if !place.is_empty() {
                ui.label(text::caption(place));
            }
            ui.add_space(tokens::S4);
            let facts = summary.facts();
            let mut rows: Vec<(&str, String, Color32, Option<&str>)> = Vec::new();
            if let Some(segment) = &summary.segment {
                let segment = match &summary.permissions {
                    Some(permissions) => format!("{segment}  {permissions}"),
                    None => segment.clone(),
                };
                rows.push(("Segment", segment, palette().code_text, Some("Observed")));
            }
            if let Some(section) = summary.section_name() {
                rows.push(("Section", section, palette().code_text, Some("Observed")));
            }
            if let Some(offset) = summary
                .file_offset
                .or_else(|| facts.and_then(|facts| facts.file_offset))
            {
                rows.push((
                    "File offset",
                    format!("0x{offset:x}"),
                    palette().observed,
                    Some("Observed"),
                ));
            }
            if let Some(facts) = facts {
                match summary.nearest() {
                    Some(nearest) => {
                        let mut value = nearest;
                        if let Some(library) = &facts.library {
                            value = format!("{value} ({library})");
                        }
                        let provenance = if facts.symbol_inferred && facts.symbol_offset > 0 {
                            Some("End inferred")
                        } else {
                            Some("Observed")
                        };
                        rows.push(("Symbol", value, palette().code_text, provenance));
                    }
                    None => rows.push((
                        "Symbol",
                        "No symbol names this address".into(),
                        palette().text_muted,
                        None,
                    )),
                }
                if let Some(kind) = &facts.kind {
                    rows.push((
                        "Kind",
                        text::sentence_case(kind),
                        palette().code_text,
                        Some("Inferred"),
                    ));
                }
                if let Some(value) = &facts.value {
                    rows.push((
                        "Holds",
                        value.clone(),
                        palette().code_text,
                        Some("Inferred"),
                    ));
                }
                if let Some(bytes) = &facts.bytes {
                    rows.push((
                        "Bytes",
                        bytes.clone(),
                        palette().observed_bytes,
                        Some("Observed"),
                    ));
                }
            }
            match &summary.facts {
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(text::caption("Resolving the address…"));
                    });
                }
                Some(Err(error)) => {
                    let error = text::error_text(error);
                    let shown = ui.label(text::caption(format!(
                        "The server did not describe this address: {}",
                        error.message
                    )));
                    if let Some(detail) = &error.detail {
                        shown.on_hover_text(detail);
                    }
                }
                Some(Ok(facts)) if facts.partial => {
                    ui.label(
                        text::caption(format!(
                            "{} Partial index: a missing name is not evidence of none.",
                            text::WARN_GLYPH
                        ))
                        .color(palette().warn),
                    );
                }
                Some(Ok(_)) => {}
            }
            ui.add_space(tokens::S4);
            // Values truncate with "…" (whole on hover) so a narrow centre
            // never scrolls the facts sideways.
            let width = |ui: &Ui, word: &str| {
                egui::WidgetText::from(text::caption(word))
                    .into_galley(
                        ui,
                        Some(egui::TextWrapMode::Extend),
                        f32::INFINITY,
                        egui::TextStyle::Small,
                    )
                    .size()
                    .x
            };
            let labels = rows
                .iter()
                .map(|(label, ..)| width(ui, label))
                .fold(0.0, f32::max);
            let words = rows
                .iter()
                .filter_map(|(.., provenance)| *provenance)
                .map(|word| width(ui, word))
                .fold(0.0, f32::max);
            let value_width =
                (ui.available_width() - labels - words - 2.0 * tokens::S5).max(tokens::S6 * 4.0);
            egui::Grid::new("hex_data_summary")
                .num_columns(3)
                .spacing([tokens::S5, tokens::S1])
                .show(ui, |ui| {
                    for (label, value, color, provenance) in rows {
                        ui.label(text::caption(label));
                        ui.scope(|ui| {
                            ui.set_max_width(value_width);
                            // A cut value shows whole on hover.
                            ui.add(egui::Label::new(text::code(value).color(color)).truncate());
                        });
                        match provenance {
                            Some(word @ ("Inferred" | "End inferred")) => {
                                ui.label(text::caption(word).color(palette().inferred))
                            }
                            Some(word) => ui.label(text::caption(word).color(palette().observed)),
                            None => ui.label(""),
                        };
                        ui.end_row();
                    }
                });
            ui.add_space(tokens::S4);
            if summary.mapped() {
                ui.label(text::caption("Its bytes are selected in the Hex view."));
            }
        });
}

/// The centre's dump of a file that did not parse: a header, then the
/// file by offset.
pub fn file_header(ui: &mut Ui, layout: Option<&Layout>, close: &mut bool) {
    let meta = match layout {
        Some(layout) => format!(
            "Observed · file offsets · {}",
            text::counted(
                layout.regions.first().map_or(0, |region| region.len) as usize,
                "byte",
                "bytes"
            )
        ),
        None => "Observed · file offsets".into(),
    };
    widgets::pane_header_with(ui, "File Bytes", &meta, false, |ui| {
        *close |= ui
            .add(widgets::small_action("Close"))
            .on_hover_text("Back to the error")
            .clicked();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_keys_land_on_row_edges() {
        // 17 pt rows, 300 pt in view: 17 rows fit, a page is 16.
        assert_eq!(page_offset(300.0, 17.0), 16.0 * 17.0);
        assert_eq!(page_offset(10.0, 17.0), 17.0, "a page is a row at least");
        // From a wheel offset of 40 (row 2.35), a page down lands on row 18.
        let total = 1000.0 * 17.0;
        assert_eq!(snap_offset(40.0 + 272.0, 17.0, total, 300.0), 18.0 * 17.0);
        assert_eq!(snap_offset(-5.0, 17.0, total, 300.0), 0.0);
        assert_eq!(snap_offset(total, 17.0, total, 300.0), total - 300.0);
    }

    fn segment(name: &str, start: u64, len: u64, offset: u64) -> Region {
        Region {
            name: name.into(),
            start,
            len,
            mem_len: len,
            file_offset: Some(offset),
            permissions: "r--".into(),
        }
    }

    /// The arm64e slice of ls: __PAGEZERO has no bytes.
    fn ls() -> Layout {
        Layout::new(
            Space::Address,
            vec![
                Region {
                    mem_len: 0x1_0000_0000,
                    ..segment("__PAGEZERO", 0, 0, 0)
                },
                segment("__TEXT", 0x1_0000_0000, 0x8000, 0x10000),
                segment("__DATA_CONST", 0x1_0000_8000, 0x4000, 0x18000),
                segment("__DATA", 0x1_0000_c000, 0x4000, 0x1c000),
                Region {
                    mem_len: 0x8000,
                    ..segment("__LINKEDIT", 0x1_0001_0000, 0x5a60, 0x20000)
                },
            ],
            vec![SectionSpan {
                name: "__DATA,__data".into(),
                start: 0x1_0000_c000,
                size: 0x20,
                kind: Some("regular".into()),
            }],
        )
    }

    #[test]
    fn row_count_comes_from_the_segments() {
        let layout = ls();
        assert_eq!(layout.regions.len(), 4, "__PAGEZERO has no file bytes");
        assert_eq!(layout.unbacked.len(), 1);
        // A header per region, then a row per 16 bytes (rounded up).
        let rows = (1 + 0x800) + (1 + 0x400) + (1 + 0x400) + (1 + 0x5a6);
        assert_eq!(layout.rows(), rows);
        assert_eq!(layout.addr_width, 16);
        assert_eq!(layout.row(0), Some(Row::Header(0)));
        assert_eq!(
            layout.row(1),
            Some(Row::Bytes {
                region: 0,
                base: 0x1_0000_0000
            })
        );
        assert_eq!(
            layout.row(0x800),
            Some(Row::Bytes {
                region: 0,
                base: 0x1_0000_7ff0
            })
        );
        assert_eq!(layout.row(0x801), Some(Row::Header(1)));
        assert_eq!(layout.row(rows), None);
        // Every byte row maps back to itself.
        for index in [1, 2, 0x800, 0x802, rows - 1] {
            let Some(Row::Bytes { base, .. }) = layout.row(index) else {
                panic!("row {index}");
            };
            assert_eq!(layout.row_of(base), Some(index));
            assert_eq!(layout.row_of(base + 15), Some(index));
        }
        assert_eq!(layout.row_of(0x1000), None, "__PAGEZERO is not dumped");
        assert_eq!(layout.row_of(0x1_0001_5a60), None, "past the file bytes");
    }

    #[test]
    fn unaligned_regions_start_on_a_partial_row() {
        let layout = Layout::new(
            Space::Address,
            vec![segment(".data", 0x4003e8, 0x20, 0)],
            vec![],
        );
        // 0x4003e0..0x4003f0, 0x4003f0..0x400400, 0x400400..0x400410.
        assert_eq!(layout.rows(), 1 + 3);
        assert_eq!(layout.row_of(0x4003e8), Some(1));
        assert_eq!(layout.row_of(0x400407), Some(3));
        assert_eq!(layout.addr_width, 8);
        // Overlapping regions are cut to the earlier one.
        let layout = Layout::new(
            Space::Address,
            vec![
                segment("a", 0x1000, 0x100, 0),
                segment("b", 0x1080, 0x100, 0x80),
            ],
            vec![],
        );
        assert_eq!(layout.regions[1].start, 0x1100);
        assert_eq!(layout.regions[1].len, 0x80);
        assert_eq!(layout.regions[1].file_offset, Some(0x100));
    }

    #[test]
    fn the_page_cache_maps_rows_to_4k_blocks() {
        let layout = ls();
        let text = 0x1_0000_0000;
        assert_eq!(
            layout.page_of(text),
            Some(PageKey {
                region: 0,
                index: 0
            })
        );
        assert_eq!(
            layout.page_of(text + 0xfff),
            Some(PageKey {
                region: 0,
                index: 0
            })
        );
        assert_eq!(
            layout.page_of(text + 0x1000),
            Some(PageKey {
                region: 0,
                index: 1
            })
        );
        assert_eq!(
            layout.page_span(PageKey {
                region: 0,
                index: 1
            }),
            text + 0x1000..text + 0x2000
        );
        // The last page of __LINKEDIT is short.
        assert_eq!(
            layout.page_span(PageKey {
                region: 3,
                index: 5
            }),
            0x1_0001_5000..0x1_0001_5a60
        );
        // 256 rows a page: rows 1..=256 are page 0, row 257 starts page 1.
        assert_eq!(
            layout.pages_for_rows(0..257),
            vec![PageKey {
                region: 0,
                index: 0
            }]
        );
        assert_eq!(
            layout.pages_for_rows(250..300),
            vec![
                PageKey {
                    region: 0,
                    index: 0
                },
                PageKey {
                    region: 0,
                    index: 1
                }
            ]
        );
        // Across a region boundary, the header row asks for nothing.
        assert_eq!(
            layout.pages_for_rows(0x800..0x804),
            vec![
                PageKey {
                    region: 0,
                    index: 7
                },
                PageKey {
                    region: 1,
                    index: 0
                }
            ]
        );
        // An unaligned region's page is relative to its start.
        let layout = Layout::new(
            Space::Address,
            vec![segment(".data", 0x4003e8, 0x2000, 0)],
            vec![],
        );
        assert_eq!(
            layout.page_of(0x4013e7),
            Some(PageKey {
                region: 0,
                index: 0
            })
        );
        assert_eq!(
            layout.page_of(0x4013e8),
            Some(PageKey {
                region: 0,
                index: 1
            })
        );
        assert_eq!(
            layout.pages_for_rows(256..258),
            vec![
                PageKey {
                    region: 0,
                    index: 0
                },
                PageKey {
                    region: 0,
                    index: 1
                }
            ]
        );
    }

    #[test]
    fn the_cache_serves_bytes_and_drops_the_oldest_pages() {
        let layout = ls();
        let mut cache = PageCache::default();
        let key = PageKey {
            region: 0,
            index: 0,
        };
        assert_eq!(cache.byte(&layout, 0x1_0000_0000), ByteState::Loading);
        cache.begin(key);
        assert_eq!(cache.in_flight(), 1);
        cache.finish(
            key,
            Ok(PageBytes {
                start: 0x1_0000_0000,
                bytes: (0..=255).cycle().take(4096).collect(),
                file_offset: Some(0x10000),
                source_index: 0,
            }),
        );
        assert_eq!(cache.byte(&layout, 0x1_0000_0041), ByteState::Ready(0x41));
        assert_eq!(cache.byte(&layout, 0x10), ByteState::Missing);
        let range = ByteRange {
            address: 0x1_0000_0010,
            length: 4,
        };
        let bytes = cache.range_bytes(&layout, range).unwrap().unwrap();
        assert_eq!(bytes.bytes, vec![0x10, 0x11, 0x12, 0x13]);
        assert_eq!(bytes.file_offset, 0x10010);
        // Not yet read: no answer; unmapped: an error.
        let later = ByteRange {
            address: 0x1_0000_2000,
            length: 4,
        };
        assert_eq!(cache.range_bytes(&layout, later), None);
        assert!(
            cache
                .range_bytes(
                    &layout,
                    ByteRange {
                        address: 0x20,
                        length: 1
                    }
                )
                .unwrap()
                .is_err()
        );
        let failed = PageKey {
            region: 1,
            index: 0,
        };
        cache.begin(failed);
        cache.finish(failed, Err("read_native_bytes: no".into()));
        assert_eq!(cache.byte(&layout, 0x1_0000_8000), ByteState::Failed);
        cache.retry_failed();
        assert_eq!(cache.get(failed), None);

        for index in 0..(MAX_PAGES as u64 + 8) {
            let key = PageKey { region: 2, index };
            cache.begin(key);
            cache.finish(key, Err("x".into()));
            cache.touch(&[
                key,
                PageKey {
                    region: 0,
                    index: 0,
                },
            ]);
        }
        assert_eq!(cache.len(), MAX_PAGES);
        assert!(
            cache
                .get(PageKey {
                    region: 0,
                    index: 0
                })
                .is_some(),
            "a page kept in view is never dropped"
        );
        assert!(
            cache
                .get(PageKey {
                    region: 2,
                    index: 0
                })
                .is_none()
        );
    }

    #[test]
    fn bytes_are_coloured_by_class() {
        assert_eq!(byte_class(0), ByteClass::Zero);
        assert_eq!(byte_class(b'A'), ByteClass::Printable);
        assert_eq!(byte_class(b' '), ByteClass::Printable);
        assert_eq!(byte_class(b'~'), ByteClass::Printable);
        assert_eq!(byte_class(0x7f), ByteClass::Other);
        assert_eq!(byte_class(0xff), ByteClass::Other);
        assert_eq!(byte_class(0x0a), ByteClass::Other);
        let zero = byte_color(ByteClass::Zero);
        let printable = byte_color(ByteClass::Printable);
        let other = byte_color(ByteClass::Other);
        let contrast = |c: egui::Color32| crate::theme::palette::contrast(c, palette().bg_code);
        assert!(contrast(zero) < contrast(other), "zero bytes are dimmed");
        assert!(
            contrast(other) < contrast(printable),
            "printable bytes are brighter"
        );
        assert_ne!(zero, printable);
    }

    #[test]
    fn columns_place_and_find_bytes() {
        let columns = Columns { addr_width: 9 };
        assert_eq!(columns.hex(0), 11);
        assert_eq!(columns.hex(7), 32);
        assert_eq!(columns.hex(8), 36, "one more space after the eighth byte");
        assert_eq!(columns.hex(15), 57);
        assert_eq!(columns.ascii(0), 61);
        assert_eq!(columns.chars(), 77);
        assert_eq!(columns.byte_at(11), Some(0));
        assert_eq!(columns.byte_at(12), Some(0));
        assert_eq!(columns.byte_at(13), None);
        assert_eq!(columns.byte_at(36), Some(8));
        assert_eq!(columns.byte_at(61), Some(0));
        assert_eq!(columns.byte_at(76), Some(15));
        assert_eq!(columns.byte_at(77), None);
        assert_eq!(columns.byte_at(3), None);
        // The row text puts each byte where the columns say.
        let layout = Layout::new(Space::Address, vec![segment("s", 0x1000, 16, 0)], vec![]);
        let mut cache = PageCache::default();
        let key = PageKey {
            region: 0,
            index: 0,
        };
        cache.begin(key);
        cache.finish(
            key,
            Ok(PageBytes {
                start: 0x1000,
                bytes: b"ABCDEFGH\0\x01\x02\x03\x04\x05\x06\x07".to_vec(),
                file_offset: Some(0),
                source_index: 0,
            }),
        );
        let ctx = egui::Context::default();
        let mut out = ctx.run_ui(Default::default(), |ui| {
            let metrics = Metrics::new(ui, &layout);
            let job = bytes_job(&layout, &cache, &layout.regions[0], 0x1000, &metrics);
            let columns = Columns { addr_width: 8 };
            let text: Vec<char> = job.text.chars().collect();
            assert_eq!(text[..8].iter().collect::<String>(), "00001000");
            assert_eq!(text[columns.hex(0)..columns.hex(0) + 2], ['4', '1']);
            assert_eq!(text[columns.hex(8)..columns.hex(8) + 2], ['0', '0']);
            assert_eq!(text[columns.ascii(0)], 'A');
            assert_eq!(text[columns.ascii(8)], '.');
            assert_eq!(text.len(), columns.chars());
        });
        out.textures_delta.clear();
    }

    #[test]
    fn go_to_takes_addresses_and_offsets() {
        let layout = ls();
        assert_eq!(
            parse_target("0x10000c000"),
            Ok(Target::Address(0x1_0000_c000))
        );
        assert_eq!(
            parse_target("10000c000"),
            Ok(Target::Address(0x1_0000_c000))
        );
        assert_eq!(parse_target("off 0x1c000"), Ok(Target::Offset(0x1c000)));
        assert_eq!(parse_target("offset 1c000"), Ok(Target::Offset(0x1c000)));
        assert!(parse_target("").is_err());
        assert!(parse_target("zz").is_err());
        assert_eq!(layout.resolve(Target::Offset(0x1c010)), Ok(0x1_0000_c010));
        assert_eq!(
            layout.resolve(Target::Address(0x1_0000_0700)),
            Ok(0x1_0000_0700)
        );
        assert!(layout.resolve(Target::Address(0x2000)).is_err());
        assert!(layout.resolve(Target::Offset(0x1)).is_err());
        let file = Layout::file(5000);
        assert_eq!(file.space, Space::FileOffset);
        assert_eq!(file.resolve(Target::Address(0x100)), Ok(0x100));
        assert!(file.resolve(Target::Offset(5000)).is_err());
        assert_eq!(file.rows(), 1 + 313);
        assert_eq!(layout.file_offset_of(0x1_0000_07f4), Some(0x107f4));
        assert_eq!(layout.address_of_offset(0x107f4), Some(0x1_0000_07f4));
        assert_eq!(
            layout.segment_of(0x10).map(|s| s.name.as_str()),
            Some("__PAGEZERO")
        );
        assert_eq!(
            layout.section_of(0x1_0000_c008).map(|s| s.name.as_str()),
            Some("__DATA,__data")
        );
    }

    #[test]
    fn a_resolve_data_reply_reads_as_a_summary() {
        let reply = serde_json::json!({
            "address": "0x100008270", "status": "partial", "mapped": true,
            "section": "__DATA_CONST,__auth_got", "segment": "__DATA_CONST",
            "kind": "import",
            "bytes": {"file_offset": 98928, "hex": "01000000000009c0"},
            "pointee": {"kind": "pointer", "raw": "0xc009000000000001",
                        "to": {"kind": "import", "library": "/usr/lib/libncurses.5.4.dylib", "name": "_tgetent"}},
            "symbol": {"address": "0x100008270", "kind": "import", "name": "_tgetent",
                       "library": "/usr/lib/libncurses.5.4.dylib"},
        });
        let facts = DataFacts::parse(&reply).unwrap();
        assert_eq!(facts.section.as_deref(), Some("__DATA_CONST,__auth_got"));
        assert_eq!(facts.value.as_deref(), Some("Pointer to import _tgetent"));
        assert_eq!(facts.bytes.as_deref(), Some("01 00 00 00 00 00 09 c0"));
        assert!(facts.partial);
        let summary = DataSummary {
            address: 0x1_0000_8270,
            segment: Some("__DATA_CONST".into()),
            permissions: Some("rw-".into()),
            section: None,
            file_offset: Some(0x18270),
            facts: Some(Ok(facts)),
        };
        assert_eq!(
            summary.place(),
            "in __DATA_CONST,__auth_got · nearest _tgetent"
        );

        let inside = serde_json::json!({
            "status": "complete", "mapped": true, "section": "__DATA,__data",
            "symbol": {"name": "_flags", "offset_in_symbol": 8, "extent": "next_name"},
            "pointee": {"kind": "number", "hex": "0x0"},
        });
        let facts = DataFacts::parse(&inside).unwrap();
        assert!(facts.symbol_inferred);
        let summary = DataSummary {
            address: 0x1_0000_c008,
            section: Some("__DATA,__data".into()),
            facts: Some(Ok(facts)),
            ..Default::default()
        };
        assert_eq!(summary.place(), "in __DATA,__data · nearest _flags+0x8");

        let unmapped = serde_json::json!({
            "status": "partial", "mapped": false, "section": null, "segment": null, "symbol": null,
        });
        let summary = DataSummary {
            address: 0x1_0002_0000,
            facts: Some(DataFacts::parse(&unmapped)),
            ..Default::default()
        };
        assert_eq!(summary.place(), "not mapped by any segment");
        assert!(
            DataFacts::parse(&serde_json::json!({"status": "failed", "message": "no"})).is_err()
        );
    }
}
