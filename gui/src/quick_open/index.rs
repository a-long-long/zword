// theme-lint: 0
//! What Quick Open and Go to read besides the function list: the image's
//! segments (to check addresses), its imports and exports, and the
//! bookmarks. Read once per binary on a background thread; the bookmarks
//! again each time the palette opens.

use std::sync::atomic::AtomicBool;

use serde_json::json;

use crate::bookmarks::Bookmark;
use crate::model::{demangle_symbol, symbol_display};
use crate::overview::{Summary, SymbolPage, SymbolSource, symbol_request};
use crate::worker::Worker;

use super::target::Segments;

/// `inspect_artifact` pages of segments read at most.
const SEGMENT_PAGES: usize = 16;
/// Pages of imports, and of exports, read at most (128 a page from the
/// symbol table, 64 from the PE tables).
const SYMBOL_PAGES: usize = 16;

/// An import or an export with an address to go to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Symbol {
    pub export: bool,
    /// As the Imports and Exports views show it (no Mach-O underscore).
    pub name: String,
    /// The table's own name (`_strcoll`).
    pub raw: String,
    /// An export's address, or the stub (else slot) an import binds.
    pub address: u64,
    pub library: Option<String>,
    /// A data slot (a PE IAT entry): it opens as bytes, not code.
    pub data: bool,
}

/// The binary-wide lists, as far as they were read.
#[derive(Debug, Default)]
pub(super) struct Index {
    /// None when the image has no segment table to check against.
    pub segments: Option<Segments>,
    pub symbols: Vec<Symbol>,
    /// Why some of the lists are missing or short, for the status line.
    pub notes: Vec<String>,
}

/// Read the segments, imports and exports of `binary_id`.
pub(super) fn load(
    worker: &Worker,
    binary_id: &str,
    current: &dyn Fn() -> bool,
) -> Result<Index, String> {
    let mut index = Index::default();
    let mut summary: Option<Summary> = None;
    let mut offset = 0;
    for _ in 0..SEGMENT_PAGES {
        let reply = worker.call(
            "inspect_artifact",
            json!({ "binary_id": binary_id, "limit": 64, "offset": offset }),
            current,
        )?;
        let page = match Summary::parse(&reply) {
            Ok(page) => page,
            // No image description: nothing to check addresses against.
            Err(_) if summary.is_none() => break,
            Err(error) => return Err(error),
        };
        let next = page.next_offset;
        match &mut summary {
            Some(summary) => summary.segments.extend(page.segments),
            None => summary = Some(page),
        }
        match next {
            Some(next) if next > offset => offset = next,
            _ => break,
        }
    }
    let Some(summary) = summary else {
        index
            .notes
            .push("No segment table: addresses are not checked.".into());
        return Ok(index);
    };
    let segments = Segments::from_summary(&summary);
    if !segments.is_empty() {
        index.segments = Some(segments);
    }
    let source = summary.symbol_source();
    let macho = summary.format.as_deref() == Some("macho");
    for exports in [false, true] {
        match symbols(worker, binary_id, &summary, source, exports, macho, current) {
            Ok((rows, more)) => {
                index.symbols.extend(rows);
                if more {
                    index.notes.push(format!(
                        "Only the first {} are searched.",
                        if exports { "exports" } else { "imports" }
                    ));
                }
            }
            Err(error) => index.notes.push(error),
        }
    }
    Ok(index)
}

/// One table's rows with an address, and whether more were left unread.
fn symbols(
    worker: &Worker,
    binary_id: &str,
    summary: &Summary,
    source: SymbolSource,
    exports: bool,
    macho: bool,
    current: &dyn Fn() -> bool,
) -> Result<(Vec<Symbol>, bool), String> {
    let mut rows = Vec::new();
    let mut offset = 0;
    for _ in 0..SYMBOL_PAGES {
        let Some((tool, arguments)) = symbol_request(source, binary_id, exports, "", offset) else {
            return Ok((rows, false));
        };
        let reply = worker.call(tool, arguments, current)?;
        let page = match source {
            SymbolSource::Pe => SymbolPage::parse_pe(&reply, exports, summary.pe_image())?,
            _ => SymbolPage::parse_symbols(&reply)?,
        };
        rows.extend(page.rows.into_iter().filter_map(|row| {
            let address = row.address?;
            // The engine's demangling is the shown name wherever it gives
            // one (the Overview and the function list show the same).
            let raw = row.raw_name.unwrap_or_else(|| row.name.clone());
            let engine = (raw != row.name).then_some(row.name.as_str());
            (!row.name.is_empty()).then(|| Symbol {
                export: exports,
                name: symbol_display(&raw, macho, demangle_symbol(&raw).as_deref(), engine),
                raw,
                address,
                library: row.library,
                data: row.bytes.is_some(),
            })
        }));
        match page.next_offset {
            Some(next) if next > offset => offset = next,
            _ => return Ok((rows, false)),
        }
    }
    Ok((rows, true))
}

/// The bookmarks of `binary_id` (labelled ones and address notes).
pub(super) fn bookmarks(
    worker: &Worker,
    binary_id: &str,
    no_key_prefix: &AtomicBool,
    current: &dyn Fn() -> bool,
) -> Result<Vec<Bookmark>, String> {
    crate::bookmarks::list(worker, binary_id, no_key_prefix, current)
        .map(|listing| listing.bookmarks)
}
