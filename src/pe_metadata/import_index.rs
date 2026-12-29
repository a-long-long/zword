//! The import slots of a PE image, by preferred address, for analysis.
//!
//! Releases up to 0.2.4 read at most 8,192 slots and 32,768 table entries
//! and refused the whole index of an image with more, so not one of its
//! imports had a name (PR #65). Such an image is read by a second reader
//! with bounds of its own ([`read_beyond_earlier_bounds`]).
//!
//! Releases up to 0.2.6 used that second reader for large tables only. In a
//! smaller table one entry that could not be read, such as a name longer
//! than they took, still cost every import its name (issue #188). Since
//! 0.2.7 the second reader answers for such a table as well ([`UnreadEntry`]).
//!
//! An image the first reader accepts keeps its answer to the byte, and so
//! does one it refuses for the table itself: no end mark, no lookup table,
//! two entries for one slot. For the others, every store of results that can
//! outlive a release knows what the result was made under:
//! `store::large_pe_imports` for the large tables and
//! `pe_metadata::refused_by_earlier_readers` for the small ones.

use super::*;
use std::collections::HashSet;

/// The bounds of the reader of 0.2.4 and earlier. They decide which images
/// keep the answer it gives, so they never change.
const EARLIER_MAX_SLOTS: usize = 8192;
const EARLIER_MAX_WORK: usize = 32_768;

/// Slots kept, the number the page commands walk too
/// ([`MAX_IMPORT_ENTRIES`]). The largest image found on a Windows 11
/// workstation (10,552 executables and libraries) has 13,597 slots. A slot
/// costs 28 bytes and its name.
const MAX_SLOTS: usize = MAX_IMPORT_ENTRIES;
/// Descriptors and thunks read: four for each slot that can be kept. An
/// image whose every slot has a descriptor of its own needs three (the
/// descriptor, the thunk and the null thunk after it).
const MAX_WORK: u64 = 4 * MAX_SLOTS as u64;
/// Bytes of library and symbol names examined.
const MAX_TEXT: u64 = 32 * 1024 * 1024;

/// Begins the warning of an index or a callee table whose image has import
/// slots that could not be read.
pub(crate) const PARTIAL_IMPORTS_WARNING_PREFIX: &str = "PE imports were read in part: ";
/// Begins the warning of a graph with a transfer through a slot that is not
/// in the readable part of its image's import table.
pub(crate) const UNREAD_IMPORT_WARNING_PREFIX: &str = "PE import attribution is partial: ";

const ORDINAL: u32 = 1 << 31;
const NAMELESS: u32 = u32::MAX;

/// A range of [`PeImportIndex::text`] and where the image holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Text {
    file_offset: u64,
    start: u32,
    length: u32,
}

/// What the rows of one descriptor share. The slot and lookup entry of a
/// row lie at the same distance from those of the first row.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Table {
    library: Text,
    descriptor_file_offset: u64,
    slot: u32,
    iat_file_offset: u64,
    lookup_file_offset: u64,
    kind: PeImportTable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Row {
    /// Distance of the slot from [`PeImportIndex::base`].
    slot: u32,
    table: u32,
    /// An index of [`PeImportIndex::names`], or [`ORDINAL`] and the ordinal.
    value: u32,
}

/// The import slots of one image, ascending. A slot that is not listed is
/// not an import only when [`Self::unread`] says so.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PeImportIndex {
    base: u64,
    rows: Vec<Row>,
    tables: Vec<Table>,
    names: Vec<Text>,
    text: String,
    /// Why slots may be missing.
    incomplete: Option<Box<str>>,
}

impl PeImportIndex {
    fn position(&self, slot: u64) -> Option<usize> {
        let slot = u32::try_from(slot.checked_sub(self.base)?).ok()?;
        self.rows.binary_search_by_key(&slot, |row| row.slot).ok()
    }

    pub(crate) fn contains_key(&self, slot: &u64) -> bool {
        self.position(*slot).is_some()
    }

    /// The import bound to the slot at this address.
    pub(crate) fn get(&self, slot: &u64) -> Option<PeImportTarget> {
        self.position(*slot).map(|at| self.target(&self.rows[at]))
    }

    /// The symbol name of the import bound to the slot at this address.
    pub(crate) fn name(&self, slot: u64) -> Option<&str> {
        let row = self.rows[self.position(slot)?];
        (row.value & ORDINAL == 0).then(|| self.str(self.names[row.value as usize]))
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (u64, PeImportTarget)> + '_ {
        self.rows
            .iter()
            .map(|row| (self.base + u64::from(row.slot), self.target(row)))
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.rows.len()
    }

    /// Why this index may lack slots of the image; `None` when it lists
    /// every one.
    pub(crate) fn incomplete(&self) -> Option<&str> {
        self.incomplete.as_deref()
    }

    /// Whether the pointer at `slot` may be an import this index does not
    /// know. Every rule that concludes something from a slot *not* being an
    /// import asks this, and concludes nothing when it is so.
    pub(crate) fn unread(&self, slot: u64) -> bool {
        self.incomplete.is_some() && !self.contains_key(&slot)
    }

    /// The warning of a graph whose calls and jumps at `sites` go through
    /// slots that may be imports ([`Self::unread`]).
    pub(crate) fn unread_warning(&self, sites: &[(u64, u64)]) -> Option<String> {
        let (site, slot) = sites.first()?;
        let more = match sites.len() {
            1 => String::new(),
            count => format!(", and {} more like it", count - 1),
        };
        Some(format!(
            "{UNREAD_IMPORT_WARNING_PREFIX}the transfer at 0x{site:x} goes through the slot at \
             0x{slot:x}, which is not in the readable part of the import table{more}"
        ))
    }

    fn str(&self, text: Text) -> &str {
        &self.text[text.start as usize..][..text.length as usize]
    }

    fn string(&self, text: Text) -> PeString {
        PeString {
            text: self.str(text).to_owned(),
            file_offset: text.file_offset,
        }
    }

    fn target(&self, row: &Row) -> PeImportTarget {
        let table = &self.tables[row.table as usize];
        let delta = u64::from(row.slot - table.slot);
        PeImportTarget {
            slot_address: self.base + u64::from(row.slot),
            iat_file_offset: table.iat_file_offset + delta,
            descriptor_file_offset: table.descriptor_file_offset,
            lookup_file_offset: table.lookup_file_offset + delta,
            library: self.string(table.library),
            name: (row.value & ORDINAL == 0).then(|| self.string(self.names[row.value as usize])),
            ordinal: (row.value & ORDINAL != 0 && row.value != NAMELESS)
                .then_some(row.value as u16),
            table: table.kind,
        }
    }

    fn add_text(&mut self, text: &str, file_offset: u64) -> Text {
        let start = self.text.len() as u32;
        self.text.push_str(text);
        Text {
            file_offset,
            start,
            length: text.len() as u32,
        }
    }

    /// `slot` must follow the slots of the same table added before it.
    fn add_row(&mut self, slot: u32, name: Option<&PeString>, ordinal: Option<u16>) {
        let value = match (name, ordinal) {
            (Some(name), _) => {
                let name = self.add_text(&name.text, name.file_offset);
                self.names.push(name);
                self.names.len() as u32 - 1
            }
            (None, Some(ordinal)) => ORDINAL | u32::from(ordinal),
            (None, None) => NAMELESS,
        };
        self.rows.push(Row {
            slot,
            table: self.tables.len() as u32 - 1,
            value,
        });
    }

    /// The vectors grew by doubling and are kept as long as the image.
    fn finish(mut self) -> Self {
        self.rows.sort_by_key(|row| row.slot);
        self.rows.shrink_to_fit();
        self.tables.shrink_to_fit();
        self.names.shrink_to_fit();
        self.text.shrink_to_fit();
        self
    }

    /// Keep one row of each slot that every claim on it agrees about, and
    /// none of a slot two imports claim or two slots overlap. Returns the
    /// number of rows left out for a conflict. The rows are ascending.
    fn settle_claims(&mut self, width: u32) -> usize {
        // Settled rows move to the front of the same allocation.
        let mut rows = std::mem::take(&mut self.rows);
        let (mut kept, mut conflicts, mut at) = (0, 0, 0);
        while at < rows.len() {
            let mut end = at + 1;
            while end < rows.len() && rows[end].slot - rows[end - 1].slot < width {
                end += 1;
            }
            let claims = &rows[at..end];
            if claims.iter().all(|row| self.same_import(&claims[0], row)) {
                rows[kept] = claims[0];
                kept += 1;
            } else {
                conflicts += claims.len();
            }
            at = end;
        }
        rows.truncate(kept);
        self.rows = rows;
        conflicts
    }

    fn same_import(&self, first: &Row, other: &Row) -> bool {
        let value = |row: &Row| match row.value & ORDINAL {
            0 => Ok(self.str(self.names[row.value as usize])),
            _ => Err(row.value),
        };
        let table = |row: &Row| &self.tables[row.table as usize];
        first.slot == other.slot
            && value(first) == value(other)
            && table(first).kind == table(other).kind
            && self.str(table(first).library) == self.str(table(other).library)
    }
}

#[cfg(test)]
impl PeImportIndex {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Add one import as a table of its own, replacing the one at `slot`.
    pub(crate) fn insert(&mut self, slot: u64, target: PeImportTarget) {
        if self.rows.is_empty() {
            self.base = slot & !0xffff_ffff;
        }
        let distance = u32::try_from(slot - self.base).unwrap();
        self.rows.retain(|row| row.slot != distance);
        let library = self.add_text(&target.library.text, target.library.file_offset);
        self.tables.push(Table {
            library,
            descriptor_file_offset: target.descriptor_file_offset,
            slot: distance,
            iat_file_offset: target.iat_file_offset,
            lookup_file_offset: target.lookup_file_offset,
            kind: target.table,
        });
        self.add_row(distance, target.name.as_ref(), target.ordinal);
        self.rows.sort_by_key(|row| row.slot);
    }

    pub(crate) fn remove(&mut self, slot: &u64) -> Option<PeImportTarget> {
        let at = self.position(*slot)?;
        let target = self.target(&self.rows[at]);
        self.rows.remove(at);
        Some(target)
    }

    pub(crate) fn update_all(&mut self, change: impl Fn(&mut PeImportTarget)) {
        for (slot, mut target) in self.iter().collect::<Vec<_>>() {
            change(&mut target);
            self.insert(slot, target);
        }
    }

    pub(crate) fn mark_incomplete(&mut self, reason: &str) {
        self.incomplete = Some(reason.into());
    }
}

/// The import slots of a PE32 (`thunk_size` 4) or PE32+ (8) image in
/// preferred-address coordinates. `None` for an image of the other width or
/// without import directories.
pub(super) fn read(
    file: ImageInput,
    thunk_size: u32,
    layout: Layout,
) -> Result<Option<PeImportIndex>> {
    let Some(mut pe) = Pe::parse(file, layout)? else {
        return Ok(None);
    };
    if pe.thunk_size != thunk_size || !(pe.directories[1].present() || pe.directories[13].present())
    {
        return Ok(None);
    }
    let index = read_tables(&mut pe)?;
    Ok((!index.rows.is_empty() || index.incomplete.is_some()).then_some(index))
}

pub(super) fn read_tables(pe: &mut Pe) -> Result<PeImportIndex> {
    match read_within_earlier_bounds(pe) {
        Ok(index) => Ok(index),
        Err(error) if error.is::<UnreadEntry>() || counts_exceed_earlier_bounds(pe)? => {
            read_beyond_earlier_bounds(pe)
        }
        Err(error) => Err(error),
    }
}

/// Why the earlier reader refuses tables that are whole but for entries
/// without a readable name or ordinal.
#[derive(Debug)]
struct UnreadEntry;

impl std::fmt::Display for UnreadEntry {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("an entry of the PE import tables has no readable name or ordinal")
    }
}

impl std::error::Error for UnreadEntry {}

/// Whether the import tables of this image have more entries than the
/// earlier reader took, so that [`read_beyond_earlier_bounds`] reads them
/// and anything stored about the image before then lacks its imports. False
/// for a file that is no PE image or that cannot be read.
pub(crate) fn exceeds_earlier_bounds(file: ImageInput) -> bool {
    let Ok(Some(mut pe)) = Pe::parse(file, Layout::Declared) else {
        return false;
    };
    counts_exceed_earlier_bounds(&mut pe).unwrap_or(false)
}

/// Whether the import tables are of the size the earlier reader took and it
/// refused them for single entries. `pe.max_name` is the bound of the names.
pub(super) fn refused_within_earlier_bounds(pe: &mut Pe) -> bool {
    (pe.directories[1].present() || pe.directories[13].present())
        && read_within_earlier_bounds(pe).is_err_and(|error| error.is::<UnreadEntry>())
        && !counts_exceed_earlier_bounds(pe).unwrap_or(false)
}

/// Count descriptors and thunks as the earlier reader did, without a look at
/// the names. A descriptor that cannot be followed counts as itself: damage
/// does not make a large table small. An error is a failed read.
fn counts_exceed_earlier_bounds(pe: &mut Pe) -> Result<bool> {
    if pe.image_base.checked_add(1 << 33).is_none() {
        return Ok(false);
    }
    let step = u64::from(pe.thunk_size);
    let mut slots = 0;
    for (directory, size) in [(1, 20), (13, 32)] {
        let directory = pe.directories[directory];
        if !directory.present() {
            continue;
        }
        let Ok(start) = pe.map(directory.rva, u64::from(directory.size)) else {
            continue;
        };
        let mut work = 0;
        for index in 0..u64::from(directory.size) / size {
            work += 1;
            if work > EARLIER_MAX_WORK {
                return Ok(true);
            }
            let mut entry = [0; 32];
            let entry = &mut entry[..size as usize];
            pe.read_into(start + index * size, entry)?;
            if entry.iter().all(|&byte| byte == 0) {
                break;
            }
            let lookup = if size == 32 {
                let base = if dword(entry, 0) == 0 {
                    pe.image_base
                } else {
                    0
                };
                delay_rva(u64::from(dword(entry, 16)), base).unwrap_or(0)
            } else {
                match (dword(entry, 0), dword(entry, 4)) {
                    (0, 0) => dword(entry, 16),
                    (lookup, _) => lookup,
                }
            };
            let Some((mut at, available)) = pe.mapped(lookup).filter(|_| lookup != 0) else {
                continue;
            };
            let end = at + available;
            while at + step <= end {
                work += 1;
                if work > EARLIER_MAX_WORK {
                    return Ok(true);
                }
                if pe.thunk(at)? == 0 {
                    break;
                }
                slots += 1;
                if slots > EARLIER_MAX_SLOTS {
                    return Ok(true);
                }
                at += step;
            }
        }
    }
    Ok(false)
}

/// The reader of 0.2.4: neither table may be incomplete, since either could
/// claim the same slot, and any defect refuses the index.
fn read_within_earlier_bounds(pe: &mut Pe) -> Result<PeImportIndex> {
    let mut index = PeImportIndex {
        base: pe.image_base,
        ..PeImportIndex::default()
    };
    let mut claimed = BTreeSet::new();
    let mut ordinary = PeImportPage::new(0, EARLIER_MAX_SLOTS);
    scan_ordinary_import_rows(pe, &mut ordinary, EARLIER_MAX_WORK, true)
        .context("reading PE ordinary import index")?;
    let mut all_read = require_complete(&ordinary, "ordinary")?;
    for row in ordinary.records {
        claim(&mut claimed, pe, row.iat_rva)?;
        index.add_target(
            row.iat_rva,
            &row.library,
            row.name.as_ref(),
            row.ordinal,
            [
                row.descriptor_file_offset,
                row.iat_file_offset,
                row.lookup_file_offset,
            ],
            PeImportTable::Ordinary,
        );
    }
    let mut delay = PeDelayImportPage::new(0, EARLIER_MAX_SLOTS - index.rows.len());
    scan_delay_import_rows(pe, &mut delay, EARLIER_MAX_WORK)
        .context("reading PE delay import index")?;
    all_read &= require_complete(&delay, "delay")?;
    for row in delay.records {
        claim(&mut claimed, pe, row.iat_rva)?;
        index.add_target(
            row.iat_rva,
            &row.library,
            row.name.as_ref(),
            row.ordinal,
            [
                row.descriptor_file_offset,
                row.iat_file_offset,
                row.lookup_file_offset,
            ],
            PeImportTable::DelayLoad,
        );
    }
    if !all_read {
        return Err(UnreadEntry.into());
    }
    Ok(index.finish())
}

impl PeImportIndex {
    /// Add a row of the descriptor, slot and lookup entry at these file
    /// offsets. Rows of one descriptor arrive together and ascending.
    fn add_target(
        &mut self,
        slot: u32,
        library: &PeString,
        name: Option<&PeString>,
        ordinal: Option<u16>,
        [descriptor, iat, lookup]: [u64; 3],
        kind: PeImportTable,
    ) {
        if self
            .tables
            .last()
            .is_none_or(|table| table.descriptor_file_offset != descriptor || table.kind != kind)
        {
            let library = self.add_text(&library.text, library.file_offset);
            self.tables.push(Table {
                library,
                descriptor_file_offset: descriptor,
                slot,
                iat_file_offset: iat,
                lookup_file_offset: lookup,
                kind,
            });
        }
        self.add_row(slot, name, ordinal);
    }
}

/// Whether every entry of the table was read. A table that was not followed
/// to its end is refused.
fn require_complete<T>(page: &PePage<T>, table: &str) -> Result<bool> {
    let all_read = page.diagnostic.as_deref() != Some(UNREAD_NAME);
    ensure!(
        (page.status == "complete" || !all_read) && page.next_offset.is_none(),
        "incomplete PE {table} import index: {}",
        page.diagnostic
            .as_deref()
            .unwrap_or("import slot limit reached")
    );
    Ok(all_read)
}

fn claim(claimed: &mut BTreeSet<u64>, pe: &Pe, rva: u32) -> Result<()> {
    let width = u64::from(pe.thunk_size);
    let address = pe
        .image_base
        .checked_add(u64::from(rva))
        .context("PE import slot address overflow")?;
    let end = address
        .checked_add(width)
        .context("PE import slot extent overflow")?;
    ensure!(
        claimed
            .range(..end)
            .next_back()
            .is_none_or(|&previous| previous + width <= address),
        "duplicate or overlapping PE import slots at preferred address 0x{address:x}"
    );
    claimed.insert(address);
    Ok(())
}

/// What the reader left out, for [`PeImportIndex::incomplete`].
#[derive(Default)]
struct Gaps {
    /// The bound that ended the scan.
    stopped: Option<&'static str>,
    directories: usize,
    unterminated_directories: usize,
    descriptors: usize,
    bound: usize,
    unterminated: usize,
    imports: usize,
    conflicts: usize,
}

impl Gaps {
    fn reason(&self) -> Option<Box<str>> {
        let count = |count: usize, one: &str, many: &str| match count {
            0 => None,
            1 => Some(format!("1 {one}")),
            _ => Some(format!("{count} {many}")),
        };
        let found: Vec<String> = [
            self.stopped.map(str::to_owned),
            count(
                self.directories,
                "import directory is not readable",
                "import directories are not readable",
            ),
            count(
                self.unterminated_directories,
                "import directory has no end mark",
                "import directories have no end mark",
            ),
            count(
                self.descriptors,
                "library entry is not readable",
                "library entries are not readable",
            ),
            count(
                self.bound,
                "library is bound without a lookup table",
                "libraries are bound without a lookup table",
            ),
            count(
                self.unterminated,
                "library table has no matching end mark",
                "library tables have no matching end mark",
            ),
            count(
                self.imports,
                "import has no readable name or ordinal",
                "imports have no readable name or ordinal",
            ),
            count(
                self.conflicts,
                "entry conflicts with another for its slot",
                "entries conflict with others for their slots",
            ),
        ]
        .into_iter()
        .flatten()
        .collect();
        (!found.is_empty()).then(|| found.join("; ").into())
    }
}

/// One descriptor whose tables and library name were found.
struct Library {
    name: PeString,
    descriptor_file_offset: u64,
    lookup: u32,
    iat: u32,
    kind: PeImportTable,
    /// What a name address is relative to: 0, or the image base of a
    /// PE32 delay descriptor of the older form.
    name_base: u64,
}

struct Reader {
    index: PeImportIndex,
    gaps: Gaps,
    work: u64,
    text: u64,
}

/// The import slots of an image larger than the earlier reader took, or with
/// an entry it could not read.
///
/// The work is bounded by the file, whose every descriptor and thunk takes
/// at least a pointer's width of its own, and by fixed bounds on slots,
/// entries and name bytes, so that no file costs more than about 100 MiB
/// here. An entry that is not readable is left out and the rest is kept;
/// [`PeImportIndex::incomplete`] then says what is missing. A failure to
/// read the file itself is an error, not a gap.
fn read_beyond_earlier_bounds(pe: &mut Pe) -> Result<PeImportIndex> {
    let mut reader = Reader {
        index: PeImportIndex {
            base: pe.image_base,
            ..PeImportIndex::default()
        },
        gaps: Gaps::default(),
        work: MAX_WORK.min(pe.file_len / u64::from(pe.thunk_size)),
        text: MAX_TEXT.min(pe.file_len),
    };
    let mut seen = HashSet::new();
    reader.directory(pe, PeImportTable::Ordinary, &mut seen)?;
    reader.directory(pe, PeImportTable::DelayLoad, &mut seen)?;
    drop(seen);
    let mut index = reader.index.finish();
    reader.gaps.conflicts = index.settle_claims(pe.thunk_size);
    index.incomplete = reader.gaps.reason();
    Ok(index)
}

/// `None` for bytes that are not what was looked for; a failed read of the
/// file is passed on.
fn readable<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.downcast_ref::<std::io::Error>().is_some() => Err(error),
        Err(_) => Ok(None),
    }
}

impl Reader {
    /// Take one descriptor or thunk from the work bound.
    fn spend(&mut self) -> bool {
        if self.gaps.stopped.is_some() {
            return false;
        }
        if self.work == 0 {
            self.gaps.stopped = Some("the tables have more entries than are read");
            return false;
        }
        self.work -= 1;
        true
    }

    /// A name, whose bytes are taken from the text bound also when they are
    /// no name.
    fn string(&mut self, pe: &mut Pe, rva: u32) -> Result<Option<PeString>> {
        let read = readable(pe.string(rva, u64::MAX))?;
        let examined = match &read {
            Some(name) => name.text.len() as u64 + 1,
            None => pe.max_name as u64,
        };
        if examined > self.text {
            self.gaps.stopped = Some("the names are longer than are read");
            return Ok(None);
        }
        self.text -= examined;
        Ok(read)
    }

    fn directory(
        &mut self,
        pe: &mut Pe,
        kind: PeImportTable,
        seen: &mut HashSet<[u32; 5]>,
    ) -> Result<()> {
        let (directory, size) = match kind {
            PeImportTable::DelayLoad => (pe.directories[13], 32),
            _ => (pe.directories[1], 20),
        };
        if !directory.present() || self.gaps.stopped.is_some() {
            return Ok(());
        }
        let Some(start) = readable(pe.map(directory.rva, u64::from(directory.size)))? else {
            self.gaps.directories += 1;
            return Ok(());
        };
        for index in 0..u64::from(directory.size) / size {
            if !self.spend() {
                return Ok(());
            }
            let descriptor_file_offset = start + index * size;
            let mut entry = [0; 32];
            let entry = &mut entry[..size as usize];
            pe.read_into(descriptor_file_offset, entry)?;
            if entry.iter().all(|&byte| byte == 0) {
                return Ok(());
            }
            let library = match kind {
                PeImportTable::DelayLoad => self.delay_library(pe, entry, seen)?,
                _ => self.ordinary_library(pe, entry, seen)?,
            };
            if let Some(library) = library {
                self.imports(
                    pe,
                    &Library {
                        descriptor_file_offset,
                        ..library
                    },
                )?;
            }
            if self.gaps.stopped.is_some() {
                return Ok(());
            }
        }
        self.gaps.unterminated_directories += 1;
        Ok(())
    }

    fn ordinary_library(
        &mut self,
        pe: &mut Pe,
        entry: &[u8],
        seen: &mut HashSet<[u32; 5]>,
    ) -> Result<Option<Library>> {
        let (mut lookup, stamp, iat) = (dword(entry, 0), dword(entry, 4), dword(entry, 16));
        if lookup == 0 {
            if stamp != 0 {
                self.gaps.bound += 1;
                return Ok(None);
            }
            lookup = iat;
        }
        let name = dword(entry, 12);
        self.library(pe, [0, lookup, iat, name, 0], seen)
    }

    fn delay_library(
        &mut self,
        pe: &mut Pe,
        entry: &[u8],
        seen: &mut HashSet<[u32; 5]>,
    ) -> Result<Option<Library>> {
        // Attribute 1: the fields are RVAs. 0 is the older form, whose
        // fields are 32-bit addresses. No other value has a meaning.
        let attributes = dword(entry, 0);
        if attributes > 1 || (attributes == 0 && pe.thunk_size != 4) {
            self.gaps.descriptors += 1;
            return Ok(None);
        }
        let base = if attributes == 0 { pe.image_base } else { 0 };
        let field = |at| delay_rva(u64::from(dword(entry, at)), base).unwrap_or(0);
        let (name, iat, lookup) = (field(4), field(12), field(16));
        self.library(pe, [1, lookup, iat, name, attributes], seen)
    }

    /// `fields`: the kind of table, the RVAs of the lookup table, the slots
    /// and the library name, and the delay attributes.
    fn library(
        &mut self,
        pe: &mut Pe,
        fields: [u32; 5],
        seen: &mut HashSet<[u32; 5]>,
    ) -> Result<Option<Library>> {
        // A descriptor listed again says nothing new.
        if !seen.insert(fields) {
            return Ok(None);
        }
        let [kind, lookup, iat, name, attributes] = fields;
        let step = u64::from(pe.thunk_size);
        let mapped = pe.map(lookup, step).is_ok() && pe.map(iat, step).is_ok();
        let name = if mapped { self.string(pe, name)? } else { None };
        let Some(name) = name else {
            self.gaps.descriptors += 1;
            return Ok(None);
        };
        let (kind, name_base) = match (kind, attributes) {
            (0, _) => (PeImportTable::Ordinary, 0),
            (_, 0) => (PeImportTable::DelayLoad, pe.image_base),
            _ => (PeImportTable::DelayLoad, 0),
        };
        Ok(Some(Library {
            name,
            descriptor_file_offset: 0,
            lookup,
            iat,
            kind,
            name_base,
        }))
    }

    fn imports(&mut self, pe: &mut Pe, library: &Library) -> Result<()> {
        let step = u64::from(pe.thunk_size);
        let (lookup_start, lookup_available) = pe.mapped(library.lookup).unwrap_or_default();
        let (iat_start, iat_available) = pe.mapped(library.iat).unwrap_or_default();
        for delta in (0..).step_by(step as usize) {
            if !self.spend() {
                return Ok(());
            }
            if delta + step > lookup_available.min(iat_available) {
                self.gaps.unterminated += 1;
                return Ok(());
            }
            let value = pe.thunk(lookup_start + delta)?;
            if value == 0 {
                // Slots after the last lookup entry would have no name.
                if pe.thunk(iat_start + delta)? != 0 {
                    self.gaps.unterminated += 1;
                }
                return Ok(());
            }
            let Some((name, ordinal)) = self.import(pe, value, library.name_base)? else {
                if self.gaps.stopped.is_some() {
                    return Ok(());
                }
                self.gaps.imports += 1;
                continue;
            };
            if self.index.rows.len() == MAX_SLOTS {
                self.gaps.stopped = Some("the image has more import slots than are read");
                return Ok(());
            }
            self.index.add_target(
                library.iat + delta as u32,
                &library.name,
                name.as_ref(),
                ordinal,
                [
                    library.descriptor_file_offset,
                    iat_start + delta,
                    lookup_start + delta,
                ],
                library.kind,
            );
        }
        Ok(())
    }

    /// The name or ordinal of one lookup entry; `None` when it has neither.
    #[allow(clippy::type_complexity)]
    fn import(
        &mut self,
        pe: &mut Pe,
        value: u64,
        name_base: u64,
    ) -> Result<Option<(Option<PeString>, Option<u16>)>> {
        let ordinal_flag = 1_u64 << (pe.thunk_size * 8 - 1);
        if value & ordinal_flag != 0 {
            let ordinal = value & !ordinal_flag;
            return Ok(u16::try_from(ordinal)
                .ok()
                .map(|ordinal| (None, Some(ordinal))));
        }
        // A 16-bit hint comes before the name.
        let name = (value <= 0x7fff_ffff)
            .then(|| delay_rva(value, name_base).ok())
            .flatten()
            .filter(|&rva| pe.map(rva, 3).is_ok());
        let Some(rva) = name else {
            return Ok(None);
        };
        Ok(self.string(pe, rva + 2)?.map(|name| (Some(name), None)))
    }
}

#[cfg(test)]
#[path = "import_index_tests.rs"]
mod tests;
