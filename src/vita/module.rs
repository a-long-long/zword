//! The memory image of a Vita module and the tables in it: module
//! information, exports and imports (specification 1.21, section 2.3; field
//! names and the rest from `sce-elf-defs.h` of the VitaSDK toolchain).
//!
//! The tables are read after relocation, because their pointers are
//! addresses. A row is used only as far as its pointers lie in the bytes of
//! the module; what is left out is said in the notes, and the tables are
//! then partial.
//!
//! Imported variables. The specification calls the entry table of a
//! library's variables "data pointers to write to". What the toolchain
//! writes there (`sce-elf.c:977-1023`), and what is read here, is for each
//! variable the address of a list of its uses: a word with the length of the
//! list in bytes times 16, then one entry a use, a short one (8 bytes: format
//! 1, segment, relocation type, signed 16-bit addend; offset) or a long one
//! (12 bytes: format 2, segment, type; offset; addend). The uses are not in
//! the relocation tables, and the file holds zeros there
//! (`vita-elf.c:71-108`), which would read as real addresses.

use serde::Serialize;

use super::container::{Headers, PT_LOAD, ProgramHeader};
use super::{ET_SCE_EXEC, relocations::Outcome};

/// Export and import rows read in all. The image reader takes ARM and Thumb
/// modes from at most 250,000 symbols, and an import needs up to four.
pub const MAX_LINKED: usize = 50_000;
const MAX_LIBRARIES: usize = 4096;
const MAX_NAME_BYTES: usize = 255;
const MODULE_INFO_BYTES: u32 = 92;
const EXPORT_BYTES: u8 = 0x20;
const IMPORT_BYTES: u8 = 0x34;
/// The other form of an import row, without three reserved words and the
/// thread-local arrays (`sce-elf-defs.h:79-95`, specification 2.3.5).
const SHORT_IMPORT_BYTES: u8 = 0x24;
/// Entries read in all of the lists of uses of imported variables.
const MAX_VARIABLE_USES: usize = 1 << 17;
const MAX_NOTES: usize = 32;

/// A loaded segment at its address.
pub struct Placed {
    pub header: ProgramHeader,
    pub address: u32,
    /// The file bytes; `header.memory_size` is what they occupy in memory.
    pub data: Vec<u8>,
    pub input_offset: Option<u64>,
}

impl Placed {
    pub fn executable(&self) -> bool {
        self.header.flags & 1 != 0
    }
}

/// The segments of a module by program header index. They do not overlap
/// and end at or below 4 GiB.
pub struct Memory {
    pub segments: Vec<Option<Placed>>,
}

impl Memory {
    pub fn segment(&self, index: usize) -> Option<&Placed> {
        self.segments.get(index)?.as_ref()
    }

    /// The address of an offset in the memory of a segment.
    pub fn address_of(&self, segment: usize, offset: u32) -> Option<u32> {
        let placed = self.segment(segment)?;
        (offset < placed.header.memory_size).then(|| placed.address + offset)
    }

    /// Whether an address is in the memory of a segment.
    pub fn contains(&self, address: u32) -> bool {
        self.segments.iter().flatten().any(|placed| {
            address
                .checked_sub(placed.address)
                .is_some_and(|offset| offset < placed.header.memory_size)
        })
    }

    /// Address and bytes of a four-byte relocation site.
    pub fn site(&self, segment: usize, offset: u32) -> Option<(u32, [u8; 4])> {
        let placed = self.segment(segment)?;
        let start = offset as usize;
        let raw = placed.data.get(start..start.checked_add(4)?)?;
        Some((placed.address + offset, raw.try_into().ok()?))
    }

    /// Write a site [`Memory::site`] returned.
    pub fn write(&mut self, segment: usize, offset: u32, field: [u8; 4]) {
        if let Some(Some(placed)) = self.segments.get_mut(segment)
            && let Some(bytes) = placed.data.get_mut(offset as usize..offset as usize + 4)
        {
            bytes.copy_from_slice(&field);
        }
    }

    /// The segment and offset of `length` file bytes at `address`.
    pub fn locate(&self, address: u32, length: u32) -> Option<(usize, u32)> {
        self.segments
            .iter()
            .enumerate()
            .find_map(|(index, placed)| {
                let placed = placed.as_ref()?;
                let offset = address.checked_sub(placed.address)?;
                let end = u64::from(offset) + u64::from(length);
                (end <= placed.data.len() as u64 && u64::from(offset) < placed.data.len() as u64)
                    .then_some((index, offset))
            })
    }

    pub fn bytes(&self, address: u32, length: u32) -> Option<&[u8]> {
        let (segment, offset) = self.locate(address, length)?;
        let start = offset as usize;
        self.segment(segment)?
            .data
            .get(start..start + length as usize)
    }

    pub fn word(&self, address: u32) -> Option<u32> {
        let raw = self.bytes(address, 4)?;
        Some(u32::from_le_bytes(raw.try_into().ok()?))
    }

    /// Whether `length` file bytes at `address` are in an executable
    /// segment.
    pub fn is_code(&self, address: u32, length: u32) -> bool {
        self.locate(address, length)
            .and_then(|(segment, _)| self.segment(segment))
            .is_some_and(Placed::executable)
    }

    /// A printable NUL-terminated name.
    fn name(&self, address: u32) -> Option<String> {
        let (segment, offset) = self.locate(address, 1)?;
        let rest = &self.segment(segment)?.data[offset as usize..];
        let rest = &rest[..rest.len().min(MAX_NAME_BYTES + 1)];
        let end = rest.iter().position(|&byte| byte == 0)?;
        printable(&rest[..end])
    }
}

fn printable(raw: &[u8]) -> Option<String> {
    (!raw.is_empty() && raw.iter().all(u8::is_ascii_graphic))
        .then(|| String::from_utf8_lossy(raw).into_owned())
}

/// The `sce_module_info` structure. Offsets in it count from the start of
/// the segment that holds it.
#[derive(Debug, Clone, Serialize)]
pub struct ModuleInfo {
    pub name: String,
    pub address: u32,
    pub segment: usize,
    pub attributes: u16,
    pub version: u16,
    pub module_type: u8,
    pub nid: u32,
    /// Address of the function run when the module starts, bit 0 set for
    /// Thumb code. `None` when the module has none or the field names no
    /// code.
    #[serde(skip)]
    pub module_start: Option<u32>,
    #[serde(skip)]
    pub module_stop: Option<u32>,
    #[serde(skip)]
    pub exports: (u32, u32),
    #[serde(skip)]
    pub imports: (u32, u32),
    /// Offsets as the file has them, in a segment it does not name, until
    /// [`Tables::read`] finds it; addresses then.
    #[serde(skip)]
    pub exidx: (u32, u32),
    #[serde(skip)]
    pub extab: (u32, u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Import,
    Export,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkedKind {
    Function,
    Variable,
}

#[derive(Debug, Clone, Serialize)]
pub struct Library {
    pub direction: Direction,
    /// `None` for the main export of a module and for an unreadable name.
    pub name: Option<String>,
    pub nid: u32,
    pub version: u16,
    pub flags: u16,
    pub functions: u32,
    pub variables: u32,
    /// Address of the table row.
    pub address: u32,
    /// What the names of its symbols start with, see [`Tables::prefixes`].
    #[serde(skip)]
    pub prefix: String,
}

/// One imported or exported function or variable.
#[derive(Debug, Clone, Copy)]
pub struct Linked {
    /// Index in [`Tables::libraries`].
    pub library: usize,
    pub kind: LinkedKind,
    pub nid: u32,
    /// The pointer of the entry table: a function (bit 0 set for Thumb), an
    /// import stub, an exported variable, or the list of uses of an imported
    /// variable.
    pub address: u32,
    /// Where the laid-out image has it, once that is settled: `address`, or
    /// for an imported variable one zword gives it. `None` for what the
    /// image leaves out.
    pub placed: Option<u32>,
}

/// A place that uses an imported variable: a segment and an offset in it,
/// the relocation type and the addend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Use {
    pub segment: usize,
    pub offset: u32,
    pub kind: u8,
    pub addend: i32,
}

/// The uses in the list at the start of `list`, or what is wrong with it.
/// Every entry looked at counts in `read`.
fn read_uses(list: &[u8], read: &mut usize) -> Result<Vec<Use>, String> {
    let word = |at: usize| -> Option<u32> {
        let raw = list.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes(raw.try_into().ok()?))
    };
    let header = word(0).ok_or("it is not in the file bytes")?;
    let length = (header >> 4) as usize;
    if header & 0xf != 0 || length < 4 || length > list.len() {
        return Err(format!("its first word 0x{header:x} is no length"));
    }
    let mut uses = Vec::new();
    let mut at = 4;
    while at < length {
        if *read == MAX_VARIABLE_USES {
            return Err(format!(
                "the lists of the module have more than {MAX_VARIABLE_USES} entries"
            ));
        }
        *read += 1;
        let first = word(at).ok_or("it ends inside an entry")?;
        let (bytes, addend) = match first & 0xf {
            1 => (8, i32::from((first >> 16) as u16 as i16)),
            2 => (12, word(at + 8).ok_or("it ends inside an entry")? as i32),
            other => return Err(format!("it has an entry of format {other}")),
        };
        if at + bytes > length {
            return Err("it ends inside an entry".to_owned());
        }
        uses.push(Use {
            segment: (first >> 4 & 0xf) as usize,
            offset: word(at + 4).ok_or("it ends inside an entry")?,
            kind: (first >> 8) as u8,
            addend,
        });
        at += bytes;
    }
    Ok(uses)
}

#[derive(Default)]
pub struct Tables {
    pub info: Option<ModuleInfo>,
    pub libraries: Vec<Library>,
    pub imports: Vec<Linked>,
    pub exports: Vec<Linked>,
    /// The uses of each imported variable, by index in `imports`.
    pub uses: Vec<(usize, Vec<Use>)>,
    /// Uses read so far, those of lists that could not be used too.
    uses_read: usize,
    /// Addresses of the lists of uses that hold any.
    lists: std::collections::HashSet<u32>,
    /// Where the export and import rows that were read end; the start of
    /// the table is in [`ModuleInfo`].
    pub rows_end: [u32; 2],
    /// What a reader should know that is no gap.
    pub notes: Vec<String>,
    /// What was not read, and why. Empty when the tables were read whole.
    pub gaps: Vec<String>,
    /// Why some imports are not listed. The stubs and variables of those are
    /// not known, so what the file holds there would read as real.
    pub unread_imports: Option<String>,
}

/// The names of the exports of every module's unnamed main library: the
/// specification's (figure 9), and the toolchain's (`sce-elf.h:28-34`).
pub fn main_export_name(nid: u32) -> Option<&'static str> {
    Some(match nid {
        0x935c_d196 => "module_start",
        0x79f8_e492 => "module_stop",
        0x9134_82a9 => "module_exit",
        0x6c22_24ba => "module_info",
        0x5c42_4d40 => "module_bootstart",
        0x70fb_a1e7 => "module_process_param",
        0x936c_8a78 => "module_sdk_version",
        _ => return None,
    })
}

impl Library {
    fn is_main(&self) -> bool {
        self.direction == Direction::Export && (self.flags & 0x8000 != 0 || self.nid == 0)
    }

    /// The name zword gives symbol `nid` of this library without a
    /// database: `SceLibKernel_0x12345678`.
    pub fn symbol_name(&self, nid: u32) -> String {
        if self.is_main()
            && let Some(name) = main_export_name(nid)
        {
            return name.to_owned();
        }
        format!("{}_0x{nid:08X}", self.prefix)
    }
}

impl Tables {
    /// Entries of the lists of uses that were looked at.
    pub fn entries_read(&self) -> usize {
        self.uses_read
    }

    pub(crate) fn gap(&mut self, text: String) {
        match self.gaps.len() {
            MAX_NOTES => self
                .gaps
                .push("more gaps of this kind are not listed".to_owned()),
            count if count < MAX_NOTES => self.gaps.push(text),
            _ => {}
        }
    }

    /// A gap in the table of `direction` that leaves symbols unlisted.
    fn unread(&mut self, direction: Direction, text: String) {
        if direction == Direction::Import && self.unread_imports.is_none() {
            self.unread_imports = Some(text.clone());
        }
        self.gap(text);
    }

    /// Read the module information and the tables it names.
    pub fn read(headers: &Headers, memory: &Memory, relocations: &Outcome) -> Self {
        let mut tables = Self::default();
        let Some(info) = module_info(headers, memory) else {
            tables.unread(
                Direction::Import,
                "no valid module information was found where the ELF header says it is: the \
                 module's name, imports and exports are unknown"
                    .to_owned(),
            );
            return tables;
        };
        let mut info = info;
        for (what, field, found) in [
            ("module_start", 68, &mut info.module_start),
            ("module_stop", 72, &mut info.module_stop),
        ] {
            let at = info.address + field;
            let offset = memory.word(at).unwrap_or(0);
            if unapplied_in(relocations, at, 4) {
                *found = None;
                tables.gap(format!(
                    "the {what} field of the module information holds a relocation that was not \
                     applied: it is not used"
                ));
            } else if found.is_none() && !matches!(offset, 0 | NO_FUNCTION) {
                tables.gap(format!(
                    "{what} (offset 0x{offset:x}) names no code of the module"
                ));
            }
        }
        for (what, range) in [
            (".ARM.exidx", &mut info.exidx),
            (".ARM.extab", &mut info.extab),
        ] {
            let field = if what == ".ARM.exidx" { 76 } else { 84 };
            if unapplied_in(relocations, info.address + field, 8) {
                *range = (0, 0);
                tables.gap(format!(
                    "the {what} range of the module information holds a relocation that was not \
                     applied: it is not used"
                ));
            }
        }
        tables.find_unwind(memory, relocations, &mut info);
        let (exports, imports) = (info.exports, info.imports);
        tables.rows_end = [exports.0, imports.0];
        for (direction, range, field) in [
            (Direction::Export, exports, 36),
            (Direction::Import, imports, 44),
        ] {
            if unapplied_in(relocations, info.address + field, 8) {
                tables.unread(
                    direction,
                    "a table range in the module information holds a relocation that was not \
                     applied: the table is not read"
                        .to_owned(),
                );
            } else {
                tables.rows(memory, relocations, range, direction);
            }
        }
        // The toolchain writes no import range for a module without a start
        // function (`sce-elf.c:876-882`), whatever it imports.
        if imports.0 == imports.1 && has_placeholder_stub(memory) {
            tables.unread(
                Direction::Import,
                "the module information names no import table, and the code has import stubs"
                    .to_owned(),
            );
        }
        tables.info = Some(info);
        tables.prefixes();
        tables
    }

    /// Find the segments of the exception tables. The toolchain writes their
    /// offsets from the start of the segment each is in (`sce-elf.c:888-904`)
    /// and does not say which one that is; what the tables hold shows it.
    fn find_unwind(&mut self, memory: &Memory, relocations: &Outcome, info: &mut ModuleInfo) {
        let ranges = |(top, end): (u32, u32)| -> Vec<(u32, u32)> {
            memory
                .segments
                .iter()
                .flatten()
                .filter(|placed| top < end && end as usize <= placed.data.len())
                .map(|placed| (placed.address + top, placed.address + end))
                .collect()
        };
        let (index, details) = (info.exidx, info.extab);
        (info.exidx, info.extab) = ((0, 0), (0, 0));
        // The rows that name an entry of .ARM.extab.
        let mut named = Vec::new();
        if index.0 != index.1 {
            let mut tables = ranges(index)
                .into_iter()
                .filter_map(|range| Some((range, exception_index(memory, relocations, range)?)));
            match (tables.next(), tables.next()) {
                (Some((range, details)), None) => {
                    info.exidx = range;
                    named = details;
                }
                (found, _) => self.gap(format!(
                    "the .ARM.exidx range 0x{:x}-0x{:x} of the module information is an exception \
                     index table in {} segment: it is not used",
                    index.0,
                    index.1,
                    if found.is_some() {
                        "more than one"
                    } else {
                        "no"
                    }
                )),
            }
        }
        if details.0 != details.1 {
            let mut tables = ranges(details).into_iter().filter(|range| {
                !named.is_empty() && named.iter().all(|at| (range.0..range.1).contains(at))
            });
            match (tables.next(), tables.next()) {
                (Some(range), None) => info.extab = range,
                _ => self.notes.push(format!(
                    "no row of the exception index table shows the segment of the .ARM.extab range \
                     0x{:x}-0x{:x} of the module information: it is not taken as a table",
                    details.0, details.1
                )),
            }
        }
    }

    /// Give every library the start of the names of its symbols: its own
    /// name with other characters than letters, digits and `_` replaced, 64
    /// characters at most. Libraries that differ and would get one name have
    /// their NID in it.
    fn prefixes(&mut self) {
        let mut users: std::collections::HashMap<String, (u32, Option<String>, bool)> =
            std::collections::HashMap::new();
        for library in &mut self.libraries {
            library.prefix = match &library.name {
                Some(name) => name
                    .chars()
                    .take(64)
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                    .collect(),
                None if library.is_main() => "module_export".to_owned(),
                None => format!("library_0x{:08X}", library.nid),
            };
            let user = users
                .entry(library.prefix.clone())
                .or_insert_with(|| (library.nid, library.name.clone(), false));
            user.2 |= user.0 != library.nid || user.1 != library.name;
        }
        let mut shared = 0;
        for library in &mut self.libraries {
            if users[&library.prefix].2 {
                library.prefix = format!("{}_0x{:08X}", library.prefix, library.nid);
                shared += 1;
            }
        }
        if shared != 0 {
            self.gap(format!(
                "{shared} libraries share a name with another one, as zword writes names: their \
                 symbols are named with the library's NID too"
            ));
        }
    }

    fn rows(
        &mut self,
        memory: &Memory,
        relocations: &Outcome,
        (mut at, end): (u32, u32),
        direction: Direction,
    ) {
        let (what, forms): (_, &[u8]) = match direction {
            Direction::Export => ("export", &[EXPORT_BYTES]),
            Direction::Import => ("import", &[IMPORT_BYTES, SHORT_IMPORT_BYTES]),
        };
        let mut read = 0;
        while at < end {
            // Counts rows of every size: a table can hold millions.
            if read == MAX_LIBRARIES {
                self.unread(
                    direction,
                    format!(
                        "the {what} table has more than {MAX_LIBRARIES} rows: the rest is not read"
                    ),
                );
                return;
            }
            read += 1;
            // The size is one byte; the next is reserved
            // (`sce-elf-defs.h:44-46`, `58-60`).
            let Some(size) = memory.bytes(at, 4).map(|raw| raw[0]) else {
                self.unread(
                    direction,
                    format!("the {what} table ends inside a row at 0x{at:x}"),
                );
                return;
            };
            // Rows chain by their size, so one without a usable size ends
            // the table.
            if size < 4 || u32::from(size) > end - at {
                self.unread(direction, format!("the {what} row at 0x{at:x} has the size {size}: the rest of the table is not read"));
                return;
            }
            if forms.contains(&size) {
                self.row(memory, relocations, at, size, direction);
                self.rows_end[usize::from(direction == Direction::Import)] = at + u32::from(size);
            } else {
                self.unread(
                    direction,
                    format!(
                        "the {what} row at 0x{at:x} is {size} bytes long, a form zword does not \
                     read (it reads {forms:?}): its library is not listed"
                    ),
                );
            }
            at += u32::from(size);
        }
    }

    fn row(
        &mut self,
        memory: &Memory,
        relocations: &Outcome,
        at: u32,
        size: u8,
        direction: Direction,
    ) {
        let Some(row) = memory.bytes(at, u32::from(size)) else {
            self.unread(
                direction,
                format!("the row at 0x{at:x} is not in the file bytes of one segment"),
            );
            return;
        };
        if unapplied_in(relocations, at, u32::from(size)) {
            self.unread(
                direction,
                format!(
                    "the row at 0x{at:x} holds a relocation that was not applied: its pointers are \
                 not known"
                ),
            );
            return;
        }
        let half = |at: usize| u16::from_le_bytes([row[at], row[at + 1]]);
        let word = |at: usize| -> u32 {
            u32::from_le_bytes([row[at], row[at + 1], row[at + 2], row[at + 3]])
        };
        // (count, NID table, entry table) of functions, then variables.
        let (functions, variables, unknown, nid, name, groups) = match direction {
            Direction::Export => {
                let (functions, variables) = (u32::from(half(6)), word(8));
                (
                    functions,
                    variables,
                    word(12),
                    word(16),
                    word(20),
                    [
                        (functions, Some(word(24)), Some(word(28))),
                        // The variables follow the functions in both arrays.
                        (
                            variables,
                            word(24).checked_add(functions * 4),
                            word(28).checked_add(functions * 4),
                        ),
                    ],
                )
            }
            Direction::Import => {
                let (functions, variables) = (u32::from(half(6)), u32::from(half(8)));
                // Library NID, name, then the NID and entry arrays of the
                // functions and of the variables.
                let fields: [u32; 6] = if size == SHORT_IMPORT_BYTES {
                    [12, 16, 20, 24, 28, 32].map(word)
                } else {
                    [16, 20, 28, 32, 36, 40].map(word)
                };
                (
                    functions,
                    variables,
                    u32::from(half(10)),
                    fields[0],
                    fields[1],
                    [
                        (functions, Some(fields[2]), Some(fields[3])),
                        (variables, Some(fields[4]), Some(fields[5])),
                    ],
                )
            }
        };
        let library = Library {
            direction,
            name: (name != 0).then(|| memory.name(name)).flatten(),
            nid,
            version: half(2),
            flags: half(4),
            functions,
            variables,
            address: at,
            prefix: String::new(),
        };
        if library.name.is_none() && !(name == 0 && library.is_main()) {
            self.gap(format!(
                "the library of the row at 0x{at:x} (NID 0x{nid:08X}) has no readable name"
            ));
        }
        if unknown != 0 {
            self.unread(
                direction,
                format!(
                    "the library of the row at 0x{at:x} (NID 0x{nid:08X}) lists {unknown} symbols \
                 that are thread-local variables: they are not listed"
                ),
            );
        }
        let index = self.libraries.len();
        self.libraries.push(library);
        for ((count, nids, entries), kind) in groups
            .into_iter()
            .zip([LinkedKind::Function, LinkedKind::Variable])
        {
            if count == 0 {
                continue;
            }
            let room = MAX_LINKED.saturating_sub(self.imports.len() + self.exports.len());
            let arrays = count.checked_mul(4).and_then(|bytes| {
                Some((
                    nids.and_then(|at| Some((memory.bytes(at, bytes)?, at)))?,
                    entries.and_then(|at| Some((memory.bytes(at, bytes)?, at)))?,
                    bytes,
                ))
            });
            let Some(((nids, nids_at), (entries, entries_at), bytes)) = arrays else {
                self.unread(
                    direction,
                    format!(
                        "the NID or entry array ({count} symbols) of the row at 0x{at:x} is not in \
                     the module"
                    ),
                );
                continue;
            };
            if unapplied_in(relocations, nids_at, bytes)
                || unapplied_in(relocations, entries_at, bytes)
            {
                self.unread(
                    direction,
                    format!(
                        "the arrays of the row at 0x{at:x} hold relocations that were not applied: \
                     their {count} symbols are not listed"
                    ),
                );
                continue;
            }
            if count as usize > room {
                self.unread(direction, format!(
                    "the module lists more than {MAX_LINKED} imported and exported symbols: the \
                     rest is not read"
                ));
            }
            let value = |raw: &[u8]| u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let list = match direction {
                Direction::Export => &mut self.exports,
                Direction::Import => &mut self.imports,
            };
            let before = list.len();
            list.extend(
                nids.chunks_exact(4)
                    .zip(entries.chunks_exact(4))
                    .take(room)
                    .map(|(nid, entry)| Linked {
                        library: index,
                        kind,
                        nid: value(nid),
                        address: value(entry),
                        placed: None,
                    }),
            );
            if direction == Direction::Import && kind == LinkedKind::Variable {
                self.read_variables(memory, relocations, before);
            }
        }
    }

    /// Read the lists of uses of the imports from `first` on, each once.
    fn read_variables(&mut self, memory: &Memory, relocations: &Outcome, first: usize) {
        for index in first..self.imports.len() {
            let Linked { address, nid, .. } = self.imports[index];
            let list = memory
                .locate(address, 4)
                .and_then(|(segment, offset)| memory.segment(segment)?.data.get(offset as usize..));
            // The toolchain writes a list for each variable
            // (`sce-elf.c:980-1023`). A place cannot hold the address of two.
            let uses = if self.lists.contains(&address) {
                Err("another variable has the same list".to_owned())
            } else {
                read_uses(list.unwrap_or(&[]), &mut self.uses_read)
            };
            if !matches!(&uses, Ok(uses) if uses.is_empty()) {
                self.lists.insert(address);
            }
            let uses = uses.and_then(|uses| {
                let length = memory.word(address).unwrap_or(0) >> 4;
                if unapplied_in(relocations, address, length) {
                    return Err("it holds a relocation that was not applied".to_owned());
                }
                Ok(uses)
            });
            match uses {
                Ok(uses) => self.uses.push((index, uses)),
                Err(why) => self.unread(
                    Direction::Import,
                    format!(
                        "the list of uses of an imported variable (NID 0x{nid:08X}) at \
                         0x{address:x} was not read: {why}"
                    ),
                ),
            }
        }
    }
}

/// Whether the code holds a stub as the specification suggests one (figure
/// 11) and the toolchain writes it (`sce-elf.c:18-22`).
fn has_placeholder_stub(memory: &Memory) -> bool {
    // mvn r0, #0; bx lr; mov r0, r0
    const STUB: [u8; 12] = [0, 0, 0xe0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1, 0, 0, 0xa0, 0xe1];
    memory
        .segments
        .iter()
        .flatten()
        .filter(|placed| placed.executable())
        .any(|placed| {
            placed.data.chunks_exact(4).zip(0..).any(|(word, index)| {
                *word == STUB[..4] && placed.data[index * 4..].starts_with(&STUB)
            })
        })
}

/// Whether a relocation that was not applied has its site in the range.
pub(crate) fn unapplied_in(relocations: &Outcome, start: u32, length: u32) -> bool {
    relocations
        .sites
        .sites
        .range(start.saturating_sub(3)..start.saturating_add(length))
        .next()
        .is_some()
}

/// The addresses the rows of an exception index table at `range` give for
/// entries of `.ARM.extab`; `None` when it is no such table: a row starts with
/// the offset of code, in rising order, and goes on with 1, an entry in place
/// (EHABI, section 5) or the offset of one. A row whose relocation was not
/// applied says nothing.
fn exception_index(memory: &Memory, relocations: &Outcome, range: (u32, u32)) -> Option<Vec<u32>> {
    if range.0 & 3 != 0 || (range.1 - range.0) & 7 != 0 {
        return None;
    }
    let table = memory.bytes(range.0, range.1 - range.0)?;
    let (mut last, mut details) = (0, Vec::new());
    for (raw, row) in table.chunks_exact(8).zip((range.0..).step_by(8)) {
        if unapplied_in(relocations, row, 8) {
            continue;
        }
        let word = |at: usize| u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
        let target = |at: u32, word: u32| at.wrapping_add(((word << 1) as i32 >> 1) as u32);
        let start = target(row, word(0));
        // The last row can be at the end of the code.
        if word(0) >> 31 != 0
            || start & 1 != 0
            || start < last
            || !(memory.is_code(start, 2) || memory.is_code(start.wrapping_sub(2), 2))
        {
            return None;
        }
        last = start;
        match word(4) {
            1 => {}
            entry if entry >> 28 == 8 => {}
            entry if entry >> 31 == 0 && memory.contains(target(row + 4, entry)) => {
                details.push(target(row + 4, entry));
            }
            _ => return None,
        }
    }
    (last != 0).then_some(details)
}

/// Rows of the exception index table (`.ARM.exidx`, whose range the module
/// information gives; EHABI, section 5): the function start and whether
/// the row starts code, sorted by address. Each row covers the code up to the
/// next one. A linker writes a row that cannot be unwound for code without
/// unwind information, and also after the last function, over the padding
/// there: such a row on zero bytes only ends the row before it.
fn unwind_rows(memory: &Memory, relocations: &Outcome, range: (u32, u32)) -> Vec<(u32, bool)> {
    const MAX_ROWS: usize = 100_000;
    const CANT_UNWIND: u32 = 1;
    let Some(table) = memory.bytes(range.0, range.1.saturating_sub(range.0)) else {
        return Vec::new();
    };
    let mut rows: Vec<(u32, bool)> = table
        .chunks_exact(8)
        .take(MAX_ROWS)
        .zip((range.0..).step_by(8))
        .filter(|(_, row)| !relocations.sites.sites.contains_key(row))
        .filter_map(|(raw, row)| {
            let word =
                |at: usize| u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
            // PREL31: the sign-extended low 31 bits, from the word.
            let start = row.wrapping_add(((word(0) << 1) as i32 >> 1) as u32);
            (word(0) >> 31 == 0 && start & 1 == 0 && memory.is_code(start, 2)).then(|| {
                let padding =
                    word(4) == CANT_UNWIND && memory.word(start).is_none_or(|code| code == 0);
                (start, !padding)
            })
        })
        .collect();
    rows.sort_unstable();
    rows.dedup_by_key(|row| row.0);
    rows
}

/// How a run of instructions read from a start in one instruction set ends.
enum Run {
    /// At a relocated instruction of that instruction set.
    Site(u32),
    /// At a return.
    Return(u32),
    /// At another end, or at bytes that are no code.
    Other,
}

/// The relocated instructions and what the module holds around them: what
/// shows the instruction set of a start.
pub(crate) struct Modes<'a> {
    memory: &'a Memory,
    /// Address and whether it is Thumb code, sorted.
    sites: Vec<(u32, bool)>,
}

impl<'a> Modes<'a> {
    pub(crate) fn new(memory: &'a Memory, relocations: &Outcome) -> Self {
        let mut sites = relocations.instructions.clone();
        sites.sort_unstable();
        sites.dedup();
        Self { memory, sites }
    }

    fn run(&self, start: u32, end: u32, thumb: bool) -> Run {
        const MAX_INSTRUCTIONS: usize = 512;
        let (mut at, mut always, mut read) = (start, 0, 0);
        for _ in 0..MAX_INSTRUCTIONS {
            if at >= end {
                break;
            }
            if self.sites.binary_search(&(at, thumb)).is_ok() {
                // Thumb code read as A32 has few words with the condition
                // "always", and nearly all A32 code has it.
                return if thumb || always * 2 >= read {
                    Run::Site(at)
                } else {
                    Run::Other
                };
            }
            let Some(raw) = self.memory.bytes(at, if thumb { 2 } else { 4 }) else {
                break;
            };
            let first = u32::from(u16::from_le_bytes([raw[0], raw[1]]));
            if thumb {
                if first & 0xff87 == 0x4700 || first & 0xff00 == 0xbd00 {
                    return Run::Return(at);
                }
                // b, mov pc, udf, and zeros.
                if first & 0xf800 == 0xe000
                    || first & 0xff87 == 0x4687
                    || first & 0xff00 == 0xde00
                    || first == 0
                {
                    break;
                }
                if first >> 11 < 0b11101 {
                    at += 2;
                    continue;
                }
                let Some(raw) = self.memory.bytes(at, 4) else {
                    break;
                };
                let second = u32::from(u16::from_le_bytes([raw[2], raw[3]]));
                // pop.w with pc, b.w, tbb and tbh, ldr.w pc.
                if (first == 0xe8bd && second & 0x8000 != 0)
                    || (first & 0xf800 == 0xf000 && second & 0xd000 == 0x9000)
                {
                    return Run::Return(at);
                }
                if (first & 0xfff0 == 0xe8d0 && second & 0xffe0 == 0xf000)
                    || (first & 0xff70 == 0xf850 && second >> 12 == 0xf)
                {
                    break;
                }
            } else {
                let word = first | u32::from(u16::from_le_bytes([raw[2], raw[3]])) << 16;
                read += 1;
                always += usize::from(word >> 28 == 0xe);
                if word >> 28 == 0xe {
                    // bx, ldm with pc.
                    if word & 0x0fff_fff0 == 0x012f_ff10 || word & 0x0e10_8000 == 0x0810_8000 {
                        return Run::Return(at);
                    }
                    // b, ldr pc, and a data-processing write of pc.
                    if word & 0x0f00_0000 == 0x0a00_0000
                        || word & 0x0c10_f000 == 0x0410_f000
                        || word & 0x0c00_f000 == 0x0000_f000
                    {
                        break;
                    }
                }
                if word == 0 {
                    break;
                }
            }
            at += if thumb && first >> 11 < 0b11101 { 2 } else { 4 };
        }
        Run::Other
    }

    /// The instruction set that a relocated instruction reached from
    /// `start` in a straight line, before `end`, shows. A start that reads as a
    /// function of the other instruction set up to a return before that
    /// instruction shows none: the instruction is of the next function.
    pub(crate) fn of(&self, start: u32, end: u32) -> Option<bool> {
        let shows = |thumb: bool| {
            let Run::Site(site) = self.run(start, end, thumb) else {
                return false;
            };
            if site == start || (thumb && start & 3 != 0) {
                return true;
            }
            !matches!(self.run(start, end, !thumb), Run::Return(at) if at < site)
        };
        let arm = start & 3 == 0 && shows(false);
        match (shows(true), arm) {
            (true, false) => Some(true),
            (false, true) => Some(false),
            _ => None,
        }
    }
}

/// Function starts no table names, with bit 0 set for Thumb code, sorted,
/// and how many the exception index table lists that are left out: the
/// targets of relocated calls, and the starts the table lists. The table has
/// addresses only: the instruction set is that of a pointer to the start, of
/// a call of it, of an entry in `named` (exports, start functions, symbols)
/// or what [`Modes::of`] finds. A row can cover several functions that
/// unwind alike, so nothing further on in it counts. A start these do not
/// settle, or settle both ways, is left out.
pub(crate) fn unnamed_starts(
    memory: &Memory,
    relocations: &Outcome,
    range: (u32, u32),
    named: &std::collections::HashSet<u32>,
) -> (Vec<u32>, usize) {
    let rows = unwind_rows(memory, relocations, range);
    let modes = Modes::new(memory, relocations);
    let calls: std::collections::HashSet<u32> = relocations.calls.iter().copied().collect();
    let pointers: std::collections::HashSet<u32> = relocations
        .pointers
        .iter()
        .map(|&(_, value)| value)
        .collect();
    let known =
        |start: u32| pointers.contains(&start) || calls.contains(&start) || named.contains(&start);
    let mut starts: Vec<u32> = rows
        .iter()
        .enumerate()
        .filter(|(_, row)| row.1)
        .filter_map(|(index, &(start, _))| {
            // The last function has no known end.
            let end = rows.get(index + 1).map_or(u32::MAX, |row| row.0);
            let run = modes.of(start, end);
            let thumb = known(start | 1) || run == Some(true);
            let arm = known(start) || run == Some(false);
            (thumb != arm && (thumb || start & 3 == 0)).then_some(start | u32::from(thumb))
        })
        .collect();
    let left_out = rows
        .iter()
        .filter(|row| row.1)
        .count()
        .saturating_sub(starts.len());
    // One address called in both instruction sets is no start of either.
    starts.extend(calls.iter().filter(|&&call| {
        !calls.contains(&(call ^ 1))
            && (call & 1 == 1 || call & 3 == 0)
            && memory.is_code(call & !1, 2)
    }));
    starts.retain(|start| !named.contains(start) && !named.contains(&(start ^ 1)));
    starts.sort_unstable();
    starts.dedup();
    (starts, left_out)
}

/// Drop the pointers a function holds to its own inside: the entries of a
/// jump table in the code, not function starts.
pub(crate) fn drop_jump_tables(memory: &Memory, relocations: &mut Outcome, range: (u32, u32)) {
    let rows = unwind_rows(memory, relocations, range);
    let row = |address: u32| rows.partition_point(|row| row.0 <= address).checked_sub(1);
    relocations.pointers.retain(|&(slot, value)| {
        let target = value & !1;
        row(target).is_none_or(|index| rows[index].0 == target || row(slot) != Some(index))
    });
}

/// What the toolchain writes for a start or stop function the module does not
/// have (`sce-elf.c:876-887`); 0 is "to disable" (`sce-elf-defs.h:36-37`).
const NO_FUNCTION: u32 = u32::MAX;

/// Where the module information can be: for `ET_SCE_RELEXEC` at the segment
/// and offset `e_entry` holds in its upper 2 and lower 30 bits. For
/// `ET_SCE_EXEC` the sources disagree on `p_paddr` of the first segment: "from
/// the start of the ELF file" (specification 2.4.1), or from the start of the
/// segment (`vita-make-fself.c:135-138`). The structure must be valid, so
/// both are tried, and neither is used when both are.
fn module_info(headers: &Headers, memory: &Memory) -> Option<ModuleInfo> {
    if headers.elf.elf_type != ET_SCE_EXEC {
        let entry = headers.elf.entry;
        return module_info_at(memory, (entry >> 30) as usize, entry & 0x3fff_ffff);
    }
    let first = headers
        .programs
        .iter()
        .find(|header| header.segment_type == PT_LOAD)?;
    let in_file = first
        .physical_address
        .checked_sub(first.elf_offset)
        .and_then(|offset| module_info_at(memory, first.index, offset));
    let in_segment = module_info_at(memory, first.index, first.physical_address);
    match (in_file, in_segment) {
        (Some(info), None) | (None, Some(info)) => Some(info),
        (Some(info), Some(_)) if first.elf_offset == 0 => Some(info),
        _ => None,
    }
}

fn module_info_at(memory: &Memory, segment: usize, offset: u32) -> Option<ModuleInfo> {
    let placed = memory.segment(segment)?;
    let start = offset as usize;
    let raw = placed
        .data
        .get(start..start.checked_add(MODULE_INFO_BYTES as usize)?)?;
    let word = |at: usize| u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
    let name = &raw[4..31];
    let end = name.iter().position(|&byte| byte == 0)?;
    let name = printable(&name[..end])?;
    let size = placed.data.len() as u32;
    let range = |top: usize, end: usize| {
        let (top, end) = (word(top), word(end));
        (top <= end && end <= size).then(|| (placed.address + top, placed.address + end))
    };
    let code = |at: usize| {
        let value = word(at);
        let address = placed.address.checked_add(value)?;
        let width = if value & 1 == 1 { 2 } else { 4 };
        (!matches!(value, 0 | NO_FUNCTION)
            && (address & !1).is_multiple_of(width)
            && memory.is_code(address & !1, width))
        .then_some(address)
    };
    Some(ModuleInfo {
        name,
        address: placed.address + offset,
        segment,
        attributes: u16::from_le_bytes([raw[0], raw[1]]),
        version: u16::from_le_bytes([raw[2], raw[3]]),
        module_type: raw[31],
        nid: word(52),
        module_start: code(68),
        module_stop: code(72),
        exports: range(36, 40)?,
        imports: range(44, 48)?,
        exidx: (word(76), word(80)),
        extab: (word(84), word(88)),
    })
}
