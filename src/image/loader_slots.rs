//! The import slots of ELF images, from the dynamic table: of the machines
//! [`Kinds::of`] lists. Another one needs its relocation types there and, if
//! it has 32 bits, its dynamic segment kept (`parse_elf`).

use super::{
    ElfMetadataRegion, ElfSlotDefinition, Image,
    elf_versions::NeededVersions,
    table_reader::{Page, Segments},
    u16_at, u32_at, u64_at,
};
use crate::elf_aps2;
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet};

const MAX_DYNAMIC_BYTES: u64 = 64 * 1024;
/// Rows that bind a symbol.
const MAX_RELOCATIONS: usize = 262_144;
/// Rows of any kind. Most of a large library's only add the address it is
/// loaded at to a word, and take no memory here.
const MAX_ROWS: u64 = 1 << 22;
/// Bytes of one packed table.
const MAX_PACKED_BYTES: u64 = 4 << 20;
const MAX_NAME_BYTES: u64 = 256;
/// Starts the warning of an index that lacks import names.
pub(crate) const PARTIAL_IMPORTS_WARNING_PREFIX: &str = "import names are missing: ";
/// Bytes of code in which the import stubs of an image are looked for.
pub(crate) const MAX_STUB_CODE: u64 = 1 << 28;
pub(super) const TOO_MUCH_CODE: &str = "the image has more than 256 MiB of code";
/// `R_<machine>_NONE`, the same on every machine.
const NONE: u32 = 0;

/// The sizes of the loader's rows, which follow from the bytes of an address.
#[derive(Clone, Copy)]
struct Layout {
    /// 4 or 8.
    word: u64,
}

impl Layout {
    /// A row of the dynamic table, and one of `DT_REL`.
    const fn pair(self) -> u64 {
        2 * self.word
    }

    /// A row of `DT_RELA`.
    const fn rela(self) -> u64 {
        3 * self.word
    }

    const fn symbol(self) -> u64 {
        if self.word == 8 { 24 } else { 16 }
    }

    /// The address-sized number at `offset`.
    fn number(self, bytes: &[u8], offset: u64, endian: u8) -> Result<u64> {
        let offset = offset as usize;
        if self.word == 8 {
            u64_at(bytes, offset, endian)
        } else {
            u32_at(bytes, offset, endian).map(u64::from)
        }
    }

    /// The symbol and the type in the second number of a relocation.
    const fn binding(self, info: u64) -> (u32, u32) {
        if self.word == 8 {
            ((info >> 32) as u32, info as u32)
        } else {
            ((info >> 8) as u32, (info & 0xff) as u32)
        }
    }
}

/// The relocation types of a machine that this reader tells apart.
#[derive(Clone, Copy)]
struct Kinds {
    /// The two that put the address of a symbol into a slot.
    glob_dat: u32,
    jump_slot: u32,
    /// The words the second one writes.
    jump_slot_words: u64,
    /// The one that writes two words. `None` where the machine has none.
    tls_desc: Option<u32>,
    /// The one that copies a variable of a library into the program.
    copy: u32,
}

impl Kinds {
    /// Those of `architecture`; `elfv1` for a PowerPC image whose functions
    /// have descriptors.
    fn of(architecture: &str, elfv1: bool) -> Option<Self> {
        use crate::{power, riscv};
        let (glob_dat, jump_slot, tls_desc, copy) = match architecture {
            // R_ARM_GLOB_DAT, R_ARM_JUMP_SLOT, R_ARM_TLS_DESC, R_ARM_COPY.
            "arm" => (21, 22, Some(13), 20),
            // R_386_GLOB_DAT, R_386_JMP_SLOT, R_386_TLS_DESC, R_386_COPY.
            "i386" => (6, 7, Some(41), 5),
            // R_PPC_GLOB_DAT, R_PPC_JMP_SLOT, R_PPC_COPY, and those of 64
            // bits.
            power::PPC32_ARCHITECTURE | power::PPC64_ARCHITECTURE | power::PPC64LE_ARCHITECTURE => {
                (20, 21, None, 19)
            }
            // R_RISCV_32 (GOT data), R_RISCV_JUMP_SLOT, R_RISCV_TLSDESC,
            // R_RISCV_COPY. The slots of RV64 are read in
            // `Image::elf_import_slots`.
            riscv::RV32_ARCHITECTURE => (1, 5, Some(12), 4),
            _ => return None,
        };
        Some(Self {
            glob_dat,
            jump_slot,
            // An ELFv1 slot holds the whole descriptor of the function.
            jump_slot_words: if elfv1 { 3 } else { 1 },
            tls_desc,
            copy,
        })
    }
}

/// What the dynamic table says about calls that leave the image.
#[derive(Default)]
pub(super) struct Imports {
    /// See [`Image::loader_slots`].
    slots: BTreeMap<u64, String>,
    /// See [`Image::loader_definitions`].
    definitions: BTreeMap<u64, ElfSlotDefinition>,
    /// See [`Image::exiting_error_slots`].
    exiting_errors: BTreeSet<u64>,
    /// `DT_PLTGOT`.
    got: Option<u64>,
    /// See [`Image::loader_writes_code`].
    writes_code: bool,
    /// Why the tables were not read.
    unread: Option<String>,
}

/// The words that rows with a symbol write, each with the index of the symbol
/// bound to it: none where another row writes the word too, or its own does
/// more than bind it.
struct Written {
    words: BTreeMap<u64, Option<u32>>,
    /// The symbols of the `COPY` rows with the addresses they are copied to.
    copies: Vec<(u64, u32)>,
    rows: usize,
    kinds: Kinds,
    layout: Layout,
}

impl Written {
    fn new(kinds: Kinds, layout: Layout) -> Self {
        Self {
            words: BTreeMap::new(),
            copies: Vec::new(),
            rows: 0,
            kinds,
            layout,
        }
    }

    /// The first of the words a row of this `kind` for `slot` writes, and how
    /// many they are.
    fn extent(&self, slot: u64, kind: u32) -> (u64, u64) {
        let kinds = self.kinds;
        let words = if kind == kinds.jump_slot {
            kinds.jump_slot_words
        } else {
            1 + u64::from(Some(kind) == kinds.tls_desc)
        };
        let start = slot & !(self.layout.word - 1);
        (start, words + u64::from(start != slot))
    }

    /// Take one row that has a symbol. Any other is for [`Self::plain`].
    fn bound(&mut self, slot: u64, info: u64, addend: u64) -> Result<()> {
        let (symbol, kind) = self.layout.binding(info);
        if kind == NONE || symbol == 0 {
            return Ok(());
        }
        self.rows += 1;
        ensure!(
            self.rows <= MAX_RELOCATIONS,
            "more than {MAX_RELOCATIONS} relocations with a symbol"
        );
        let kinds = self.kinds;
        if kind == kinds.copy {
            self.copies.push((slot, symbol));
            return Ok(());
        }
        let word = self.layout.word;
        let import = slot.is_multiple_of(word)
            && (kind == kinds.glob_dat || kind == kinds.jump_slot)
            && addend == 0;
        // Only the first word of a descriptor is the function's address, and
        // only it is a slot.
        let (start, words) = self.extent(slot, kind);
        for index in 0..words {
            let Some(at) = start.checked_add(index * word) else {
                break;
            };
            self.words
                .entry(at)
                .and_modify(|bound| *bound = None)
                .or_insert((import && index == 0).then_some(symbol));
        }
        Ok(())
    }

    /// Take one row without a symbol, after all that have one: it leaves no
    /// known value in the words it writes.
    fn plain(&mut self, slot: u64, info: u64) {
        let (symbol, kind) = self.layout.binding(info);
        if kind == NONE || symbol != 0 {
            return;
        }
        let (start, words) = self.extent(slot, kind);
        for index in 0..words {
            if let Some(at) = start.checked_add(index * self.layout.word)
                && let Some(bound) = self.words.get_mut(&at)
            {
                *bound = None;
            }
        }
    }

    /// Take what the `COPY` rows write, each as many bytes as `size` gives
    /// its symbol: a variable of the program, not a slot.
    fn copied(&mut self, mut size: impl FnMut(u32) -> u64) {
        let word = self.layout.word;
        let mut ranges: Vec<(u64, u64)> = std::mem::take(&mut self.copies)
            .into_iter()
            .map(|(at, symbol)| (at & !(word - 1), at.saturating_add(size(symbol).max(1))))
            .collect();
        ranges.sort_unstable();
        // Each word is looked at once, however many rows copy to it.
        let mut done = 0;
        for (start, end) in ranges {
            let start = start.max(done);
            if start < end {
                self.words
                    .range_mut(start..end)
                    .for_each(|(_, bound)| *bound = None);
                done = end;
            }
        }
    }

    /// A RELR table (`crate::elf_relr`), after the others: a word is the
    /// address of a slot or, with bit 0 set, marks some of the next 31 or 63.
    fn relative(&mut self, table: &[u8], endian: u8) -> Result<()> {
        let word = self.layout.word;
        let mut next: Option<u64> = None;
        for raw in table.chunks_exact(word as usize) {
            let entry = self.layout.number(raw, 0, endian)?;
            let (start, marks, count) = if entry & 1 == 0 {
                ensure!(entry.is_multiple_of(word), "an unaligned RELR slot");
                (entry, 1, 1)
            } else {
                let start = next.context("a RELR table that starts with a bitmap")?;
                (start, entry >> 1, word * 8 - 1)
            };
            let end = start
                .checked_add(count * word)
                .context("a RELR slot past the address space")?;
            next = Some(end);
            for (slot, bound) in self.words.range_mut(start..end) {
                if marks >> ((slot - start) / word) & 1 != 0 {
                    *bound = None;
                }
            }
        }
        Ok(())
    }
}

impl Image {
    /// The symbols the loader binds the slots of an ELF image to, by slot
    /// address, for the machines [`Kinds::of`] lists (little-endian ARM32,
    /// i386, PowerPC, 64-bit PowerPC of both byte orders, RV32): the slots that one
    /// `JUMP_SLOT` or `GLOB_DAT` row and no other row writes. The loader's own
    /// tables are read, Android's packed ones and RELR included, so an image
    /// without section headers has its slots too. An image with a table that
    /// cannot be read, or with more rows than [`MAX_RELOCATIONS`] and
    /// [`MAX_ROWS`] allow, has none, as a second row for a slot could be
    /// missed: [`Image::import_stubs_unread`] says so.
    pub(crate) fn loader_slots(&self) -> &BTreeMap<u64, String> {
        &self.loader_imports().slots
    }

    /// Whether [`Image::loader_slots`] reads the slots of such an image.
    pub(super) fn reads_loader_slots(&self) -> bool {
        self.info.format == "elf" && Kinds::of(&self.info.architecture, false).is_some()
    }

    /// Why not every import stub of such an image is known by the symbol of its
    /// slot: its loader's tables were not read ([`Image::loader_slots`]), or
    /// its code was not.
    pub(crate) fn import_stubs_unread(&self) -> Option<String> {
        if !self.reads_loader_slots() {
            return None;
        }
        if let Some(reason) = &self.loader_imports().unread {
            return Some(format!("the import table was not read ({reason})"));
        }
        let reason = if crate::power::Variant::for_architecture(&self.info.architecture).is_some() {
            self.power_stubs_unread()?
        } else {
            let code = self.info.segments.iter().filter(|part| part.executable);
            let bytes = code.fold(0_u64, |sum, part| {
                sum.saturating_add(part.file_size.min(part.memory_size))
            });
            (bytes > MAX_STUB_CODE && !self.loader_slots().is_empty()).then_some(TOO_MUCH_CODE)?
        };
        Some(format!("the import stubs were not all read ({reason})"))
    }

    /// [`Image::exiting_error_slots`] of such an image.
    pub(super) fn loader_exiting_errors(&self) -> &BTreeSet<u64> {
        &self.loader_imports().exiting_errors
    }

    /// The address `DT_PLTGOT` names in an image that has import slots: what
    /// `ebx` holds where position-independent i386 code calls a stub.
    pub(crate) fn loader_got(&self) -> Option<u64> {
        self.loader_imports().got
    }

    /// Whether the dynamic table says that relocations change the code
    /// (`DT_TEXTREL`, `DF_TEXTREL`).
    pub(super) fn loader_writes_code(&self) -> bool {
        self.loader_imports().writes_code
    }

    /// Those of [`Image::loader_slots`] whose symbol the image defines itself.
    pub(crate) fn loader_definitions(&self) -> &BTreeMap<u64, ElfSlotDefinition> {
        &self.loader_imports().definitions
    }

    fn loader_imports(&self) -> &Imports {
        self.function_evidence.loader_imports.get_or_init(|| {
            let mut found = Imports::default();
            if let Err(error) = self.read_loader_imports(&mut found) {
                found = Imports {
                    got: found.got,
                    unread: Some(format!("{error:#}")),
                    ..Imports::default()
                };
            }
            found
        })
    }

    fn read_loader_imports(&self, found: &mut Imports) -> Result<()> {
        let Some(kinds) = Kinds::of(&self.info.architecture, self.is_power_elfv1()) else {
            return Ok(());
        };
        // The segments of 32-bit images are kept apart (`parse_elf`), so an
        // image has rows in one of the two only.
        let (regions, layout) = if self.elf_metadata.dynamic_regions_32.is_empty() {
            (&self.elf_metadata.dynamic_regions, Layout { word: 8 })
        } else {
            (&self.elf_metadata.dynamic_regions_32, Layout { word: 4 })
        };
        let [region] = regions.as_slice() else {
            return Ok(());
        };
        let &ElfMetadataRegion {
            address,
            offset,
            size,
            endian,
            ..
        } = region;
        ensure!(
            size <= MAX_DYNAMIC_BYTES && self.has_file_mapping(address, size, Some(offset)),
            "invalid or excessive ELF dynamic region"
        );
        let mut tags = BTreeMap::new();
        for row in self
            .read_elf_metadata(address, size)?
            .chunks_exact(layout.pair() as usize)
        {
            let tag = layout.number(row, 0, endian)?;
            if tag == 0 {
                break;
            }
            let value = layout.number(row, layout.word, endian)?;
            // Loaders take the last of two rows, a linker writes one.
            if tags.insert(tag, value).is_some_and(|known| known != value) && is_read(tag) {
                bail!("the dynamic table has two values for its tag 0x{tag:x}");
            }
        }
        found.got = tags.get(&3).copied();
        found.writes_code =
            tags.contains_key(&22) || tags.get(&30).is_some_and(|flags| flags & 4 != 0);
        let (Some(&strings), Some(&symbols), Some(&strings_size)) =
            (tags.get(&5), tags.get(&6), tags.get(&10))
        else {
            ensure!(
                !tags.contains_key(&23),
                "the dynamic table names relocations but no symbols"
            );
            return Ok(());
        };
        ensure!(
            tags.get(&11).is_none_or(|size| *size == layout.symbol()),
            "unexpected ELF symbol size"
        );
        let segments = Segments::of(self).context("the segments overlap")?;
        // DT_JMPREL with DT_PLTRELSZ, in rows of the kind DT_PLTREL names,
        // then DT_REL and DT_RELA.
        let (rel, rela) = (layout.pair(), layout.rela());
        let plt_row = if tags.get(&20) == Some(&7) { rela } else { rel };
        let table = |address: u64, size: u64, row: u64| -> Result<Option<(u64, u64, u64)>> {
            let (Some(&address), Some(&size)) = (tags.get(&address), tags.get(&size)) else {
                return Ok(None);
            };
            address
                .checked_add(size)
                .context("an ELF relocation table past the address space")?;
            Ok((size >= row).then_some((address, size / row * row, row)))
        };
        let plt = table(23, 2, plt_row)?;
        let tables = [plt, table(17, 18, rel)?, table(7, 8, rela)?];
        let rows: u64 = tables
            .iter()
            .flatten()
            .map(|(_, size, row)| size / row)
            .sum();
        ensure!(rows <= MAX_ROWS, "more than {MAX_ROWS} relocations");
        // Old linkers count the PLT's rows in DT_RELSZ too.
        let mut counted = 0..0;
        if let Some((plt, plt_size, plt_row)) = plt {
            for (address, size, row) in tables[1..].iter().flatten() {
                if plt < address + size && *address < plt + plt_size {
                    ensure!(
                        *row == plt_row && plt.abs_diff(*address).is_multiple_of(plt_row),
                        "two tables of relocations share some of their bytes"
                    );
                    counted = plt..plt + plt_size;
                }
            }
        }
        // Give `emit` the address, `r_info` and addend of each row.
        let each = |emit: &mut dyn FnMut(u64, u64, u64) -> Result<()>| -> Result<()> {
            for (index, table) in tables.iter().enumerate() {
                let Some((address, size, row)) = *table else {
                    continue;
                };
                let mut at = 0;
                while at < size {
                    let length = (size - at).min(row * 2048);
                    let bytes = self.read_elf_metadata(address + at, length)?;
                    for (entry, raw) in (address + at..)
                        .step_by(row as usize)
                        .zip(bytes.chunks_exact(row as usize))
                    {
                        if index != 0 && counted.contains(&entry) {
                            continue;
                        }
                        let number = |index| layout.number(raw, index * layout.word, endian);
                        let addend = if row == rel { 0 } else { number(2)? };
                        emit(number(0)?, number(1)?, addend)?;
                    }
                    at += length;
                }
            }
            let mut room = MAX_ROWS - rows;
            for ((address, size), addends) in elf_aps2::EXTENT_TAGS.into_iter().zip([true, false]) {
                let Some((address, size, _)) = table(address, size, 1)? else {
                    continue;
                };
                ensure!(size <= MAX_PACKED_BYTES, "excessive packed relocations");
                let mut taken = Ok(());
                let incomplete = elf_aps2::read_bytes(
                    &self.read_elf_metadata(address, size)?,
                    elf_aps2::Form {
                        wide: layout.word == 8,
                        addends,
                    },
                    &mut room,
                    &mut elf_aps2::Reader {
                        emit: &mut |row| {
                            taken = emit(row.offset, row.info, row.addend as u64);
                            taken.is_ok()
                        },
                        full: "",
                        stop: &|| false,
                    },
                );
                taken?;
                if let Some(reason) = incomplete {
                    bail!(reason);
                }
            }
            Ok(())
        };
        let mut written = Written::new(kinds, layout);
        each(&mut |slot, info, addend| written.bound(slot, info, addend))?;
        each(&mut |slot, info, _| {
            written.plain(slot, info);
            Ok(())
        })?;
        // DT_RELR with DT_RELRSZ, and Android's own tags for the same.
        for (address, size) in [(36, 35), (0x6fff_e000, 0x6fff_e001)] {
            if let Some((address, size, _)) = table(address, size, layout.word)? {
                ensure!(size <= MAX_PACKED_BYTES, "excessive packed relocations");
                written.relative(&self.read_elf_metadata(address, size)?, endian)?;
            }
        }
        let mut reader = SymbolReader {
            segments: &segments,
            symbols,
            strings: (strings, strings_size),
            layout,
            endian,
            rows: Page::default(),
            names: Page::default(),
            code: Page::default(),
        };
        written.copied(|symbol| reader.size(symbol).unwrap_or(0));
        let mut versions = NeededVersions::read(&segments, &tags, endian);
        // Several slots can have one symbol.
        let mut known = BTreeMap::new();
        for (slot, symbol) in written.words {
            let Some(symbol) = symbol.filter(|_| segments.has(slot, layout.word)) else {
                continue;
            };
            let bound = known.entry(symbol).or_insert_with(|| {
                let name = reader.name(symbol)?;
                Some((reader.definition(symbol, &name), name))
            });
            let Some((definition, name)) = bound else {
                continue;
            };
            if let Some(definition) = definition {
                found.definitions.insert(slot, definition.clone());
            } else if is_error(name)
                && versions
                    .as_mut()
                    .is_some_and(|versions| versions.are_of_the_c_library(&segments, symbol))
            {
                found.exiting_errors.insert(slot);
            }
            found.slots.insert(slot, name.clone());
        }
        Ok(())
    }
}

/// The two functions that return only where their first argument is zero
/// (`analysis::exiting_error`).
pub(super) fn is_error(name: &str) -> bool {
    matches!(name, "error" | "error_at_line")
}

/// Whether this reader asks for the value of a row of the dynamic table.
fn is_read(tag: u64) -> bool {
    matches!(
        tag,
        2 | 3
            | 5..=8
            | 10
            | 11
            | 17
            | 18
            | 20
            | 23
            | 35
            | 36
            | 0x6000_000f..=0x6000_0012
            | 0x6fff_e000
            | 0x6fff_e001
            | 0x6fff_fff0
            | 0x6fff_fffe
            | 0x6fff_ffff
    )
}

/// The rows of the dynamic symbol table.
struct SymbolReader<'a> {
    segments: &'a Segments<'a>,
    symbols: u64,
    /// The address of the string table and its size.
    strings: (u64, u64),
    layout: Layout,
    endian: u8,
    rows: Page,
    names: Page,
    code: Page,
}

impl SymbolReader<'_> {
    fn row(&mut self, symbol: u32) -> Option<&[u8]> {
        let size = self.layout.symbol();
        let row = self.symbols.checked_add(u64::from(symbol) * size)?;
        self.segments.read(&mut self.rows, row, size)
    }

    fn size(&mut self, symbol: u32) -> Option<u64> {
        let (layout, endian) = (self.layout, self.endian);
        let at = if layout.word == 8 { 16 } else { 8 };
        layout.number(self.row(symbol)?, at, endian).ok()
    }

    fn name(&mut self, symbol: u32) -> Option<String> {
        let endian = self.endian;
        let offset = u64::from(u32_at(self.row(symbol)?, 0, endian).ok()?);
        let (strings, size) = self.strings;
        let length = size.checked_sub(offset)?.min(MAX_NAME_BYTES);
        let address = strings.checked_add(offset)?;
        let bytes = self.segments.read(&mut self.names, address, length)?;
        let end = bytes.iter().position(|&byte| byte == 0)?;
        let name = std::str::from_utf8(&bytes[..end]).ok()?;
        (!name.is_empty() && !name.chars().any(char::is_control)).then(|| name.to_owned())
    }

    /// The function that a symbol of this `name` defines in the image. The
    /// address is that of its code: the one a descriptor gives (ELFv1),
    /// without the bit that says Thumb (ARM32).
    fn definition(&mut self, symbol: u32, name: &str) -> Option<ElfSlotDefinition> {
        const STT_FUNC: u8 = 2;
        const STT_GNU_IFUNC: u8 = 10;
        const STB_WEAK: u8 = 2;
        let (layout, endian) = (self.layout, self.endian);
        let bytes = self.row(symbol)?;
        // st_info, st_other and st_shndx; st_value.
        let (kind, value) = if layout.word == 8 { (4, 8) } else { (12, 4) };
        let (section, value) = (
            u16_at(bytes, kind + 2, endian).ok()?,
            layout.number(bytes, value, endian).ok()?,
        );
        // STV_DEFAULT.
        let interposable = bytes[kind + 1] & 3 == 0;
        let weak = bytes[kind] >> 4 == STB_WEAK;
        let kind = bytes[kind] & 0xf;
        if section == 0 || !matches!(kind, STT_FUNC | STT_GNU_IFUNC) {
            return None;
        }
        let segments = self.segments;
        let address = if segments.architecture() == "arm" {
            value & !1
        } else {
            segments
                .descriptor_code(&mut self.code, value)
                .unwrap_or(value)
        };
        (address != 0 && segments.is_code(address)).then(|| ElfSlotDefinition {
            name: name.to_owned(),
            address,
            interposable,
            ifunc: kind == STT_GNU_IFUNC,
            weak,
        })
    }
}

#[cfg(test)]
#[path = "../../tests/common/i386_elf.rs"]
mod i386_elf;

#[cfg(test)]
#[path = "loader_table_tests.rs"]
mod table_tests;

#[cfg(test)]
mod tests {
    use super::i386_elf::{Linkage, Starts, addresses, stub_address};
    use super::*;
    use crate::{
        analysis::{AnalysisProfile, FunctionGraph, Limits, analyze_function_with_profile},
        arm32::ArmMode,
        decompile::{
            callees::CalleeNames,
            calls::{CalleeSource, NoCallees, Pe32ImportThunk},
            pe32_thunks::Pe32ImportThunks,
            pipeline::signature_both_ways,
            profile,
        },
    };

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/arm32_plt")
            .join(name)
    }

    fn image(name: &str) -> Image {
        Image::open(&fixture(name)).unwrap()
    }

    /// The rows `readelf -r` lists, in REL and in RELA form.
    #[test]
    fn the_loader_tables_name_the_slots() {
        let slots = |name, expected: &[(u64, &str)]| {
            let image = image(name);
            let found: Vec<(u64, &str)> = image
                .loader_slots()
                .iter()
                .map(|(slot, name)| (*slot, name.as_str()))
                .collect();
            assert_eq!(found, expected, "{name}");
        };
        slots(
            "arm-ld.so",
            &[
                (0x200c, "puts"),
                (0x2010, "abort"),
                (0x2014, "exit"),
                (0x2018, "private_import"),
                (0x201c, "strlen"),
            ],
        );
        slots(
            "arm-lld-rela.so",
            &[
                (0x3444, "exit"),
                (0x3448, "abort"),
                (0x344c, "strlen"),
                (0x3450, "private_import"),
                (0x3454, "puts"),
            ],
        );
    }

    /// The rows of the fixture's symbol table make `strlen` a function of the
    /// image itself: in Thumb code, whose address has bit 0 set, and then at
    /// an address that is no code.
    #[test]
    fn a_slot_of_an_own_function_has_its_definition() {
        let bytes = include_bytes!("../../tests/fixtures/arm32_plt/arm-ld.so").to_vec();
        let definitions = |bytes: &[u8]| {
            let image = Image::open_snapshot_bytes("arm.so".as_ref(), bytes.to_vec().into());
            image.unwrap().elf_slot_definitions().clone()
        };
        assert!(definitions(&bytes).is_empty());
        // The row of `strlen`: st_value, then st_info and st_shndx.
        let (row, code) = (0x198, 0x2f8_u32);
        let mut own = bytes;
        own[row + 4..row + 8].copy_from_slice(&(code | 1).to_le_bytes());
        own[row + 12] = 0x12;
        assert!(definitions(&own).is_empty(), "a symbol without a section");
        own[row + 14] = 7;
        let expected = ElfSlotDefinition {
            name: "strlen".to_owned(),
            address: u64::from(code),
            interposable: true,
            ifunc: false,
            weak: false,
        };
        assert_eq!(definitions(&own), BTreeMap::from([(0x201c, expected)]));
        own[row + 4..row + 8].copy_from_slice(&0x2014_u32.to_le_bytes());
        assert!(definitions(&own).is_empty(), "a symbol in the data");
    }

    /// The same calls, linked with `DT_REL` and with Android's packed table.
    #[test]
    fn a_packed_table_names_the_slots() {
        let names = |name: &str| -> Vec<String> {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/elf_relr")
                .join(name);
            let image = Image::open(&path).unwrap();
            image.loader_slots().values().cloned().collect()
        };
        let plain = names("arm-lld-imports-plain.so");
        assert_eq!(
            plain,
            ["counter", "report", "abort", "allocate", "release"],
            "in the order of the slots"
        );
        assert_eq!(names("arm-lld-imports-older.so"), plain);
    }

    #[test]
    fn a_relr_table_takes_the_slots_it_marks() {
        let fresh = || {
            let kinds = Kinds::of("arm", false).unwrap();
            let mut written = Written::new(kinds, Layout { word: 4 });
            for slot in [0x2000, 0x2004, 0x207c, 0x2080, 0x20fc] {
                written
                    .bound(slot, 5 << 8 | u64::from(kinds.glob_dat), 0)
                    .unwrap();
            }
            written
        };
        let bound = |words: &[u32]| {
            let mut written: Written = fresh();
            let table: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            written.relative(&table, 1).ok()?;
            let kept = written
                .words
                .into_iter()
                .filter(|(_, symbol)| symbol.is_some());
            Some(kept.map(|(slot, _)| slot).collect::<Vec<_>>())
        };
        // Bit 1 of a bitmap is the word after the address, bit 31 the last
        // of 31; the next bitmap goes on behind that.
        assert_eq!(bound(&[0x2000]).unwrap(), [0x2004, 0x207c, 0x2080, 0x20fc]);
        assert_eq!(
            bound(&[0x2000, 1 << 1 | 1 << 31 | 1]).unwrap(),
            [0x2080, 0x20fc]
        );
        assert_eq!(
            bound(&[0x2000, 1, 1 << 1 | 1]).unwrap(),
            [0x2004, 0x207c, 0x20fc]
        );
        assert_eq!(bound(&[3]), None);
        assert_eq!(bound(&[0x2002]), None);
    }

    /// A word that another row writes, or that a variable is copied over, is
    /// no slot of the symbol its first row binds.
    #[test]
    fn a_word_that_is_written_twice_has_no_name() {
        let kinds = Kinds::of("arm", false).unwrap();
        let slot = |symbol: u64| symbol << 8 | u64::from(kinds.glob_dat);
        let bound = |change: &dyn Fn(&mut Written)| {
            let mut written = Written::new(kinds, Layout { word: 4 });
            for at in 0..6 {
                written.bound(0x2000 + at * 4, slot(at + 1), 0).unwrap();
            }
            change(&mut written);
            let kept = written
                .words
                .into_iter()
                .filter(|(_, bound)| bound.is_some());
            kept.map(|(at, _)| (at - 0x2000) / 4).collect::<Vec<_>>()
        };
        assert_eq!(bound(&|_| {}), [0, 1, 2, 3, 4, 5]);
        // R_ARM_RELATIVE, and one at an address between two words; a row of
        // no kind writes nothing.
        assert_eq!(bound(&|written| written.plain(0x2008, 23)), [0, 1, 3, 4, 5]);
        assert_eq!(bound(&|written| written.plain(0x2009, 23)), [0, 1, 4, 5]);
        assert_eq!(
            bound(&|written| written.plain(0x2008, 0)),
            [0, 1, 2, 3, 4, 5]
        );
        // R_ARM_COPY of a symbol of ten bytes, of one without a size, and of
        // several that share some of their words.
        let copied = |rows: &[(u64, u64)]| {
            bound(&|written| {
                for &(at, symbol) in rows {
                    written.bound(at, symbol << 8 | 20, 0).unwrap();
                }
                written.copied(|symbol| [0, 10, 4, u64::MAX][symbol as usize]);
            })
        };
        assert_eq!(copied(&[(0x2004, 1)]), [0, 4, 5]);
        let mut unsized_symbol = Written::new(kinds, Layout { word: 4 });
        unsized_symbol.bound(0x2000, slot(1), 0).unwrap();
        unsized_symbol.bound(0x2000, 7 << 8 | 20, 0).unwrap();
        unsized_symbol.copied(|_| 0);
        assert_eq!(unsized_symbol.words, BTreeMap::from([(0x2000, None)]));
        assert_eq!(copied(&[(0x2008, 1), (0x2004, 1), (0x2008, 2)]), [0, 5]);
        assert_eq!(copied(&[(0x200c, 3), (0x2000, 2)]), [1, 2]);
    }

    /// Slots and stubs need no section: a file without section headers has
    /// the names of the whole one. (Its functions are read only where
    /// something else says whether they are A32 or Thumb code.)
    #[test]
    fn an_image_without_sections_has_the_names() {
        let whole = image("arm-ld.so");
        let mut bytes = include_bytes!("../../tests/fixtures/arm32_plt/arm-ld.so").to_vec();
        bytes[0x20..0x24].fill(0);
        bytes[0x2e..0x34].fill(0);
        let root = std::env::temp_dir().join(format!("zword-arm32-imports-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("bare.so");
        std::fs::write(&path, &bytes).unwrap();
        let bare = Image::open(&path).unwrap();
        assert!(whole.arm32_code_section(0x2bc).is_some());
        assert!(bare.arm32_code_section(0x2bc).is_none());
        assert_eq!(bare.loader_slots(), whole.loader_slots());
        for (image, path) in [(&whole, &fixture("arm-ld.so")), (&bare, &path)] {
            let names = CalleeNames::build(image, Some((&root, path)));
            let name = |stub| names.pe32_import_thunk(stub).and_then(|import| import.name);
            assert_eq!(name(0x298).as_deref(), Some("exit"));
            assert_eq!(name(0x28c).as_deref(), Some("abort"));
            assert_eq!(name(0x29c), None);
        }
        let names = CalleeNames::build(&whole, Some((&root, &fixture("arm-ld.so"))));
        let limits = Limits {
            max_instructions: 4096,
            max_blocks: 512,
        };
        for entry in [0x2bc, 0x2e4, 0x2f8, 0x30c, 0x310] {
            let current = AnalysisProfile::Current;
            let graph = analyze_function_with_profile(&whole, entry, limits, current, None);
            signature_both_ways(&graph.unwrap(), &names);
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Plans made before 0.2.5 keep their graphs and names: `ends` runs on
    /// from the call of `exit` (0x2dc) through that of `abort` (0x2e0) into
    /// the next function, and no stub is named.
    #[test]
    fn only_graphs_and_profiles_of_0_2_5_know_the_stubs() {
        struct Stubs;
        impl CalleeSource for Stubs {
            fn pe32_import_thunk(&self, address: u64) -> Option<Pe32ImportThunk> {
                (address == 0x298).then(|| Pe32ImportThunk {
                    slot: 0x2014,
                    library: String::new(),
                    name: Some("exit".to_owned()),
                    ordinal: None,
                })
            }
        }
        let image = image("arm-ld.so");
        let reached = |entry, analysis, mode| {
            let limits = Limits {
                max_instructions: 4096,
                max_blocks: 512,
            };
            let graph =
                analyze_function_with_profile(&image, entry, limits, analysis, mode).unwrap();
            let last = graph
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .map(|record| record.address)
                .max();
            (graph, last.unwrap())
        };
        assert!(reached(0x2bc, AnalysisProfile::PreOutputs025, None).1 > 0x2e0);
        let (graph, last) = reached(0x2bc, AnalysisProfile::Current, None);
        assert_eq!(last, 0x2e0);
        // `blne abort` at 0x31c ends nothing: the return is at 0x324.
        assert_eq!(reached(0x310, AnalysisProfile::Current, None).1, 0x324);
        let name = |dispatcher| {
            let profile = profile::for_graph_with_callees(dispatcher, &graph, &NoCallees);
            Pe32ImportThunks::for_graph(&graph, profile, &Stubs)?.name(0x298)
        };
        assert_eq!(name(profile::before_outputs_025()), None);
        assert_eq!(name(profile::current()).as_deref(), Some("exit"));
        // The stub's own graph takes the pass too. No symbol tells its mode.
        let named = |graph: &FunctionGraph| {
            profile::for_graph(profile::current(), graph).names_arm32_import_stubs()
        };
        let stub = reached(0x298, AnalysisProfile::Current, Some(ArmMode::Arm)).0;
        assert!(named(&graph) && named(&stub), "{stub:?}");
        // What a callee reads of its registers is asked with the calls that
        // end the graphs of the same plan.
        for current in [true, false] {
            let ends = |target| crate::analysis::has_noreturn_name(&image, target, current);
            assert_eq!((ends(0x298), ends(0x28c)), (current, current));
            assert!(!ends(0x2b0));
        }
        use crate::decompile::callee_reads::{analyzes_as_current, plan_analysis};
        assert!(analyzes_as_current());
        for (analysis, current) in [
            (AnalysisProfile::Current, true),
            (AnalysisProfile::PreOutputs025, false),
            (AnalysisProfile::PreArm32ApcsFrames, false),
        ] {
            let _plan = plan_analysis(analysis);
            assert_eq!(analyzes_as_current(), current);
        }
    }

    /// The same of an i386 image. `dead` calls `abort` and goes on to a
    /// return, `calls` calls `dead`, and `tail` jumps to `next`.
    #[test]
    fn only_graphs_and_profiles_of_0_2_5_know_the_stubs_of_an_i386_image() {
        const CODE: [i386_elf::Function; 4] = [
            ("dead", &|code| {
                // mov eax, 55; ret
                code.call_import("abort").put(&[0xb8, 55, 0, 0, 0, 0xc3]);
            }),
            ("calls", &|code| {
                // ret
                code.call(0).put(&[0xc3]);
            }),
            ("tail", &|code| {
                code.jump(3);
            }),
            ("next", &|code| {
                // xor eax, eax; ret
                code.put(&[0x31, 0xc0, 0xc3]);
            }),
        ];
        let limits = Limits {
            max_instructions: 64,
            max_blocks: 16,
        };
        let root = std::env::temp_dir().join(format!("zword-i386-imports-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        for linkage in [Linkage::Fixed, Linkage::Independent] {
            let path = root.join(format!("{linkage:?}"));
            let bytes = i386_elf::image(linkage, false, Starts::Both, &CODE);
            std::fs::write(&path, bytes).unwrap();
            let image = Image::open(&path).unwrap();
            let slot = u64::from(i386_elf::address(linkage, 0x1110));
            assert_eq!(image.loader_got(), Some(slot - 16));
            assert_eq!(image.loader_slots()[&slot], "abort");

            let entries = addresses(linkage, &CODE);
            let graph = |number: usize, analysis| {
                let entry = u64::from(entries[number]);
                analyze_function_with_profile(&image, entry, limits, analysis, None).unwrap()
            };
            let count = |number, analysis| {
                let graph = graph(number, analysis);
                let blocks = graph.blocks.iter();
                blocks.map(|block| block.instructions.len()).sum::<usize>()
            };
            for (number, before, now) in [(0, 3, 1), (1, 2, 1), (2, 3, 1), (3, 2, 2)] {
                for old in [
                    AnalysisProfile::PreOutputs025,
                    AnalysisProfile::PreXbeKernelImports,
                ] {
                    assert_eq!(count(number, old), before, "{linkage:?} {number}");
                }
                let found = count(number, AnalysisProfile::Current);
                assert_eq!(found, now, "{linkage:?} {number}");
            }

            let dead = graph(0, AnalysisProfile::Current);
            let names = CalleeNames::build(&image, Some((&root, &path)));
            let stub = u64::from(stub_address(linkage, "abort"));
            let name = |dispatcher| {
                let profile = profile::for_graph_with_callees(dispatcher, &dead, &names);
                Pe32ImportThunks::for_graph(&dead, profile, &names)?.name(stub)
            };
            assert_eq!(name(profile::before_outputs_025()), None);
            assert_eq!(name(profile::current()).as_deref(), Some("abort"));

            for number in 0..CODE.len() {
                signature_both_ways(&graph(number, AnalysisProfile::Current), &names);
            }
        }
        std::fs::remove_dir_all(&root).unwrap();
    }
}
