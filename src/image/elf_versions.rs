//! The versions an ELF image asks for with the symbols it imports
//! (`DT_VERNEED`, `DT_VERSYM`; Linux Standard Base, "Symbol Versioning").

use super::{
    Image,
    loader_slots::is_error,
    table_reader::{Page, Segments},
    u16_at, u32_at, u64_at,
};
use std::collections::{BTreeMap, BTreeSet};

/// The versions that name the C library, by their number in this image.
pub(super) struct NeededVersions {
    c_library: BTreeSet<u16>,
    /// `DT_VERSYM`: the number of each symbol's version.
    symbols: u64,
    endian: u8,
    page: Page,
}

/// Rows of `DT_VERNEED` that are read, of libraries and of versions together.
const MAX_ROWS: usize = 4096;
/// The bytes of a name that are looked at.
const NAME_BYTES: u64 = 8;

impl NeededVersions {
    /// From the rows of the dynamic table.
    pub(super) fn read(segments: &Segments, tags: &BTreeMap<u64, u64>, endian: u8) -> Option<Self> {
        const DT_VERSYM: u64 = 0x6fff_fff0;
        const DT_VERNEED: u64 = 0x6fff_fffe;
        const DT_VERNEEDNUM: u64 = 0x6fff_ffff;
        let (&strings, &strings_size) = (tags.get(&5)?, tags.get(&10)?);
        let mut found = Self {
            c_library: BTreeSet::new(),
            symbols: *tags.get(&DT_VERSYM)?,
            endian,
            page: Page::default(),
        };
        let (mut rows, mut names) = (Page::default(), Page::default());
        let mut left = MAX_ROWS;
        let mut library = *tags.get(&DT_VERNEED)?;
        for _ in 0..*tags.get(&DT_VERNEEDNUM)? {
            left = left.checked_sub(1)?;
            // vn_version, vn_cnt, vn_file, vn_aux, vn_next.
            let row = segments.read(&mut rows, library, 16)?;
            if u16_at(row, 0, endian).ok()? != 1 {
                return None;
            }
            let versions = u16_at(row, 2, endian).ok()?;
            let next = u32_at(row, 12, endian).ok()?;
            let mut version = library.checked_add(u32_at(row, 8, endian).ok()?.into())?;
            for _ in 0..versions {
                left = left.checked_sub(1)?;
                // vna_hash, vna_flags, vna_other, vna_name, vna_next.
                let row = segments.read(&mut rows, version, 16)?;
                let number = u16_at(row, 6, endian).ok()?;
                let name = u64::from(u32_at(row, 8, endian).ok()?);
                let next = u32_at(row, 12, endian).ok()?;
                let length = strings_size.checked_sub(name)?.min(NAME_BYTES);
                let name = segments.read(&mut names, strings.checked_add(name)?, length)?;
                if is_of_the_c_library(name) {
                    found.c_library.insert(number & 0x7fff);
                }
                if next == 0 {
                    break;
                }
                version = version.checked_add(next.into())?;
            }
            if next == 0 {
                break;
            }
            library = library.checked_add(next.into())?;
        }
        Some(found)
    }

    /// Whether the version of `symbol` is one of the C library.
    pub(super) fn are_of_the_c_library(&mut self, segments: &Segments, symbol: u32) -> bool {
        if self.c_library.is_empty() {
            return false;
        }
        let row = self.symbols.checked_add(2 * u64::from(symbol));
        row.and_then(|row| segments.read(&mut self.page, row, 2))
            .and_then(|row| u16_at(row, 0, self.endian).ok())
            .is_some_and(|number| self.c_library.contains(&(number & 0x7fff)))
    }
}

/// `GLIBC_2.17` of the GNU C library, `LIBC` or `LIBC_N` of Android's.
fn is_of_the_c_library(name: &[u8]) -> bool {
    name.starts_with(b"GLIBC_") || name.starts_with(b"LIBC\0") || name.starts_with(b"LIBC_")
}

#[test]
fn versions_of_other_libraries_are_not_the_c_librarys() {
    for name in [&b"GLIBC_2."[..], b"LIBC\0GLI", b"LIBC_N\0x", b"LIBC\0"] {
        assert!(is_of_the_c_library(name));
    }
    for name in [
        &b"GLIBCXX_"[..],
        b"GCC_3.0\0",
        b"LIBCXX\0a",
        b"LIBC",
        b"XGLIBC_2",
        b"\0",
    ] {
        assert!(!is_of_the_c_library(name));
    }
}

impl Image {
    /// The import slots that are bound to `error` or `error_at_line` of the C
    /// library, as the version says that the image asks for with the symbol.
    /// Another library can have functions of these names with any meaning,
    /// and so can the image itself. An import without a version, which images
    /// linked against uClibc have, is left out.
    pub(crate) fn exiting_error_slots(&self) -> &BTreeSet<u64> {
        if self.reads_loader_slots() {
            return self.loader_exiting_errors();
        }
        self.function_evidence
            .exiting_errors
            .get_or_init(|| self.read_exiting_errors().unwrap_or_default())
    }

    /// Whether an import slot of the image is bound to a name that
    /// `is_error` takes for `error` or `error_at_line`, of whatever library.
    pub(crate) fn imports_error(&self, is_error: impl Fn(&str) -> bool) -> bool {
        *self.function_evidence.imports_error.get_or_init(|| {
            let named = self.import_slots().values();
            named
                .filter_map(|bound| Some(&bound.name.as_ref()?.0))
                .chain(self.loader_slots().values())
                .any(|name| is_error(name))
        })
    }

    fn read_exiting_errors(&self) -> Option<BTreeSet<u64>> {
        const SYMBOL_BYTES: u64 = 24;
        let named: Vec<(u64, u64)> = self
            .import_slots()
            .iter()
            .filter(|(_, bound)| bound.name.as_ref().is_some_and(|(name, _)| is_error(name)))
            .filter(|(slot, _)| !self.elf_slot_definitions().contains_key(slot))
            .filter_map(|(&slot, bound)| Some((slot, bound.symbol_file_offset?)))
            .collect();
        if named.is_empty() || self.info.format != "elf" {
            return None;
        }
        let (dynamic, endian) = self.elf_dynamic_bytes().ok()??;
        let mut tags = BTreeMap::new();
        for row in dynamic.chunks_exact(16) {
            let tag = u64_at(row, 0, endian).ok()?;
            if tag == 0 {
                break;
            }
            // Of two different rows neither is known to be meant.
            let value = u64_at(row, 8, endian).ok()?;
            let known = *tags.entry(tag).or_insert(value);
            if known != value && matches!(tag, 5 | 6 | 10 | 0x6fff_fff0..=0x6fff_ffff) {
                return None;
            }
        }
        let symbols = self.elf_file_offset(*tags.get(&6)?, SYMBOL_BYTES)?;
        let segments = Segments::of(self)?;
        let mut versions = NeededVersions::read(&segments, &tags, endian)?;
        let mut asked = |row: u64| {
            let symbol = row.checked_sub(symbols)? / SYMBOL_BYTES;
            Some(versions.are_of_the_c_library(&segments, u32::try_from(symbol).ok()?))
        };
        let slots = named
            .into_iter()
            .filter(|&(_, row)| asked(row) == Some(true));
        Some(slots.map(|(slot, _)| slot).collect())
    }
}
