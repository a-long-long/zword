use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{Read, Seek},
    path::Path,
};

use crate::image::input::ImageInput;

#[cfg(test)]
mod export_name_tests;
mod import_index;

pub(crate) use import_index::{
    PARTIAL_IMPORTS_WARNING_PREFIX, PeImportIndex, UNREAD_IMPORT_WARNING_PREFIX,
    exceeds_earlier_bounds,
};

pub const MAX_PAGE: usize = 256;
/// Bytes of one name with its terminator. Microsoft's compiler replaces a
/// decorated name longer than 4,096 characters by a hash of it.
const MAX_NAME: usize = 4097;
/// The bound of releases up to 0.2.6 ([`refused_by_earlier_readers`]).
const EARLIER_MAX_NAME: usize = 1024;
/// What a page says once when `name_error` of some row says the rest.
const UNREAD_NAME: &str = "an entry has no readable name: see name_error of its row";
const UNREAD_FORWARDER: &str = "a forwarded export whose target could not be read is left out";
const MAX_IMPORT_ENTRIES: usize = 262_144;
const MAX_EXPORT_NAMES: usize = 262_144;
const MAX_EXPORT_SCAN: usize = 16_384;

#[derive(Serialize)]
pub struct PePage<T> {
    pub status: &'static str,
    pub offset: usize,
    pub limit: usize,
    pub next_offset: Option<usize>,
    pub records: Vec<T>,
    pub diagnostic: Option<String>,
}

pub type PeImportPage = PePage<PeImport>;
pub type PeDelayImportPage = PePage<PeDelayImport>;
pub type PeExportPage = PePage<PeExport>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeString {
    pub text: String,
    pub file_offset: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeImportTable {
    Ordinary,
    DelayLoad,
    /// Not a PE table: a 16-bit NE relocation record that patches the far
    /// pointer of a far call or far jump (`crate::ne`). The slot is the
    /// patched pointer; the file offsets are 0.
    NeRelocation,
    /// Not a PE table and no import: what a DOS program as a whole says of
    /// one instruction (`crate::mz`). The slot is the address a relocated
    /// far call or jump leads to, or the segment word a relocation patches
    /// as the file stores it. A name instead is the reason why the
    /// instruction is not followed or not modeled. The lookup offset holds
    /// what the function around it says (`crate::mz::Facts`).
    DosProgram,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeImportTarget {
    pub slot_address: u64,
    pub iat_file_offset: u64,
    pub descriptor_file_offset: u64,
    pub lookup_file_offset: u64,
    pub library: PeString,
    pub name: Option<PeString>,
    pub ordinal: Option<u16>,
    pub table: PeImportTable,
}

#[derive(Serialize)]
pub struct PeImport {
    pub library: PeString,
    pub descriptor_file_offset: u64,
    pub lookup_rva: u32,
    pub lookup_file_offset: u64,
    pub lookup_value: u64,
    pub iat_rva: u32,
    pub iat_file_offset: u64,
    pub ordinal: Option<u16>,
    pub hint: Option<u16>,
    pub name: Option<PeString>,
    /// Why neither a name nor an ordinal is given here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_error: Option<String>,
}

#[derive(Serialize)]
pub struct PeDelayImport {
    pub library: PeString,
    pub descriptor_rva: u32,
    pub descriptor_file_offset: u64,
    pub attributes: u32,
    pub timestamp: u32,
    pub module_handle_rva: u32,
    pub module_handle_file_offset: Option<u64>,
    pub lookup_rva: u32,
    pub lookup_file_offset: u64,
    pub lookup_value: u64,
    pub iat_rva: u32,
    pub iat_file_offset: u64,
    pub iat_value: u64,
    pub bound: Option<PeDelayThunk>,
    pub unload: Option<PeDelayThunk>,
    pub ordinal: Option<u16>,
    pub hint: Option<u16>,
    pub hint_file_offset: Option<u64>,
    pub name: Option<PeString>,
    /// Why neither a name nor an ordinal is given here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_error: Option<String>,
}

#[derive(Serialize)]
pub struct PeDelayThunk {
    pub rva: u32,
    pub file_offset: u64,
    /// The original pointer-sized value in the file.
    pub thunk_value: u64,
}

#[derive(Serialize)]
pub struct PeExport {
    pub directory_file_offset: u64,
    pub ordinal: u32,
    pub address_table_file_offset: u64,
    pub name_pointer_file_offset: Option<u64>,
    pub name_ordinal_file_offset: Option<u64>,
    pub name: Option<PeString>,
    /// Why the name of an export that has one is missing here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_error: Option<String>,
    pub target_rva: u32,
    /// The preferred virtual address of the target (`ImageBase` plus
    /// `target_rva`). Absent for a forwarder, whose RVA names a string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_address: Option<u64>,
    pub target_file_offset: Option<u64>,
    pub forwarder: Option<PeString>,
}

#[derive(Clone, Copy, Default)]
struct Directory {
    rva: u32,
    size: u32,
}

impl Directory {
    fn present(self) -> bool {
        self.rva != 0 || self.size != 0
    }
}

/// How the section table and the ordinary import directory are read.
///
/// Every reader whose answer reaches a stored document (the import indexes,
/// the PE32 guard slot and base relocations, the exports of discovery and
/// the Go tables of `crate::go_pe`, all read through `crate::image::Image`)
/// reads [`Layout::Declared`], as every release up to 0.2.2 did: the
/// candidates, graphs and text of a sweep plan, and what one-function
/// commands store, are made from the same evidence whichever build runs
/// them. Only the page readers, which answer one request from the file and
/// store nothing (`pe-imports`, `pe-delay-imports`, `pe-exports` and the
/// header report's entry names), read [`Layout::Loaded`]. Analysis can read
/// `Loaded` only under a sweep version and analyzer of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Layout {
    /// A section spans the larger of VirtualSize and SizeOfRawData, all of
    /// its raw data is readable, and the import descriptor scan stops at
    /// the directory's Size.
    Declared,
    /// A section spans what the Windows loader maps, and the import
    /// descriptor scan runs to the null descriptor (issue #76, an image
    /// dumped from memory).
    Loaded,
}

/// One header or section mapping. Under [`Layout::Loaded`] it is sized as
/// the Windows loader maps it and not as the section table's raw fields
/// declare it.
struct Mapping {
    rva: u64,
    /// End of the mapping. Under [`Layout::Declared`], `rva` plus the larger
    /// of VirtualSize and SizeOfRawData. Under [`Layout::Loaded`], while
    /// `Pe::parse` checks for overlap this is the end the section declares
    /// (`rva` plus VirtualSize, or SizeOfRawData when VirtualSize is zero);
    /// afterwards it is that end rounded up to SectionAlignment, never past
    /// the next mapping.
    virtual_end: u64,
    file_start: u64,
    /// File bytes that back the mapping from `rva`. Under
    /// [`Layout::Loaded`], never more than the section declares and never
    /// past `virtual_end`.
    raw_size: u64,
}

/// Reads of the PE file through a few cached 4 KiB pages. The metadata
/// scans jump between descriptor tables, name strings and thunk tables; a
/// 64 KiB `BufReader` refilled on every jump read (and copied) 64 KiB each
/// time, 12% of a cold one-call answer on shell32
/// (benchmarks/results/speed-batch11-floor).
struct PageReader {
    file: ImageInput,
    file_len: u64,
    /// Most recently used last.
    pages: Vec<(u64, Vec<u8>)>,
}

impl PageReader {
    const PAGE: u64 = 4096;
    const PAGES: usize = 16;

    fn page(&mut self, start: u64) -> Result<&[u8]> {
        if let Some(index) = self.pages.iter().position(|(at, _)| *at == start) {
            let hit = self.pages.remove(index);
            self.pages.push(hit);
        } else {
            let size = Self::PAGE.min(self.file_len.saturating_sub(start)) as usize;
            let mut bytes = vec![0; size];
            self.file.seek(std::io::SeekFrom::Start(start))?;
            self.file.read_exact(&mut bytes)?;
            if self.pages.len() >= Self::PAGES {
                self.pages.remove(0);
            }
            self.pages.push((start, bytes));
        }
        Ok(&self.pages.last().expect("page just cached").1)
    }

    /// The bytes at `offset`, which the caller has checked lie in the file.
    fn read_at(&mut self, mut offset: u64, mut buffer: &mut [u8]) -> Result<()> {
        while !buffer.is_empty() {
            let start = offset - offset % Self::PAGE;
            let page = self.page(start)?;
            let from = (offset - start) as usize;
            let count = buffer.len().min(page.len().saturating_sub(from));
            ensure!(count > 0, "PE byte range exceeds file");
            buffer[..count].copy_from_slice(&page[from..from + count]);
            buffer = &mut buffer[count..];
            offset += count as u64;
        }
        Ok(())
    }

    /// Bytes from `offset` up to and including the first zero, at most
    /// `limit` bytes and not past the end of the file.
    fn read_until_zero(&mut self, mut offset: u64, limit: u64, text: &mut Vec<u8>) -> Result<()> {
        let end = offset.saturating_add(limit).min(self.file_len);
        while offset < end {
            let start = offset - offset % Self::PAGE;
            let page = self.page(start)?;
            let from = (offset - start) as usize;
            let to = page.len().min((end - start) as usize);
            if from >= to {
                break;
            }
            let chunk = &page[from..to];
            if let Some(zero) = chunk.iter().position(|&byte| byte == 0) {
                text.extend_from_slice(&chunk[..=zero]);
                return Ok(());
            }
            text.extend_from_slice(chunk);
            offset += chunk.len() as u64;
        }
        Ok(())
    }
}

struct Pe {
    file: PageReader,
    file_len: u64,
    mappings: Vec<Mapping>,
    directories: [Directory; 14],
    thunk_size: u32,
    image_base: u64,
    layout: Layout,
    max_name: usize,
}

fn word(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(data[offset..offset + 2].try_into().unwrap())
}

fn dword(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}

impl Pe {
    fn parse(mut file: ImageInput, layout: Layout) -> Result<Option<Self>> {
        file.rewind()?;
        let mut pe = Self {
            file_len: file.len()?,
            file: PageReader {
                file_len: file.len()?,
                file,
                pages: Vec::new(),
            },
            mappings: Vec::new(),
            directories: [Directory::default(); 14],
            thunk_size: 0,
            image_base: 0,
            layout,
            max_name: MAX_NAME,
        };
        if pe.file_len < 2 || pe.read::<2>(0)? != *b"MZ" {
            return Ok(None);
        }
        let dos = pe.read::<64>(0)?;
        let offset = u64::from(dword(&dos, 60));
        ensure!(offset >= 64, "invalid PE header offset");
        let header = pe.read::<24>(offset)?;
        if header[..4] != *b"PE\0\0" {
            return Ok(None);
        }
        let sections = u64::from(word(&header, 6));
        ensure!(sections <= 96, "PE exceeds Windows section count limit");
        let optional_size = usize::from(word(&header, 20));
        let optional_start = offset + 24;
        ensure!(optional_size >= 2, "missing PE optional header");
        let magic = word(&pe.read::<2>(optional_start)?, 0);
        let directories = match magic {
            0x10b => 96,
            0x20b => 112,
            _ => return Ok(None),
        };
        pe.thunk_size = if magic == 0x10b { 4 } else { 8 };
        ensure!(optional_size >= directories, "truncated PE optional header");
        let mut optional = vec![0; optional_size];
        pe.read_into(optional_start, &mut optional)?;
        pe.image_base = if magic == 0x20b {
            u64::from_le_bytes(optional[24..32].try_into()?)
        } else {
            u64::from(dword(&optional, 28))
        };
        let count = dword(&optional, directories - 4) as usize;
        ensure!(
            count <= (optional_size - directories) / 8,
            "truncated PE data directories"
        );
        for (index, dir) in pe.directories.iter_mut().take(count).enumerate() {
            let entry = directories + index * 8;
            *dir = Directory {
                rva: dword(&optional, entry),
                size: dword(&optional, entry + 4),
            };
        }
        let section_table = optional_start + optional_size as u64;
        let header_size = u64::from(dword(&optional, 60));
        ensure!(
            section_table + sections * 40 <= header_size && header_size <= pe.file_len,
            "invalid PE header extent"
        );
        pe.mappings.push(Mapping {
            rva: 0,
            virtual_end: header_size,
            file_start: 0,
            raw_size: header_size,
        });
        for index in 0..sections {
            let section = pe.read::<40>(section_table + index * 40)?;
            let virtual_size = u64::from(dword(&section, 8));
            let rva = u64::from(dword(&section, 12));
            let raw_size = u64::from(dword(&section, 16));
            let file_start = u64::from(dword(&section, 20));
            let size = match layout {
                Layout::Declared => virtual_size.max(raw_size),
                // The loader maps VirtualSize bytes, or SizeOfRawData when
                // VirtualSize is zero. Raw data longer than that is not
                // part of the section: in an image dumped from memory it
                // can run past the RVA of the next section without
                // overlapping it.
                Layout::Loaded if virtual_size == 0 => raw_size,
                Layout::Loaded => virtual_size,
            };
            if size == 0 {
                continue;
            }
            ensure!(rva + size <= 1 << 32, "PE section RVA overflow");
            ensure!(
                raw_size == 0 || file_start + raw_size <= pe.file_len,
                "PE section raw extent exceeds file"
            );
            pe.mappings.push(Mapping {
                rva,
                virtual_end: rva + size,
                file_start,
                raw_size,
            });
        }
        pe.mappings.sort_unstable_by_key(|map| map.rva);
        ensure!(
            pe.mappings
                .windows(2)
                .all(|pair| pair[0].virtual_end <= pair[1].rva),
            "overlapping PE virtual mappings"
        );
        // The loader maps whole SectionAlignment units, and file bytes after
        // VirtualSize in the last unit can still be visible in memory. Keep
        // them readable (tables may end in that tail), but never bytes past
        // the unit or at the RVA of the next mapping. The header mapping
        // sorts first (a section at RVA 0 overlaps it) and is left as it is.
        let section_alignment = u64::from(dword(&optional, 32));
        let clipped = match layout {
            Layout::Declared => 0,
            Layout::Loaded => pe.mappings.len(),
        };
        for index in 1..clipped {
            let limit = pe.mappings.get(index + 1).map_or(1 << 32, |next| next.rva);
            let map = &mut pe.mappings[index];
            let size = map.virtual_end - map.rva;
            let aligned = if section_alignment.is_power_of_two() {
                size.next_multiple_of(section_alignment)
            } else {
                size
            };
            map.virtual_end = (map.rva + aligned).min(limit);
            map.raw_size = map.raw_size.min(map.virtual_end - map.rva);
        }
        let mut raw: Vec<_> = pe.mappings.iter().filter(|map| map.raw_size > 0).collect();
        raw.sort_unstable_by_key(|map| map.file_start);
        ensure!(
            raw.windows(2)
                .all(|pair| pair[0].file_start + pair[0].raw_size <= pair[1].file_start),
            "overlapping PE file mappings"
        );
        Ok(Some(pe))
    }

    fn read_into(&mut self, offset: u64, buffer: &mut [u8]) -> Result<()> {
        ensure!(
            offset <= self.file_len && buffer.len() as u64 <= self.file_len - offset,
            "PE byte range exceeds file"
        );
        self.file.read_at(offset, buffer)
    }

    fn read<const N: usize>(&mut self, offset: u64) -> Result<[u8; N]> {
        let mut bytes = [0; N];
        self.read_into(offset, &mut bytes)?;
        Ok(bytes)
    }

    fn mapped(&self, rva: u32) -> Option<(u64, u64)> {
        let rva = u64::from(rva);
        let index = self.mappings.partition_point(|map| map.rva <= rva);
        let map = &self.mappings[index.checked_sub(1)?];
        let delta = rva - map.rva;
        (delta < map.raw_size).then(|| (map.file_start + delta, map.raw_size - delta))
    }

    fn map(&self, rva: u32, size: u64) -> Result<u64> {
        ensure!(rva != 0, "missing PE metadata RVA");
        let (offset, available) = self.mapped(rva).context("unmapped PE metadata RVA")?;
        ensure!(
            size <= available,
            "PE metadata range exceeds file-backed mapping"
        );
        Ok(offset)
    }

    fn string(&mut self, rva: u32, maximum: u64) -> Result<PeString> {
        let file_offset = self.map(rva, 1)?;
        let bytes = self
            .mapped(rva)
            .unwrap()
            .1
            .min(maximum)
            .min(self.max_name as u64) as usize;
        let mut text = Vec::new();
        self.file
            .read_until_zero(file_offset, bytes as u64, &mut text)?;
        ensure!(
            text.pop() == Some(0),
            if bytes == self.max_name {
                "PE string longer than is read"
            } else {
                "unterminated PE string"
            }
        );
        ensure!(!text.is_empty(), "empty PE string");
        ensure!(text.is_ascii(), "non-ASCII PE metadata string");
        Ok(PeString {
            text: String::from_utf8(text)?,
            file_offset,
        })
    }

    fn thunk(&mut self, offset: u64) -> Result<u64> {
        if self.thunk_size == 4 {
            Ok(u64::from(dword(&self.read::<4>(offset)?, 0)))
        } else {
            Ok(u64::from_le_bytes(self.read::<8>(offset)?))
        }
    }
}

impl<T> PePage<T> {
    fn new(offset: usize, limit: usize) -> Self {
        Self {
            status: "complete",
            offset,
            limit,
            next_offset: None,
            records: Vec::new(),
            diagnostic: None,
        }
    }

    fn partial(&mut self, message: &str) {
        self.status = "partial";
        self.diagnostic = Some(match self.diagnostic.take() {
            Some(previous) => format!("{previous}; {message}"),
            None => message.to_owned(),
        });
    }

    /// Why one entry has no name, if `read` says so. Such an entry costs
    /// itself and not the rest of the table; a failed read of the file is an
    /// error.
    fn unread(&mut self, read: Result<()>) -> Result<Option<String>> {
        match read {
            Ok(()) => Ok(None),
            Err(error) if error.downcast_ref::<std::io::Error>().is_some() => Err(error),
            Err(error) => {
                if !(self.diagnostic.as_deref()).is_some_and(|said| said.contains(UNREAD_NAME)) {
                    self.partial(UNREAD_NAME);
                }
                Ok(Some(format!("{error:#}")))
            }
        }
    }
}

/// What an entry of an import lookup table says.
#[derive(Default)]
struct ImportEntry {
    ordinal: Option<u16>,
    hint: Option<u16>,
    hint_file_offset: Option<u64>,
    name: Option<PeString>,
}

impl ImportEntry {
    /// Read the entry `value`. Addresses in it count from `base`. After an
    /// error the fields read before it are set.
    fn read(&mut self, pe: &mut Pe, value: u64, ordinal_flag: u64, base: u64) -> Result<()> {
        if value & ordinal_flag != 0 {
            ensure!(
                value & !(ordinal_flag | 0xffff) == 0,
                "reserved PE import ordinal bits are set"
            );
            self.ordinal = Some(value as u16);
            return Ok(());
        }
        ensure!(value <= 0x7fff_ffff, "invalid PE import name address");
        let rva = delay_rva(value, base)?;
        let hint_file_offset = pe.map(rva, 3)?;
        self.hint = Some(word(&pe.read::<2>(hint_file_offset)?, 0));
        self.hint_file_offset = Some(hint_file_offset);
        self.name = Some(pe.string(rva + 2, u64::MAX)?);
        Ok(())
    }
}

fn read_page<T>(
    path: &Path,
    offset: usize,
    limit: usize,
    scan: impl FnOnce(&mut Pe, &mut PePage<T>) -> Result<()>,
) -> Result<PePage<T>> {
    ensure!(
        (1..=MAX_PAGE).contains(&limit),
        "PE page limit must be in 1..={MAX_PAGE}"
    );
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    read_page_from_file(file, offset, limit, scan)
}

fn read_page_from_file<T>(
    file: File,
    offset: usize,
    limit: usize,
    scan: impl FnOnce(&mut Pe, &mut PePage<T>) -> Result<()>,
) -> Result<PePage<T>> {
    ensure!(
        (1..=MAX_PAGE).contains(&limit),
        "PE page limit must be in 1..={MAX_PAGE}"
    );
    let mut page = PePage::new(offset, limit);
    if crate::mz::probe(&mut &file).is_ok_and(|header| header.is_some()) {
        page.status = "unsupported";
        page.diagnostic = Some("this is a plain DOS program, which has no PE tables".into());
        return Ok(page);
    }
    // A page is one answer read from the file: nothing stored depends on it.
    let result = match Pe::parse(file.into(), Layout::Loaded) {
        Ok(Some(mut pe)) => scan(&mut pe, &mut page),
        Ok(None) => {
            page.status = "unsupported";
            page.diagnostic = Some("expected a PE32 or PE32+ image".into());
            Ok(())
        }
        Err(error) => Err(error),
    };
    if let Err(error) = result {
        page.status = if error.downcast_ref::<std::io::Error>().is_some() {
            "failed"
        } else if page.records.is_empty() {
            "malformed"
        } else {
            "partial"
        };
        page.next_offset = None;
        page.diagnostic = Some(format!("{error:#}"));
    }
    Ok(page)
}

pub fn delay_imports(path: &Path, offset: usize, limit: usize) -> Result<PeDelayImportPage> {
    read_page(path, offset, limit, scan_delay_imports)
}

pub fn delay_imports_from_file(
    file: File,
    offset: usize,
    limit: usize,
) -> Result<PeDelayImportPage> {
    read_page_from_file(file, offset, limit, scan_delay_imports)
}

struct DelayTable {
    rva: u32,
    start: u64,
    available: u64,
}

impl DelayTable {
    fn open(pe: &Pe, rva: u32) -> Result<Self> {
        let start = pe.map(rva, u64::from(pe.thunk_size))?;
        let (_, available) = pe.mapped(rva).unwrap();
        Ok(Self {
            rva,
            start,
            available,
        })
    }

    fn row(&self, pe: &mut Pe, delta: u32) -> Result<PeDelayThunk> {
        ensure!(
            u64::from(delta) + u64::from(pe.thunk_size) <= self.available,
            "PE delay import thunk exceeds its file-backed table mapping"
        );
        let rva = self
            .rva
            .checked_add(delta)
            .context("PE delay import thunk RVA overflow")?;
        let file_offset = self.start + u64::from(delta);
        Ok(PeDelayThunk {
            rva,
            file_offset,
            thunk_value: pe.thunk(file_offset)?,
        })
    }
}

fn delay_rva(value: u64, image_base: u64) -> Result<u32> {
    if value == 0 {
        return Ok(0);
    }
    let rva = value
        .checked_sub(image_base)
        .filter(|&rva| rva != 0)
        .context("PE delay import address does not refer to this image")?;
    u32::try_from(rva).context("PE delay import RVA overflow")
}

fn scan_delay_imports(pe: &mut Pe, page: &mut PeDelayImportPage) -> Result<()> {
    scan_delay_import_rows(pe, page, MAX_IMPORT_ENTRIES)
}

fn scan_delay_import_rows(
    pe: &mut Pe,
    page: &mut PeDelayImportPage,
    max_work: usize,
) -> Result<()> {
    const DESCRIPTOR_BYTES: u32 = 32;
    const ADDRESS_IS_RVA: u32 = 1;
    let dir = pe.directories[13];
    if !dir.present() {
        return Ok(());
    }
    let start = pe.map(dir.rva, u64::from(dir.size))?;
    let step = u64::from(pe.thunk_size);
    let ordinal_flag = 1_u64 << (pe.thunk_size * 8 - 1);
    let mut cursor = 0;
    let mut work = 0;
    for index in 0..dir.size / DESCRIPTOR_BYTES {
        work += 1;
        if work > max_work {
            page.partial("PE delay import scan limit reached");
            return Ok(());
        }
        let delta = index * DESCRIPTOR_BYTES;
        let descriptor_rva = dir
            .rva
            .checked_add(delta)
            .context("PE delay descriptor RVA overflow")?;
        let descriptor_file_offset = start + u64::from(delta);
        let entry = pe.read::<32>(descriptor_file_offset)?;
        if entry == [0; 32] {
            return Ok(());
        }
        let attributes = dword(&entry, 0);
        ensure!(
            attributes & !ADDRESS_IS_RVA == 0,
            "reserved PE delay import attributes are set"
        );
        let legacy = attributes == 0;
        ensure!(
            !legacy || pe.thunk_size == 4,
            "legacy VA-based delay imports require PE32"
        );
        let image_base = if legacy { pe.image_base } else { 0 };
        let rva = |field| delay_rva(u64::from(dword(&entry, field)), image_base);
        let library = pe.string(rva(4)?, u64::MAX)?;
        let module_handle_rva = rva(8)?;
        let handle = u64::from(module_handle_rva);
        ensure!(
            handle != 0
                && pe.mappings.iter().any(|mapping| {
                    mapping.rva <= handle && handle + step <= mapping.virtual_end
                }),
            "unmapped PE delay import module handle"
        );
        let module_handle_file_offset = pe.map(module_handle_rva, step).ok();
        let iat = DelayTable::open(pe, rva(12)?).context("PE delay import IAT")?;
        let lookup = DelayTable::open(pe, rva(16)?).context("PE delay import name table")?;
        let optional = |field| -> Result<Option<DelayTable>> {
            let address = rva(field)?;
            (address != 0)
                .then(|| DelayTable::open(pe, address))
                .transpose()
        };
        let bound = optional(20).context("PE delay import bound table")?;
        let unload = optional(24).context("PE delay import unload table")?;
        let timestamp = dword(&entry, 28);

        for index in 0_u32.. {
            work += 1;
            if work > max_work {
                page.partial("PE delay import scan limit reached");
                return Ok(());
            }
            let delta = index
                .checked_mul(pe.thunk_size)
                .context("PE delay import index overflow")?;
            let lookup_row = lookup.row(pe, delta)?;
            let iat_row = iat.row(pe, delta)?;
            let bound_row = bound
                .as_ref()
                .map(|table| table.row(pe, delta))
                .transpose()?;
            let unload_row = unload
                .as_ref()
                .map(|table| table.row(pe, delta))
                .transpose()?;
            if lookup_row.thunk_value == 0 {
                ensure!(
                    iat_row.thunk_value == 0
                        && bound_row.is_none_or(|row| row.thunk_value == 0)
                        && unload_row.is_none_or(|row| row.thunk_value == 0),
                    "PE delay import tables disagree on their terminator"
                );
                break;
            }
            if cursor < page.offset {
                cursor += 1;
                continue;
            }
            if page.records.len() == page.limit {
                page.next_offset = Some(cursor);
                return Ok(());
            }
            let lookup_value = lookup_row.thunk_value;
            let mut entry = ImportEntry::default();
            let name_error = page.unread(entry.read(pe, lookup_value, ordinal_flag, image_base))?;
            page.records.push(PeDelayImport {
                library: library.clone(),
                descriptor_rva,
                descriptor_file_offset,
                attributes,
                timestamp,
                module_handle_rva,
                module_handle_file_offset,
                lookup_rva: lookup_row.rva,
                lookup_file_offset: lookup_row.file_offset,
                lookup_value,
                iat_rva: iat_row.rva,
                iat_file_offset: iat_row.file_offset,
                iat_value: iat_row.thunk_value,
                bound: bound_row,
                unload: unload_row,
                ordinal: entry.ordinal,
                hint: entry.hint,
                hint_file_offset: entry.hint_file_offset,
                name: entry.name,
                name_error,
            });
            cursor += 1;
        }
    }
    bail!("unterminated PE delay import descriptor table")
}

#[cfg(test)]
mod delay_tests {
    use super::*;

    fn fixture(wide: bool, legacy: bool) -> Vec<u8> {
        let mut bytes = vec![0; 0x600];
        bytes[..2].copy_from_slice(b"MZ");
        put32(&mut bytes, 0x3c, 0x80);
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x86] = 1;
        let dirs = if wide { 112 } else { 96 };
        let optional_size = dirs + 16 * 8;
        bytes[0x94..0x96].copy_from_slice(&(optional_size as u16).to_le_bytes());
        let optional = 0x98;
        let magic: u16 = if wide { 0x20b } else { 0x10b };
        bytes[optional..optional + 2].copy_from_slice(&magic.to_le_bytes());
        put32(&mut bytes, optional + 28, if wide { 1 } else { 0x400000 });
        put32(&mut bytes, optional + 60, 0x200);
        put32(&mut bytes, optional + dirs - 4, 16);
        put32(&mut bytes, optional + dirs + 13 * 8, 0x1000);
        put32(&mut bytes, optional + dirs + 13 * 8 + 4, 64);
        let section = optional + optional_size;
        for (field, value) in [(8, 0x500), (12, 0x1000), (16, 0x400), (20, 0x200)] {
            put32(&mut bytes, section + field, value);
        }
        let base = if legacy { 0x400000 } else { 0 };
        put32(&mut bytes, 0x200, u32::from(!legacy));
        for (field, rva) in [
            (4, 0x1080),
            (8, 0x1400),
            (12, 0x10a0),
            (16, 0x10c0),
            (20, 0x10e0),
            (24, 0x1100),
        ] {
            put32(&mut bytes, 0x200 + field, base + rva);
        }
        put32(&mut bytes, 0x21c, 42);
        bytes[0x280..0x289].copy_from_slice(b"demo.dll\0");
        bytes[0x320..0x328].copy_from_slice(b"\x03\0Named\0");
        let step = if wide { 8 } else { 4 };
        let iat = if wide { 0x1_4000_2000_u64 } else { 0x401200 };
        for (offset, first, second) in [
            (0x2a0, iat, iat + 4),
            (
                0x2c0,
                u64::from(base + 0x1120),
                (1_u64 << (step * 8 - 1)) | 7,
            ),
            (0x2e0, iat + 16, iat + 20),
            (0x300, iat, iat + 4),
        ] {
            bytes[offset..offset + step].copy_from_slice(&first.to_le_bytes()[..step]);
            bytes[offset + step..offset + 2 * step].copy_from_slice(&second.to_le_bytes()[..step]);
        }
        bytes
    }

    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn pages(bytes: &[u8], suffix: &str, verify: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
        let path = std::env::temp_dir().join(format!(
            "zword-delay-import-{}-{suffix}",
            std::process::id()
        ));
        std::fs::write(&path, bytes)?;
        let result = verify(&path);
        std::fs::remove_file(&path)?;
        result
    }

    #[test]
    fn decodes_both_widths_and_legacy_va_with_checked_provenance() -> Result<()> {
        for (wide, legacy, suffix) in [
            (false, false, "pe32"),
            (true, false, "pe64"),
            (false, true, "legacy"),
        ] {
            pages(&fixture(wide, legacy), suffix, |path| {
                let page = delay_imports(path, 0, 1)?;
                assert_eq!(page.status, "complete");
                assert_eq!(page.next_offset, Some(1));
                let record = &page.records[0];
                assert_eq!(
                    (record.descriptor_rva, record.descriptor_file_offset),
                    (0x1000, 0x200)
                );
                assert_eq!(
                    (record.attributes, record.timestamp),
                    (u32::from(!legacy), 42)
                );
                assert_eq!(
                    (record.module_handle_rva, record.module_handle_file_offset),
                    (0x1400, None)
                );
                assert_eq!(
                    (record.library.text.as_str(), record.library.file_offset),
                    ("demo.dll", 0x280)
                );
                assert_eq!(
                    (record.hint, record.hint_file_offset),
                    (Some(3), Some(0x320))
                );
                let name = record.name.as_ref().unwrap();
                assert_eq!((name.text.as_str(), name.file_offset), ("Named", 0x322));
                assert_eq!(record.lookup_value, if legacy { 0x401120 } else { 0x1120 });
                assert_eq!(
                    record.bound.as_ref().unwrap().thunk_value,
                    record.iat_value + 16
                );
                assert_eq!(record.unload.as_ref().unwrap().file_offset, 0x300);
                let page = delay_imports_from_file(File::open(path)?, 1, 1)?;
                assert_eq!(page.status, "complete");
                assert_eq!(page.next_offset, None);
                assert_eq!(page.records[0].ordinal, Some(7));
                assert_eq!(
                    page.records[0].lookup_file_offset,
                    0x2c0 + if wide { 8 } else { 4 }
                );
                let ordinary = read_imports(path, 0, 1)?;
                assert_eq!(ordinary.status, "partial");
                assert!(ordinary.records.is_empty());
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn distinguishes_partial_rows_and_a_malformed_descriptor() -> Result<()> {
        let mut bytes = fixture(true, false);
        put32(&mut bytes, 0x2c8, 0x10007);
        pages(&bytes, "partial", |path| {
            let page = delay_imports(path, 0, 2)?;
            assert_eq!(page.status, "partial");
            // The entry costs itself, not the rows of the table.
            assert_eq!(page.records.len(), 2);
            assert_eq!(page.records[0].name.as_ref().unwrap().text, "Named");
            assert_eq!(page.records[0].name_error, None);
            let unread = &page.records[1];
            assert!(unread.ordinal.is_none() && unread.name.is_none());
            assert!(unread.name_error.as_ref().unwrap().contains("ordinal bits"));
            assert_eq!(page.next_offset, None);
            assert_eq!(page.diagnostic.as_deref(), Some(UNREAD_NAME));
            Ok(())
        })?;
        put32(&mut bytes, 0x200, 3);
        pages(&bytes, "malformed", |path| {
            let page = delay_imports(path, 0, 2)?;
            assert_eq!(page.status, "malformed");
            assert!(page.records.is_empty());
            assert!(page.diagnostic.unwrap().contains("reserved"));
            Ok(())
        })
    }

    fn parsed(bytes: &[u8]) -> Result<Pe> {
        parsed_as(bytes, Layout::Loaded)
    }

    fn parsed_as(bytes: &[u8], layout: Layout) -> Result<Pe> {
        Pe::parse(ImageInput::from_bytes(std::sync::Arc::from(bytes)), layout)?
            .context("not a PE image")
    }

    /// The PE32+ import index as analysis would read it under
    /// `Layout::Loaded`. `read_import_index`, which analysis calls, reads
    /// `Layout::Declared`.
    fn loaded_import_index(path: &Path) -> Result<Option<PeImportIndex>> {
        import_index::read(File::open(path)?.into(), 8, Layout::Loaded)
    }

    /// The fixture with a second section of 0x100 virtual bytes at `rva`,
    /// and `raw_size` bytes of raw data in the first section (whose
    /// VirtualSize is 0x500, at RVA 0x1000 and file offset 0x200).
    fn two_section_fixture(raw_size: u32, rva: u32) -> Vec<u8> {
        let mut bytes = fixture(true, false);
        bytes.resize(0x200 + raw_size as usize, 0);
        bytes[0x86] = 2;
        let sections = 0x98 + 112 + 16 * 8;
        put32(&mut bytes, sections + 16, raw_size);
        for (field, value) in [(8, 0x100), (12, rva)] {
            put32(&mut bytes, sections + 40 + field, value);
        }
        bytes
    }

    #[test]
    fn raw_data_past_virtual_size_is_not_part_of_the_section() -> Result<()> {
        // An image dumped from memory: the first section's raw data (0x600)
        // runs past its VirtualSize (0x500) into the RVA of the next one.
        let mut bytes = two_section_fixture(0x600, 0x1500);
        bytes[0x700..0x800].fill(0xcc);
        pages(&bytes, "dumped", |path| {
            let page = delay_imports(path, 0, 1)?;
            assert_eq!(page.status, "complete");
            assert_eq!(page.records[0].library.text, "demo.dll");
            Ok(())
        })?;
        // The raw bytes past VirtualSize are not read as the next section.
        let pe = parsed(&bytes)?;
        assert_eq!(pe.mapped(0x14ff), Some((0x6ff, 1)));
        assert_eq!(pe.mapped(0x1500), None);
        assert!(pe.map(0x14fc, 8).is_err());
        // A table that would need them fails closed.
        let directory = 0x98 + 112 + 8;
        put32(&mut bytes, directory, 0x1500);
        put32(&mut bytes, directory + 4, 20);
        pages(&bytes, "dumped-unmapped", |path| {
            let page = read_imports(path, 0, 1)?;
            assert_eq!(page.status, "malformed");
            assert!(page.diagnostic.unwrap().contains("unmapped"));
            Ok(())
        })
    }

    /// Every reader analysis calls keeps `Layout::Declared`: of an image
    /// dumped from memory each answers what 0.2.2 answered.
    #[test]
    fn analysis_readers_read_a_dumped_image_as_declared() -> Result<()> {
        const BEFORE: &str = "overlapping PE virtual mappings";
        let bytes = two_section_fixture(0x600, 0x1500);
        let input = || ImageInput::from_bytes(std::sync::Arc::from(&bytes[..]));
        assert!(parsed_as(&bytes, Layout::Loaded).is_ok());
        let errors = [
            parsed_as(&bytes, Layout::Declared).err(),
            read_import_index(input()).err(),
            read_pe32_import_index(input()).err(),
            read_pe32_guard_check_slot(input()).err(),
            read_pe32_base_relocations(input(), 16).err(),
            read_exports_for_discovery(input(), 16).err(),
        ];
        for error in errors {
            assert_eq!(error.context("read as loaded")?.to_string(), BEFORE);
        }
        Ok(())
    }

    #[test]
    fn sections_that_overlap_in_memory_stay_malformed() -> Result<()> {
        // 0x1000 + VirtualSize 0x500 reaches past a section at 0x14ff, with
        // or without raw data past VirtualSize.
        for (raw_size, suffix) in [(0x400, "overlap"), (0x600, "overlap-dumped")] {
            pages(&two_section_fixture(raw_size, 0x14ff), suffix, |path| {
                let page = delay_imports(path, 0, 1)?;
                assert_eq!(page.status, "malformed");
                assert!(page.records.is_empty());
                assert!(
                    page.diagnostic
                        .unwrap()
                        .contains("overlapping PE virtual mappings")
                );
                Ok(())
            })?;
        }
        // VirtualSize 0: SizeOfRawData is the mapped size, and overlaps.
        let mut bytes = two_section_fixture(0x600, 0x1500);
        put32(&mut bytes, 0x98 + 112 + 16 * 8 + 8, 0);
        assert!(
            parsed(&bytes)
                .err()
                .context("accepted an overlap")?
                .to_string()
                .contains("overlapping PE virtual mappings")
        );
        // Two sections that claim the same file bytes within VirtualSize.
        let mut bytes = two_section_fixture(0x400, 0x1500);
        let second = 0x98 + 112 + 16 * 8 + 40;
        put32(&mut bytes, second + 16, 0x100);
        put32(&mut bytes, second + 20, 0x500);
        assert!(
            parsed(&bytes)
                .err()
                .context("accepted a file overlap")?
                .to_string()
                .contains("overlapping PE file mappings")
        );
        // Raw data the file does not hold is refused as before, also when
        // only the part past VirtualSize is missing.
        let mut bytes = two_section_fixture(0x600, 0x1500);
        bytes.truncate(0x7ff);
        assert!(
            parsed(&bytes)
                .err()
                .context("accepted truncated raw data")?
                .to_string()
                .contains("raw extent exceeds file")
        );
        Ok(())
    }

    #[test]
    fn file_bytes_stay_readable_to_the_section_alignment_and_no_further() -> Result<()> {
        // VirtualSize 0x100 with 0x400 raw bytes at RVA 0x1000.
        let section = 0x98 + 112 + 16 * 8;
        let image = |alignment: u32, next: Option<u32>| -> Result<Pe> {
            let mut bytes = match next {
                Some(rva) => two_section_fixture(0x400, rva),
                None => fixture(true, false),
            };
            put32(&mut bytes, section + 8, 0x100);
            put32(&mut bytes, 0x98 + 32, alignment);
            parsed(&bytes)
        };
        // The whole raw extent lies in the section's last aligned unit.
        let pe = image(0x1000, None)?;
        assert_eq!(pe.mapped(0x1100), Some((0x300, 0x300)));
        assert_eq!(pe.mapped(0x13ff), Some((0x5ff, 1)));
        assert_eq!(pe.mapped(0x1400), None);
        // Clipped at the aligned end.
        let pe = image(0x200, None)?;
        assert_eq!(pe.mapped(0x11ff), Some((0x3ff, 1)));
        assert_eq!(pe.mapped(0x1200), None);
        // Clipped at the next section, which keeps its own (empty) backing.
        let pe = image(0x1000, Some(0x1180))?;
        assert_eq!(pe.mapped(0x1100), Some((0x300, 0x80)));
        assert_eq!(pe.mapped(0x1180), None);
        // An alignment the loader refuses adds nothing to VirtualSize.
        for alignment in [0, 0x300, 0xffff_ffff] {
            let pe = image(alignment, None)?;
            assert_eq!(pe.mapped(0x10ff), Some((0x2ff, 1)));
            assert_eq!(pe.mapped(0x1100), None);
        }
        // The largest alignment cannot carry a mapping past 4 GiB.
        let pe = image(0x8000_0000, None)?;
        assert_eq!(pe.mapped(0x1100), Some((0x300, 0x300)));
        assert!(pe.mappings.iter().all(|map| map.virtual_end <= 1 << 32
            && map.rva + map.raw_size <= map.virtual_end
            && map.file_start + map.raw_size <= pe.file_len));
        Ok(())
    }

    fn mixed_import_fixture() -> Vec<u8> {
        let mut bytes = fixture(true, false);
        let directory = 0x98 + 112 + 8;
        put32(&mut bytes, directory, 0x1140);
        put32(&mut bytes, directory + 4, 40);
        put32(&mut bytes, 0x340, 0x1170);
        put32(&mut bytes, 0x34c, 0x1080);
        put32(&mut bytes, 0x350, 0x1188);
        put32(&mut bytes, 0x370, 0x1120);
        bytes[0x388..0x390].copy_from_slice(&0x8877_6655_4433_2211_u64.to_le_bytes());
        bytes
    }

    #[test]
    fn import_index_combines_pe32_plus_tables_and_preserves_slot_provenance() -> Result<()> {
        let bytes = mixed_import_fixture();
        pages(&bytes, "index", |path| {
            let index =
                read_import_index(File::open(path)?.into())?.context("missing import index")?;
            assert_eq!(index.len(), 3);
            let normal = index.get(&0x1_0000_1188).unwrap();
            assert_eq!(normal.table, PeImportTable::Ordinary);
            assert_eq!(normal.descriptor_file_offset, 0x340);
            assert_eq!(normal.lookup_file_offset, 0x370);
            assert_eq!(normal.iat_file_offset, 0x388);
            assert_eq!(normal.name.as_ref().unwrap().text, "Named");
            let delay = index.get(&0x1_0000_10a8).unwrap();
            assert_eq!(delay.table, PeImportTable::DelayLoad);
            assert_eq!(delay.ordinal, Some(7));
            assert_eq!(delay.name, None);
            assert_eq!(delay.lookup_file_offset, 0x2c8);
            let ordinary_page = read_imports(path, 0, 256)?;
            assert_eq!(ordinary_page.status, "partial");
            assert_eq!(ordinary_page.records.len(), 1);
            Ok(())
        })?;
        pages(&fixture(false, false), "index-pe32", |path| {
            assert!(read_import_index(File::open(path)?.into())?.is_none());
            Ok(())
        })
    }

    #[test]
    fn a_null_descriptor_just_past_the_directory_size_ends_the_table() -> Result<()> {
        // Size covers the one descriptor and not the null one after it, or
        // nothing at all: the import table rebuilt for a dumped image.
        for (size, suffix) in [(20, "short-size"), (0, "zero-size"), (39, "odd-size")] {
            let mut bytes = mixed_import_fixture();
            put32(&mut bytes, 0x98 + 112 + 8 + 4, size);
            pages(&bytes, suffix, |path| {
                let index = loaded_import_index(path)?.context("missing import index")?;
                assert_eq!(index.len(), 3);
                let row = index.get(&0x1_0000_1188).unwrap();
                assert_eq!(row.descriptor_file_offset, 0x340);
                let page = read_imports(path, 0, 256)?;
                assert_eq!(page.records.len(), 1);
                assert_eq!(
                    page.diagnostic.as_deref(),
                    Some("delay-load imports are outside this page's coverage")
                );
                // Analysis reads the table as 0.2.2 did: no index.
                let error = read_import_index(File::open(path)?.into()).unwrap_err();
                assert_eq!(
                    format!("{error:#}"),
                    "reading PE ordinary import index: unterminated PE import descriptor table"
                );
                Ok(())
            })?;
        }
        Ok(())
    }

    /// The mixed fixture with its ordinary descriptor moved to `offset` in
    /// the file, the directory declaring that one descriptor.
    fn moved_descriptor_fixture(offset: usize) -> Vec<u8> {
        let mut bytes = mixed_import_fixture();
        bytes.copy_within(0x340..0x354, offset);
        bytes[0x340..0x354].fill(0);
        let directory = 0x98 + 112 + 8;
        put32(&mut bytes, directory, 0x1000 + (offset as u32 - 0x200));
        put32(&mut bytes, directory + 4, 20);
        bytes
    }

    #[test]
    fn a_descriptor_table_without_a_null_descriptor_stays_partial() -> Result<()> {
        // The descriptor is the last 20 file-backed bytes of its section
        // (raw data 0x200..0x600): no null descriptor can follow it.
        let bytes = moved_descriptor_fixture(0x5ec);
        pages(&bytes, "unterminated", |path| {
            let page = read_imports(path, 0, 256)?;
            assert_eq!(page.status, "partial");
            assert_eq!(page.records.len(), 1);
            assert!(
                page.diagnostic
                    .unwrap()
                    .contains("unterminated PE import descriptor table")
            );
            let error = loaded_import_index(path).unwrap_err();
            assert!(format!("{error:#}").contains("unterminated"));
            let error = read_import_index(File::open(path)?.into()).unwrap_err();
            assert!(format!("{error:#}").contains("unterminated"));
            Ok(())
        })?;
        // Fewer than 20 bytes follow it: they are not read as a descriptor.
        let bytes = moved_descriptor_fixture(0x5e0);
        pages(&bytes, "unterminated-tail", |path| {
            let page = read_imports(path, 0, 256)?;
            assert_eq!(page.status, "partial");
            assert!(page.diagnostic.unwrap().contains("unterminated"));
            Ok(())
        })?;
        // Bytes past Size that are not a descriptor are an error, not rows.
        let mut bytes = moved_descriptor_fixture(0x500);
        put32(&mut bytes, 0x514 + 16, 0x4000);
        pages(&bytes, "garbage-past-size", |path| {
            let page = read_imports(path, 0, 256)?;
            assert_eq!(page.status, "partial");
            assert_eq!(page.records.len(), 1);
            assert!(page.diagnostic.unwrap().contains("unmapped"));
            assert!(loaded_import_index(path).is_err());
            assert!(read_import_index(File::open(path)?.into()).is_err());
            Ok(())
        })
    }

    #[test]
    fn descriptors_past_the_directory_size_count_against_the_scan_limit() -> Result<()> {
        // Eight bound descriptors (skipped without rows) after a Size of
        // one, then zero bytes.
        let mut bytes = fixture(true, false);
        let directory = 0x98 + 112 + 8;
        put32(&mut bytes, directory, 0x1300);
        put32(&mut bytes, directory + 4, 20);
        for index in 0..8 {
            put32(&mut bytes, 0x500 + index * 20 + 4, 1);
            put32(&mut bytes, 0x500 + index * 20 + 16, 0x1000);
        }
        let scan = |max_work| -> Result<PeImportPage> {
            let mut pe = parsed(&bytes)?;
            let mut page = PeImportPage::new(0, 16);
            scan_ordinary_import_rows(&mut pe, &mut page, max_work, false)?;
            Ok(page)
        };
        let page = scan(4)?;
        assert_eq!(page.status, "partial");
        assert!(page.diagnostic.unwrap().contains("scan limit reached"));
        let page = scan(9)?;
        assert!(!page.diagnostic.unwrap().contains("scan limit reached"));
        // Without a null descriptor the scan ends with the file-backed
        // bytes of the section (0x500..0x600 holds twelve descriptors).
        for index in 8..12 {
            put32(&mut bytes, 0x500 + index * 20 + 4, 1);
            put32(&mut bytes, 0x500 + index * 20 + 16, 0x1000);
        }
        let mut pe = parsed(&bytes)?;
        let mut page = PeImportPage::new(0, 16);
        let error = scan_ordinary_import_rows(&mut pe, &mut page, 1000, false).unwrap_err();
        assert!(error.to_string().contains("unterminated"));
        Ok(())
    }

    #[test]
    fn import_index_fails_closed_for_overlapping_slots_or_partial_tables() -> Result<()> {
        for (iat, suffix) in [(0x10a0, "index-duplicate"), (0x10a4, "index-overlap")] {
            let mut bytes = mixed_import_fixture();
            put32(&mut bytes, 0x350, iat);
            bytes[0x2a0..0x2b8].fill(0);
            pages(&bytes, suffix, |path| {
                let error = read_import_index(File::open(path)?.into()).unwrap_err();
                assert!(error.to_string().contains("duplicate or overlapping"));
                Ok(())
            })?;
        }

        let mut bytes = mixed_import_fixture();
        put32(&mut bytes, 0x340, 0);
        put32(&mut bytes, 0x344, 1); // Bound ordinary IAT, without an independent lookup table.
        pages(&bytes, "index-partial", |path| {
            let error = read_import_index(File::open(path)?.into()).unwrap_err();
            assert!(error.to_string().contains("bound IAT"));
            Ok(())
        })
    }
}

pub fn read_imports(path: &Path, offset: usize, limit: usize) -> Result<PeImportPage> {
    read_page(path, offset, limit, scan_imports)
}

/// Identify on-disk import slots in preferred-address coordinates on PE32+.
/// An index that lacks slots says so ([`PeImportIndex::incomplete`]).
pub(crate) fn read_import_index(file: ImageInput) -> Result<Option<PeImportIndex>> {
    import_index::read(file, 8, Layout::Declared)
}

/// Whether releases up to 0.2.6 refused the export or the import table of
/// this image for a single entry, such as a name longer than they read. What
/// such a release stored about the image lacks every name of that table.
/// False for a file that is no PE image.
pub(crate) fn refused_by_earlier_readers(file: ImageInput) -> bool {
    let Ok(Some(mut pe)) = Pe::parse(file, Layout::Declared) else {
        return false;
    };
    pe.max_name = EARLIER_MAX_NAME;
    let mut exports = PeExportPage::new(0, MAX_EXPORT_SCAN);
    scan_exports(&mut pe, &mut exports).is_err()
        || exports.records.iter().any(|row| row.name_error.is_some())
        || (exports.diagnostic.as_deref()).is_some_and(|said| said.contains(UNREAD_FORWARDER))
        || import_index::refused_within_earlier_bounds(&mut pe)
}

/// Whether the export table of this image is read, in part if need be.
pub(crate) fn exports_are_read(file: ImageInput) -> bool {
    read_exports_for_discovery(file, MAX_EXPORT_SCAN).is_ok()
}

/// As [`exports_are_read`], for the import tables.
pub(crate) fn imports_are_read(file: ImageInput) -> bool {
    let Ok(Some(mut pe)) = Pe::parse(file, Layout::Declared) else {
        return false;
    };
    import_index::read_tables(&mut pe).is_ok()
}

/// The same index for a PE32 image (4-byte slots), for the 32-bit x86 call
/// evidence of `crate::x86_32_abi`. The image's shared index stays PE32+
/// only, so every earlier profile reads PE32 images as it did.
pub(crate) fn read_pe32_import_index(file: ImageInput) -> Result<Option<PeImportIndex>> {
    import_index::read(file, 4, Layout::Declared)
}

/// The `GuardCFCheckFunctionPointer` slot of a PE32 image's load
/// configuration.
pub(crate) fn read_pe32_guard_check_slot(file: ImageInput) -> Result<Option<u64>> {
    read_pe32_load_config_address(file, 72)
}

/// The `SecurityCookie` of a PE32 image's load configuration: the address of
/// the word MSVC's `__security_check_cookie` compares with.
pub(crate) fn read_pe32_security_cookie(file: ImageInput) -> Result<Option<u64>> {
    read_pe32_load_config_address(file, 60)
}

/// The virtual address at offset `field` of a PE32 image's load configuration
/// (`IMAGE_LOAD_CONFIG_DIRECTORY32`), when the directory is long enough to
/// hold it and it is not 0.
fn read_pe32_load_config_address(file: ImageInput, field: u64) -> Result<Option<u64>> {
    let Some(mut pe) = Pe::parse(file, Layout::Declared)? else {
        return Ok(None);
    };
    let directory = pe.directories[10];
    if pe.thunk_size != 4 || !directory.present() {
        return Ok(None);
    }
    let start = pe.map(directory.rva, 4)?;
    let declared = u64::from(dword(&pe.read::<4>(start)?, 0)).min(u64::from(directory.size));
    if declared < field + 4 {
        return Ok(None);
    }
    let start = pe.map(directory.rva, field + 4)?;
    let address = dword(&pe.read::<4>(start + field)?, 0);
    Ok((address != 0).then_some(u64::from(address)))
}

/// What a PE32 image's base relocation directory says about its 32-bit
/// address words.
pub(crate) struct Pe32Relocations {
    pub image_base: u64,
    /// Virtual addresses of the `IMAGE_REL_BASED_HIGHLOW` words, ascending.
    pub slots: Vec<u64>,
    /// The directory was cut by `limit`, or a block could not be read: the
    /// list is not every relocated word.
    pub truncated: bool,
}

/// The `IMAGE_REL_BASED_HIGHLOW` words of a PE32 image (PE/COFF, "The
/// .reloc Section": blocks of `PageRVA`, `BlockSize`, then 16-bit rows of a
/// 4-bit type and a 12-bit page offset). `None` for an image that is not
/// PE32 or has no base relocation directory: nothing in such an image says
/// which words are addresses.
pub(crate) fn read_pe32_base_relocations(
    file: ImageInput,
    limit: usize,
) -> Result<Option<Pe32Relocations>> {
    const HIGHLOW: u16 = 3;
    let Some(mut pe) = Pe::parse(file, Layout::Declared)? else {
        return Ok(None);
    };
    let directory = pe.directories[5];
    if pe.thunk_size != 4 || directory.rva == 0 || directory.size < 8 {
        return Ok(None);
    }
    let mut out = Pe32Relocations {
        image_base: pe.image_base,
        slots: Vec::new(),
        truncated: false,
    };
    let Some((start, available)) = pe.mapped(directory.rva) else {
        out.truncated = true;
        return Ok(Some(out));
    };
    let size = u64::from(directory.size);
    if size > available {
        out.truncated = true;
    }
    let end = start + size.min(available);
    let mut at = start;
    let mut rows = Vec::new();
    while at + 8 <= end {
        let Ok(header) = pe.read::<8>(at) else {
            out.truncated = true;
            break;
        };
        let page = u64::from(dword(&header, 0));
        let block = u64::from(dword(&header, 4));
        // A block is at least its header, a multiple of four bytes, and
        // inside the directory; anything else ends the table.
        if block < 8 || block % 4 != 0 || block > end - at {
            out.truncated = block != 0 || page != 0;
            break;
        }
        rows.clear();
        rows.resize((block - 8) as usize, 0);
        if pe.read_into(at + 8, &mut rows).is_err() {
            out.truncated = true;
            break;
        }
        for row in rows.chunks_exact(2) {
            let row = u16::from_le_bytes([row[0], row[1]]);
            if row >> 12 != HIGHLOW {
                continue;
            }
            if out.slots.len() >= limit {
                out.truncated = true;
                break;
            }
            out.slots
                .push(out.image_base + page + u64::from(row & 0xfff));
        }
        if out.slots.len() >= limit && out.truncated {
            break;
        }
        at += block;
    }
    out.slots.sort_unstable();
    out.slots.dedup();
    Ok(Some(out))
}

fn scan_imports(pe: &mut Pe, page: &mut PeImportPage) -> Result<()> {
    if pe.directories[13].present() {
        page.partial("delay-load imports are outside this page's coverage");
    }
    scan_ordinary_import_rows(pe, page, MAX_IMPORT_ENTRIES, false)
}

fn scan_ordinary_import_rows(
    pe: &mut Pe,
    page: &mut PeImportPage,
    max_work: usize,
    verify_iat_end: bool,
) -> Result<()> {
    let dir = pe.directories[1];
    if !dir.present() {
        return Ok(());
    }
    let start = pe.map(dir.rva, u64::from(dir.size))?;
    let descriptors = match pe.layout {
        Layout::Declared => u64::from(dir.size / 20),
        // The loader walks descriptors to the null one and does not stop at
        // the directory's Size, which in an import table rebuilt for a
        // dumped image can leave the null descriptor out. The walk past
        // Size stays inside the file bytes of the mapping that holds the
        // table, and inside `max_work`.
        Layout::Loaded => {
            let (_, available) = pe.mapped(dir.rva).context("unmapped PE metadata RVA")?;
            available / 20
        }
    };
    let ordinal_flag = 1_u64 << (pe.thunk_size * 8 - 1);
    let step = u64::from(pe.thunk_size);
    let mut cursor = 0;
    let mut work = 0;
    let mut skipped_bound_iat = false;
    for index in 0..descriptors {
        work += 1;
        if work > max_work {
            page.partial("import lookup scan limit reached");
            return Ok(());
        }
        let descriptor_file_offset = start + index * 20;
        let entry = pe.read::<20>(descriptor_file_offset)?;
        if entry == [0; 20] {
            return Ok(());
        }
        let mut lookup = dword(&entry, 0);
        let stamp = dword(&entry, 4);
        let library_rva = dword(&entry, 12);
        let iat = dword(&entry, 16);
        let iat_start = pe.map(iat, step)?;
        let (_, iat_available) = pe.mapped(iat).unwrap();
        if lookup == 0 {
            if stamp != 0 {
                if !skipped_bound_iat {
                    page.partial("imports with a bound IAT and no lookup table were skipped");
                    skipped_bound_iat = true;
                }
                continue;
            }
            lookup = iat;
        }
        let lookup_start = pe.map(lookup, step)?;
        let (_, lookup_available) = pe.mapped(lookup).unwrap();
        let mut library = verify_iat_end
            .then(|| pe.string(library_rva, u64::MAX))
            .transpose()?;
        for index in 0_u32.. {
            work += 1;
            if work > max_work {
                page.partial("import lookup scan limit reached");
                return Ok(());
            }
            let delta = index
                .checked_mul(pe.thunk_size)
                .context("import index overflow")?;
            let lookup_rva = lookup
                .checked_add(delta)
                .context("import lookup RVA overflow")?;
            ensure!(
                u64::from(delta) + step <= lookup_available,
                "unterminated PE import lookup table"
            );
            let lookup_file_offset = lookup_start + u64::from(delta);
            let lookup_value = pe.thunk(lookup_file_offset)?;
            if lookup_value == 0 {
                if verify_iat_end {
                    ensure!(
                        u64::from(delta) + step <= iat_available
                            && pe.thunk(iat_start + u64::from(delta))? == 0,
                        "PE ordinary import IAT does not terminate with its lookup table"
                    );
                }
                break;
            }
            if cursor < page.offset {
                cursor += 1;
                continue;
            }
            if page.records.len() == page.limit {
                page.next_offset = Some(cursor);
                return Ok(());
            }
            let iat_rva = iat.checked_add(delta).context("import IAT RVA overflow")?;
            ensure!(
                u64::from(delta) + step <= iat_available,
                "PE import IAT entry exceeds file-backed mapping"
            );
            let iat_file_offset = iat_start + u64::from(delta);
            if library.is_none() {
                library = Some(pe.string(library_rva, u64::MAX)?);
            }
            let library = library.as_ref().unwrap();
            let mut entry = ImportEntry::default();
            let name_error = page.unread(entry.read(pe, lookup_value, ordinal_flag, 0))?;
            page.records.push(PeImport {
                library: library.clone(),
                descriptor_file_offset,
                lookup_rva,
                lookup_file_offset,
                lookup_value,
                iat_rva,
                iat_file_offset,
                ordinal: entry.ordinal,
                hint: entry.hint,
                name: entry.name,
                name_error,
            });
            cursor += 1;
        }
    }
    bail!("unterminated PE import descriptor table")
}

pub fn read_exports(path: &Path, offset: usize, limit: usize) -> Result<PeExportPage> {
    read_page(path, offset, limit, scan_exports)
}

pub(crate) fn read_exports_for_discovery(
    file: ImageInput,
    limit: usize,
) -> Result<(u64, PeExportPage)> {
    let mut pe = Pe::parse(file, Layout::Declared)?.context("expected a linked PE image")?;
    let mut page = PeExportPage {
        status: "complete",
        offset: 0,
        limit: limit.min(MAX_EXPORT_SCAN),
        next_offset: None,
        records: Vec::new(),
        diagnostic: None,
    };
    scan_exports(&mut pe, &mut page)?;
    Ok((pe.image_base, page))
}

fn scan_exports(pe: &mut Pe, page: &mut PeExportPage) -> Result<()> {
    let dir = pe.directories[0];
    if !dir.present() {
        return Ok(());
    }
    ensure!(dir.size >= 40, "truncated PE export directory");
    let directory_file_offset = pe.map(dir.rva, u64::from(dir.size))?;
    let dir_end = u64::from(dir.rva) + u64::from(dir.size);
    let entry = pe.read::<40>(directory_file_offset)?;
    let base = dword(&entry, 16);
    let address_count = dword(&entry, 20) as usize;
    let name_count = dword(&entry, 24) as usize;
    if address_count == 0 {
        ensure!(name_count == 0, "PE export names have no address table");
        return Ok(());
    }
    let addresses = pe.map(dword(&entry, 28), address_count as u64 * 4)?;
    if name_count > MAX_EXPORT_NAMES {
        page.partial("export name table exceeds scan limit");
        return Ok(());
    }
    let total = name_count
        .checked_add(address_count)
        .context("PE export cursor overflow")?;
    if page.offset >= total {
        return Ok(());
    }
    let mut ordinal_bytes = vec![0; name_count * 2];
    let (names, ordinals) = if name_count == 0 {
        (0, 0)
    } else {
        let names = pe.map(dword(&entry, 32), name_count as u64 * 4)?;
        let ordinals = pe.map(dword(&entry, 36), name_count as u64 * 2)?;
        pe.read_into(ordinals, &mut ordinal_bytes)?;
        (names, ordinals)
    };
    let mut named = vec![false; address_count.min(usize::from(u16::MAX) + 1)];
    for index in 0..name_count {
        let slot = usize::from(word(&ordinal_bytes, index * 2));
        ensure!(
            slot < address_count,
            "PE export name ordinal exceeds address table"
        );
        named[slot] = true;
    }
    let stop = total.min(page.offset.saturating_add(MAX_EXPORT_SCAN));
    // A cursor covers name-table rows first and address-table slots second.
    // Named slots are emitted only in the first range, once per alias.
    for cursor in page.offset..stop {
        let name_index = (cursor < name_count).then_some(cursor);
        let slot = match name_index {
            Some(index) => usize::from(word(&ordinal_bytes, index * 2)),
            None => {
                let slot = cursor - name_count;
                if named.get(slot) == Some(&true) {
                    continue;
                }
                slot
            }
        };
        let address_table_file_offset = addresses + slot as u64 * 4;
        let target_rva = dword(&pe.read::<4>(address_table_file_offset)?, 0);
        if target_rva == 0 {
            ensure!(
                name_index.is_none(),
                "PE export name references an empty address slot"
            );
            continue;
        }
        if page.records.len() == page.limit {
            page.next_offset = Some(cursor);
            return Ok(());
        }
        let name_pointer_file_offset = name_index.map(|index| names + index as u64 * 4);
        let name_ordinal_file_offset = name_index.map(|index| ordinals + index as u64 * 2);
        let forwarder = if target_rva >= dir.rva && u64::from(target_rva) < dir_end {
            match pe.string(target_rva, dir_end - u64::from(target_rva)) {
                Ok(forwarder) => Some(forwarder),
                Err(error) if error.downcast_ref::<std::io::Error>().is_some() => {
                    return Err(error);
                }
                // Without its text the row would read as an export of code
                // or data at an address inside the export directory.
                Err(_) => {
                    if !(page.diagnostic.as_deref())
                        .is_some_and(|said| said.contains(UNREAD_FORWARDER))
                    {
                        page.partial(UNREAD_FORWARDER);
                    }
                    continue;
                }
            }
        } else {
            None
        };
        let (name, name_error) = if let Some(offset) = name_pointer_file_offset {
            let name_rva = dword(&pe.read::<4>(offset)?, 0);
            let mut name = None;
            let read = pe.string(name_rva, u64::MAX).map(|read| name = Some(read));
            (name, page.unread(read)?)
        } else {
            (None, None)
        };
        page.records.push(PeExport {
            directory_file_offset,
            ordinal: base
                .checked_add(slot as u32)
                .context("PE export ordinal overflow")?,
            address_table_file_offset,
            name_pointer_file_offset,
            name_ordinal_file_offset,
            name,
            name_error,
            target_rva,
            target_address: forwarder
                .is_none()
                .then(|| pe.image_base.checked_add(u64::from(target_rva)))
                .flatten(),
            target_file_offset: pe.mapped(target_rva).map(|(offset, _)| offset),
            forwarder,
        });
    }
    if stop < total {
        page.next_offset = Some(stop);
    }
    Ok(())
}
