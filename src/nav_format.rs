//! Bounded header and table readers shared by the string and symbol
//! navigation indexes. Every value returned here is read from the input at a
//! recorded file offset. No function boundary, type, or reference is inferred.

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, bail, ensure};

use crate::{artifact, native_view::ImageSource};

const MAX_TABLE_READ: usize = 64 * 1024 * 1024;
const MAX_HEADER_ENTRIES: usize = 65_536;
const MAX_NAME_BYTES: usize = 4096;
/// Bytes of an ELF section name table that are read. Names past this bound
/// are left empty.
const MAX_SECTION_NAME_TABLE: u64 = 16 * 1024 * 1024;

/// One thin native image inside a verified store file. `base` is the offset of
/// the image in that file, which is non-zero for a universal Mach-O slice.
pub struct Source {
    backing: Backing,
    pub base: u64,
    pub size: u64,
    /// The layout of an image whose bytes do not state one.
    layout: Option<Mapped>,
}

enum Backing {
    File(File),
    Memory(std::io::Cursor<Arc<[u8]>>),
}

impl Source {
    pub fn new(file: File, base: u64, size: u64) -> Result<Self> {
        let length = file.metadata()?.len();
        ensure!(
            base.checked_add(size).is_some_and(|end| end <= length),
            "image range exceeds its backing file"
        );
        Ok(Self {
            backing: Backing::File(file),
            base,
            size,
            layout: None,
        })
    }

    /// Read the same bounded image bytes already authenticated by a compact sweep.
    pub(crate) fn from_owned(bytes: Arc<[u8]>) -> Self {
        Self {
            base: 0,
            size: bytes.len() as u64,
            backing: Backing::Memory(std::io::Cursor::new(bytes)),
            layout: None,
        }
    }

    #[cfg(test)]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self::from_owned(bytes.into())
    }

    /// As [`layout_base`], for this image.
    fn layout_base(&mut self, header: &[u8]) -> Option<&'static str> {
        match &mut self.backing {
            Backing::File(file) if self.base == 0 => layout_base(header, file),
            Backing::File(_) => None,
            Backing::Memory(bytes) => layout_base(header, bytes),
        }
    }

    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<()> {
        let at = SeekFrom::Start(self.base + offset);
        match &mut self.backing {
            Backing::File(file) => {
                file.seek(at)?;
                file.read_exact(buffer)?;
            }
            Backing::Memory(bytes) => {
                bytes.seek(at)?;
                bytes.read_exact(buffer)?;
            }
        }
        Ok(())
    }

    /// Read exactly `len` bytes at an image-relative offset.
    pub fn read(&mut self, offset: u64, len: usize) -> Result<Vec<u8>> {
        ensure!(len <= MAX_TABLE_READ, "table read exceeds bounded size");
        ensure!(
            offset
                .checked_add(len as u64)
                .is_some_and(|end| end <= self.size),
            "read of {len} bytes at offset {offset:#x} exceeds the image"
        );
        let mut bytes = vec![0; len];
        self.read_at(offset, &mut bytes)?;
        Ok(bytes)
    }

    /// Fill `buffer` from an image-relative offset and return the byte count.
    pub fn read_into(&mut self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        let len = buffer.len().min((self.size - offset) as usize);
        self.read_at(offset, &mut buffer[..len])?;
        Ok(len)
    }
}

/// Why a stored object cannot be opened as one thin native image.
pub(crate) enum Opened {
    Image(Source, ViewOrigin),
    Unsupported(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ViewOrigin {
    /// File offsets are relative to the stored binary itself.
    Binary,
    /// File offsets are relative to the universal parent of a slice view.
    MachoSliceParent { index: usize },
    /// File offsets are relative to the image zword laid out from the
    /// binary: the offset base of `wiiu_rpx` or `vita::layout`.
    LaidOut(&'static str),
}

/// The offset base of `image`, which starts with `header`, when it is one
/// zword laid out from a Wii U RPX/RPL or a PlayStation Vita module. Other
/// files are told by their header alone.
fn layout_base(
    header: &[u8],
    image: &mut (impl std::io::Read + std::io::Seek),
) -> Option<&'static str> {
    if crate::wiiu_rpx::is_laid_out(header, image) {
        Some(crate::wiiu_rpx::OFFSET_BASE)
    } else {
        crate::vita::layout::is_laid_out(header, image).then_some(crate::vita::layout::OFFSET_BASE)
    }
}

/// Resolve a verified snapshot path to the thin image it denotes. A
/// relocatable object is read as it is stored (see [`open_analysis`]).
pub(crate) fn open(root: &Path, snapshot: &Path) -> Result<Opened> {
    match resolve_observed(root, snapshot) {
        Ok(source) => open_source(source),
        Err(error) => observed_unsupported(error),
    }
}

/// An input whose bytes no listing can show, such as an encrypted SELF, is
/// unsupported, not a failure.
pub(crate) fn observed_unsupported(error: anyhow::Error) -> Result<Opened> {
    match crate::image::unsupported_object(&error) {
        Some(reason) => Ok(Opened::Unsupported(reason.to_owned())),
        None => Err(error),
    }
}

/// The source [`open`] reads: as `ImageSource::resolve_in_store`, but a
/// relocatable object stays the object as it is stored.
pub(crate) fn resolve_observed(root: &Path, snapshot: &Path) -> Result<ImageSource> {
    if let Some(source) = crate::dyld_view::resolved(root, snapshot) {
        return Ok(source);
    }
    let source = ImageSource::resolve_with_limits(
        snapshot,
        |id, limit| crate::store::open_snapshot_with_max_bytes(root, id, limit),
        false,
    )?;
    // As resolve_in_store: one verification of a dyld view per process.
    crate::dyld_view::remember_resolved(root, snapshot, &source);
    Ok(source)
}

/// As [`open`], but a relocatable object is read through the image zword
/// laid out for it, as the analyses read it (names of call targets,
/// executable sections).
pub(crate) fn open_analysis(root: &Path, snapshot: &Path) -> Result<Opened> {
    open_source(ImageSource::resolve_in_store(root, snapshot)?)
}

pub(crate) fn open_source(source: ImageSource) -> Result<Opened> {
    Ok(match source {
        ImageSource::Native(path) => open_native(&path)?,
        ImageSource::MachoSlice { parent, index } => {
            let mut file = File::open(&parent)?;
            let slice = artifact::read_macho_slice(&mut file, index)?;
            Opened::Image(
                Source::new(file, slice.offset, slice.size)?,
                ViewOrigin::MachoSliceParent { index },
            )
        }
        ImageSource::Fileset { .. } | ImageSource::FilesetX1 { .. } => Opened::Unsupported(
            "Mach-O fileset views are not supported by this tool. Use read_fileset_bytes or \
             read_native_bytes on the view for byte access."
                .to_owned(),
        ),
        ImageSource::Dyld { .. } | ImageSource::DyldSparse { .. } => Opened::Unsupported(
            "dyld shared cache views are not supported by this tool. Use read_native_bytes on \
             the view for byte access."
                .to_owned(),
        ),
        // Its offsets are those of the ROM or the program itself.
        ImageSource::RawFirmware { parent, view } if view.is_gba() || view.is_dos_com() => {
            let mut file = Source::new(File::open(&parent)?, 0, view.parent_size(&parent)?)?;
            let format = if view.is_dos_com() {
                crate::mz::FORMAT
            } else {
                crate::gba::FORMAT
            };
            file.layout = Some(Mapped::of(&view, format));
            Opened::Image(file, ViewOrigin::Binary)
        }
        ImageSource::RawFirmware { .. } => Opened::Unsupported(
            "raw firmware views have no file format headers for this tool. Use \
             read_native_bytes or the apple_firmware operations on the view."
                .to_owned(),
        ),
    })
}

/// As [`open_source`], but a raw firmware view is laid out by its segments. Its
/// offsets are those of the file it maps.
pub(crate) fn open_mapped(source: ImageSource) -> Result<Opened> {
    let ImageSource::RawFirmware { parent, view } = &source else {
        return open_source(source);
    };
    if view.is_gba() || view.is_dos_com() {
        return open_source(source);
    }
    let mut file = Source::new(File::open(parent)?, 0, view.parent_size(parent)?)?;
    file.layout = Some(Mapped::of(view, "raw_firmware"));
    Ok(Opened::Image(file, ViewOrigin::Binary))
}

fn open_native(path: &PathBuf) -> Result<Opened> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let size = file.metadata()?.len();
    let mut magic = [0_u8; 4];
    let read = file.read(&mut magic)?;
    if read == 4 && matches!(magic, [0xca, 0xfe, 0xba, 0xbe] | [0xca, 0xfe, 0xba, 0xbf]) {
        return Ok(Opened::Unsupported(
            "A universal Mach-O (or Java class) has no single image layout. Call \
             select_macho_slice and pass the returned view binary_id."
                .to_owned(),
        ));
    }
    let mut header = [0; 20];
    file.seek(SeekFrom::Start(0))?;
    let laid_out = (size >= header.len() as u64 && file.read_exact(&mut header).is_ok())
        .then(|| layout_base(&header, &mut file))
        .flatten();
    Ok(Opened::Image(
        Source::new(file, 0, size)?,
        laid_out.map_or(ViewOrigin::Binary, ViewOrigin::LaidOut),
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Endian {
    pub little: bool,
}

impl Endian {
    pub fn u16(self, bytes: &[u8], at: usize) -> u16 {
        let raw = [bytes[at], bytes[at + 1]];
        if self.little {
            u16::from_le_bytes(raw)
        } else {
            u16::from_be_bytes(raw)
        }
    }

    pub fn u32(self, bytes: &[u8], at: usize) -> u32 {
        let raw = [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]];
        if self.little {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        }
    }

    pub fn u64(self, bytes: &[u8], at: usize) -> u64 {
        let mut raw = [0; 8];
        raw.copy_from_slice(&bytes[at..at + 8]);
        if self.little {
            u64::from_le_bytes(raw)
        } else {
            u64::from_be_bytes(raw)
        }
    }
}

/// A file-backed range with loader metadata. Offsets are image-relative.
#[derive(Debug, Clone)]
pub(crate) struct Region {
    pub name: String,
    /// Containing segment name for a Mach-O section.
    pub segment: Option<String>,
    pub file_offset: u64,
    pub file_size: u64,
    /// Preferred virtual address of the first file-backed byte. `None` for
    /// bytes no loader maps, and for the sections of a relocatable ELF object,
    /// which get their addresses when the object is linked.
    pub address: Option<u64>,
    /// A loader places these bytes in memory: an allocated ELF section, a
    /// load segment, or a PE or Mach-O section.
    pub loaded: bool,
    pub writable: bool,
    pub executable: bool,
}

pub(crate) struct ElfSection {
    pub name: String,
    pub kind: u32,
    pub flags: u64,
    pub address: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub entry_size: u64,
}

pub(crate) struct Elf {
    pub endian: Endian,
    pub is_64: bool,
    /// `e_type` is ET_REL: symbol values are section offsets and sections
    /// have no preferred virtual addresses.
    pub relocatable: bool,
    /// The section header table was damaged or longer than the read bound,
    /// so `sections` does not hold every header the file declares.
    pub sections_incomplete: bool,
    pub sections: Vec<ElfSection>,
}

pub(crate) struct MachSymtab {
    pub symbol_offset: u64,
    pub symbol_count: u32,
    pub string_offset: u64,
    pub string_size: u64,
}

pub(crate) struct MachDysymtab {
    pub external_defined: (u32, u32),
    pub undefined: (u32, u32),
    /// `indirectsymoff` and `nindirectsyms`, when the command holds them.
    pub indirect: Option<(u64, u32)>,
}

/// One section header as its segment command declares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MachSection {
    pub segment: String,
    pub name: String,
    pub address: u64,
    pub size: u64,
    /// The header's `offset` field (image-relative; 0 for no file bytes).
    pub offset: u64,
    pub flags: u32,
}

/// Where a load command places the export trie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MachExportTrie {
    /// `LC_DYLD_EXPORTS_TRIE` or `LC_DYLD_INFO` (`export_off`).
    pub command: &'static str,
    pub offset: u64,
    pub size: u64,
}

pub(crate) struct Mach {
    pub endian: Endian,
    pub is_64: bool,
    /// `flags` field of the Mach header.
    pub flags: u32,
    pub symtab: Option<MachSymtab>,
    pub dysymtab: Option<MachDysymtab>,
    /// Dependent library install names in load-command order (ordinal 1 first).
    pub libraries: Vec<String>,
    /// Section names in load-command order (`n_sect` 1 first).
    pub section_names: Vec<String>,
    /// Every section header in load-command order, zero-fill included.
    pub section_table: Vec<MachSection>,
    /// Export tries the load commands declare with a nonzero size, in
    /// load-command order (at most four are kept).
    pub export_tries: Vec<MachExportTrie>,
}

pub(crate) enum Details {
    Elf(Elf),
    Pe,
    Mach(Mach),
    /// A Game Boy Advance ROM, whose layout is the console's memory map or
    /// that of a view, or another raw firmware view: no sections, symbols or
    /// imports.
    Gba,
    /// A plain DOS program with the segments zword inferred, or a declared
    /// .COM program: no sections, symbols or imports.
    Dos,
}

/// The layout a view gives a file without headers.
#[derive(Clone)]
struct Mapped {
    format: &'static str,
    architecture: String,
    regions: Vec<Region>,
}

impl Mapped {
    fn of(view: &crate::raw_firmware::RawFirmwareView, format: &'static str) -> Self {
        Self {
            format,
            architecture: view.architecture.clone(),
            regions: gba_regions(view.segments.iter().map(|segment| {
                (
                    segment.name.clone(),
                    segment.address,
                    segment.file_offset,
                    segment.file_size,
                    segment.writable,
                    segment.executable,
                )
            })),
        }
    }
}

pub(crate) struct Layout {
    pub format: &'static str,
    pub architecture: String,
    pub sections: Vec<Region>,
    pub segments: Vec<Region>,
    pub warnings: Vec<String>,
    pub details: Details,
}

/// The regions of a Game Boy Advance image from its segments: `(name,
/// address, file offset, file size, writable, executable)`. The ROM bytes a
/// view maps to work RAM are shown at the address they run at.
fn gba_regions(segments: impl Iterator<Item = (String, u64, u64, u64, bool, bool)>) -> Vec<Region> {
    segments
        .filter(|segment| segment.0 != crate::gba_view::COPY_SOURCE)
        .map(
            |(name, address, file_offset, file_size, writable, executable)| Region {
                name,
                segment: None,
                file_offset,
                file_size,
                address: Some(address),
                loaded: true,
                writable,
                executable,
            },
        )
        .collect()
}

/// The layout of a view or of a Game Boy Advance ROM, or `None` for anything
/// else.
fn gba_layout(source: &mut Source) -> Result<Option<Layout>> {
    let mapped = match source.layout.take() {
        Some(mapped) => mapped,
        None => {
            let size = source.size.min(crate::gba::HEADER_SIZE as u64) as usize;
            let header = source.read(0, size)?;
            if !crate::gba::parse_header(&header, source.size)
                .is_some_and(|header| crate::gba::recognized(&header))
            {
                return Ok(None);
            }
            let regions = gba_regions(crate::gba::rom_parts(source.size).into_iter().map(
                |(name, offset, size, executable)| {
                    (
                        name.to_owned(),
                        crate::gba::ROM_BASE + offset,
                        offset,
                        size,
                        false,
                        executable,
                    )
                },
            ));
            Mapped {
                format: crate::gba::FORMAT,
                architecture: crate::gba::ARCHITECTURE.to_owned(),
                regions,
            }
        }
    };
    source.layout = Some(mapped.clone());
    if mapped.format == crate::mz::FORMAT {
        return Ok(Some(dos_layout(mapped.regions, Vec::new())));
    }
    Ok(Some(Layout {
        format: mapped.format,
        architecture: mapped.architecture,
        sections: Vec::new(),
        segments: mapped.regions,
        warnings: Vec::new(),
        details: Details::Gba,
    }))
}

fn dos_layout(segments: Vec<Region>, warnings: Vec<String>) -> Layout {
    Layout {
        format: crate::mz::FORMAT,
        architecture: crate::ne::ARCHITECTURE.to_owned(),
        sections: Vec::new(),
        segments,
        warnings,
        details: Details::Dos,
    }
}

/// The layout of a plain DOS program, or `None` when the MZ file is
/// something else. One that zword does not load, such as a packed one, has
/// no segments, and the warning says why.
fn parse_mz(source: &mut Source) -> Result<Option<Layout>> {
    if source.base != 0 {
        return Ok(None);
    }
    let read = |mut file: &mut dyn ReadSeek| -> Result<_> {
        let Some(header) = crate::mz::probe(&mut file)? else {
            return Ok(None);
        };
        Ok(Some(crate::mz::Program::read(&mut file, header)))
    };
    let program = match &mut source.backing {
        Backing::File(file) => read(file)?,
        Backing::Memory(bytes) => read(bytes)?,
    };
    Ok(program.map(|program| match program {
        Ok(program) => dos_layout(
            gba_regions(
                crate::image::mz_image_info(&program)
                    .segments
                    .into_iter()
                    .map(|segment| {
                        (
                            segment.name.unwrap_or_default(),
                            segment.address,
                            segment.file_offset,
                            segment.file_size,
                            segment.writable,
                            segment.executable,
                        )
                    }),
            ),
            Vec::new(),
        ),
        Err(error) => dos_layout(Vec::new(), vec![format!("{error:#}")]),
    }))
}

trait ReadSeek: std::io::Read + std::io::Seek {}
impl<T: std::io::Read + std::io::Seek> ReadSeek for T {}

/// Parse the header tables of an ELF, PE, or thin Mach-O image, or take the
/// layout of a Game Boy Advance ROM or a DOS program. `Ok(None)` means the bytes are not one
/// of those formats.
pub(crate) fn parse(source: &mut Source) -> Result<Option<Layout>> {
    if source.size < 4 {
        return Ok(None);
    }
    let magic = source.read(0, 4)?;
    // Before the magics of two bytes: the first word of a ROM is a branch,
    // whose displacement may spell one.
    if (source.layout.is_some() || magic[3] == crate::gba::ENTRY_OPCODE)
        && let Some(layout) = gba_layout(source)?
    {
        return Ok(Some(layout));
    }
    match magic.as_slice() {
        b"\x7fELF" => parse_elf(source).map(Some),
        [b'M', b'Z', ..] => match parse_pe(source)? {
            Some(layout) => Ok(Some(layout)),
            None => parse_mz(source),
        },
        [0xfe, 0xed, 0xfa, 0xce] | [0xfe, 0xed, 0xfa, 0xcf] => {
            parse_macho(source, Endian { little: false }).map(Some)
        }
        [0xce, 0xfa, 0xed, 0xfe] | [0xcf, 0xfa, 0xed, 0xfe] => {
            parse_macho(source, Endian { little: true }).map(Some)
        }
        _ => Ok(None),
    }
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .take(256)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn fixed_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    lossy(&bytes[..end])
}

const SHT_NOBITS: u32 = 8;
const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;
const SHF_EXECINSTR: u64 = 4;
const PT_LOAD: u32 = 1;
const ET_REL: u16 = 1;

fn parse_elf(source: &mut Source) -> Result<Layout> {
    let ident = source.read(0, 16)?;
    let is_64 = match ident[4] {
        1 => false,
        2 => true,
        class => bail!("unsupported ELF class {class}"),
    };
    let endian = match ident[5] {
        1 => Endian { little: true },
        2 => Endian { little: false },
        data => bail!("unsupported ELF data encoding {data}"),
    };
    let header = source.read(0, if is_64 { 64 } else { 52 })?;
    let file_type = endian.u16(&header, 16);
    let relocatable = file_type == ET_REL;
    let machine = endian.u16(&header, 18);
    let mips_i = machine == 8
        && !is_64
        && crate::psx::supports_mips_i_elf(
            false,
            endian.little,
            file_type,
            endian.u32(&header, 36),
        );
    let (ph_offset, sh_offset, ph_size, mut ph_count, sh_size, mut sh_count, mut names_index) =
        if is_64 {
            (
                endian.u64(&header, 32),
                endian.u64(&header, 40),
                endian.u16(&header, 54) as u64,
                endian.u16(&header, 56) as u64,
                endian.u16(&header, 58) as u64,
                endian.u16(&header, 60) as u64,
                endian.u16(&header, 62) as u64,
            )
        } else {
            (
                endian.u32(&header, 28) as u64,
                endian.u32(&header, 32) as u64,
                endian.u16(&header, 42) as u64,
                endian.u16(&header, 44) as u64,
                endian.u16(&header, 46) as u64,
                endian.u16(&header, 48) as u64,
                endian.u16(&header, 50) as u64,
            )
        };
    let mut warnings = Vec::new();
    if relocatable {
        warnings.push(
            "relocatable object (ET_REL): sections have no preferred virtual addresses until \
             the object is linked, so none are reported"
                .to_owned(),
        );
    }
    let laid_out = source.layout_base(&header);
    if laid_out == Some(crate::vita::layout::OFFSET_BASE) {
        warnings.push(
            "this is the image zword laid out from a PlayStation Vita module: segments are \
             inflated and relocated, file offsets are those of the laid-out image, and names of \
             the form Library_0xNID are zword's"
                .to_owned(),
        );
    }
    let wiiu_layout = laid_out == Some(crate::wiiu_rpx::OFFSET_BASE);
    if wiiu_layout {
        warnings.push(
            "this is the image zword laid out from a Wii U RPX/RPL: contents are decompressed \
             and relocated, file offsets are those of the laid-out image, and names of imported \
             functions are at stubs zword synthesized"
                .to_owned(),
        );
    }
    let expected_sh = if is_64 { 64 } else { 40 };
    let expected_ph = if is_64 { 56 } else { 32 };

    let read_section = |source: &mut Source, index: u64| -> Result<ElfSection> {
        let at = sh_offset
            .checked_add(index * expected_sh)
            .context("ELF section header offset overflow")?;
        let raw = source.read(at, expected_sh as usize)?;
        Ok(if is_64 {
            ElfSection {
                name: endian.u32(&raw, 0).to_string(),
                kind: endian.u32(&raw, 4),
                flags: endian.u64(&raw, 8),
                address: endian.u64(&raw, 16),
                offset: endian.u64(&raw, 24),
                size: endian.u64(&raw, 32),
                link: endian.u32(&raw, 40),
                entry_size: endian.u64(&raw, 56),
            }
        } else {
            ElfSection {
                name: endian.u32(&raw, 0).to_string(),
                kind: endian.u32(&raw, 4),
                flags: endian.u32(&raw, 8) as u64,
                address: endian.u32(&raw, 12) as u64,
                offset: endian.u32(&raw, 16) as u64,
                size: endian.u32(&raw, 20) as u64,
                link: endian.u32(&raw, 24),
                entry_size: endian.u32(&raw, 36) as u64,
            }
        })
    };

    let mut sections = Vec::new();
    let mut sections_incomplete = false;
    if sh_offset != 0 && sh_size == expected_sh {
        // Section zero carries counts that do not fit the fixed header fields.
        let first = read_section(source, 0);
        if let Ok(first) = &first {
            if sh_count == 0 {
                sh_count = first.size;
            }
            if names_index == 0xffff {
                names_index = first.link as u64;
            }
        }
        if sh_count as usize > MAX_HEADER_ENTRIES {
            warnings.push(format!(
                "section table has {sh_count} entries; only the first {MAX_HEADER_ENTRIES} were read"
            ));
            sh_count = MAX_HEADER_ENTRIES as u64;
            sections_incomplete = true;
        }
        for index in 0..sh_count {
            match read_section(source, index) {
                Ok(section) => sections.push(section),
                Err(error) => {
                    warnings.push(format!("section header {index} is unreadable: {error}"));
                    sections_incomplete = true;
                    break;
                }
            }
        }
        // One bounded read of the name table serves every section.
        let names = sections
            .get(names_index as usize)
            .and_then(|table| {
                let available = source.size.checked_sub(table.offset)?;
                let size = table.size.min(available).min(MAX_SECTION_NAME_TABLE);
                source.read(table.offset, size as usize).ok()
            })
            .unwrap_or_default();
        for section in &mut sections {
            let index: usize = section.name.parse().unwrap_or(usize::MAX);
            section.name = names
                .get(index..)
                .map(|rest| &rest[..rest.len().min(MAX_NAME_BYTES)])
                .and_then(|rest| {
                    let end = rest.iter().position(|byte| *byte == 0)?;
                    Some(lossy(&rest[..end]))
                })
                .unwrap_or_default();
        }
    } else if sh_offset != 0 {
        warnings.push(format!("unexpected ELF section header size {sh_size}"));
        sections_incomplete = true;
    }

    let mut segments = Vec::new();
    if ph_offset != 0 && ph_size == expected_ph {
        if ph_count == 0xffff {
            warnings.push("extended program header numbering is not read".to_owned());
            ph_count = 0;
        }
        for index in 0..ph_count {
            let Some(at) = ph_offset.checked_add(index * expected_ph) else {
                break;
            };
            let Ok(raw) = source.read(at, expected_ph as usize) else {
                warnings.push(format!("program header {index} is unreadable"));
                break;
            };
            let (kind, flags, offset, address, file_size) = if is_64 {
                (
                    endian.u32(&raw, 0),
                    endian.u32(&raw, 4),
                    endian.u64(&raw, 8),
                    endian.u64(&raw, 16),
                    endian.u64(&raw, 32),
                )
            } else {
                (
                    endian.u32(&raw, 0),
                    endian.u32(&raw, 24),
                    endian.u32(&raw, 4) as u64,
                    endian.u32(&raw, 8) as u64,
                    endian.u32(&raw, 16) as u64,
                )
            };
            if kind != PT_LOAD || file_size == 0 {
                continue;
            }
            segments.push(Region {
                name: format!("LOAD#{index}"),
                segment: None,
                file_offset: offset,
                file_size,
                address: Some(address),
                loaded: true,
                writable: flags & 2 != 0,
                executable: flags & 1 != 0,
            });
        }
    } else if ph_offset != 0 {
        warnings.push(format!("unexpected ELF program header size {ph_size}"));
    }

    let regions = sections
        .iter()
        .filter(|section| section.kind != SHT_NOBITS && section.kind != 0 && section.size != 0)
        .map(|section| Region {
            name: section.name.clone(),
            segment: None,
            file_offset: section.offset,
            file_size: section.size,
            address: (section.flags & SHF_ALLOC != 0 && !relocatable).then_some(section.address),
            loaded: section.flags & SHF_ALLOC != 0,
            writable: section.flags & SHF_WRITE != 0,
            executable: section.flags & SHF_EXECINSTR != 0,
        })
        .collect();
    Ok(Layout {
        format: "elf",
        architecture: match machine {
            3 => "i386".to_owned(),
            8 if mips_i => crate::psx::ARCHITECTURE.to_owned(),
            8 if crate::mips64::Variant::for_elf_header(&header).is_some() => {
                crate::mips64::Variant::for_elf_header(&header)
                    .map(crate::mips64::Variant::architecture)
                    .unwrap_or_default()
                    .to_owned()
            }
            8 => "mips".to_owned(),
            20 if wiiu_layout => crate::power::ESPRESSO_ARCHITECTURE.to_owned(),
            // Cell OS images (OSABI 0x66) keep their earlier name here.
            20 | 21
                if ident[7] != 0x66
                    && crate::power::Variant::for_elf(machine, ident[4], ident[5]).is_some() =>
            {
                crate::power::Variant::for_elf_header(&header)
                    .map(crate::power::Variant::architecture)
                    .unwrap_or_default()
                    .to_owned()
            }
            20 => "powerpc".to_owned(),
            21 => "powerpc64".to_owned(),
            83 if ident[4] == 1 && ident[5] == 1 => crate::avr::ARCHITECTURE.to_owned(),
            2 | 18 | 43
                if crate::sparc::Variant::for_elf(machine, ident[4], ident[5]).is_some() =>
            {
                crate::sparc::Variant::for_elf(machine, ident[4], ident[5])
                    .map(crate::sparc::Variant::architecture)
                    .unwrap_or_default()
                    .to_owned()
            }
            40 => "arm".to_owned(),
            62 => "x86_64".to_owned(),
            183 => "aarch64".to_owned(),
            243 if endian.little && is_64 => crate::riscv::RV64_ARCHITECTURE.to_owned(),
            243 if endian.little => crate::riscv::RV32_ARCHITECTURE.to_owned(),
            243 => "riscv".to_owned(),
            other => format!("em_{other}"),
        },
        sections: regions,
        segments,
        warnings,
        details: Details::Elf(Elf {
            endian,
            is_64,
            relocatable,
            sections_incomplete,
            sections,
        }),
    })
}

fn parse_pe(source: &mut Source) -> Result<Option<Layout>> {
    let endian = Endian { little: true };
    if source.size < 0x40 {
        return Ok(None);
    }
    let dos = source.read(0, 0x40)?;
    let pe = endian.u32(&dos, 0x3c) as u64;
    let Ok(header) = source.read(pe, 24) else {
        return Ok(None);
    };
    if &header[..4] != b"PE\0\0" {
        return Ok(None);
    }
    let machine = endian.u16(&header, 4);
    let section_count = endian.u16(&header, 6) as u64;
    let optional_size = endian.u16(&header, 20) as u64;
    let optional = source.read(pe + 24, optional_size.min(112) as usize)?;
    ensure!(optional.len() >= 32, "PE optional header is truncated");
    let image_base = match endian.u16(&optional, 0) {
        0x10b => endian.u32(&optional, 28) as u64,
        0x20b => endian.u64(&optional, 24),
        magic => bail!("unsupported PE optional header magic {magic:#x}"),
    };
    let table = pe + 24 + optional_size;
    let mut sections = Vec::new();
    let mut warnings = Vec::new();
    for index in 0..section_count {
        let Ok(raw) = source.read(table + index * 40, 40) else {
            warnings.push(format!("PE section header {index} is unreadable"));
            break;
        };
        let virtual_size = endian.u32(&raw, 8) as u64;
        let virtual_address = endian.u32(&raw, 12) as u64;
        let raw_size = endian.u32(&raw, 16) as u64;
        let raw_offset = endian.u32(&raw, 20) as u64;
        let characteristics = endian.u32(&raw, 36);
        // Bytes past VirtualSize are file alignment padding and are not mapped.
        let mapped = if virtual_size == 0 {
            raw_size
        } else {
            raw_size.min(virtual_size)
        };
        if mapped == 0 || raw_offset == 0 {
            continue;
        }
        sections.push(Region {
            name: fixed_name(&raw[..8]),
            segment: None,
            file_offset: raw_offset,
            file_size: mapped,
            address: image_base.checked_add(virtual_address),
            loaded: true,
            writable: characteristics & 0x8000_0000 != 0,
            executable: characteristics & 0x2000_0000 != 0,
        });
    }
    Ok(Some(Layout {
        format: "pe",
        architecture: match machine {
            0x14c => "i386".to_owned(),
            0x8664 => "x86_64".to_owned(),
            0xaa64 => "aarch64".to_owned(),
            0x1c0 | 0x1c4 => "arm".to_owned(),
            other => format!("machine_{other:#x}"),
        },
        sections,
        segments: Vec::new(),
        warnings,
        details: Details::Pe,
    }))
}

const LC_SEGMENT: u32 = 0x1;
const LC_SYMTAB: u32 = 0x2;
const LC_DYSYMTAB: u32 = 0xb;
const LC_SEGMENT_64: u32 = 0x19;
const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
const DYLIB_COMMANDS: [u32; 5] = [0xc, 0x8000_0018, 0x8000_001f, 0x20, 0x8000_0023];

fn parse_macho(source: &mut Source, endian: Endian) -> Result<Layout> {
    let head = source.read(0, 28)?;
    let magic = endian.u32(&head, 0);
    let is_64 = magic == 0xfeed_facf;
    let cpu = endian.u32(&head, 4);
    let header_flags = endian.u32(&head, 24);
    let command_count = endian.u32(&head, 16) as usize;
    let command_bytes = endian.u32(&head, 20) as usize;
    ensure!(
        command_count <= MAX_HEADER_ENTRIES && command_bytes <= 16 * 1024 * 1024,
        "Mach-O load command table exceeds bounded size"
    );
    let start = if is_64 { 32 } else { 28 };
    let commands = source.read(start, command_bytes)?;
    let mut warnings = Vec::new();
    let mut sections = Vec::new();
    let mut segments = Vec::new();
    let mut section_names = Vec::new();
    let mut libraries = Vec::new();
    let mut symtab = None;
    let mut dysymtab = None;
    let mut export_tries = Vec::new();
    let mut section_table = Vec::new();
    let mut at = 0_usize;
    for index in 0..command_count {
        if at + 8 > commands.len() {
            warnings.push(format!(
                "load command {index} starts past the command table"
            ));
            break;
        }
        let command = endian.u32(&commands, at);
        let size = endian.u32(&commands, at + 4) as usize;
        if size < 8 || at + size > commands.len() {
            warnings.push(format!("load command {index} has an invalid size"));
            break;
        }
        let body = &commands[at..at + size];
        match command {
            LC_SEGMENT | LC_SEGMENT_64 => {
                let wide = command == LC_SEGMENT_64;
                let (fixed, each) = if wide { (72, 80) } else { (56, 68) };
                if body.len() < fixed {
                    warnings.push(format!("segment command {index} is truncated"));
                    break;
                }
                let name = fixed_name(&body[8..24]);
                let (address, file_offset, file_size, initial, count) = if wide {
                    (
                        endian.u64(body, 24),
                        endian.u64(body, 40),
                        endian.u64(body, 48),
                        endian.u32(body, 60),
                        endian.u32(body, 64) as usize,
                    )
                } else {
                    (
                        endian.u32(body, 24) as u64,
                        endian.u32(body, 32) as u64,
                        endian.u32(body, 36) as u64,
                        endian.u32(body, 44),
                        endian.u32(body, 48) as usize,
                    )
                };
                let writable = initial & 2 != 0;
                if file_size != 0 {
                    segments.push(Region {
                        name: name.clone(),
                        segment: None,
                        file_offset,
                        file_size,
                        address: Some(address),
                        loaded: true,
                        writable,
                        executable: initial & 4 != 0,
                    });
                }
                for ordinal in 0..count {
                    let begin = fixed + ordinal * each;
                    let Some(raw) = body.get(begin..begin + each) else {
                        warnings.push(format!("segment {name} section table is truncated"));
                        break;
                    };
                    let section_name = fixed_name(&raw[..16]);
                    let (section_address, size, offset, flags) = if wide {
                        (
                            endian.u64(raw, 32),
                            endian.u64(raw, 40),
                            endian.u32(raw, 48) as u64,
                            endian.u32(raw, 64),
                        )
                    } else {
                        (
                            endian.u32(raw, 32) as u64,
                            endian.u32(raw, 36) as u64,
                            endian.u32(raw, 40) as u64,
                            endian.u32(raw, 56),
                        )
                    };
                    // An object file has one unnamed segment, and each
                    // section header names the segment it will join.
                    let owner = if name.is_empty() {
                        fixed_name(&raw[16..32])
                    } else {
                        name.clone()
                    };
                    section_names.push(format!("{owner},{section_name}"));
                    section_table.push(MachSection {
                        segment: owner.clone(),
                        name: section_name.clone(),
                        address: section_address,
                        size,
                        offset,
                        flags,
                    });
                    // Zero-fill section types have no file bytes.
                    if matches!(flags & 0xff, 0x1 | 0xc | 0x12) || size == 0 || offset == 0 {
                        continue;
                    }
                    sections.push(Region {
                        name: section_name,
                        segment: Some(owner),
                        file_offset: offset,
                        file_size: size,
                        address: Some(section_address),
                        loaded: true,
                        writable,
                        executable: flags & 0x8000_0400 != 0,
                    });
                }
            }
            LC_SYMTAB if body.len() >= 24 => {
                symtab = Some(MachSymtab {
                    symbol_offset: endian.u32(body, 8) as u64,
                    symbol_count: endian.u32(body, 12),
                    string_offset: endian.u32(body, 16) as u64,
                    string_size: endian.u32(body, 20) as u64,
                });
            }
            LC_DYSYMTAB if body.len() >= 32 => {
                dysymtab = Some(MachDysymtab {
                    external_defined: (endian.u32(body, 16), endian.u32(body, 20)),
                    undefined: (endian.u32(body, 24), endian.u32(body, 28)),
                    indirect: (body.len() >= 64)
                        .then(|| (endian.u32(body, 56) as u64, endian.u32(body, 60))),
                });
            }
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY if body.len() >= 48 => {
                let (offset, size) = (endian.u32(body, 40) as u64, endian.u32(body, 44) as u64);
                if size != 0 && export_tries.len() < 4 {
                    export_tries.push(MachExportTrie {
                        command: "LC_DYLD_INFO",
                        offset,
                        size,
                    });
                }
            }
            LC_DYLD_EXPORTS_TRIE if body.len() >= 16 => {
                let (offset, size) = (endian.u32(body, 8) as u64, endian.u32(body, 12) as u64);
                if size != 0 && export_tries.len() < 4 {
                    export_tries.push(MachExportTrie {
                        command: "LC_DYLD_EXPORTS_TRIE",
                        offset,
                        size,
                    });
                }
            }
            command if DYLIB_COMMANDS.contains(&command) && body.len() >= 24 => {
                let name_at = endian.u32(body, 8) as usize;
                libraries.push(body.get(name_at..).map(fixed_name).unwrap_or_default());
            }
            _ => {}
        }
        at += size;
    }
    Ok(Layout {
        format: "macho",
        architecture: match cpu {
            7 => "i386".to_owned(),
            0x0100_0007 => "x86_64".to_owned(),
            12 => "arm".to_owned(),
            0x0100_000c => "aarch64".to_owned(),
            0x0200_000c => "arm64_32".to_owned(),
            other => format!("cpu_{other:#x}"),
        },
        sections,
        segments,
        warnings,
        details: Details::Mach(Mach {
            endian,
            is_64,
            flags: header_flags,
            symtab,
            dysymtab,
            libraries,
            section_names,
            section_table,
            export_tries,
        }),
    })
}
