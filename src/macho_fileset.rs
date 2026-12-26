use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::Result;
use base64::Engine;
use object::macho::{
    CPU_TYPE_ARM64, CPU_TYPE_X86_64, CpuType, LC_FILESET_ENTRY, LC_SEGMENT_64, MH_FILESET,
};
use serde::Serialize;

const MAX_COMMAND_BYTES: u32 = 16 * 1024 * 1024;
const MAX_COMMANDS: u32 = 65_536;
const MAX_ENTRY_ID: usize = 4096;
const MAX_PAGE: usize = 128;
const MAX_SEGMENTS: usize = 512;
const MAX_READ: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MachFilesetStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

impl MachFilesetStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Unsupported => "unsupported",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct MachFilesetInspection {
    pub status: MachFilesetStatus,
    pub warnings: Vec<String>,
    pub header: Option<MachFilesetHeader>,
    pub entry_count: Option<usize>,
    pub entries: Vec<MachFilesetEntry>,
    pub next_offset: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct MachFilesetHeader {
    pub file_offset: u64,
    pub header_and_commands_size: u64,
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub file_type: u32,
    pub command_count: u32,
    pub flags: u32,
    pub little_endian: bool,
    pub is_64_bit: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MachFilesetEntry {
    pub ordinal: usize,
    pub id: String,
    pub command_file_offset: u64,
    pub vmaddr: u64,
    pub file_offset: u64,
}

#[derive(Debug, Serialize)]
pub struct MachFilesetImageInspection {
    pub status: MachFilesetStatus,
    pub warnings: Vec<String>,
    pub entry: Option<MachFilesetEntry>,
    pub header: Option<MachFilesetHeader>,
    pub segments: Vec<MachFilesetSegment>,
}

#[derive(Debug, Serialize)]
pub struct MachFilesetSegment {
    pub index: usize,
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub initial_protection: u32,
    pub section_count: u32,
}

#[derive(Debug, Serialize)]
pub struct MachFilesetBytes {
    pub status: MachFilesetStatus,
    pub warnings: Vec<String>,
    pub ordinal: usize,
    pub segment_index: usize,
    pub file_offset: Option<u64>,
    pub bytes_base64: Option<String>,
    pub byte_count: usize,
    pub next_offset: Option<u64>,
}

type ParseResult<T> = std::result::Result<T, Problem>;

#[derive(Debug)]
struct Problem(MachFilesetStatus, &'static str);

fn malformed(detail: &'static str) -> Problem {
    Problem(MachFilesetStatus::Failed, detail)
}

fn partial(detail: &'static str) -> Problem {
    Problem(MachFilesetStatus::Partial, detail)
}

fn unsupported(detail: &'static str) -> Problem {
    Problem(MachFilesetStatus::Unsupported, detail)
}

#[derive(Clone, Copy)]
struct Layout {
    little: bool,
    wide: bool,
}

impl Layout {
    fn from_magic(bytes: &[u8]) -> Option<Self> {
        let (little, wide) = match bytes.get(..4)? {
            [0xcf, 0xfa, 0xed, 0xfe] => (true, true),
            [0xfe, 0xed, 0xfa, 0xcf] => (false, true),
            [0xce, 0xfa, 0xed, 0xfe] => (true, false),
            [0xfe, 0xed, 0xfa, 0xce] => (false, false),
            _ => return None,
        };
        Some(Self { little, wide })
    }

    fn u32(self, bytes: &[u8], offset: usize) -> u32 {
        let raw = bytes[offset..offset + 4].try_into().unwrap();
        if self.little {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        }
    }

    fn u64(self, bytes: &[u8], offset: usize) -> u64 {
        let raw = bytes[offset..offset + 8].try_into().unwrap();
        if self.little {
            u64::from_le_bytes(raw)
        } else {
            u64::from_be_bytes(raw)
        }
    }
}

pub fn has_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 16
        && Layout::from_magic(bytes).is_some_and(|layout| layout.u32(bytes, 12) == MH_FILESET.0)
}

pub fn inspect(path: &Path, offset: usize, limit: usize) -> Result<MachFilesetInspection> {
    let mut source = Source::open(path)?;
    let mut result = MachFilesetInspection {
        status: MachFilesetStatus::Complete,
        warnings: Vec::new(),
        header: None,
        entry_count: None,
        entries: Vec::new(),
        next_offset: None,
    };
    let entries = source.inventory(&mut result.header)?;
    match entries {
        Ok(entries) => {
            result.entry_count = Some(entries.len());
            let limit = limit.min(MAX_PAGE);
            let end = offset.saturating_add(limit);
            result.next_offset = (limit > 0 && end < entries.len()).then_some(end);
            result.entries = entries.into_iter().skip(offset).take(limit).collect();
        }
        Err(Problem(status, detail)) => {
            result.status = status;
            result.warnings.push(detail.into());
        }
    }
    Ok(result)
}

pub fn inspect_image(path: &Path, ordinal: usize) -> Result<MachFilesetImageInspection> {
    Ok(Source::open(path)?.inspect_image(ordinal)?.0)
}

pub(crate) fn open_image(
    path: &Path,
    ordinal: usize,
) -> Result<(File, MachFilesetImageInspection)> {
    let opened = open_image_with_context(path, ordinal)?;
    Ok((opened.file, opened.inspection))
}

pub(crate) struct OpenedImage {
    pub(crate) file: File,
    pub(crate) inspection: MachFilesetImageInspection,
    pub(crate) container: Option<MachFilesetHeader>,
    pub(crate) size: u64,
    pub(crate) stamp: crate::snapshot_verify::Stamp,
}

/// The outer header, when present, was parsed on the same handle as the
/// complete selected image. Keep it separate from the member inspection.
pub(crate) fn open_image_with_context(path: &Path, ordinal: usize) -> Result<OpenedImage> {
    let file = File::open(path)?;
    let stamp = crate::snapshot_verify::stamp(&file)?;
    let mut source = Source::from_file(file)?;
    let (inspection, container) = source.inspect_image(ordinal)?;
    anyhow::ensure!(
        stamp == crate::snapshot_verify::stamp(&source.file)?,
        "fileset parent changed"
    );
    Ok(OpenedImage {
        file: source.file,
        inspection,
        container,
        size: source.len,
        stamp,
    })
}

pub fn read_image_bytes(
    path: &Path,
    ordinal: usize,
    segment_index: usize,
    offset: u64,
    limit: usize,
) -> Result<MachFilesetBytes> {
    let mut source = Source::open(path)?;
    let (image, _) = source.inspect_image(ordinal)?;
    let mut result = MachFilesetBytes {
        status: image.status,
        warnings: image.warnings,
        ordinal,
        segment_index,
        file_offset: None,
        bytes_base64: None,
        byte_count: 0,
        next_offset: None,
    };
    if result.status != MachFilesetStatus::Complete {
        return Ok(result);
    }
    let Some(segment) = image.segments.get(segment_index) else {
        result.status = MachFilesetStatus::Unsupported;
        result
            .warnings
            .push("segment index is outside the selected image".into());
        return Ok(result);
    };
    if offset >= segment.file_size {
        result.status = MachFilesetStatus::Unsupported;
        result
            .warnings
            .push("offset is outside the file-backed segment bytes".into());
        return Ok(result);
    }
    let file_offset = segment.file_offset + offset;
    let count = (segment.file_size - offset).min(limit.clamp(1, MAX_READ) as u64) as usize;
    let mut bytes = vec![0; count];
    if !source.read_at(file_offset, &mut bytes)? {
        result.status = MachFilesetStatus::Partial;
        result
            .warnings
            .push("the segment byte range was truncated during the read".into());
        return Ok(result);
    }
    let end = offset + count as u64;
    result.file_offset = Some(file_offset);
    result.bytes_base64 = Some(base64::engine::general_purpose::STANDARD.encode(&bytes));
    result.byte_count = count;
    result.next_offset = (end < segment.file_size).then_some(end);
    Ok(result)
}

struct Source {
    file: File,
    len: u64,
}

impl Source {
    fn open(path: &Path) -> io::Result<Self> {
        Self::from_file(File::open(path)?)
    }

    fn from_file(file: File) -> io::Result<Self> {
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }

    fn read_at(&mut self, offset: u64, bytes: &mut [u8]) -> io::Result<bool> {
        self.file.seek(SeekFrom::Start(offset))?;
        match self.file.read_exact(bytes) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn read_header(
        &mut self,
        start: u64,
        boundary: u64,
        header: &mut Option<MachFilesetHeader>,
        container: bool,
    ) -> io::Result<ParseResult<(Layout, Vec<u8>)>> {
        let mut bytes = [0; 32];
        let available = boundary - start;
        if available < 28 && boundary < self.len {
            return Ok(Err(malformed("embedded header overlaps another entry")));
        }
        if available < 28 || !self.read_at(start, &mut bytes[..28])? {
            return Ok(Err(partial("Mach-O header is truncated")));
        }
        let Some(layout) = Layout::from_magic(&bytes) else {
            return Ok(Err(malformed("missing Mach-O header magic")));
        };
        let header_size = if layout.wide { 32 } else { 28 };
        let command_count = layout.u32(&bytes, 16);
        let command_size = layout.u32(&bytes, 20);
        let span = header_size + u64::from(command_size);
        let file_type = layout.u32(&bytes, 12);
        let cpu_type = layout.u32(&bytes, 4);
        *header = Some(MachFilesetHeader {
            file_offset: start,
            header_and_commands_size: span,
            cpu_type,
            cpu_subtype: layout.u32(&bytes, 8),
            file_type,
            command_count,
            flags: layout.u32(&bytes, 24),
            little_endian: layout.little,
            is_64_bit: layout.wide,
        });
        if (file_type == MH_FILESET.0) != container {
            return Ok(Err(unsupported(if container {
                "Mach-O file is not MH_FILESET"
            } else {
                "nested MH_FILESET entries are unsupported"
            })));
        }
        if !layout.wide
            || !layout.little
            || !matches!(CpuType(cpu_type), CPU_TYPE_X86_64 | CPU_TYPE_ARM64)
        {
            return Ok(Err(unsupported(
                "only little-endian x86-64 and ARM64 fileset headers are supported",
            )));
        }
        if command_count > MAX_COMMANDS || command_size > MAX_COMMAND_BYTES {
            return Ok(Err(partial(
                "Mach-O load commands exceed the inspection budget",
            )));
        }
        if command_count > command_size / 8 {
            return Ok(Err(malformed(
                "load command count exceeds the declared load command region",
            )));
        }
        if span > available {
            return Ok(Err(if boundary == self.len {
                partial("Mach-O header or load command region is truncated")
            } else {
                malformed("embedded header or load commands overlap another entry")
            }));
        }
        let mut commands = vec![0; command_size as usize];
        if !self.read_at(start + header_size, &mut commands)? {
            return Ok(Err(partial(
                "Mach-O load command region was truncated during the read",
            )));
        }
        Ok(Ok((layout, commands)))
    }

    fn inventory(
        &mut self,
        header: &mut Option<MachFilesetHeader>,
    ) -> io::Result<ParseResult<Vec<MachFilesetEntry>>> {
        let (layout, commands) = match self.read_header(0, self.len, header, true)? {
            Ok(parsed) => parsed,
            Err(problem) => return Ok(Err(problem)),
        };
        Ok(parse_entries(
            layout,
            &commands,
            header.as_ref().unwrap(),
            self.len,
        ))
    }

    fn inspect_image(
        &mut self,
        ordinal: usize,
    ) -> Result<(MachFilesetImageInspection, Option<MachFilesetHeader>)> {
        let mut result = MachFilesetImageInspection {
            status: MachFilesetStatus::Complete,
            warnings: Vec::new(),
            entry: None,
            header: None,
            segments: Vec::new(),
        };
        let container = match self.populate_image(ordinal, &mut result)? {
            Ok(header) => Some(header),
            Err(Problem(status, detail)) => {
                result.status = status;
                result.warnings.push(detail.into());
                None
            }
        };
        Ok((result, container))
    }

    fn populate_image(
        &mut self,
        ordinal: usize,
        result: &mut MachFilesetImageInspection,
    ) -> io::Result<ParseResult<MachFilesetHeader>> {
        let mut container = None;
        let entries = match self.inventory(&mut container)? {
            Ok(entries) => entries,
            Err(problem) => return Ok(Err(problem)),
        };
        let Some(entry) = entries.get(ordinal) else {
            return Ok(Err(unsupported(
                "entry ordinal is outside the fileset inventory",
            )));
        };
        result.entry = Some(entry.clone());
        let next_header = entries
            .iter()
            .filter_map(|other| {
                (other.file_offset > entry.file_offset).then_some(other.file_offset)
            })
            .min()
            .unwrap_or(self.len);
        let (layout, commands) =
            match self.read_header(entry.file_offset, next_header, &mut result.header, false)? {
                Ok(parsed) => parsed,
                Err(problem) => return Ok(Err(problem)),
            };
        let header = result.header.as_ref().unwrap();
        let container = container.unwrap();
        if header.cpu_type != container.cpu_type {
            return Ok(Err(malformed(
                "selected image CPU type differs from the fileset CPU type",
            )));
        }
        match parse_segments(layout, &commands, header, entry, self.len) {
            Ok(segments) => {
                let outer_metadata_size = container.header_and_commands_size;
                if segments.iter().any(|segment| {
                    segment.file_size > 0 && segment.file_offset < outer_metadata_size
                }) {
                    return Ok(Err(malformed(
                        "an embedded segment overlaps the fileset load commands",
                    )));
                }
                let mut header_offsets: Vec<_> = entries
                    .iter()
                    .filter(|other| other.ordinal != ordinal)
                    .map(|other| other.file_offset)
                    .collect();
                header_offsets.sort_unstable();
                if segments.iter().any(|segment| {
                    let first =
                        header_offsets.partition_point(|&offset| offset < segment.file_offset);
                    header_offsets
                        .get(first)
                        .is_some_and(|&offset| offset < segment.file_offset + segment.file_size)
                }) {
                    return Ok(Err(malformed(
                        "an embedded segment claims another entry's header bytes",
                    )));
                }
                result.segments = segments;
                Ok(Ok(container))
            }
            Err(problem) => Ok(Err(problem)),
        }
    }
}

fn visit_commands(
    layout: Layout,
    mut commands: &[u8],
    count: u32,
    mut visit: impl FnMut(u64, u32, &[u8]) -> ParseResult<()>,
) -> ParseResult<()> {
    let mut offset = 32;
    for _ in 0..count {
        if commands.len() < 8 {
            return Err(malformed(
                "load command header is outside its declared region",
            ));
        }
        let kind = layout.u32(commands, 0);
        let size = layout.u32(commands, 4) as usize;
        if size < 8 || size % 8 != 0 || size > commands.len() {
            return Err(malformed("invalid Mach-O load command size"));
        }
        visit(offset, kind, &commands[..size])?;
        commands = &commands[size..];
        offset += size as u64;
    }
    if !commands.is_empty() {
        return Err(malformed(
            "load commands do not consume the declared region",
        ));
    }
    Ok(())
}

fn parse_entries(
    layout: Layout,
    commands: &[u8],
    header: &MachFilesetHeader,
    len: u64,
) -> ParseResult<Vec<MachFilesetEntry>> {
    let mut result = Vec::new();
    let mut offsets = std::collections::HashSet::new();
    visit_commands(
        layout,
        commands,
        header.command_count,
        |command_file_offset, kind, bytes| {
            if kind != LC_FILESET_ENTRY.0 {
                return Ok(());
            }
            if bytes.len() < 32 {
                return Err(malformed(
                    "LC_FILESET_ENTRY is shorter than its fixed fields",
                ));
            }
            let vmaddr = layout.u64(bytes, 8);
            let file_offset = layout.u64(bytes, 16);
            if file_offset < header.header_and_commands_size || !offsets.insert(file_offset) {
                return Err(malformed(
                    "fileset entry offsets alias each other or the container metadata",
                ));
            }
            if file_offset >= len {
                return Err(partial(
                    "a fileset entry header offset is beyond the available file data",
                ));
            }
            let name_offset = layout.u32(bytes, 24) as usize;
            if !(32..bytes.len()).contains(&name_offset) {
                return Err(malformed(
                    "LC_FILESET_ENTRY ID starts outside its string storage",
                ));
            }
            let name = &bytes[name_offset..];
            let name_end = name
                .iter()
                .position(|&byte| byte == 0)
                .ok_or(malformed("LC_FILESET_ENTRY ID is not NUL-terminated"))?;
            if name_end == 0 {
                return Err(malformed("LC_FILESET_ENTRY ID is empty"));
            }
            if name_end > MAX_ENTRY_ID {
                return Err(partial("LC_FILESET_ENTRY ID exceeds the inspection budget"));
            }
            let id = std::str::from_utf8(&name[..name_end])
                .map_err(|_| unsupported("LC_FILESET_ENTRY ID is not UTF-8"))?;
            result.push(MachFilesetEntry {
                ordinal: result.len(),
                id: id.into(),
                command_file_offset,
                vmaddr,
                file_offset,
            });
            Ok(())
        },
    )?;
    Ok(result)
}

fn parse_segments(
    layout: Layout,
    commands: &[u8],
    header: &MachFilesetHeader,
    entry: &MachFilesetEntry,
    len: u64,
) -> ParseResult<Vec<MachFilesetSegment>> {
    let mut result = Vec::new();
    visit_commands(layout, commands, header.command_count, |_, kind, bytes| {
        if kind != LC_SEGMENT_64.0 {
            return Ok(());
        }
        if result.len() >= MAX_SEGMENTS {
            return Err(partial(
                "embedded image has more segments than the inspection budget",
            ));
        }
        if bytes.len() < 72 {
            return Err(malformed("LC_SEGMENT_64 is shorter than its fixed fields"));
        }
        let section_count = layout.u32(bytes, 64);
        if 72 + u64::from(section_count) * 80 != bytes.len() as u64 {
            return Err(malformed(
                "LC_SEGMENT_64 size disagrees with its section count",
            ));
        }
        let vmaddr = layout.u64(bytes, 24);
        let vmsize = layout.u64(bytes, 32);
        let file_offset = layout.u64(bytes, 40);
        let file_size = layout.u64(bytes, 48);
        let file_end = file_offset
            .checked_add(file_size)
            .ok_or(malformed("segment file range overflows"))?;
        if vmaddr.checked_add(vmsize).is_none() || file_size > vmsize {
            return Err(malformed("invalid segment VM range"));
        }
        if file_size > 0 && file_end > len {
            return Err(partial(
                "a segment claims bytes beyond the available fileset payload",
            ));
        }
        let name = &bytes[8..24];
        let name_end = name
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(name.len());
        result.push(MachFilesetSegment {
            index: result.len(),
            name: String::from_utf8_lossy(&name[..name_end]).into_owned(),
            vmaddr,
            vmsize,
            file_offset,
            file_size,
            initial_protection: layout.u32(bytes, 60),
            section_count,
        });
        Ok(())
    })?;
    // A header mapping anchors offsets in the original fileset and rejects independently
    // linked images whose segment offsets still point into a different coordinate space.
    if !result.iter().any(|segment| {
        segment.file_offset == entry.file_offset
            && segment.vmaddr == entry.vmaddr
            && segment.file_size >= header.header_and_commands_size
    }) {
        return Err(unsupported(
            "no segment anchors embedded load commands in fileset coordinates",
        ));
    }
    let mut ranges: Vec<_> = result
        .iter()
        .filter(|segment| segment.file_size > 0)
        .map(|segment| (segment.file_offset, segment.file_offset + segment.file_size))
        .collect();
    ranges.sort_unstable();
    if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err(malformed("embedded segments claim overlapping file bytes"));
    }
    ranges.clear();
    ranges.extend(
        result
            .iter()
            .filter(|segment| segment.vmsize > 0)
            .map(|segment| (segment.vmaddr, segment.vmaddr + segment.vmsize)),
    );
    ranges.sort_unstable();
    if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err(malformed(
            "embedded segments claim overlapping VM addresses",
        ));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment_command(file_offset: u64, file_size: u64) -> [u8; 72] {
        let mut bytes = [0; 72];
        bytes[..4].copy_from_slice(&LC_SEGMENT_64.0.to_le_bytes());
        bytes[4..8].copy_from_slice(&72u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&file_size.to_le_bytes());
        bytes[40..48].copy_from_slice(&file_offset.to_le_bytes());
        bytes[48..56].copy_from_slice(&file_size.to_le_bytes());
        bytes
    }

    #[test]
    fn rejects_relative_overlapping_and_overflowing_segment_ranges() {
        let layout = Layout {
            little: true,
            wide: true,
        };
        let entry = MachFilesetEntry {
            ordinal: 0,
            id: "example".into(),
            command_file_offset: 32,
            vmaddr: 0x1000,
            file_offset: 0x400,
        };
        let mut header = MachFilesetHeader {
            file_offset: 0x400,
            header_and_commands_size: 32 + 72,
            cpu_type: CPU_TYPE_ARM64.0,
            cpu_subtype: 0,
            file_type: 6,
            command_count: 1,
            flags: 0,
            little_endian: true,
            is_64_bit: true,
        };
        let relative = segment_command(0, 0x200);
        let error = parse_segments(layout, &relative, &header, &entry, 0x1000).unwrap_err();
        assert_eq!(error.0, MachFilesetStatus::Unsupported);

        let absolute = segment_command(0x400, 0x200);
        assert!(parse_segments(layout, &absolute, &header, &entry, 0x1000).is_ok());
        header.command_count = 2;
        header.header_and_commands_size += 72;
        let mut commands = absolute.to_vec();
        commands.extend(segment_command(0x500, 0x200));
        let error = parse_segments(layout, &commands, &header, &entry, 0x1000).unwrap_err();
        assert_eq!(error.0, MachFilesetStatus::Failed);
        assert_eq!(error.1, "embedded segments claim overlapping file bytes");

        commands.truncate(72);
        commands.extend(segment_command(0x600, 0x200));
        let error = parse_segments(layout, &commands, &header, &entry, 0x1000).unwrap_err();
        assert_eq!(error.0, MachFilesetStatus::Failed);
        assert_eq!(error.1, "embedded segments claim overlapping VM addresses");

        commands.truncate(72);
        commands.extend(segment_command(u64::MAX, 0x200));
        let error = parse_segments(layout, &commands, &header, &entry, 0x1000).unwrap_err();
        assert_eq!(error.0, MachFilesetStatus::Failed);
        assert_eq!(error.1, "segment file range overflows");
    }
}
