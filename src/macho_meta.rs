//! Byte-level view of a thin 64-bit Mach-O image for the Objective-C and
//! Swift metadata parsers (`crate::objc`, `crate::swift`).
//!
//! The view keeps the load-command facts both parsers need (segments,
//! sections, the chained-fixups payload) and a copy of every metadata
//! section's bytes, read once and bounded. Every read afterwards is a slice
//! of those copies, so a hostile offset can only miss, never read outside a
//! section.
//!
//! Pointers stored in data sections are read through [`PointerSource`]. In
//! an image without chained fixups a stored pointer is the unslid target
//! ([`PlainPointers`]). In an image with `LC_DYLD_CHAINED_FIXUPS` each slot
//! holds a chain entry; decoding it is the job of the Mach-O fixups module.
//! Until that module is part of the build, such images report the pointer
//! reads as unsupported instead of guessing (see [`pointer_source`]).

use std::collections::BTreeMap;

use serde::Serialize;

pub const MH_MAGIC_64: u32 = 0xfeed_facf;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
pub const CPU_SUBTYPE_ARM64E: u32 = 2;
const LC_SEGMENT_64: u32 = 0x19;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const S_ZEROFILL: u32 = 0x1;
const S_GB_ZEROFILL: u32 = 0xc;
const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;
const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;

/// Load commands walked.
pub const MAX_COMMANDS: u32 = 16_384;
/// Sections described.
pub const MAX_SECTIONS: usize = 4_096;
/// Bytes of one section copied.
pub const MAX_SECTION_BYTES: u64 = 32 * 1024 * 1024;
/// Bytes of all copied sections together.
pub const MAX_TOTAL_BYTES: u64 = 192 * 1024 * 1024;
/// Bytes of the chained-fixups payload copied.
pub const MAX_FIXUP_BYTES: u64 = 32 * 1024 * 1024;
/// Longest C string read from metadata.
pub const MAX_STRING_BYTES: usize = 4_096;

#[derive(Debug, Clone, Serialize)]
pub struct MetaSegment {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub file_offset: u64,
    pub file_size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetaSection {
    pub segment: String,
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub flags: u32,
    /// The section's file bytes, when they were copied. Code sections are
    /// copied only when a parser asked for them by name (`__objc_stubs`).
    #[serde(skip)]
    pub data: Option<Vec<u8>>,
}

/// Facts of one thin 64-bit Mach-O image and copies of its metadata
/// sections. Everything here is observed.
#[derive(Debug, Clone, Default)]
pub struct MachoMeta {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub filetype: u32,
    pub segments: Vec<MetaSegment>,
    pub sections: Vec<MetaSection>,
    /// The `LC_DYLD_CHAINED_FIXUPS` payload, when the image has one.
    pub chained_fixups: Option<Vec<u8>>,
    /// The image declares chained fixups but the payload was not readable.
    pub chained_fixups_unreadable: bool,
    /// The image uses classic rebase/bind opcodes (`LC_DYLD_INFO`).
    pub dyld_info: bool,
    /// dyld shared cache images: the base that relative method lists with
    /// direct selectors (flag 0x40000000) offset their selector names from
    /// (the cache's relative method selector base). Set by `dyld_meta`.
    pub relative_selector_base: Option<u64>,
    pub warnings: Vec<String>,
}

/// Where the bytes of the view come from: a function reading `length`
/// file bytes mapped at VM `address`, or `None` when they are not mapped.
pub type VmReader<'a> = dyn FnMut(u64, usize) -> Option<Vec<u8>> + 'a;

fn u32_le(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_le(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn fixed_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Sections whose bytes the metadata parsers read.
fn wanted(segment: &str, name: &str, flags: u32) -> bool {
    let typ = flags & 0xff;
    if matches!(typ, S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL) {
        return false;
    }
    if name.starts_with("__objc_stubs") {
        return true;
    }
    if flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0 {
        return false;
    }
    // `__constg_swiftt` holds Swift context and type descriptors (Xcode 13+).
    if name.starts_with("__objc_") || name.starts_with("__swift5_") || name == "__constg_swiftt" {
        return true;
    }
    matches!(
        name,
        "__const" | "__cstring" | "__data" | "__got" | "__auth_got" | "__auth_ptr"
    ) && !segment.is_empty()
}

impl MachoMeta {
    /// Parse the header and load commands in `header` (which starts with
    /// the Mach-O header) and copy the metadata sections through `read`.
    pub fn parse(header: &[u8], read: &mut VmReader<'_>) -> Result<Self, String> {
        if u32_le(header, 0) != Some(MH_MAGIC_64) {
            return Err("not a 64-bit little-endian Mach-O header".into());
        }
        let cputype = u32_le(header, 4).unwrap_or(0);
        let cpusubtype = u32_le(header, 8).unwrap_or(0) & 0x00ff_ffff;
        let filetype = u32_le(header, 12).unwrap_or(0);
        let ncmds = u32_le(header, 16).unwrap_or(0);
        let sizeofcmds = u32_le(header, 20).unwrap_or(0) as usize;
        if ncmds > MAX_COMMANDS {
            return Err("Mach-O load command count exceeds the metadata limit".into());
        }
        if header.len() < 32 + sizeofcmds {
            return Err("Mach-O load commands are truncated".into());
        }
        let mut meta = MachoMeta {
            cputype,
            cpusubtype,
            filetype,
            ..MachoMeta::default()
        };
        let mut offset = 32_usize;
        let mut fixups = None;
        for _ in 0..ncmds {
            let (Some(cmd), Some(size)) = (u32_le(header, offset), u32_le(header, offset + 4))
            else {
                meta.warnings.push("truncated load command".into());
                break;
            };
            let size = size as usize;
            if size < 8 || offset + size > 32 + sizeofcmds {
                meta.warnings
                    .push("load command size outside the command area".into());
                break;
            }
            let command = &header[offset..offset + size];
            match cmd {
                LC_SEGMENT_64 if size >= 72 => {
                    let segment = MetaSegment {
                        name: fixed_name(&command[8..24]),
                        address: u64_le(command, 24).unwrap_or(0),
                        size: u64_le(command, 32).unwrap_or(0),
                        file_offset: u64_le(command, 40).unwrap_or(0),
                        file_size: u64_le(command, 48).unwrap_or(0),
                    };
                    let nsects = u32_le(command, 64).unwrap_or(0) as usize;
                    if 72 + nsects.saturating_mul(80) > size {
                        meta.warnings
                            .push(format!("section table of {} is truncated", segment.name));
                    }
                    for index in 0..nsects {
                        let at = 72 + index * 80;
                        let Some(row) = command.get(at..at + 80) else {
                            break;
                        };
                        if meta.sections.len() >= MAX_SECTIONS {
                            meta.warnings.push("section limit reached".into());
                            break;
                        }
                        meta.sections.push(MetaSection {
                            name: fixed_name(&row[0..16]),
                            segment: fixed_name(&row[16..32]),
                            address: u64_le(row, 32).unwrap_or(0),
                            size: u64_le(row, 40).unwrap_or(0),
                            flags: u32_le(row, 64).unwrap_or(0),
                            data: None,
                        });
                    }
                    meta.segments.push(segment);
                }
                LC_DYLD_CHAINED_FIXUPS if size >= 16 => {
                    fixups = Some((
                        u64::from(u32_le(command, 8).unwrap_or(0)),
                        u64::from(u32_le(command, 12).unwrap_or(0)),
                    ));
                }
                LC_DYLD_INFO | LC_DYLD_INFO_ONLY => meta.dyld_info = true,
                _ => {}
            }
            offset += size;
        }
        // Images without Objective-C or Swift runtime sections copy nothing.
        let runtime = meta.sections.iter().any(|section| {
            section.name.starts_with("__objc_") || section.name.starts_with("__swift5_")
        });
        let mut total = 0_u64;
        // VM ranges already copied, start to end. Sections of a well-formed
        // image never overlap, but a hostile table can name one range in
        // thousands of sections; copying each would multiply the bytes the
        // file backs. A section wholly inside one earlier copy is skipped
        // with a warning, and `section_at` serves its addresses from that
        // copy. A section that only partly overlaps is still copied, so no
        // entry past the earlier copy is lost; MAX_TOTAL_BYTES bounds what
        // such partial overlaps can add.
        let mut copied = BTreeMap::<u64, u64>::new();
        for index in (0..meta.sections.len()).filter(|_| runtime) {
            let section = &meta.sections[index];
            if !wanted(&section.segment, &section.name, section.flags) || section.size == 0 {
                continue;
            }
            let end = section.address.saturating_add(section.size);
            if copied
                .range(..=section.address)
                .next_back()
                .is_some_and(|(_, &prior_end)| prior_end >= end)
            {
                let note = format!(
                    "{},{} lies inside an earlier copied section and was not read",
                    section.segment, section.name
                );
                meta.warnings.push(note);
                continue;
            }
            if section.size > MAX_SECTION_BYTES || total + section.size > MAX_TOTAL_BYTES {
                let note = format!(
                    "{},{} ({} bytes) exceeds the metadata copy limit and was not read",
                    section.segment, section.name, section.size
                );
                meta.warnings.push(note);
                continue;
            }
            let (address, size) = (section.address, section.size);
            let data = read_range(read, address, size);
            if data.is_none() {
                let note = format!("{},{} is not file-backed", section.segment, section.name);
                meta.warnings.push(note);
            } else {
                copied.insert(address, end);
            }
            total += size;
            meta.sections[index].data = data;
        }
        if let Some((data_offset, data_size)) = fixups {
            let linkedit = meta.segments.iter().find(|segment| {
                segment.file_offset <= data_offset
                    && data_offset.saturating_add(data_size)
                        <= segment.file_offset.saturating_add(segment.file_size)
            });
            let payload = match linkedit {
                Some(segment) if data_size <= MAX_FIXUP_BYTES && data_size > 0 => read_range(
                    read,
                    segment.address + (data_offset - segment.file_offset),
                    data_size,
                ),
                _ => None,
            };
            meta.chained_fixups_unreadable = payload.is_none();
            meta.chained_fixups = payload;
        }
        Ok(meta)
    }

    /// Parse a whole thin Mach-O file held in memory (tests, fixtures).
    pub fn from_file_bytes(file: &[u8]) -> Result<Self, String> {
        let segments = file_segments(file)?;
        let mut read = |address: u64, length: usize| -> Option<Vec<u8>> {
            let end = address.checked_add(length as u64)?;
            let segment = segments.iter().find(|segment| {
                address >= segment.address
                    && segment
                        .address
                        .checked_add(segment.file_size)
                        .is_some_and(|limit| end <= limit)
            })?;
            let start = usize::try_from(segment.file_offset + (address - segment.address)).ok()?;
            file.get(start..start.checked_add(length)?)
                .map(<[u8]>::to_vec)
        };
        MachoMeta::parse(file, &mut read)
    }

    pub fn is_arm64(&self) -> bool {
        self.cputype == CPU_TYPE_ARM64
    }

    pub fn is_x86_64(&self) -> bool {
        self.cputype == CPU_TYPE_X86_64
    }

    pub fn architecture(&self) -> &'static str {
        match (self.cputype, self.cpusubtype) {
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E) => "arm64e",
            (CPU_TYPE_ARM64, crate::macho_fixups::CPU_SUBTYPE_ARM64E_X1) => {
                crate::macho_fixups::ARM64E_X1
            }
            (CPU_TYPE_ARM64, _) => "arm64",
            (CPU_TYPE_X86_64, _) => "x86_64",
            _ => "unsupported",
        }
    }

    /// The first section called `name`, in any segment.
    pub fn section(&self, name: &str) -> Option<&MetaSection> {
        self.sections.iter().find(|section| section.name == name)
    }

    /// Every section called `name` (`__const` occurs in several segments).
    pub fn sections_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a MetaSection> {
        self.sections
            .iter()
            .filter(move |section| section.name == name)
    }

    /// The copied section holding `address`.
    pub fn section_at(&self, address: u64) -> Option<&MetaSection> {
        self.sections.iter().find(|section| {
            section.data.is_some()
                && address >= section.address
                && address - section.address < section.size
        })
    }

    /// `length` bytes at `address`, when all of them are inside one copied
    /// section.
    pub fn bytes(&self, address: u64, length: usize) -> Option<&[u8]> {
        let section = self.section_at(address)?;
        let data = section.data.as_ref()?;
        let start = usize::try_from(address - section.address).ok()?;
        data.get(start..start.checked_add(length)?)
    }

    pub fn u16(&self, address: u64) -> Option<u16> {
        Some(u16::from_le_bytes(self.bytes(address, 2)?.try_into().ok()?))
    }

    pub fn u32(&self, address: u64) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes(address, 4)?.try_into().ok()?))
    }

    pub fn i32(&self, address: u64) -> Option<i32> {
        self.u32(address).map(|value| value as i32)
    }

    pub fn u64(&self, address: u64) -> Option<u64> {
        Some(u64::from_le_bytes(self.bytes(address, 8)?.try_into().ok()?))
    }

    /// The NUL-terminated UTF-8 string at `address`, at most
    /// [`MAX_STRING_BYTES`] long, inside one copied section.
    pub fn c_string(&self, address: u64) -> Option<&str> {
        let section = self.section_at(address)?;
        let data = section.data.as_ref()?;
        let start = usize::try_from(address - section.address).ok()?;
        let tail = data.get(start..)?;
        let tail = &tail[..tail.len().min(MAX_STRING_BYTES + 1)];
        let end = tail.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&tail[..end]).ok()
    }

    /// Target of a 32-bit self-relative offset stored at `address`.
    pub fn relative(&self, address: u64) -> Option<u64> {
        let offset = self.i32(address)?;
        address.checked_add_signed(i64::from(offset))
    }

    /// Target of a 32-bit self-relative offset at `address`, or `None` for
    /// a zero offset (a null relative pointer).
    pub fn relative_nonnull(&self, address: u64) -> Option<Option<u64>> {
        let offset = self.i32(address)?;
        if offset == 0 {
            return Some(None);
        }
        Some(address.checked_add_signed(i64::from(offset)))
    }

    /// Whether `address` is inside a section called `name`.
    pub fn in_section(&self, address: u64, name: &str) -> bool {
        self.sections.iter().any(|section| {
            section.name == name
                && address >= section.address
                && address - section.address < section.size
        })
    }
}

fn read_range(read: &mut VmReader<'_>, address: u64, size: u64) -> Option<Vec<u8>> {
    const CHUNK: u64 = 4_096;
    let mut out = Vec::with_capacity(usize::try_from(size).ok()?);
    let mut at = 0_u64;
    while at < size {
        let length = (size - at).min(CHUNK) as usize;
        let chunk = read(address.checked_add(at)?, length)?;
        if chunk.len() != length {
            return None;
        }
        out.extend_from_slice(&chunk);
        at += length as u64;
    }
    Some(out)
}

fn file_segments(file: &[u8]) -> Result<Vec<MetaSegment>, String> {
    let meta = MachoMeta::parse(file, &mut |_, _| None)?;
    Ok(meta.segments)
}

/// Pointer-authentication facts of a signed pointer slot (arm64e).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PtrAuth {
    /// 0 IA, 1 IB, 2 DA, 3 DB.
    pub key: u8,
    pub diversity: u16,
    pub address_diversity: bool,
}

/// What a pointer slot holds once the loader has processed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PtrRead {
    /// A zero slot.
    Null,
    /// A pointer into this image.
    Target {
        address: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        auth: Option<PtrAuth>,
    },
    /// A pointer bound to an imported symbol.
    Bind {
        ordinal: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        symbol: Option<String>,
        addend: i64,
    },
    /// The slot could not be decoded (outside the copied sections, an
    /// unsupported fixup format, a malformed chain entry).
    Failed { reason: String },
}

impl PtrRead {
    pub fn target(&self) -> Option<u64> {
        match self {
            PtrRead::Target { address, .. } => Some(*address),
            _ => None,
        }
    }
}

/// Reads stored pointers of one image as the loader would leave them.
pub trait PointerSource {
    /// What the pointer slot at VM `address` holds.
    fn read_ptr(&self, address: u64) -> PtrRead;
    /// A short name of the decoding, reported in responses.
    fn describe(&self) -> &'static str;
    /// Whether the image is one of a dyld shared cache, whose structures also
    /// point into the rest of the cache.
    fn in_shared_cache(&self) -> bool {
        false
    }
    /// `length` bytes at an address that no copied section covers, from the
    /// rest of the cache.
    fn bytes_outside(&self, _address: u64, _length: usize) -> Option<Vec<u8>> {
        None
    }
    /// The NUL-terminated UTF-8 string at such an address, at most
    /// [`MAX_STRING_BYTES`] long.
    fn string_outside(&self, _address: u64) -> Option<String> {
        None
    }
}

/// Stored pointers of an image without chained fixups: the stored value is
/// the unslid target. Binds of such an image are made by opcodes this
/// reader does not apply, so a bound slot reads as its stored addend.
pub struct PlainPointers<'a> {
    pub meta: &'a MachoMeta,
}

impl PointerSource for PlainPointers<'_> {
    fn read_ptr(&self, address: u64) -> PtrRead {
        match self.meta.u64(address) {
            Some(0) => PtrRead::Null,
            Some(value) => PtrRead::Target {
                address: value,
                auth: None,
            },
            None => PtrRead::Failed {
                reason: format!("pointer slot {address:#x} is outside the copied sections"),
            },
        }
    }

    fn describe(&self) -> &'static str {
        "plain stored pointers (no chained fixups)"
    }
}

/// A pointer source that reports every read as failed with one reason.
pub struct UnsupportedPointers(pub &'static str);

impl PointerSource for UnsupportedPointers {
    fn read_ptr(&self, _address: u64) -> PtrRead {
        PtrRead::Failed {
            reason: self.0.to_owned(),
        }
    }

    fn describe(&self) -> &'static str {
        self.0
    }
}

/// Why the stored pointers of a fixed-up image cannot be read.
pub const CHAINED_FIXUPS_UNSUPPORTED: &str =
    "the image's loader fixups were not decoded; pointer-based metadata is unsupported";

/// Stored pointers of an image with loader fixups, read through the
/// decoded fixup table of `crate::macho_fixups`: a rebase gives its target
/// (and its signing facts on arm64e), a bind the imported symbol. A slot
/// the table does not list holds its stored bytes when the table is
/// exhaustive, and is unreadable otherwise.
pub struct FixupPointers<'a> {
    pub meta: &'a MachoMeta,
    pub table: &'a crate::macho_fixups::FixupTable,
}

impl PointerSource for FixupPointers<'_> {
    fn read_ptr(&self, address: u64) -> PtrRead {
        use crate::macho_fixups::{FixupTarget, PacKey};
        let Some(fixup) = self.table.at(address) else {
            return match self.meta.u64(address) {
                Some(0) => PtrRead::Null,
                Some(value) if self.table.is_exhaustive() => PtrRead::Target {
                    address: value,
                    auth: None,
                },
                Some(_) => PtrRead::Failed {
                    reason: format!(
                        "pointer slot {address:#x} is not listed by the partially decoded fixups"
                    ),
                },
                None => PtrRead::Failed {
                    reason: format!("pointer slot {address:#x} is outside the copied sections"),
                },
            };
        };
        let auth = fixup.auth.map(|auth| PtrAuth {
            key: match auth.key {
                PacKey::Ia => 0,
                PacKey::Ib => 1,
                PacKey::Da => 2,
                PacKey::Db => 3,
            },
            diversity: auth.diversity,
            address_diversity: auth.address_diversity,
        });
        match fixup.target {
            FixupTarget::Rebase { target, high8 } => PtrRead::Target {
                address: target | (u64::from(high8) << 56),
                auth,
            },
            FixupTarget::Bind { import, addend } => {
                let row = self.table.import(import);
                PtrRead::Bind {
                    ordinal: import,
                    symbol: row.and_then(|row| row.name.clone()),
                    addend: addend.saturating_add(row.map_or(0, |row| row.addend)),
                }
            }
            FixupTarget::OtherImage { .. } => PtrRead::Failed {
                reason: format!("pointer slot {address:#x} points into another image"),
            },
            FixupTarget::NonPointer { .. } => PtrRead::Failed {
                reason: format!("slot {address:#x} holds a non-pointer value"),
            },
        }
    }

    fn describe(&self) -> &'static str {
        "loader fixups (macho_fixups)"
    }
}

/// The pointer source for `meta`: plain stored pointers for an image
/// without loader fixups, the decoded fixup table for an image with them,
/// and an explicit unsupported source when that table is not available or
/// did not decode.
pub fn pointer_source<'a>(
    meta: &'a MachoMeta,
    fixups: Option<&'a crate::macho_fixups::FixupTable>,
) -> Box<dyn PointerSource + 'a> {
    use crate::macho_fixups::FixupStatus;
    let fixed_up = meta.chained_fixups.is_some() || meta.chained_fixups_unreadable;
    match fixups {
        Some(table) if matches!(table.status, FixupStatus::Complete | FixupStatus::Partial) => {
            Box::new(FixupPointers { meta, table })
        }
        Some(table) if table.status == FixupStatus::Absent && !fixed_up => {
            Box::new(PlainPointers { meta })
        }
        None if !fixed_up => Box::new(PlainPointers { meta }),
        _ => Box::new(UnsupportedPointers(CHAINED_FIXUPS_UNSUPPORTED)),
    }
}

/// Section summaries for responses: name, address and size of every
/// metadata section the view knows.
pub fn metadata_sections(meta: &MachoMeta, prefix: &str) -> BTreeMap<String, (u64, u64)> {
    meta.sections
        .iter()
        .filter(|section| section.name.starts_with(prefix))
        .map(|section| {
            (
                format!("{},{}", section.segment, section.name),
                (section.address, section.size),
            )
        })
        .collect()
}

/// State of one parsed record or of a whole metadata answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MetaStatus {
    /// Every field the parser reads was read.
    Complete,
    /// Some fields could not be read; the problems say which.
    Partial,
    /// The record could not be read at all.
    Failed,
    /// The image or record kind is outside what the parser reads.
    Unsupported,
}

impl MetaStatus {
    /// The worse of two states.
    pub fn worst(self, other: MetaStatus) -> MetaStatus {
        self.max(other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section_row(name: &str, address: u64, size: u64) -> Vec<u8> {
        let mut row = vec![0; 80];
        row[..name.len()].copy_from_slice(name.as_bytes());
        row[16..22].copy_from_slice(b"__DATA");
        row[32..40].copy_from_slice(&address.to_le_bytes());
        row[40..48].copy_from_slice(&size.to_le_bytes());
        row
    }

    #[test]
    fn aliased_sections_are_copied_once() {
        let mut rows = Vec::new();
        for _ in 0..64 {
            rows.extend(section_row("__objc_data", 0x1000, 0x100));
        }
        rows.extend(section_row("__objc_const", 0x10f0, 0x20));
        rows.extend(section_row("__objc_classlist", 0x1100, 0x10));
        let nsects = rows.len() / 80;
        let size = 72 + rows.len();
        let mut header = Vec::new();
        for word in [MH_MAGIC_64, CPU_TYPE_ARM64, 0, 6, 1, size as u32, 0, 0] {
            header.extend(word.to_le_bytes());
        }
        header.extend(LC_SEGMENT_64.to_le_bytes());
        header.extend((size as u32).to_le_bytes());
        header.extend(*b"__DATA\0\0\0\0\0\0\0\0\0\0");
        for value in [0x1000_u64, 0x1000, 0, 0x1000] {
            header.extend(value.to_le_bytes());
        }
        header.extend([3, 0, 0, 0, 3, 0, 0, 0]);
        header.extend((nsects as u32).to_le_bytes());
        header.extend([0; 4]);
        header.extend(rows);
        let mut served = 0;
        let mut read = |_: u64, length: usize| {
            served += length;
            Some(vec![0; length])
        };
        let meta = MachoMeta::parse(&header, &mut read).unwrap();
        // The 63 copies of one range are read once; __objc_const, which only
        // partly overlaps it, is still read, and __objc_classlist lies wholly
        // inside __objc_const and is served from that copy.
        assert_eq!(served, 0x100 + 0x20);
        let copied: Vec<_> = meta
            .sections
            .iter()
            .filter(|section| section.data.is_some())
            .map(|section| (section.name.as_str(), section.address))
            .collect();
        assert_eq!(copied, [("__objc_data", 0x1000), ("__objc_const", 0x10f0)]);
        let skipped = meta
            .warnings
            .iter()
            .filter(|warning| warning.contains("inside an earlier copied section"))
            .count();
        assert_eq!(skipped, 64);
        assert_eq!(meta.u32(0x10f8), Some(0));
        assert_eq!(meta.u32(0x1108), Some(0));
    }
}
