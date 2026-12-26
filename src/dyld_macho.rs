//! The Mach-O layout of one image inside a dyld shared cache, read through
//! VM addresses so split caches need no special cases.
//!
//! In a cache, an image's `__LINKEDIT` is shared and its load commands use
//! cache file offsets for linkedit data. This module translates those
//! offsets through the image's own `__LINKEDIT` segment
//! (`vmaddr + (offset - fileoff)`), as dyld's `MachOLoaded` does, so reads
//! never depend on which cache file holds the bytes.
//! Layouts follow Apple's [loader header].
//!
//! [loader header]: https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h

use std::ops::Range;

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use crate::dyld_reader::{DyldFiles, le_u32, le_u64};

const MAX_COMMAND_BYTES: usize = 256 * 1024;
const MAX_COMMANDS: usize = 512;
const MAX_SECTIONS: usize = 1024;
const MAX_DYLIBS: usize = 1024;

pub const LC_SEGMENT: u32 = 0x1;
pub const LC_SYMTAB: u32 = 0x2;
pub const LC_DYSYMTAB: u32 = 0xb;
pub const LC_LOAD_DYLIB: u32 = 0xc;
pub const LC_ID_DYLIB: u32 = 0xd;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_UUID: u32 = 0x1b;
pub const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
pub const LC_DYLD_INFO: u32 = 0x22;
pub const LC_FUNCTION_STARTS: u32 = 0x26;
pub const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
pub const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
pub const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
pub const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;
pub const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;

pub const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
pub const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
pub const S_SYMBOL_STUBS: u32 = 0x8;
pub const S_NON_LAZY_SYMBOL_POINTERS: u32 = 0x6;
pub const S_LAZY_SYMBOL_POINTERS: u32 = 0x7;
pub const S_CSTRING_LITERALS: u32 = 0x2;
pub const S_LITERAL_POINTERS: u32 = 0x5;

#[derive(Debug, Clone, Serialize)]
pub struct ImageSegment {
    pub name: String,
    pub address: u64,
    pub vm_size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub initial_protection: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImageSection {
    pub segment: String,
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub flags: u32,
    pub reserved1: u32,
    pub reserved2: u32,
}

impl ImageSection {
    pub fn is_code(&self) -> bool {
        self.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0
    }
    pub fn kind(&self) -> u32 {
        self.flags & 0xff
    }
    pub fn range(&self) -> Range<u64> {
        self.address..self.address.saturating_add(self.size)
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Symtab {
    pub symoff: u32,
    pub nsyms: u32,
    pub stroff: u32,
    pub strsize: u32,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Dysymtab {
    pub ilocalsym: u32,
    pub nlocalsym: u32,
    pub iextdefsym: u32,
    pub nextdefsym: u32,
    pub iundefsym: u32,
    pub nundefsym: u32,
    pub indirectsymoff: u32,
    pub nindirectsyms: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct DylibReference {
    pub name: String,
    pub command: &'static str,
}

/// The parsed load commands of one cache image.
#[derive(Debug, Clone, Serialize)]
pub struct ImageLayout {
    pub index: u64,
    pub address: u64,
    pub path: Option<String>,
    pub is_64: bool,
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub file_type: u32,
    pub flags: u32,
    pub uuid: Option<String>,
    pub install_name: Option<String>,
    pub segments: Vec<ImageSegment>,
    pub sections: Vec<ImageSection>,
    pub symtab: Option<Symtab>,
    pub dysymtab: Option<Dysymtab>,
    /// Linkedit file offset and size of the export trie.
    pub exports_trie: Option<(u32, u32)>,
    pub function_starts: Option<(u32, u32)>,
    /// Dependent libraries in load-command order; ordinal `n` is entry `n-1`.
    pub dylibs: Vec<DylibReference>,
    pub issues: Vec<String>,
}

impl ImageLayout {
    /// The VM address of linkedit data at a cache file offset.
    pub fn linkedit_address(&self, offset: u64, size: u64) -> Result<u64> {
        let linkedit = self
            .segments
            .iter()
            .find(|segment| segment.name == "__LINKEDIT")
            .context("image has no __LINKEDIT segment")?;
        let delta = offset
            .checked_sub(linkedit.file_offset)
            .context("linkedit offset precedes __LINKEDIT")?;
        ensure!(
            delta
                .checked_add(size)
                .is_some_and(|end| end <= linkedit.vm_size.max(linkedit.file_size)),
            "linkedit data lies outside __LINKEDIT"
        );
        Ok(linkedit.address + delta)
    }

    pub fn basename(&self) -> String {
        let path = self
            .install_name
            .as_deref()
            .or(self.path.as_deref())
            .unwrap_or("?");
        path.rsplit('/').next().unwrap_or(path).to_owned()
    }

    pub fn code_sections(&self) -> impl Iterator<Item = &ImageSection> {
        self.sections.iter().filter(|section| section.is_code())
    }

    pub fn section_at(&self, address: u64) -> Option<&ImageSection> {
        self.sections
            .iter()
            .find(|section| section.range().contains(&address))
    }

    /// Whether `address` lies in one of this image's segments.
    pub fn contains(&self, address: u64) -> bool {
        self.segments.iter().any(|segment| {
            segment.name != "__LINKEDIT"
                && address
                    .checked_sub(segment.address)
                    .is_some_and(|delta| delta < segment.vm_size)
        })
    }

    pub fn text_range(&self) -> Option<Range<u64>> {
        self.segments
            .iter()
            .find(|segment| segment.name == "__TEXT")
            .map(|segment| segment.address..segment.address.saturating_add(segment.vm_size))
    }
}

fn name16(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn lc_str(command: &[u8]) -> Option<String> {
    let offset = le_u32(command, 8)? as usize;
    let bytes = command.get(offset..)?;
    let end = bytes.iter().position(|byte| *byte == 0)?;
    String::from_utf8(bytes[..end].to_vec()).ok()
}

/// Parse the image at an image table index.
pub fn parse_image(files: &DyldFiles, index: u64) -> Result<ImageLayout> {
    let image = files.image(index)?;
    parse_at(files, index, image.address, image.path)
}

/// Parse the Mach-O header and load commands at a VM address.
pub fn parse_at(
    files: &DyldFiles,
    index: u64,
    address: u64,
    path: Option<String>,
) -> Result<ImageLayout> {
    let mut header = [0; 32];
    files
        .read_vm(address, &mut header[..28])
        .context("image header is not mapped by the available cache files")?;
    let magic = le_u32(&header, 0).unwrap_or(0);
    let is_64 = match magic {
        0xfeed_facf => true,
        0xfeed_face => false,
        _ => bail!("image {index} at 0x{address:x} has no little-endian Mach-O signature"),
    };
    let header_size = if is_64 { 32 } else { 28 };
    if is_64 {
        files.read_vm(address, &mut header)?;
    }
    if files.architecture == crate::dyld_cache::ARM64E_X1 {
        ensure!(
            is_64
                && crate::dyld_cache::x1_cpu(
                    le_u32(&header, 4).unwrap_or(0),
                    le_u32(&header, 8).unwrap_or(0)
                ),
            "image {index} Mach-O architecture disagrees with the arm64e.x1 cache"
        );
    }
    let command_count = le_u32(&header, 16).unwrap_or(0) as usize;
    let command_bytes = le_u32(&header, 20).unwrap_or(0) as usize;
    ensure!(
        command_count <= MAX_COMMANDS && command_bytes <= MAX_COMMAND_BYTES,
        "image {index} load commands exceed the inspection limit"
    );
    let commands = files.read_vm_vec(address + header_size, command_bytes)?;
    let mut layout = ImageLayout {
        index,
        address,
        path,
        is_64,
        cpu_type: le_u32(&header, 4).unwrap_or(0),
        cpu_subtype: le_u32(&header, 8).unwrap_or(0),
        file_type: le_u32(&header, 12).unwrap_or(0),
        flags: le_u32(&header, 24).unwrap_or(0),
        uuid: None,
        install_name: None,
        segments: Vec::new(),
        sections: Vec::new(),
        symtab: None,
        dysymtab: None,
        exports_trie: None,
        function_starts: None,
        dylibs: Vec::new(),
        issues: Vec::new(),
    };
    let mut offset = 0;
    for _ in 0..command_count {
        let (Some(command), Some(size)) =
            (le_u32(&commands, offset), le_u32(&commands, offset + 4))
        else {
            layout.issues.push("truncated load command".to_owned());
            break;
        };
        let size = size as usize;
        if size < 8 || offset + size > commands.len() {
            layout.issues.push("invalid load command size".to_owned());
            break;
        }
        let body = &commands[offset..offset + size];
        match command {
            LC_SEGMENT_64 | LC_SEGMENT => {
                let wide = command == LC_SEGMENT_64;
                let word = |at: usize| {
                    if wide {
                        le_u64(body, at)
                    } else {
                        le_u32(body, at).map(u64::from)
                    }
                };
                let w = if wide { 8 } else { 4 };
                let (Some(vmaddr), Some(vmsize), Some(fileoff), Some(filesize)) =
                    (word(24), word(24 + w), word(24 + 2 * w), word(24 + 3 * w))
                else {
                    layout.issues.push("truncated segment command".to_owned());
                    break;
                };
                let fields = 24 + 4 * w;
                let prot = le_u32(body, fields + 4).unwrap_or(0);
                let nsects = le_u32(body, fields + 8).unwrap_or(0) as usize;
                let segment_name = name16(&body[8..24]);
                let (fixed, width) = if wide { (72, 80) } else { (56, 68) };
                if fixed + nsects.saturating_mul(width) > body.len() {
                    layout.issues.push(format!(
                        "segment {segment_name} declares more sections than its command holds"
                    ));
                } else {
                    for section in body[fixed..fixed + nsects * width].chunks_exact(width) {
                        if layout.sections.len() >= MAX_SECTIONS {
                            layout
                                .issues
                                .push("section count exceeds the inspection limit".to_owned());
                            break;
                        }
                        let (addr, size, rest) = if wide {
                            (le_u64(section, 32), le_u64(section, 40), 48)
                        } else {
                            (
                                le_u32(section, 32).map(u64::from),
                                le_u32(section, 36).map(u64::from),
                                40,
                            )
                        };
                        layout.sections.push(ImageSection {
                            segment: name16(&section[16..32]),
                            name: name16(&section[..16]),
                            address: addr.unwrap_or(0),
                            size: size.unwrap_or(0),
                            flags: le_u32(section, rest + 16).unwrap_or(0),
                            reserved1: le_u32(section, rest + 20).unwrap_or(0),
                            reserved2: le_u32(section, rest + 24).unwrap_or(0),
                        });
                    }
                }
                layout.segments.push(ImageSegment {
                    name: segment_name,
                    address: vmaddr,
                    vm_size: vmsize,
                    file_offset: fileoff,
                    file_size: filesize,
                    initial_protection: prot,
                });
            }
            LC_SYMTAB => {
                layout.symtab = Some(Symtab {
                    symoff: le_u32(body, 8).unwrap_or(0),
                    nsyms: le_u32(body, 12).unwrap_or(0),
                    stroff: le_u32(body, 16).unwrap_or(0),
                    strsize: le_u32(body, 20).unwrap_or(0),
                });
            }
            LC_DYSYMTAB => {
                let field = |at| le_u32(body, at).unwrap_or(0);
                layout.dysymtab = Some(Dysymtab {
                    ilocalsym: field(8),
                    nlocalsym: field(12),
                    iextdefsym: field(16),
                    nextdefsym: field(20),
                    iundefsym: field(24),
                    nundefsym: field(28),
                    indirectsymoff: field(56),
                    nindirectsyms: field(60),
                });
            }
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                let export = (le_u32(body, 40).unwrap_or(0), le_u32(body, 44).unwrap_or(0));
                if export.1 != 0 && layout.exports_trie.is_none() {
                    layout.exports_trie = Some(export);
                }
            }
            LC_DYLD_EXPORTS_TRIE => {
                let export = (le_u32(body, 8).unwrap_or(0), le_u32(body, 12).unwrap_or(0));
                if export.1 != 0 {
                    layout.exports_trie = Some(export);
                }
            }
            LC_FUNCTION_STARTS => {
                layout.function_starts =
                    Some((le_u32(body, 8).unwrap_or(0), le_u32(body, 12).unwrap_or(0)));
            }
            LC_ID_DYLIB => layout.install_name = lc_str(body),
            LC_UUID => {
                layout.uuid = body.get(8..24).map(crate::dyld_reader::format_uuid);
            }
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LAZY_LOAD_DYLIB
            | LC_LOAD_UPWARD_DYLIB => {
                if layout.dylibs.len() < MAX_DYLIBS {
                    layout.dylibs.push(DylibReference {
                        name: lc_str(body).unwrap_or_default(),
                        command: match command {
                            LC_LOAD_DYLIB => "load",
                            LC_LOAD_WEAK_DYLIB => "weak",
                            LC_REEXPORT_DYLIB => "reexport",
                            LC_LAZY_LOAD_DYLIB => "lazy",
                            _ => "upward",
                        },
                    });
                }
            }
            _ => {}
        }
        offset += size;
    }
    Ok(layout)
}

/// Decode LC_FUNCTION_STARTS: ULEB128 deltas from the image's `__TEXT`.
pub fn function_starts(files: &DyldFiles, layout: &ImageLayout, max: usize) -> Result<Vec<u64>> {
    let Some((offset, size)) = layout.function_starts else {
        return Ok(Vec::new());
    };
    ensure!(size <= 16 << 20, "LC_FUNCTION_STARTS exceeds 16 MiB");
    let address = layout.linkedit_address(u64::from(offset), u64::from(size))?;
    let bytes = files.read_vm_vec(address, size as usize)?;
    let mut starts = Vec::new();
    let mut cursor = 0;
    let mut current = layout
        .text_range()
        .map_or(layout.address, |range| range.start);
    while cursor < bytes.len() && starts.len() < max {
        let (delta, used) = read_uleb(&bytes[cursor..]).context("invalid function starts")?;
        cursor += used;
        if delta == 0 {
            break;
        }
        current = current
            .checked_add(delta)
            .context("function start overflow")?;
        starts.push(current);
    }
    Ok(starts)
}

/// Read one ULEB128 value: `(value, bytes used)`.
pub fn read_uleb(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0_u64;
    let mut shift = 0;
    for (index, byte) in bytes.iter().enumerate() {
        if shift >= 64 {
            return None;
        }
        let low = u64::from(byte & 0x7f);
        if shift == 63 && low > 1 {
            return None;
        }
        value |= low << shift;
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
        shift += 7;
    }
    None
}
