//! Where an address lives in a thin ELF, PE or Mach-O file, and which file
//! ranges a patch must not touch.
//!
//! An independent, bounded reading of the headers of the stored input
//! itself (not zword's image view): load segments or sections with their
//! file offsets, the header area, PE checksum and certificate table, Mach-O
//! code signature and encryption, ELF compressed sections and UPX packing.
//! Every count and offset is bounded by the file; malformed headers are an
//! error with the reason, never a panic.

use super::asm::Arch;

/// At most this many segments or sections are read.
const MAX_MAPPINGS: usize = 4096;
/// At most this many Mach-O load commands are read.
const MAX_LOAD_COMMANDS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Elf,
    Pe,
    MachO,
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            Self::Elf => "elf",
            Self::Pe => "pe",
            Self::MachO => "macho",
        }
    }
}

/// File-backed bytes mapped at an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub name: String,
    pub address: u64,
    pub file_offset: u64,
    /// File-backed size (bytes past it are zero-fill and cannot be patched).
    pub size: u64,
    pub executable: bool,
}

/// A file range no patch may touch, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub file_offset: u64,
    pub size: u64,
    /// `header`, `signature`, `encrypted`, `compressed`.
    pub kind: &'static str,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeInfo {
    pub checksum_offset: u64,
    pub checksum: u32,
    /// The certificate table (file offset, size), when present.
    pub certificates: Option<(u64, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub format: Format,
    pub arch: Option<Arch>,
    /// The machine as the header names it.
    pub machine: String,
    pub mappings: Vec<Mapping>,
    pub refused: Vec<Refused>,
    pub pe: Option<PeInfo>,
    /// Mach-O `LC_CODE_SIGNATURE` (file offset, size).
    pub code_signature: Option<(u64, u64)>,
    pub file_size: u64,
}

/// Where a patch range is in the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    pub file_offset: u64,
    pub mapping: String,
    pub executable: bool,
}

fn read<const N: usize>(bytes: &[u8], at: u64) -> Result<[u8; N], String> {
    let start = usize::try_from(at).map_err(|_| "offset out of range".to_owned())?;
    let end = start
        .checked_add(N)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| format!("the header reads past the end of the file at {at:#x}"))?;
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[start..end]);
    Ok(out)
}

struct Reader<'a> {
    bytes: &'a [u8],
    big: bool,
}

impl Reader<'_> {
    fn u16(&self, at: u64) -> Result<u16, String> {
        let raw = read::<2>(self.bytes, at)?;
        Ok(if self.big {
            u16::from_be_bytes(raw)
        } else {
            u16::from_le_bytes(raw)
        })
    }
    fn u32(&self, at: u64) -> Result<u32, String> {
        let raw = read::<4>(self.bytes, at)?;
        Ok(if self.big {
            u32::from_be_bytes(raw)
        } else {
            u32::from_le_bytes(raw)
        })
    }
    fn u64(&self, at: u64) -> Result<u64, String> {
        let raw = read::<8>(self.bytes, at)?;
        Ok(if self.big {
            u64::from_be_bytes(raw)
        } else {
            u64::from_le_bytes(raw)
        })
    }
}

/// Read the layout of a thin ELF, PE or Mach-O file. `Err` names what the
/// file is instead, or which header is malformed.
pub fn parse(bytes: &[u8]) -> Result<Layout, String> {
    if bytes.starts_with(b"\x7fELF") {
        return elf(bytes);
    }
    if bytes.starts_with(b"MZ") {
        return pe(bytes);
    }
    if bytes.len() >= 4 {
        let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        match magic {
            0xfeedfacf | 0xfeedface => return macho(bytes, false),
            0xcffaedfe | 0xcefaedfe => return macho(bytes, true),
            0xbebafeca | 0xbfbafeca => {
                return Err(
                    "a fat (universal) Mach-O: patch one slice extracted as its own file \
                            (lipo -thin), not the container"
                        .into(),
                );
            }
            _ => {}
        }
    }
    Err(
        "not a thin ELF, PE or Mach-O file: patching works on executables and libraries \
         imported as files, not on containers, archives, caches or firmware images"
            .into(),
    )
}

fn upx(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(0x1000)]
        .windows(4)
        .any(|window| window == b"UPX!")
}

fn elf(bytes: &[u8]) -> Result<Layout, String> {
    let class = *bytes.get(4).ok_or("truncated ELF header")?;
    let data = *bytes.get(5).ok_or("truncated ELF header")?;
    let wide = match class {
        1 => false,
        2 => true,
        _ => return Err(format!("ELF class {class} is not 32 or 64 bits")),
    };
    let r = Reader {
        bytes,
        big: match data {
            1 => false,
            2 => true,
            _ => {
                return Err(format!(
                    "ELF data encoding {data} is not little or big endian"
                ));
            }
        },
    };
    let machine = r.u16(18)?;
    let (phoff, shoff, ehsize, phentsize, phnum, shentsize, shnum) = if wide {
        (
            r.u64(32)?,
            r.u64(40)?,
            r.u16(52)?,
            r.u16(54)?,
            r.u16(56)?,
            r.u16(58)?,
            r.u16(60)?,
        )
    } else {
        (
            u64::from(r.u32(28)?),
            u64::from(r.u32(32)?),
            r.u16(40)?,
            r.u16(42)?,
            r.u16(44)?,
            r.u16(46)?,
            r.u16(48)?,
        )
    };
    let file_size = bytes.len() as u64;
    let mut mappings = Vec::new();
    let mut refused = Vec::new();
    let header_end = u64::from(ehsize);
    refused.push(Refused {
        file_offset: 0,
        size: header_end.max(1),
        kind: "header",
        reason: "the ELF file header".into(),
    });
    if phnum as usize > MAX_MAPPINGS || shnum as usize > MAX_MAPPINGS {
        return Err("more than 4096 program or section headers".into());
    }
    if phnum > 0 {
        let table = u64::from(phentsize) * u64::from(phnum);
        if phoff.checked_add(table).is_none_or(|end| end > file_size) {
            return Err("the program header table lies past the end of the file".into());
        }
        refused.push(Refused {
            file_offset: phoff,
            size: table,
            kind: "header",
            reason: "the ELF program header table".into(),
        });
    }
    for index in 0..u64::from(phnum) {
        let at = phoff + index * u64::from(phentsize);
        let kind = r.u32(at)?;
        if kind != 1 {
            continue; // PT_LOAD only
        }
        let (flags, offset, vaddr, filesz) = if wide {
            (
                r.u32(at + 4)?,
                r.u64(at + 8)?,
                r.u64(at + 16)?,
                r.u64(at + 32)?,
            )
        } else {
            (
                r.u32(at + 24)?,
                u64::from(r.u32(at + 4)?),
                u64::from(r.u32(at + 8)?),
                u64::from(r.u32(at + 16)?),
            )
        };
        // The offset of a segment without file bytes may lie behind the end.
        if filesz != 0 && offset.checked_add(filesz).is_none_or(|end| end > file_size) {
            return Err(format!(
                "load segment {index} lies past the end of the file"
            ));
        }
        mappings.push(Mapping {
            name: format!("PT_LOAD[{index}]"),
            address: vaddr,
            file_offset: offset,
            size: filesz,
            executable: flags & 1 != 0,
        });
    }
    if shnum > 0 && shoff != 0 {
        let table = u64::from(shentsize) * u64::from(shnum);
        if shoff.checked_add(table).is_none_or(|end| end > file_size) {
            return Err("the section header table lies past the end of the file".into());
        }
        refused.push(Refused {
            file_offset: shoff,
            size: table,
            kind: "header",
            reason: "the ELF section header table".into(),
        });
        for index in 0..u64::from(shnum) {
            let at = shoff + index * u64::from(shentsize);
            let (kind, flags, offset, size) = if wide {
                (
                    r.u32(at + 4)?,
                    r.u64(at + 8)?,
                    r.u64(at + 24)?,
                    r.u64(at + 32)?,
                )
            } else {
                (
                    r.u32(at + 4)?,
                    u64::from(r.u32(at + 8)?),
                    u64::from(r.u32(at + 16)?),
                    u64::from(r.u32(at + 20)?),
                )
            };
            // SHF_COMPRESSED, not SHT_NOBITS.
            if flags & 0x800 != 0 && kind != 8 {
                refused.push(Refused {
                    file_offset: offset,
                    size,
                    kind: "compressed",
                    reason: format!(
                        "ELF section {index} is compressed (SHF_COMPRESSED): its file bytes are \
                         not the bytes the program sees"
                    ),
                });
            }
        }
    }
    if upx(bytes) {
        for mapping in &mappings {
            refused.push(Refused {
                file_offset: mapping.file_offset,
                size: mapping.size,
                kind: "compressed",
                reason: "UPX-packed: the code on disk is compressed and unpacked at run time"
                    .into(),
            });
        }
    }
    let arch = match machine {
        62 => Some(Arch::X86_64),
        183 => Some(Arch::Aarch64),
        _ => None,
    };
    Ok(Layout {
        format: Format::Elf,
        arch,
        machine: format!("e_machine {machine}"),
        mappings,
        refused,
        pe: None,
        code_signature: None,
        file_size,
    })
}

fn pe(bytes: &[u8]) -> Result<Layout, String> {
    let r = Reader { bytes, big: false };
    let pe_offset = u64::from(r.u32(0x3c)?);
    if read::<4>(bytes, pe_offset)? != *b"PE\0\0" {
        return Err("MZ file without a PE signature (DOS or other executable)".into());
    }
    let coff = pe_offset + 4;
    let machine = r.u16(coff)?;
    let sections = u64::from(r.u16(coff + 2)?);
    let optional_size = u64::from(r.u16(coff + 16)?);
    let optional = coff + 20;
    let magic = r.u16(optional)?;
    let (image_base, directories_at, directory_count_at) = match magic {
        0x20b => (r.u64(optional + 24)?, optional + 112, optional + 108),
        0x10b => (
            u64::from(r.u32(optional + 28)?),
            optional + 96,
            optional + 92,
        ),
        _ => {
            return Err(format!(
                "PE optional header magic {magic:#x} is not PE32 or PE32+"
            ));
        }
    };
    let size_of_headers = u64::from(r.u32(optional + 60)?);
    let checksum_offset = optional + 64;
    let checksum = r.u32(checksum_offset)?;
    let directory_count = u64::from(r.u32(directory_count_at)?).min(16);
    let certificates = if directory_count > 4 {
        let offset = u64::from(r.u32(directories_at + 4 * 8)?);
        let size = u64::from(r.u32(directories_at + 4 * 8 + 4)?);
        (offset != 0 && size != 0).then_some((offset, size))
    } else {
        None
    };
    if sections as usize > MAX_MAPPINGS {
        return Err("more than 4096 sections".into());
    }
    let file_size = bytes.len() as u64;
    let table = optional + optional_size;
    let mut mappings = Vec::new();
    let mut refused = vec![Refused {
        file_offset: 0,
        size: size_of_headers.max(table + sections * 40).min(file_size),
        kind: "header",
        reason: "the PE headers and section table".into(),
    }];
    let mut packed = false;
    for index in 0..sections {
        let at = table + index * 40;
        let raw_name = read::<8>(bytes, at)?;
        let name: String = raw_name
            .iter()
            .take_while(|byte| **byte != 0)
            .map(|byte| char::from(*byte))
            .collect();
        let virtual_size = u64::from(r.u32(at + 8)?);
        let virtual_address = u64::from(r.u32(at + 12)?);
        let raw_size = u64::from(r.u32(at + 16)?);
        let raw_pointer = u64::from(r.u32(at + 20)?);
        let characteristics = r.u32(at + 36)?;
        let size = if virtual_size == 0 {
            raw_size
        } else {
            raw_size.min(virtual_size)
        };
        if raw_pointer
            .checked_add(size)
            .is_none_or(|end| end > file_size)
        {
            return Err(format!("section {name:?} lies past the end of the file"));
        }
        if name.starts_with("UPX") {
            packed = true;
        }
        mappings.push(Mapping {
            name: name.clone(),
            address: image_base.wrapping_add(virtual_address),
            file_offset: raw_pointer,
            size,
            executable: characteristics & 0x2000_0000 != 0,
        });
    }
    if packed {
        for mapping in &mappings {
            refused.push(Refused {
                file_offset: mapping.file_offset,
                size: mapping.size,
                kind: "compressed",
                reason: "UPX-packed (UPX sections): the code on disk is compressed and \
                         unpacked at run time"
                    .into(),
            });
        }
    }
    if let Some((offset, size)) = certificates {
        refused.push(Refused {
            file_offset: offset,
            size,
            kind: "signature",
            reason: "the Authenticode certificate table".into(),
        });
    }
    let arch = match machine {
        0x8664 => Some(Arch::X86_64),
        0xaa64 => Some(Arch::Aarch64),
        _ => None,
    };
    Ok(Layout {
        format: Format::Pe,
        arch,
        machine: format!("machine {machine:#06x}"),
        mappings,
        refused,
        pe: Some(PeInfo {
            checksum_offset,
            checksum,
            certificates,
        }),
        code_signature: None,
        file_size,
    })
}

fn macho(bytes: &[u8], big: bool) -> Result<Layout, String> {
    let r = Reader { bytes, big };
    let magic = r.u32(0)?;
    let wide = matches!(magic, 0xfeedfacf);
    let cputype = r.u32(4)?;
    let ncmds = u64::from(r.u32(16)?);
    let sizeofcmds = u64::from(r.u32(20)?);
    let header = if wide { 32 } else { 28 };
    let file_size = bytes.len() as u64;
    if ncmds as usize > MAX_LOAD_COMMANDS {
        return Err("more than 4096 load commands".into());
    }
    if (header + sizeofcmds) > file_size {
        return Err("the load commands lie past the end of the file".into());
    }
    let mut mappings = Vec::new();
    let mut refused = vec![Refused {
        file_offset: 0,
        size: header + sizeofcmds,
        kind: "header",
        reason: "the Mach-O header and load commands".into(),
    }];
    let mut code_signature = None;
    let mut at = header;
    let end = header + sizeofcmds;
    for _ in 0..ncmds {
        let command = r.u32(at)?;
        let size = u64::from(r.u32(at + 4)?);
        if size < 8 || at + size > end {
            return Err(format!("load command at {at:#x} has a bad size {size}"));
        }
        match command {
            // LC_SEGMENT_64 / LC_SEGMENT
            0x19 | 0x1 => {
                let wide_segment = command == 0x19;
                let name: String = read::<16>(bytes, at + 8)?
                    .iter()
                    .take_while(|byte| **byte != 0)
                    .map(|byte| char::from(*byte))
                    .collect();
                let (vmaddr, fileoff, filesize, initprot) = if wide_segment {
                    (
                        r.u64(at + 24)?,
                        r.u64(at + 40)?,
                        r.u64(at + 48)?,
                        r.u32(at + 60)?,
                    )
                } else {
                    (
                        u64::from(r.u32(at + 24)?),
                        u64::from(r.u32(at + 32)?),
                        u64::from(r.u32(at + 36)?),
                        r.u32(at + 44)?,
                    )
                };
                if fileoff
                    .checked_add(filesize)
                    .is_none_or(|end| end > file_size)
                {
                    return Err(format!("segment {name} lies past the end of the file"));
                }
                if filesize > 0 && mappings.len() < MAX_MAPPINGS {
                    mappings.push(Mapping {
                        name,
                        address: vmaddr,
                        file_offset: fileoff,
                        size: filesize,
                        executable: initprot & 4 != 0,
                    });
                }
            }
            // LC_CODE_SIGNATURE
            0x1d => {
                let offset = u64::from(r.u32(at + 8)?);
                let size = u64::from(r.u32(at + 12)?);
                code_signature = Some((offset, size));
                refused.push(Refused {
                    file_offset: offset,
                    size,
                    kind: "signature",
                    reason: "the Mach-O code signature (LC_CODE_SIGNATURE)".into(),
                });
            }
            // LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64
            0x21 | 0x2c => {
                let offset = u64::from(r.u32(at + 8)?);
                let size = u64::from(r.u32(at + 12)?);
                let id = r.u32(at + 16)?;
                if id != 0 {
                    refused.push(Refused {
                        file_offset: offset,
                        size,
                        kind: "encrypted",
                        reason: format!(
                            "encrypted by LC_ENCRYPTION_INFO (cryptid {id}): the file holds \
                             ciphertext the loader decrypts on a device"
                        ),
                    });
                }
            }
            _ => {}
        }
        at += size;
    }
    if upx(bytes) {
        for mapping in &mappings {
            refused.push(Refused {
                file_offset: mapping.file_offset,
                size: mapping.size,
                kind: "compressed",
                reason: "UPX-packed: the code on disk is compressed and unpacked at run time"
                    .into(),
            });
        }
    }
    let arch = match cputype {
        0x0100_0007 => Some(Arch::X86_64),
        0x0100_000c => Some(Arch::Aarch64),
        _ => None,
    };
    Ok(Layout {
        format: Format::MachO,
        arch,
        machine: format!("cputype {cputype:#x}"),
        mappings,
        refused,
        pe: None,
        code_signature,
        file_size,
    })
}

impl Layout {
    /// Where `length` bytes at `address` are in the file. `Err` says why
    /// they cannot be patched.
    pub fn locate(&self, address: u64, length: u64) -> Result<Located, (&'static str, String)> {
        let end = address
            .checked_add(length)
            .ok_or(("unmapped", "the range wraps the address space".to_owned()))?;
        let mapping = self
            .mappings
            .iter()
            .find(|mapping| {
                address >= mapping.address && end <= mapping.address.saturating_add(mapping.size)
            })
            .ok_or_else(|| {
                let partial = self.mappings.iter().find(|mapping| {
                    address < mapping.address.saturating_add(mapping.size) && end > mapping.address
                });
                match partial {
                    Some(mapping) => (
                        "unmapped",
                        format!(
                            "{address:#x}..{end:#x} is not wholly inside the file bytes of \
                             {} ({:#x}..{:#x}); bytes past a segment's file size are zero-fill \
                             and are not in the file",
                            mapping.name,
                            mapping.address,
                            mapping.address + mapping.size
                        ),
                    ),
                    None => (
                        "unmapped",
                        format!(
                            "{address:#x}..{end:#x} is not in the file bytes of any loaded \
                             segment"
                        ),
                    ),
                }
            })?;
        let file_offset = mapping.file_offset + (address - mapping.address);
        if let Some(refused) = self.refused.iter().find(|refused| {
            file_offset < refused.file_offset.saturating_add(refused.size)
                && file_offset + length > refused.file_offset
        }) {
            return Err((
                refused.kind,
                format!("{:#x}..{end:#x}: {}", address, refused.reason),
            ));
        }
        Ok(Located {
            file_offset,
            mapping: mapping.name.clone(),
            executable: mapping.executable,
        })
    }
}

/// The PE optional-header checksum of `bytes`, with the checksum field
/// taken as zero.
pub fn pe_checksum(bytes: &[u8], checksum_offset: u64) -> u32 {
    let mut sum: u64 = 0;
    let field = checksum_offset as usize;
    let mut at = 0usize;
    while at < bytes.len() {
        let low = bytes[at];
        let high = bytes.get(at + 1).copied().unwrap_or(0);
        let word = if at == field || at == field + 2 {
            0
        } else {
            u64::from(u16::from_le_bytes([low, high]))
        };
        sum += word;
        sum = (sum & 0xffff) + (sum >> 16);
        at += 2;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    (sum as u32 & 0xffff).wrapping_add(bytes.len() as u32)
}
