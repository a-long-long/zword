//! The SELF wrapper and the ELF headers of a Vita module: headers and
//! segment bytes, before any relocation.
//!
//! # The SELF header
//!
//! All fields are little-endian. The specification the rest of the module
//! follows does not describe this header; the offsets and the values below
//! are those of the VitaSDK toolchain (`self.h:8-28`, `75-80`,
//! `vita-make-fself.c:151-169`), and one of its test files is read by them:
//!
//! | Offset | Size | Field |
//! | --- | --- | --- |
//! | 0x00 | 4 | magic `SCE\0` |
//! | 0x04 | 4 | version, 3 |
//! | 0x08 | 2 | SDK type |
//! | 0x0a | 2 | header type, 1 for a SELF |
//! | 0x0c | 4 | metadata offset |
//! | 0x10 | 8 | header length |
//! | 0x18 | 8 | size of the ELF file |
//! | 0x20 | 8 | size of the SELF file |
//! | 0x38 | 8 | offset of the application information |
//! | 0x40 | 8 | offset of the ELF header |
//! | 0x48 | 8 | offset of the program headers |
//! | 0x50 | 8 | offset of the section headers |
//! | 0x58 | 8 | offset of the segment information |
//!
//! The segment information is one 32-byte row per program header: offset in
//! the SELF, stored length, compression (1 stored, 2 zlib) and encryption
//! (1 encrypted, 2 plain), 8 bytes each. Any other value of the last two is
//! refused, never guessed. The ELF header and the program headers are read
//! at the offsets the SELF header gives.

use std::borrow::Cow;
use std::io::Read as _;

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use super::{
    ET_SCE_EXEC, ET_SCE_RELEXEC, Kind, MAX_IMAGE_BYTES, MAX_INPUT_BYTES, MAX_SEGMENTS,
    elf_type_name, probe, slice, u16_at, u32_at, u64_at, unsupported,
};

pub const SELF_VERSION: u32 = 3;
pub const SELF_HEADER_TYPE: u16 = 1;
const SELF_HEADER_BYTES: usize = 0x80;
const SEGMENT_INFO_BYTES: u64 = 0x20;
const ELF_HEADER_BYTES: u64 = 52;
const PROGRAM_HEADER_BYTES: u64 = 32;
pub const PT_LOAD: u32 = 1;
pub const PT_SCE_RELA: u32 = 0x6000_0000;

#[derive(Debug, Clone, Serialize)]
pub struct SelfHeader {
    pub version: u32,
    pub sdk_type: u16,
    pub header_type: u16,
    pub header_length: u64,
    pub elf_file_size: u64,
    pub self_file_size: u64,
    pub elf_header_offset: u64,
    pub program_header_offset: u64,
    pub segment_info_offset: u64,
    pub segments: Vec<SegmentInfo>,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct SegmentInfo {
    /// Program header the row belongs to.
    pub index: usize,
    pub file_offset: u64,
    pub stored_length: u64,
    /// `stored`, `zlib` or `unknown`.
    pub compression: &'static str,
    /// `encrypted`, `plain` or `unknown`.
    pub encryption: &'static str,
    pub compression_value: u64,
    pub encryption_value: u64,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct ElfHeader {
    pub elf_type: u16,
    pub elf_type_name: &'static str,
    pub machine: u16,
    pub entry: u32,
    pub flags: u32,
    #[serde(skip)]
    pub section_offset: u32,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct ProgramHeader {
    pub index: usize,
    pub segment_type: u32,
    pub type_name: &'static str,
    pub elf_offset: u32,
    pub address: u32,
    pub physical_address: u32,
    pub file_size: u32,
    pub memory_size: u32,
    pub flags: u32,
    pub align: u32,
}

/// The headers of a Vita file: enough to say what it is, encrypted or not.
#[derive(Debug, Clone)]
pub struct Headers {
    pub kind: Kind,
    pub self_header: Option<SelfHeader>,
    pub elf: ElfHeader,
    pub programs: Vec<ProgramHeader>,
}

fn segment_type_name(value: u32) -> &'static str {
    match value {
        0 => "PT_NULL",
        PT_LOAD => "PT_LOAD",
        PT_SCE_RELA => "PT_SCE_RELA",
        0x6fff_ff00 => "PT_SCE_COMMENT",
        0x6fff_ff01 => "PT_SCE_VERSION",
        0x7000_0001 => "PT_ARM_EXIDX",
        _ => "unknown",
    }
}

fn self_header(bytes: &[u8]) -> Result<SelfHeader> {
    ensure!(
        bytes.len() >= SELF_HEADER_BYTES,
        "the SELF header is truncated ({} of {SELF_HEADER_BYTES} bytes)",
        bytes.len()
    );
    Ok(SelfHeader {
        version: u32_at(bytes, 4)?,
        sdk_type: u16_at(bytes, 8)?,
        header_type: u16_at(bytes, 0xa)?,
        header_length: u64_at(bytes, 0x10)?,
        elf_file_size: u64_at(bytes, 0x18)?,
        self_file_size: u64_at(bytes, 0x20)?,
        elf_header_offset: u64_at(bytes, 0x40)?,
        program_header_offset: u64_at(bytes, 0x48)?,
        segment_info_offset: u64_at(bytes, 0x58)?,
        segments: Vec::new(),
    })
}

impl Headers {
    /// Read the headers of a Vita file. No segment byte is read.
    pub fn read(bytes: &[u8]) -> Result<Self> {
        let kind = probe(bytes).context("not a PlayStation Vita SELF or SCE ELF")?;
        let mut wrapper = match kind {
            Kind::SelfFile => Some(self_header(bytes)?),
            Kind::Elf => None,
        };
        let at = wrapper
            .as_ref()
            .map_or(0, |header| header.elf_header_offset);
        let header = slice(bytes, at, ELF_HEADER_BYTES, "the ELF header")?;
        ensure!(
            wrapper.is_none() || header[..4] == *b"\x7fELF",
            "the SELF header names 0x{at:x} as the ELF header, which is not one"
        );
        ensure!(
            header[4..6] == [1, 1],
            "the ELF in the SELF is not little-endian ELF32"
        );
        let elf_type = u16_at(header, 16)?;
        let elf = ElfHeader {
            elf_type,
            elf_type_name: elf_type_name(elf_type).unwrap_or("unknown"),
            machine: u16_at(header, 18)?,
            entry: u32_at(header, 24)?,
            flags: u32_at(header, 36)?,
            section_offset: u32_at(header, 32)?,
        };
        let (entry_size, count) = (u16_at(header, 42)?, usize::from(u16_at(header, 44)?));
        ensure!(
            u64::from(entry_size) == PROGRAM_HEADER_BYTES && (1..=MAX_SEGMENTS).contains(&count),
            "{count} program headers of {entry_size} bytes (1 to {MAX_SEGMENTS} of \
             {PROGRAM_HEADER_BYTES} are read)"
        );
        let table = slice(
            bytes,
            wrapper
                .as_ref()
                .map_or(u64::from(u32_at(header, 28)?), |header| {
                    header.program_header_offset
                }),
            count as u64 * PROGRAM_HEADER_BYTES,
            "the program header table",
        )?;
        let mut programs = Vec::with_capacity(count);
        for index in 0..count {
            let word = |field: u64| u32_at(table, index as u64 * PROGRAM_HEADER_BYTES + field * 4);
            programs.push(ProgramHeader {
                index,
                segment_type: word(0)?,
                type_name: segment_type_name(word(0)?),
                elf_offset: word(1)?,
                address: word(2)?,
                physical_address: word(3)?,
                file_size: word(4)?,
                memory_size: word(5)?,
                flags: word(6)?,
                align: word(7)?,
            });
        }
        if let Some(wrapper) = &mut wrapper {
            let table = slice(
                bytes,
                wrapper.segment_info_offset,
                count as u64 * SEGMENT_INFO_BYTES,
                "the segment information table",
            )?;
            for index in 0..count {
                let word =
                    |field: u64| u64_at(table, index as u64 * SEGMENT_INFO_BYTES + field * 8);
                let (compression, encryption) = (word(2)?, word(3)?);
                wrapper.segments.push(SegmentInfo {
                    index,
                    file_offset: word(0)?,
                    stored_length: word(1)?,
                    compression: match compression {
                        1 => "stored",
                        2 => "zlib",
                        _ => "unknown",
                    },
                    encryption: match encryption {
                        1 => "encrypted",
                        2 => "plain",
                        _ => "unknown",
                    },
                    compression_value: compression,
                    encryption_value: encryption,
                });
            }
        }
        Ok(Self {
            kind,
            self_header: wrapper,
            elf,
            programs,
        })
    }

    /// Whether the segment information marks a segment as encrypted.
    pub fn encrypted(&self) -> bool {
        self.self_header.as_ref().is_some_and(|header| {
            header
                .segments
                .iter()
                .any(|segment| segment.encryption == "encrypted")
        })
    }

    /// Why this file is not loaded, when it is one zword recognizes and
    /// does not read code from.
    pub fn unsupported_reason(&self) -> Option<String> {
        if self.encrypted() {
            return Some(
                "this PlayStation Vita SELF is encrypted: its segment information marks \
                 segments as encrypted, so the file holds no readable code. zword does not \
                 decrypt SELF files; only unencrypted ones are analyzed"
                    .to_owned(),
            );
        }
        if let Some(segment) = self.self_header.iter().flat_map(|h| &h.segments).find(|s| {
            s.encryption == "unknown" || (s.compression == "unknown" && s.stored_length != 0)
        }) {
            return Some(format!(
                "this PlayStation Vita SELF stores segment {} with encryption value {} and \
                 compression value {}, which zword does not know, so its bytes are not read",
                segment.index, segment.encryption_value, segment.compression_value
            ));
        }
        if self.elf.machine != super::EM_ARM {
            return Some(format!(
                "this PlayStation Vita SELF holds code for ELF machine 0x{:04x}{}, not for ARM: \
                 zword does not read it",
                self.elf.machine,
                // `vita-make-fself.c:247-253`.
                if self.elf.machine == 0xf00d {
                    " (the security processor's modules)"
                } else {
                    ""
                }
            ));
        }
        (!matches!(self.elf.elf_type, ET_SCE_EXEC | ET_SCE_RELEXEC)).then(|| {
            format!(
                "PlayStation Vita ELF of type 0x{:04x} ({}): zword loads ET_SCE_EXEC and \
                 ET_SCE_RELEXEC modules only",
                self.elf.elf_type, self.elf.elf_type_name
            )
        })
    }
}

/// The bytes of one program segment.
pub struct Segment<'a> {
    pub header: ProgramHeader,
    /// `p_filesz` bytes, inflated when the SELF stores them compressed.
    pub data: Cow<'a, [u8]>,
    /// Offset of `data` in the input; `None` when it was inflated.
    pub input_offset: Option<u64>,
}

/// The loadable and relocation segments of an unencrypted module.
pub struct Contents<'a> {
    pub headers: Headers,
    /// By program header index; other segment types hold no bytes.
    pub segments: Vec<Option<Segment<'a>>>,
    pub notes: Vec<String>,
}

impl<'a> Contents<'a> {
    pub fn read(bytes: &'a [u8]) -> Result<Self> {
        ensure!(
            bytes.len() as u64 <= MAX_INPUT_BYTES,
            "the module is larger than {} MiB",
            MAX_INPUT_BYTES >> 20
        );
        let headers = Headers::read(bytes)?;
        if let Some(reason) = headers.unsupported_reason() {
            return Err(unsupported(reason));
        }
        // The declared sizes are bounded before a byte is inflated.
        let wanted = |header: &ProgramHeader| matches!(header.segment_type, PT_LOAD | PT_SCE_RELA);
        let total: u64 = headers
            .programs
            .iter()
            .filter(|header| wanted(header))
            .map(|header| u64::from(header.file_size))
            .sum();
        ensure!(
            total <= MAX_IMAGE_BYTES,
            "the segments declare {total} bytes; zword loads modules of at most {} MiB",
            MAX_IMAGE_BYTES >> 20
        );
        let mut notes = Vec::new();
        let mut segments = Vec::with_capacity(headers.programs.len());
        for header in &headers.programs {
            if !wanted(header) {
                segments.push(None);
                continue;
            }
            let size = u64::from(header.file_size);
            if header.segment_type == PT_LOAD {
                ensure!(
                    header.memory_size >= header.file_size,
                    "segment {} is larger in the file than in memory",
                    header.index
                );
            }
            let what = format!("segment {}", header.index);
            let info = headers
                .self_header
                .as_ref()
                .map(|wrapper| wrapper.segments[header.index]);
            let (data, input_offset) = match info {
                _ if size == 0 => (Cow::Borrowed(&[][..]), None),
                None => {
                    let offset = u64::from(header.elf_offset);
                    (
                        Cow::Borrowed(slice(bytes, offset, size, &what)?),
                        Some(offset),
                    )
                }
                Some(info) if info.compression == "stored" => {
                    let padding = info.stored_length.checked_sub(size);
                    ensure!(
                        padding.is_some_and(|length| length == 0
                            || is_padding(bytes, info.file_offset.saturating_add(size), length)),
                        "{what} is stored uncompressed in {} bytes, but the ELF declares {size}",
                        info.stored_length
                    );
                    (
                        Cow::Borrowed(slice(bytes, info.file_offset, size, &what)?),
                        Some(info.file_offset),
                    )
                }
                Some(info) => {
                    let stored = slice(bytes, info.file_offset, info.stored_length, &what)?;
                    let (data, used) =
                        inflate(stored, size).with_context(|| format!("inflating {what}"))?;
                    let rest = stored.len() as u64 - used;
                    if rest != 0 && !is_padding(stored, used, rest) {
                        notes.push(format!(
                            "{what}: {} bytes follow its zlib stream and were not used",
                            rest
                        ));
                    }
                    (Cow::Owned(data), None)
                }
            };
            segments.push(Some(Segment {
                header: *header,
                data,
                input_offset,
            }));
        }
        Ok(Self {
            headers,
            segments,
            notes,
        })
    }
}

/// Whether the bytes are what `vita-make-fself` fills a segment up to a
/// multiple of 4 with, and counts in its stored length
/// (`vita-make-fself.c:345-354`): up to three zeros.
fn is_padding(bytes: &[u8], start: u64, length: u64) -> bool {
    length <= 3 && slice(bytes, start, length, "").is_ok_and(|rest| rest.iter().all(|&b| b == 0))
}

/// Inflate a zlib stream that must hold exactly `size` bytes. The output is
/// allocated once: the declared size, or what `stored` can inflate to when
/// that is less (Deflate expands by at most 1032:1). Returns the bytes and
/// how many stored bytes the stream took.
fn inflate(stored: &[u8], size: u64) -> Result<(Vec<u8>, u64)> {
    const MAX_RATIO: u64 = 1032;
    let mut decoder = flate2::bufread::ZlibDecoder::new(stored);
    let mut out = Vec::new();
    let reachable = (stored.len() as u64).saturating_mul(MAX_RATIO);
    out.try_reserve_exact(usize::try_from(size.min(reachable))?)?;
    let mut chunk = [0_u8; 64 * 1024];
    loop {
        let read = decoder
            .read(&mut chunk)
            .context("the zlib stream is damaged")?;
        if read == 0 {
            break;
        }
        if out.len() as u64 + read as u64 > size {
            bail!("the zlib stream holds more than the {size} bytes the ELF declares");
        }
        out.extend_from_slice(&chunk[..read]);
    }
    ensure!(
        out.len() as u64 == size,
        "the zlib stream holds {} bytes, but the ELF declares {size}",
        out.len()
    );
    Ok((out, decoder.total_in()))
}
