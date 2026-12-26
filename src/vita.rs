//! PlayStation Vita executables: SCE ELF modules (`.velf`, a decrypted
//! `eboot.bin`) and the SELF files that wrap them (`eboot.bin`, `.self`,
//! `.suprx`, `.skprx`), recognized by content.
//!
//! A module is a little-endian ELF32 ARM file with an `e_type` of its own.
//! It names imported and exported functions by 32-bit numbers (NIDs), not
//! by symbols, and carries relocations in a format of its own. To analyze
//! one, zword writes a derived image, as it does for a relocatable object
//! ([`crate::elf_rel`]): the segments at their addresses, with the module's
//! relocations applied, and symbols that name what the module's import and
//! export tables list ([`layout`]).
//!
//! What is observed and what is not:
//!
//! - observed: the headers, the segment bytes (inflated when the SELF
//!   stores a segment compressed), the relocation entries, the module
//!   information and the library names, NIDs and addresses of its tables;
//! - produced here: the linked values at relocation sites, the address of a
//!   module that declares none it can be read at, the code of the import
//!   stubs (a loader overwrites them too), the import slots and every
//!   symbol name (`Library_0xNID`).
//!
//! An encrypted SELF is reported as encrypted and is unsupported. zword has
//! no decryption for it.
//!
//! # Where the format facts come from
//!
//! The SCE ELF part follows the "PS Vita Open SDK Specification", version
//! 1.21 (Yifan Lu): `e_type` values, relocation entries and
//! types, module information, export and import tables, and where the module
//! information is. What it leaves open, the SELF wrapper and the way values
//! are formed were read in the sources of the VitaSDK toolchain (revision
//! b91658c1; MIT licence, no code of it is used), and are cited by file and
//! line in the submodules. No retail module was tested.

use anyhow::{Result, ensure};

pub mod container;
pub mod inspect;
pub mod layout;
pub mod module;
pub mod nid_db;
pub mod relocations;
pub mod symbols;

/// Largest input read, as for a relocatable object.
pub const MAX_INPUT_BYTES: u64 = crate::elf_rel::MAX_OBJECT_BYTES;
/// Bytes of all segments together, inflated. The device has 512 MiB of
/// memory; a module past this is an explicit unsupported state.
pub const MAX_IMAGE_BYTES: u64 = 256 << 20;
/// Program headers of a module. The `r_symseg` and `r_datseg` fields of a
/// relocation can name 15 segments, and `e_entry` four.
pub const MAX_SEGMENTS: usize = 64;

pub(crate) const EM_ARM: u16 = 40;
pub const ET_SCE_EXEC: u16 = 0xfe00;
pub const ET_SCE_RELEXEC: u16 = 0xfe04;

/// Which Vita file an input is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    SelfFile,
    Elf,
}

/// The Vita file `head` (the first bytes of an input, 20 or more) starts.
///
/// A SELF is told from the other files with the `SCE\0` magic by its
/// little-endian version 3 and header type 1: PlayStation 3 files hold both
/// in big-endian order.
pub fn probe(head: &[u8]) -> Option<Kind> {
    if head.len() < 20 {
        return None;
    }
    if head[..4] == *b"SCE\0" {
        let version = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
        let header_type = u16::from_le_bytes([head[10], head[11]]);
        return (version == container::SELF_VERSION && header_type == container::SELF_HEADER_TYPE)
            .then_some(Kind::SelfFile);
    }
    (head[..4] == *b"\x7fELF"
        && head[4] == 1
        && head[5] == 1
        && u16::from_le_bytes([head[18], head[19]]) == EM_ARM
        && elf_type_name(u16::from_le_bytes([head[16], head[17]])).is_some())
    .then_some(Kind::Elf)
}

/// The kind of the file at `path`, from its first bytes.
pub fn probe_file(path: &std::path::Path) -> Result<Option<Kind>> {
    use std::io::Read as _;
    let mut head = Vec::with_capacity(20);
    std::fs::File::open(path)?.take(20).read_to_end(&mut head)?;
    Ok(probe(&head))
}

/// Whether the stored input at `path` is a Vita file that listings read
/// through its derived image.
pub(crate) fn is_laid_out_input(
    root: &std::path::Path,
    binary_id: &str,
    path: &std::path::Path,
) -> bool {
    matches!(probe_file(path), Ok(Some(_)))
        && crate::store::open_snapshot(root, binary_id).is_ok_and(|snapshot| {
            crate::nav_format::resolve_observed(root, &snapshot).is_ok_and(|source| {
                matches!(source, crate::native_view::ImageSource::Native(image) if image != snapshot)
            })
        })
}

/// Why zword reads no code from the Vita file at `path`: it is encrypted or
/// of a type it does not load. `None` for a loadable module and for one
/// whose headers cannot be read (a failure, which opening it reports).
pub fn unsupported_reason(path: &std::path::Path) -> Option<String> {
    if std::fs::metadata(path).ok()?.len() > MAX_INPUT_BYTES {
        return Some(over_the_limit());
    }
    container::Headers::read(&std::fs::read(path).ok()?)
        .ok()?
        .unsupported_reason()
}

pub(crate) fn over_the_limit() -> String {
    format!(
        "this PlayStation Vita file is over {} MiB, the largest zword loads",
        MAX_INPUT_BYTES >> 20
    )
}

/// The specification's name of an SCE `e_type` value (figure 1).
pub fn elf_type_name(value: u16) -> Option<&'static str> {
    Some(match value {
        ET_SCE_EXEC => "ET_SCE_EXEC",
        ET_SCE_RELEXEC => "ET_SCE_RELEXEC",
        0xfe0c => "ET_SCE_STUBLIB",
        0xfe18 => "ET_SCE_DYNAMIC",
        0xffa0 => "ET_SCE_PSPRELEXEC",
        0xffa4 => "ET_SCE_PPURELEXEC",
        0xffa5 => "ET_SCE_UNK",
        _ => return None,
    })
}

/// The input is a Vita file zword reads no code from: encrypted, or of a
/// type it does not load. An explicit unsupported state.
pub(crate) fn unsupported(message: String) -> anyhow::Error {
    crate::image::UnsupportedObject(message).into()
}

pub(crate) fn field<const N: usize>(bytes: &[u8], at: u64) -> Result<[u8; N]> {
    let start = usize::try_from(at)?;
    let raw = start
        .checked_add(N)
        .and_then(|end| bytes.get(start..end))
        .ok_or_else(|| anyhow::anyhow!("read of {N} bytes at 0x{at:x} past the end"))?;
    Ok(raw.try_into().expect("length checked"))
}

pub(crate) fn u16_at(bytes: &[u8], at: u64) -> Result<u16> {
    field(bytes, at).map(u16::from_le_bytes)
}

pub(crate) fn u32_at(bytes: &[u8], at: u64) -> Result<u32> {
    field(bytes, at).map(u32::from_le_bytes)
}

pub(crate) fn u64_at(bytes: &[u8], at: u64) -> Result<u64> {
    field(bytes, at).map(u64::from_le_bytes)
}

/// `start..start + length` as a range inside `bytes`.
pub(crate) fn slice<'a>(bytes: &'a [u8], start: u64, length: u64, what: &str) -> Result<&'a [u8]> {
    let end = start.checked_add(length);
    ensure!(
        end.is_some_and(|end| end <= bytes.len() as u64),
        "{what} (0x{start:x}, {length} bytes) extends past the end of the file"
    );
    Ok(&bytes[start as usize..(start + length) as usize])
}
