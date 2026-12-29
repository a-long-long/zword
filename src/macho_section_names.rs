//! Mach-O sections that name another segment than the one that holds them.
//!
//! A loader maps segments and never compares the two names. Tools that split
//! `__TEXT` leave segments `__TEXT`, `__TEXT.1` and so on whose sections all
//! still name `__TEXT` (Bun's `--trim`, issue #197). Releases up to 0.2.6 left
//! such sections out, so what they stored about these files lacks functions.

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

/// The bounds of the readers of the same commands in `image`.
const MAX_COMMANDS: u32 = 16_384;
const MAX_COMMAND_BYTES: u32 = 32 << 20;

/// Whether the stored input of `binary_id`, a thin little-endian 64-bit
/// Mach-O image or a slice of a universal one, has such a section. False if
/// the store holds no readable input: an index of it can still answer.
pub(crate) fn stored_input_has_them(root: &Path, binary_id: &str) -> bool {
    let input = |binary_id: &str| {
        let directory = crate::store::object_directory(root, binary_id, false).ok()?;
        crate::elf_relr::of_stored_input(&directory, |path| File::open(path).ok())
    };
    let read = || {
        let mut file = input(binary_id)?;
        let mut magic = [0; 8];
        file.read_exact(&mut magic).ok()?;
        if !crate::macho_slice_view::has_magic(&magic) {
            return image_has_them(&mut file, 0);
        }
        let view = crate::macho_slice_view::read_body(&mut file).ok()?;
        let mut parent = input(&view.parent_binary_id)?;
        let slice = crate::artifact::read_macho_slice(&mut parent, view.index).ok()?;
        image_has_them(&mut parent, slice.offset)
    };
    read().unwrap_or(false)
}

/// The answer for the image whose header is at `base`; `None` if it is no
/// such image or its commands cannot be read.
fn image_has_them(file: &mut (impl Read + Seek), base: u64) -> Option<bool> {
    const LC_SEGMENT_64: u32 = 0x19;
    const MH_OBJECT: u32 = 1;
    const SEGMENT: usize = 72;
    const SECTION: usize = 80;
    let word =
        |bytes: &[u8], at: usize| Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
    let mut header = [0; 32];
    file.seek(SeekFrom::Start(base)).ok()?;
    file.read_exact(&mut header).ok()?;
    let (count, size) = (word(&header, 16)?, word(&header, 20)?);
    // The one segment of an object file has no name; `image` reads its
    // sections by another way.
    if word(&header, 0)? != 0xfeed_facf
        || word(&header, 12)? == MH_OBJECT
        || count > MAX_COMMANDS
        || size > MAX_COMMAND_BYTES
    {
        return None;
    }
    let mut commands = Vec::new();
    file.take(u64::from(size)).read_to_end(&mut commands).ok()?;
    let mut rest = commands.as_slice();
    for _ in 0..count {
        let length = word(rest, 4)? as usize;
        if length < 8 {
            return None;
        }
        let command = rest.get(..length)?;
        if word(command, 0)? == LC_SEGMENT_64 {
            let sections = command.get(SEGMENT..)?.chunks_exact(SECTION);
            if sections
                .take(word(command, 64)? as usize)
                .any(|section| section[16..32] != command[8..24])
            {
                return Some(true);
            }
        }
        rest = &rest[length..];
    }
    Some(false)
}

#[cfg(test)]
#[path = "macho_section_names_tests.rs"]
mod tests;
