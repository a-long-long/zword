//! The section and symbol tables an SCE ELF may still have. The format does
//! not use them: `vita-elf-create` leaves those of the linked program in
//! place, a SELF has none. They are the file's own statement of names,
//! which the laid-out image keeps.

use super::container::{Headers, PT_LOAD};
use super::module::Memory;
use super::{Kind, slice, u16_at, u32_at};

const MAX_SECTIONS: usize = 4096;
/// The image reader takes at most 250,000 symbols, zword's own among them.
const MAX_SYMBOLS: usize = 100_000;
const MAX_NAME_BYTES: usize = 1024;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_NOBITS: u32 = 8;
const SHF_ALLOC: u32 = 2;
const STT_NOTYPE: u8 = 0;
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;

/// A function, object or untyped global symbol of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnSymbol {
    pub name: String,
    /// Its address in [`Memory`], bit 0 set for a Thumb function.
    pub address: u32,
    pub size: u32,
    pub kind: u8,
    pub global: bool,
}

impl OwnSymbol {
    pub fn is_function(&self) -> bool {
        self.kind == STT_FUNC
    }
}

#[derive(Clone, Copy)]
struct Section {
    kind: u32,
    flags: u32,
    address: u32,
    offset: u32,
    size: u32,
    link: u32,
    info: [u32; 2],
}

fn section(raw: &[u8]) -> Option<Section> {
    let word = |at: usize| u32_at(raw, at as u64 * 4).ok();
    Some(Section {
        kind: word(1)?,
        flags: word(2)?,
        address: word(3)?,
        offset: word(4)?,
        size: word(5)?,
        link: word(6)?,
        info: [word(7)?, word(9)?],
    })
}

/// The index of the one segment that surely holds `section`: by its bytes in
/// the file, or without any by its address. Segments at one address (a module
/// linked at 0) are told apart by the first.
fn segment_of(headers: &Headers, section: &Section) -> Option<usize> {
    let mut found = headers.programs.iter().filter(|load| {
        if load.segment_type != PT_LOAD {
            return false;
        }
        let Some(at) = section.address.checked_sub(load.address) else {
            return false;
        };
        let end = u64::from(at) + u64::from(section.size);
        if section.kind == SHT_NOBITS {
            end <= u64::from(load.memory_size)
        } else {
            end <= u64::from(load.file_size)
                && section.offset.checked_sub(load.elf_offset) == Some(at)
        }
    });
    let first = found.next()?.index;
    found.next().is_none().then_some(first)
}

/// The symbols of the file at `bytes`, whose segments are in `memory`, and
/// what was left out.
pub fn read(
    bytes: &[u8],
    headers: &Headers,
    memory: &Memory,
    rebased: bool,
) -> (Vec<OwnSymbol>, Vec<String>) {
    let mut notes = Vec::new();
    if headers.kind != Kind::Elf || headers.elf.section_offset == 0 {
        return (Vec::new(), notes);
    }
    let symbols = read_tables(bytes, headers, memory, rebased, &mut notes).unwrap_or_else(|| {
        notes.push(
            "the section and symbol tables of the SCE ELF could not be read, so its own symbol \
             names are not kept"
                .to_owned(),
        );
        Vec::new()
    });
    (symbols, notes)
}

fn read_tables(
    bytes: &[u8],
    headers: &Headers,
    memory: &Memory,
    rebased: bool,
    notes: &mut Vec<String>,
) -> Option<Vec<OwnSymbol>> {
    let (entry_size, count) = (
        u16_at(bytes, 46).ok()?,
        usize::from(u16_at(bytes, 48).ok()?),
    );
    if count == 0 {
        return Some(Vec::new());
    }
    if entry_size != 40 || count > MAX_SECTIONS {
        return None;
    }
    let offset = u64::from(headers.elf.section_offset);
    let table = slice(bytes, offset, count as u64 * 40, "the section headers").ok()?;
    let sections: Vec<Section> = table.chunks_exact(40).filter_map(section).collect();
    let Some(source) = sections.iter().find(|row| row.kind == SHT_SYMTAB) else {
        return Some(Vec::new());
    };
    let names = sections
        .get(source.link as usize)
        .filter(|row| row.kind == SHT_STRTAB)?;
    let data = |row: &Section| slice(bytes, u64::from(row.offset), u64::from(row.size), "").ok();
    let (rows, names) = (data(source)?, data(names)?);
    if source.info[1] != 16 {
        return None;
    }
    let homes: Vec<Option<usize>> = sections
        .iter()
        .map(|row| {
            (row.flags & SHF_ALLOC != 0)
                .then(|| segment_of(headers, row))
                .flatten()
        })
        .collect();
    let (mut kept, mut unplaced, mut unnamed) = (Vec::new(), 0_usize, 0_usize);
    let total = rows.len() / 16;
    for row in rows.chunks_exact(16).take(MAX_SYMBOLS) {
        let word = |at: usize| u32::from_le_bytes([row[at], row[at + 1], row[at + 2], row[at + 3]]);
        let (kind, global) = (row[12] & 0xf, row[12] >> 4 != 0);
        let home = usize::from(u16::from_le_bytes([row[14], row[15]]));
        let wanted = matches!(kind, STT_FUNC | STT_OBJECT) || (kind == STT_NOTYPE && global);
        // Undefined and absolute ones name no place in the module, nor does
        // one of a section that is not loaded.
        let Some(section) = sections.get(home).filter(|row| row.flags & SHF_ALLOC != 0) else {
            continue;
        };
        if !wanted || home == 0 {
            continue;
        }
        let value = word(4);
        let address = value & !u32::from(kind == STT_FUNC);
        let placed = if rebased {
            homes[home].and_then(|segment| {
                let load = &headers.programs[segment];
                let inside = address.checked_sub(section.address)? <= section.size;
                let offset = address.checked_sub(load.address).filter(|_| inside)?;
                memory.address_of(segment, offset)
            })
        } else {
            memory.contains(address).then_some(address)
        };
        let Some(address) = placed else {
            // A linker's end marks (`_end`, `_stack`) name no place in it.
            unplaced += usize::from(kind != STT_NOTYPE);
            continue;
        };
        let start = word(0) as usize;
        let name = names.get(start..).and_then(|rest| {
            let rest = &rest[..rest.len().min(MAX_NAME_BYTES + 1)];
            let end = rest.iter().position(|&byte| byte == 0)?;
            let name = std::str::from_utf8(&rest[..end]).ok()?;
            (!name.is_empty() && !name.chars().any(char::is_control)).then(|| name.to_owned())
        });
        let Some(name) = name else {
            unnamed += 1;
            continue;
        };
        kept.push(OwnSymbol {
            name,
            address: address | value & u32::from(kind == STT_FUNC),
            size: word(8),
            kind,
            global,
        });
    }
    if total > MAX_SYMBOLS {
        notes.push(format!(
            "the file's symbol table has {total} entries; the first {MAX_SYMBOLS} were read"
        ));
    }
    if unplaced != 0 {
        notes.push(format!(
            "{unplaced} symbols of the file's own symbol table are left out: the segment they are \
             in is not certain, or they are outside the module"
        ));
    }
    if unnamed != 0 {
        notes.push(format!(
            "{unnamed} symbols of the file's own symbol table have no readable name and are left \
             out"
        ));
    }
    Some(kept)
}
