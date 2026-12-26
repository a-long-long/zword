//! SCE relocations: the entries of `PT_SCE_RELA` segments (specification
//! 1.21, sections 2.2.1 and 2.2.2) applied to the segments of a module.
//!
//! An entry is 8 bytes (short) or 12 bytes (long). It names the segment
//! that holds the site, the offset of the site in it, the segment the value
//! points into, and the addend, which is the offset there. The value is
//! formed by the ARM ELF formulas; the addend is explicit, so the bytes at
//! a site only say which instruction it is.
//!
//! A relocation is applied only when its type is one the specification
//! lists, its two segments are loaded, its site is in the bytes of the
//! file, the site holds the instruction the type relocates, the value fits
//! and the file does not hold another value there (below). Every other one
//! is counted and its site is marked, which makes the functions that use it
//! `partial` (see [`crate::elf_rel::arm`]). When a table cannot be read to
//! its end, or a site cannot be placed, the sites are not all known and
//! every function of the image is `partial`.
//!
//! # What the file holds at a site
//!
//! `vita-elf-create` leaves the linked values in place. A relocation applied
//! at the addresses of the program headers must then give the bytes that are
//! there, and this is checked for every entry, also of a module that is
//! moved. A site that holds another value is refused: the entry, or how it
//! is read here, is wrong. A site without a value (a zero word or immediate,
//! a branch to itself) says nothing, unless most sites of the module hold
//! theirs.
//!
//! # Conventions
//!
//! The specification gives the fields and refers to ARM ELF for the
//! formulas. The rest is what `vita-elf-create` of the VitaSDK toolchain
//! writes (file and line of revision b91658c1):
//!
//! - A branch addend is the place plus the displacement the instruction
//!   holds, so it includes the PC bias (-8 in A32, -4 in T32). In a T32
//!   `BLX`, whose displacement counts from the place rounded down to 4, the
//!   addend still counts from the place itself (`vita-elf.c:286-302`,
//!   `452-464`).
//! - Type 10 (`THM_CALL`) is also written for a `B.W`
//!   (`vita-elf.c:416-418`).
//! - The addend of a `PREL31` is the place plus the 31-bit field without its
//!   sign (`vita-elf.c:284-285`), 0x80000000 too much for a place behind.
//! - The format field is 0 for a long entry and 1 for a short one
//!   (`sce-elf.h:44-61`). The tool writes long ones only
//!   (`sce-elf.c:1324`). Another value stops the table: modules are known
//!   to exist that use such values for entries of other lengths.
//!
//! Not settled by either source:
//!
//! - The 12-bit addend of a short entry is read as unsigned, because it is
//!   "the offset into the segment".
//! - A long entry has "support for two relocations on the same data"
//!   (`r_code2`, `r_dist2`) with no word on the unit of the distance. The
//!   second one is applied only in the one case the site itself confirms:
//!   a `MOVW` and, `r_dist2` halfwords on, the `MOVT` of the same register.
//! - `r_symseg` 15 once meant an absolute value, and "this is no longer true
//!   in recent system versions". It is applied so only where the file
//!   already holds that value.

use std::collections::BTreeMap;

use serde::Serialize;

use super::module::Memory;
use crate::elf_rel::arm::{
    self, Formula, Resolved, UnappliedSites, Unresolved, implicit_addend, point_at_marker, trap,
    unresolved_branch,
};
use crate::elf_rel::arm_relocation_name;

const R_ARM_NONE: u8 = 0;
pub const R_ARM_ABS32: u8 = 2;
const R_ARM_REL32: u8 = 3;
const R_ARM_THM_CALL: u8 = 10;
const R_ARM_CALL: u8 = 28;
const R_ARM_JUMP24: u8 = 29;
pub const R_ARM_TARGET1: u8 = 38;
const R_ARM_V4BX: u8 = 40;
/// The ARM ELF type of a `B.W`, which a module lists as `R_ARM_THM_CALL`.
const R_ARM_THM_JUMP24: u32 = 30;
const R_ARM_TARGET2: u8 = 41;
const R_ARM_PREL31: u8 = 42;
const R_ARM_MOVW_ABS_NC: u8 = 43;
const R_ARM_MOVT_ABS: u8 = 44;
const R_ARM_THM_MOVW_ABS_NC: u8 = 47;
const R_ARM_THM_MOVT_ABS: u8 = 48;

/// `r_symseg` of a value that is not relative to a segment.
const NO_SEGMENT: u8 = 0xf;
const SHORT_BYTES: usize = 8;
const LONG_BYTES: usize = 12;
const MAX_EXAMPLES: usize = 16;
/// Relocated pointers, and relocated instructions, kept as evidence of
/// function starts and their instruction set.
const MAX_POINTERS: usize = 1 << 19;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub short: bool,
    pub symbol_segment: u8,
    pub kind: u8,
    pub data_segment: u8,
    pub offset: u32,
    pub addend: u32,
    /// Type and distance of the second relocation of a long entry.
    pub second: Option<(u8, u8)>,
}

/// The entry at the start of `table` and its length. `Ok(None)` at the end,
/// where fewer bytes than an entry may remain if they are zero (padding).
pub fn read_entry(table: &[u8]) -> Result<Option<(Entry, usize)>, String> {
    let word = |index: usize| -> Option<u32> {
        let raw = table.get(index * 4..index * 4 + 4)?;
        Some(u32::from_le_bytes(raw.try_into().expect("four bytes")))
    };
    let padding = || {
        if table.len() < LONG_BYTES && table.iter().all(|&byte| byte == 0) {
            Ok(None)
        } else {
            Err(format!(
                "an entry is cut off by the end of the table ({} bytes left)",
                table.len()
            ))
        }
    };
    let Some(first) = word(0) else {
        return padding();
    };
    let common = |entry: Entry| Entry {
        symbol_segment: (first >> 4 & 0xf) as u8,
        kind: (first >> 8) as u8,
        data_segment: (first >> 16 & 0xf) as u8,
        ..entry
    };
    let blank = Entry {
        short: true,
        symbol_segment: 0,
        kind: 0,
        data_segment: 0,
        offset: 0,
        addend: 0,
        second: None,
    };
    match first & 0xf {
        1 => {
            let Some(second) = word(1) else {
                return padding();
            };
            Ok(Some((
                common(Entry {
                    offset: first >> 20 | (second & 0xf_ffff) << 12,
                    addend: second >> 20,
                    ..blank
                }),
                SHORT_BYTES,
            )))
        }
        0 => {
            let (Some(addend), Some(offset)) = (word(1), word(2)) else {
                return padding();
            };
            let code = (first >> 20) as u8;
            Ok(Some((
                common(Entry {
                    short: false,
                    offset,
                    addend,
                    second: (code != 0).then_some((code, (first >> 28) as u8)),
                    ..blank
                }),
                LONG_BYTES,
            )))
        }
        other => Err(format!(
            "entry format {other} is not one the format specification describes (0 long, 1 short)"
        )),
    }
}

/// What the relocation tables of a module did.
#[derive(Default)]
pub struct Outcome {
    pub tables: usize,
    pub short_entries: u64,
    pub long_entries: u64,
    pub applied: u64,
    pub unapplied: u64,
    /// Relocations whose site in the file holds the value they give at the
    /// addresses of the program headers.
    pub already_linked: u64,
    pub by_type: BTreeMap<u8, u64>,
    pub examples: Vec<String>,
    /// Why the sites are not all known. Every function is partial then.
    pub broken: Vec<String>,
    pub(crate) sites: UnappliedSites,
    /// Words that hold a relocated address: (slot, value).
    pub pointers: Vec<(u32, u32)>,
    pub pointers_dropped: bool,
    /// The address of every site in the bytes of the module, written or not.
    pub(crate) written: Vec<u32>,
    /// Relocated instructions and whether they are Thumb code.
    pub instructions: Vec<(u32, bool)>,
    /// Targets of relocated `BL` and `BLX` instructions, with bit 0 set for
    /// Thumb code.
    pub calls: Vec<u32>,
    pub branches_at_marker: u64,
    pub branches_trapped: u64,
    /// Relocations that were refused because the file holds another value at
    /// the site.
    pub contradicted: u64,
}

/// One row of the relocation types a module uses, for `inspect`.
#[derive(Debug, Clone, Serialize)]
pub struct TypeCount {
    pub relocation_type: u8,
    pub name: &'static str,
    pub count: u64,
}

impl Outcome {
    pub fn types(&self) -> Vec<TypeCount> {
        self.by_type
            .iter()
            .map(|(&kind, &count)| TypeCount {
                relocation_type: kind,
                name: arm_relocation_name(u32::from(kind)).unwrap_or("unknown"),
                count,
            })
            .collect()
    }

    pub fn complete(&self) -> bool {
        self.unapplied == 0 && self.broken.is_empty()
    }

    fn refuse(&mut self, entry: &Entry, address: Option<u32>, why: &str) {
        self.unapplied += 1;
        if self.examples.len() < MAX_EXAMPLES {
            let place = address.map_or_else(
                || format!("segment {} + 0x{:x}", entry.data_segment, entry.offset),
                |address| format!("0x{address:x}"),
            );
            self.examples.push(format!(
                "{} (type {}) at {place}: {why}",
                arm_relocation_name(u32::from(entry.kind)).unwrap_or("unknown"),
                entry.kind
            ));
        }
    }

    pub(crate) fn break_off(&mut self, why: String) {
        self.sites.overflow = true;
        if self.broken.len() < MAX_EXAMPLES {
            self.broken.push(why);
        }
    }
}

/// The ARM ELF type a type of the specification's figure 5 is applied as.
/// `None` for a type the figure does not list.
fn applied_as(kind: u8) -> Option<u8> {
    match kind {
        R_ARM_TARGET1 => Some(R_ARM_ABS32),
        R_ARM_TARGET2 => Some(R_ARM_REL32),
        R_ARM_NONE
        | R_ARM_ABS32
        | R_ARM_REL32
        | R_ARM_THM_CALL
        | R_ARM_CALL
        | R_ARM_JUMP24
        | R_ARM_V4BX
        | R_ARM_PREL31
        | R_ARM_MOVW_ABS_NC
        | R_ARM_MOVT_ABS
        | R_ARM_THM_MOVW_ABS_NC
        | R_ARM_THM_MOVT_ABS => Some(kind),
        _ => None,
    }
}

/// Whether the call instruction `field` enters Thumb code: `BL` keeps the
/// instruction set and `BLX` changes it. `None` for a jump.
fn called_mode(kind: u8, field: [u8; 4]) -> Option<bool> {
    let word = u32::from_le_bytes(field);
    match kind {
        // The second halfword is 11x1 for BL and 11x0 for BLX.
        R_ARM_THM_CALL => (word >> 30 == 0b11).then_some(word >> 28 & 1 == 1),
        R_ARM_CALL if word >> 25 == 0b111_1101 => Some(true),
        R_ARM_CALL => (word >> 24 & 0xf == 0xb).then_some(false),
        _ => None,
    }
}

/// Whether the site of a type is Thumb code; `None` for a data type.
fn instruction_set(kind: u8) -> Option<bool> {
    match kind {
        R_ARM_THM_CALL | R_ARM_THM_MOVW_ABS_NC | R_ARM_THM_MOVT_ABS => Some(true),
        R_ARM_CALL | R_ARM_JUMP24 | R_ARM_MOVW_ABS_NC | R_ARM_MOVT_ABS => Some(false),
        _ => None,
    }
}

/// Whether a type writes the low half of an address.
pub(crate) fn is_low_half(kind: u8) -> bool {
    matches!(kind, R_ARM_MOVW_ABS_NC | R_ARM_THM_MOVW_ABS_NC)
}

/// Whether a type writes the high half of an address.
pub(crate) fn is_high_half(kind: u8) -> bool {
    matches!(kind, R_ARM_MOVT_ABS | R_ARM_THM_MOVT_ABS)
}

fn is_branch(kind: u8) -> bool {
    matches!(kind, R_ARM_THM_CALL | R_ARM_CALL | R_ARM_JUMP24)
}

/// Whether a T32 site of type 10 is a `BLX`, and whether it is a `B.W`.
fn thumb_branch(stored: [u8; 4]) -> (bool, bool) {
    let form = u16::from_le_bytes([stored[2], stored[3]]) & 0xd000;
    (form == 0xc000, form == 0x9000)
}

/// The linked bytes of a site that holds `stored`, for the value `target`
/// (S + A) and the site address `place`.
fn linked(kind: u8, target: u32, place: u32, stored: [u8; 4]) -> Result<[u8; 4], String> {
    if kind == R_ARM_PREL31 {
        // Modulo 2^31, as the tool forms the addend. The bytes of a module
        // span less than 2^30, so no distance is mistaken for another.
        let distance = target.wrapping_sub(place);
        if (0x8000_0000..0xc000_0000).contains(&distance) {
            return Err(format!("distance 0x{distance:x} does not fit 31 bits"));
        }
        let word = u32::from_le_bytes(stored);
        return Ok((word & 0x8000_0000 | distance & 0x7fff_ffff).to_le_bytes());
    }
    let (mut elf_kind, mut target) = (u32::from(kind), target);
    if is_branch(kind) {
        // The Thumb bit of a branch target has no place in the instruction.
        target &= !1;
    }
    if kind == R_ARM_THM_CALL {
        let (exchanges, jumps) = thumb_branch(stored);
        if exchanges {
            // `arm::apply` counts from the place rounded down to 4.
            target = target.wrapping_sub(place & 2);
        } else if jumps {
            elf_kind = R_ARM_THM_JUMP24;
        }
    }
    let formula = Formula {
        symbol: Resolved {
            address: u64::from(target),
            mode: None,
        },
        a: 0,
        p: u64::from(place),
        slot: None,
        got: 0,
    };
    let mut field = stored;
    arm::apply(elf_kind, &formula, &stored, &mut field)?;
    Ok(field)
}

/// The address a linked branch goes to, for its value `target` (S + A).
fn branch_goes_to(kind: u8, target: u32, place: u32, field: [u8; 4]) -> u32 {
    let target = target & !1;
    if kind != R_ARM_THM_CALL {
        return target.wrapping_add(8);
    }
    let rounded = if thumb_branch(field).0 { place & 2 } else { 0 };
    target.wrapping_sub(rounded).wrapping_add(4)
}

/// Whether a site holds no linked value: what a compiler leaves there.
fn is_blank(kind: u8, stored: [u8; 4]) -> bool {
    match implicit_addend(u32::from(kind), &stored) {
        Some(0) => true,
        Some(-4) => kind == R_ARM_THM_CALL,
        Some(-8) => matches!(kind, R_ARM_CALL | R_ARM_JUMP24),
        _ => false,
    }
}

/// The register a `MOVW`/`MOVT` of the pair type writes.
fn written_register(kind: u8, field: [u8; 4]) -> u8 {
    match kind {
        R_ARM_MOVW_ABS_NC | R_ARM_MOVT_ABS => field[1] >> 4,
        _ => field[3] & 0xf,
    }
}

/// S + A of an entry, or why there is none, with the segments at the
/// addresses `base` gives.
fn target_of(entry: &Entry, base: impl Fn(usize) -> Option<u32>) -> Result<u32, String> {
    if entry.symbol_segment == NO_SEGMENT {
        return Ok(entry.addend);
    }
    base(usize::from(entry.symbol_segment))
        .map(|address| address.wrapping_add(entry.addend))
        .ok_or_else(|| {
            format!(
                "it points into segment {}, which is not loaded",
                entry.symbol_segment
            )
        })
}

/// What the file holds at the site of an entry, against what the entry
/// gives there at the addresses of the program headers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Held {
    /// The linked value; `blank` when that also is what an unlinked site
    /// holds.
    Same {
        blank: bool,
    },
    Blank,
    Other,
    /// The entry gives no value there.
    Unknown,
}

/// The site must still hold what the file has: a second relocation of one
/// site sees the first one's value and is refused unless it agrees.
fn held(entry: &Entry, memory: &Memory) -> Held {
    let base = |segment| Some(memory.segment(segment)?.header.address);
    let segment = usize::from(entry.data_segment);
    let site = || {
        let (_, stored) = memory.site(segment, entry.offset)?;
        Some((base(segment)?.wrapping_add(entry.offset), stored))
    };
    let (Some(kind), Some((place, stored)), Ok(target)) =
        (applied_as(entry.kind), site(), target_of(entry, base))
    else {
        return Held::Unknown;
    };
    let blank = is_blank(kind, stored);
    match linked(kind, target, place, stored) {
        Ok(field) if field == stored => Held::Same { blank },
        Ok(_) if blank => Held::Blank,
        Ok(_) => Held::Other,
        Err(_) => Held::Unknown,
    }
}

/// Whether the module keeps linked values at its sites: more hold theirs
/// than are blank.
fn keeps_values(tables: &[&[u8]], memory: &Memory) -> bool {
    let (mut same, mut blank) = (0_u64, 0_u64);
    for table in tables {
        let mut rest = *table;
        while let Ok(Some((entry, length))) = read_entry(rest) {
            rest = &rest[length..];
            if matches!(entry.kind, R_ARM_NONE | R_ARM_V4BX) {
                continue;
            }
            match held(&entry, memory) {
                Held::Same { blank: false } => same += 1,
                Held::Blank => blank += 1,
                _ => {}
            }
        }
    }
    same > blank
}

/// What every entry is applied with.
struct Rules {
    keeps_values: bool,
    /// The address unresolved branches are pointed at.
    marker: u32,
}

/// Apply every entry of `tables` to `memory`, which holds the bytes of the
/// file. `marker` is the address unresolved branches are pointed at.
pub fn apply(tables: &[&[u8]], memory: &mut Memory, marker: u32) -> Outcome {
    let mut outcome = Outcome {
        tables: tables.len(),
        ..Outcome::default()
    };
    let rules = Rules {
        keeps_values: keeps_values(tables, memory),
        marker,
    };
    for (index, table) in tables.iter().enumerate() {
        let mut rest = *table;
        loop {
            let (entry, length) = match read_entry(rest) {
                Ok(Some(found)) => found,
                Ok(None) => break,
                Err(why) => {
                    outcome.break_off(format!(
                        "relocation table {index} was read up to offset 0x{:x} of 0x{:x}: {why}",
                        table.len() - rest.len(),
                        table.len()
                    ));
                    break;
                }
            };
            rest = &rest[length..];
            if entry.short {
                outcome.short_entries += 1;
            } else {
                outcome.long_entries += 1;
            }
            apply_entry(&entry, memory, &rules, &mut outcome);
        }
    }
    outcome
}

fn apply_entry(entry: &Entry, memory: &mut Memory, rules: &Rules, outcome: &mut Outcome) {
    *outcome.by_type.entry(entry.kind).or_default() += 1;
    apply_one(entry, memory, rules, outcome);
    let Some((kind, distance)) = entry.second else {
        return;
    };
    *outcome.by_type.entry(kind).or_default() += 1;
    let second = Entry {
        kind,
        second: None,
        offset: entry.offset.wrapping_add(u32::from(distance) * 2),
        ..*entry
    };
    let segment = usize::from(entry.data_segment);
    let pair = matches!(
        (entry.kind, kind),
        (R_ARM_MOVW_ABS_NC, R_ARM_MOVT_ABS) | (R_ARM_THM_MOVW_ABS_NC, R_ARM_THM_MOVT_ABS)
    ) && distance >= 2
        && match (
            memory.site(segment, entry.offset),
            memory.site(segment, second.offset),
        ) {
            (Some((_, low)), Some((place, high))) => {
                linked(kind, 0, place, high).is_ok()
                    && written_register(kind, low) == written_register(kind, high)
            }
            _ => false,
        };
    if pair {
        apply_one(&second, memory, rules, outcome);
    } else {
        outcome.refuse(
            &second,
            None,
            "the second relocation of a long entry is applied only to the MOVT that follows \
             the MOVW of the first",
        );
        outcome.break_off(format!(
            "the site of the second relocation (type {kind}) of a long entry at segment {} + \
             0x{:x} is not known",
            entry.data_segment, entry.offset
        ));
    }
}

fn apply_one(entry: &Entry, memory: &mut Memory, rules: &Rules, outcome: &mut Outcome) {
    if matches!(entry.kind, R_ARM_NONE | R_ARM_V4BX) {
        outcome.applied += 1;
        return;
    }
    let segment = usize::from(entry.data_segment);
    let Some((place, stored)) = memory.site(segment, entry.offset) else {
        outcome.refuse(
            entry,
            None,
            "the site is not in the file bytes of a loaded segment",
        );
        // An address the image has no bytes for is no site of any code.
        if memory.address_of(segment, entry.offset).is_none() {
            outcome.break_off(format!(
                "a relocation names a site outside the loaded segments (segment {segment} + \
                 0x{:x})",
                entry.offset
            ));
        } else if let Some(address) = memory.address_of(segment, entry.offset) {
            outcome
                .sites
                .note(u64::from(address), u32::from(entry.kind));
        }
        return;
    };
    outcome.written.push(place);
    let result = applied_as(entry.kind)
        .ok_or_else(|| "the type is not one the format lists".to_owned())
        .and_then(|kind| {
            let base = |segment| Some(memory.segment(segment)?.address);
            let target = target_of(entry, base)?;
            let held = held(entry, memory);
            if held == Held::Other || (held == Held::Blank && rules.keeps_values) {
                outcome.contradicted += 1;
                return Err(
                    "the file holds another value at the site than this relocation gives"
                        .to_owned(),
                );
            }
            if entry.symbol_segment == NO_SEGMENT && held != (Held::Same { blank: false }) {
                return Err(
                    "what it is relative to is not known: segment 15 is absolute in some system \
                     versions only"
                        .to_owned(),
                );
            }
            outcome.already_linked += u64::from(matches!(held, Held::Same { .. }));
            Ok((kind, target, linked(kind, target, place, stored)?))
        });
    match result {
        Ok((kind, target, field)) => {
            outcome.applied += 1;
            if let Some(thumb) = instruction_set(kind)
                && outcome.instructions.len() < MAX_POINTERS
            {
                outcome.instructions.push((place, thumb));
            }
            memory.write(segment, entry.offset, field);
            match kind {
                R_ARM_ABS32 if entry.symbol_segment != NO_SEGMENT => {
                    if outcome.pointers.len() < MAX_POINTERS {
                        outcome.pointers.push((place, target));
                    } else {
                        outcome.pointers_dropped = true;
                    }
                }
                kind if is_branch(kind) => {
                    if let Some(thumb) = called_mode(kind, field)
                        && outcome.calls.len() < MAX_POINTERS
                    {
                        let entered = branch_goes_to(kind, target, place, field);
                        outcome.calls.push(entered | u32::from(thumb));
                    }
                }
                _ => {}
            }
        }
        Err(why) => {
            outcome.refuse(entry, Some(place), &why);
            outcome.sites.note(u64::from(place), u32::from(entry.kind));
            // A branch must not read as one to a real address.
            let Some((kind, action)) = unresolved_branch(u32::from(entry.kind), &stored, None)
            else {
                return;
            };
            let mut field = stored;
            if action == Unresolved::Point
                && point_at_marker(kind, &mut field, u64::from(place), u64::from(rules.marker))
            {
                outcome.branches_at_marker += 1;
            } else {
                trap(kind, &mut field);
                outcome.branches_trapped += 1;
            }
            memory.write(segment, entry.offset, field);
        }
    }
}

/// Write the address `target` of an imported variable, plus the addend of
/// the use, at a site the module lists for it. The toolchain leaves such a
/// site as if the variable were at 0 (`vita-elf.c:71-108`): a zero word or
/// immediate, less the place in a relative word. A `PREL31` it does not
/// change. Any other value means that the list names a wrong place.
pub(crate) fn apply_variable(
    memory: &mut Memory,
    (segment, offset): (usize, u32),
    kind: u8,
    target: u32,
) -> Result<(), &'static str> {
    let (place, stored) = memory
        .site(segment, offset)
        .ok_or("the site is not in the file bytes of a loaded segment")?;
    let kind = applied_as(kind)
        .filter(|&kind| !is_branch(kind) && !matches!(kind, R_ARM_NONE | R_ARM_V4BX))
        .ok_or("the type is not one for data")?;
    let linked_place = memory
        .segment(segment)
        .map_or(0, |placed| placed.header.address.wrapping_add(offset));
    let relative =
        kind == R_ARM_REL32 && u32::from_le_bytes(stored).wrapping_add(linked_place) == 0;
    if !(is_blank(kind, stored) || relative || kind == R_ARM_PREL31) {
        return Err("the file holds a value there, where a use of a variable has none");
    }
    let field = linked(kind, target, place, stored).map_err(|_| "the address does not fit it")?;
    memory.write(segment, offset, field);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_name_the_instruction_set_they_enter() {
        let mode = |kind, word: u32| called_mode(kind, word.to_le_bytes());
        assert_eq!(mode(R_ARM_THM_CALL, 0xf800_f000), Some(true)); // bl
        assert_eq!(mode(R_ARM_THM_CALL, 0xe800_f000), Some(false)); // blx
        assert_eq!(mode(R_ARM_THM_CALL, 0xb800_f000), None); // b.w
        assert_eq!(mode(R_ARM_CALL, 0xeb00_0000), Some(false)); // bl
        assert_eq!(mode(R_ARM_CALL, 0xfa00_0000), Some(true)); // blx
        assert_eq!(mode(R_ARM_CALL, 0xea00_0000), None); // b
        assert_eq!(mode(R_ARM_JUMP24, 0xeb00_0000), None);
    }

    fn thumb(first: u16, second: u16) -> [u8; 4] {
        (u32::from(second) << 16 | u32::from(first)).to_le_bytes()
    }

    /// The sites and entries of `sample.velf` and `sample_exidx.velf` of the
    /// toolchain's own tests, as numbers: a `BLX` at an address that is not a
    /// multiple of 4, and unwind words whose target is behind them.
    #[test]
    fn values_are_formed_as_the_toolchain_forms_them() {
        // 8100000a: f000 e82a  blx 81000060
        let (place, target, field) = (0x8100_000a, 0x8100_005e, thumb(0xf000, 0xe82a));
        assert_eq!(linked(R_ARM_THM_CALL, target, place, field), Ok(field));
        let goes_to = |target, place, field| branch_goes_to(R_ARM_THM_CALL, target, place, field);
        assert_eq!(goes_to(target, place, field), 0x8100_0060);
        // At a multiple of 4 nothing is rounded: blx 81000060 from 81000008.
        let (place, target) = (0x8100_0008, 0x8100_005c);
        assert_eq!(
            linked(R_ARM_THM_CALL, target, place, field),
            Ok(thumb(0xf000, 0xe82a))
        );
        assert_eq!(goes_to(target, place, field), 0x8100_0060);
        // The displacement of a BLX is a multiple of 4.
        assert!(linked(R_ARM_THM_CALL, target + 2, place, field).is_err());
        // b.w with the addend of a call: 81000100 + 4 + 0x20.
        let jump = thumb(0xf000, 0xb810);
        assert_eq!(
            linked(R_ARM_THM_CALL, 0x8100_0120, 0x8100_0100, jump),
            Ok(jump)
        );

        let prel31 =
            |target, place| linked(R_ARM_PREL31, target, place, [0; 4]).map(u32::from_le_bytes);
        // 81000014 holds 7fffffec: 81000000, addend 0x80000000 too much.
        assert_eq!(prel31(0x0100_0000, 0x8100_0014), Ok(0x7fff_ffec));
        assert_eq!(prel31(0x8100_0000, 0x8100_0014), Ok(0x7fff_ffec));
        assert_eq!(prel31(0x8100_0020, 0x8100_0014), Ok(0xc));
        // No 31-bit field holds these.
        assert!(prel31(0x0100_0014, 0x8100_0014).is_err());
        assert!(prel31(0x4100_0013, 0x8100_0014).is_err());
        // The top bit of the word is not the relocation's.
        let kept = linked(R_ARM_PREL31, 8, 0, 0x8000_0000_u32.to_le_bytes());
        assert_eq!(kept.map(u32::from_le_bytes), Ok(0x8000_0008));
    }

    /// The figure 4 bit fields, written out by hand: least significant
    /// field first.
    #[test]
    fn entries_follow_the_bit_fields_of_the_specification() {
        // short: r_short 1, symseg 2, code 10, datseg 3, offset 0x12345678
        // (low 12 bits 0x678 in the first word), addend 0xabc.
        let first = 1 | 2 << 4 | 10 << 8 | 3 << 16 | 0x678 << 20;
        let second = 0x12345 | 0xabc_u32 << 20;
        let mut bytes = Vec::new();
        for word in [first, second] {
            bytes.extend_from_slice(&u32::to_le_bytes(word));
        }
        let expected = Entry {
            short: true,
            symbol_segment: 2,
            kind: 10,
            data_segment: 3,
            offset: 0x1234_5678,
            addend: 0xabc,
            second: None,
        };
        assert_eq!(read_entry(&bytes), Ok(Some((expected, 8))));
        // long: symseg 15, code 47, datseg 1, code2 48, dist2 2.
        let first = 0xf << 4 | 47 << 8 | 1 << 16 | 48 << 20 | 2_u32 << 28;
        let mut bytes = Vec::new();
        for word in [first, 0xffff_fff0, 0x1000] {
            bytes.extend_from_slice(&u32::to_le_bytes(word));
        }
        let expected = Entry {
            short: false,
            symbol_segment: 15,
            kind: 47,
            data_segment: 1,
            offset: 0x1000,
            addend: 0xffff_fff0,
            second: Some((48, 2)),
        };
        assert_eq!(read_entry(&bytes), Ok(Some((expected, 12))));
        // Truncated, unknown format, padding, end.
        assert!(read_entry(&bytes[..11]).is_err());
        assert!(read_entry(&[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        assert_eq!(read_entry(&[0; 8]), Ok(None));
        assert_eq!(read_entry(&[]), Ok(None));
    }
}
