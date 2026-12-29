//! Compiler-split parts of x86-64 functions, read from DWARF call frame
//! information (`.eh_frame`).
//!
//! GCC moves the unlikely blocks of a function into a separate part
//! (`f.cold` in a symbol table; a stripped image keeps only its unwind row)
//! that the function jumps to and that jumps back into it. The part runs in
//! the function's frame, and its frame description entry (FDE) says so: its
//! rules at its first instruction already describe that frame
//! (`DW_CFA_def_cfa: rbp+16`, saved registers), where a function entered
//! by a call starts with the common information entry's (CIE's) rules, the
//! canonical frame address at `rsp+8` and the return address just below it
//! (System V psABI, "DWARF Definition"). The unwind-parts layer looks for
//! a changed CFA or a saved register before any location advance. The
//! released graph profile retains its first-opcode test in [`facts`].
//!
//! This is evidence from the image's unwind table. Rows are read as the
//! FDE encodings say (DWARF 4 §6.4.1, LSB "Exception Frames"); anything the
//! reader does not understand makes the row not a fragment.

use std::collections::{BTreeMap, BTreeSet};

/// Byte order and pointer width of the target whose tables are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Layout {
    pub big: bool,
    pub wide: bool,
}

impl Layout {
    /// Of x86-64, AArch64 and RISC-V 64 images.
    pub(crate) const LE64: Self = Self {
        big: false,
        wide: true,
    };

    fn u16(self, raw: &[u8]) -> Option<u16> {
        let raw = raw.get(..2)?.try_into().ok()?;
        Some(if self.big {
            u16::from_be_bytes(raw)
        } else {
            u16::from_le_bytes(raw)
        })
    }

    pub(crate) fn u32(self, raw: &[u8]) -> Option<u32> {
        let raw = raw.get(..4)?.try_into().ok()?;
        Some(if self.big {
            u32::from_be_bytes(raw)
        } else {
            u32::from_le_bytes(raw)
        })
    }

    fn u64(self, raw: &[u8]) -> Option<u64> {
        let raw = raw.get(..8)?.try_into().ok()?;
        Some(if self.big {
            u64::from_be_bytes(raw)
        } else {
            u64::from_le_bytes(raw)
        })
    }

    /// An address of the target: 32 bits wrap where its pointers have 32.
    pub(crate) fn address(self, value: u64) -> u64 {
        if self.wide {
            value
        } else {
            value & 0xffff_ffff
        }
    }
}

/// Bytes read for one CIE or the head of one FDE.
const ENTRY_BYTES: usize = 256;
/// DWARF register number of RSP on x86-64.
const RSP: u64 = 7;
/// DWARF register number of the return address column on x86-64.
const RETURN_ADDRESS: u64 = 16;

/// What the unwind table says about the code at each row's start.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UnwindFacts {
    /// Rows whose FDE describes a part entered in another function's frame,
    /// with the exclusive end of the range each covers.
    pub fragments: BTreeMap<u64, u64>,
    /// Rows whose FDE was read completely and names no language-specific
    /// data area: no exception handler or landing pad covers the range.
    pub without_handlers: BTreeSet<u64>,
    /// Every row whose FDE was read and covers a nonempty range starting at
    /// the row's address, with the exclusive end of that range: the
    /// function (or, where `fragments` holds the row, the part) the unwind
    /// table describes there.
    pub ranges: BTreeMap<u64, u64>,
}

/// The facts of `rows` (function start, FDE address). `read(address,
/// limit)` returns up to `limit` mapped bytes at a virtual address.
pub(crate) fn facts(
    rows: &[(u64, u64)],
    read: impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> UnwindFacts {
    let mut cies: BTreeMap<u64, Option<Cie>> = BTreeMap::new();
    // The rows found, in turn. The sets are made from them at once, with
    // full nodes: inserting them one by one leaves many nodes about half
    // full.
    // A later row for a start replaces an earlier one, as an insert would.
    let (mut fragments, mut without_handlers, mut ranges) = (Vec::new(), Vec::new(), Vec::new());
    for &(start, fde) in rows {
        let Some(bytes) = read(fde, ENTRY_BYTES) else {
            continue;
        };
        let Some(cie_address) = cie_of(&bytes, fde, Layout::LE64) else {
            continue;
        };
        let cie = cies
            .entry(cie_address)
            .or_insert_with(|| read(cie_address, ENTRY_BYTES).and_then(|bytes| parse_cie(&bytes)))
            .clone();
        let Some(cie) = cie else {
            continue;
        };
        let Some(entry) = parse_fde(&bytes, fde, &cie, Layout::LE64) else {
            continue;
        };
        if entry.begin != start {
            continue;
        }
        if !entry.lsda {
            without_handlers.push(start);
        }
        if entry.range > 0 {
            ranges.push((start, start.saturating_add(entry.range)));
        }
        if entry.legacy_fragment && cie.standard_entry && entry.range > 0 {
            fragments.push((start, start.saturating_add(entry.range)));
        }
    }
    UnwindFacts {
        fragments: fragments.into_iter().collect(),
        without_handlers: without_handlers.into_iter().collect(),
        ranges: ranges.into_iter().collect(),
    }
}

/// The parts of an FDE this module reads.
struct Fde {
    begin: u64,
    range: u64,
    /// A nonzero language-specific data area pointer.
    lsda: bool,
    /// The address that pointer names, when its encoding is one this
    /// module decodes (absolute or PC-relative, not indirect).
    lsda_address: Option<u64>,
    /// The first-opcode test used by released graphs.
    legacy_fragment: bool,
    /// Instruction bytes in the part of the FDE read.
    instructions: std::ops::Range<usize>,
}

/// What one ELF x86-64 unwind row's frame description says about the code
/// it covers: read from the FDE and its CIE as [`facts`] reads them, for
/// the one row asked about (the unwind-parts layer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FdeDescription {
    pub begin: u64,
    /// Exclusive end of the range the FDE covers.
    pub end: u64,
    /// The FDE's own address.
    pub fde: u64,
    /// The FDE describes a part entered in another function's frame (see
    /// the module documentation), with its first rule.
    pub mid_frame: Option<String>,
    /// The language-specific data area the FDE names: `Ok` with its
    /// address, `Err` with why the pointer could not be decoded. `None`
    /// when the FDE names none.
    pub lsda: Option<Result<u64, &'static str>>,
    /// The personality routine its CIE names.
    pub personality: Option<PersonalityPointer>,
}

/// Where a CIE names its personality routine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PersonalityPointer {
    /// Its `DW_EH_PE` encoding.
    pub encoding: u8,
    /// The address of the encoded pointer.
    pub field: u64,
}

pub(crate) const UNSUPPORTED_LSDA_POINTER: &str =
    "the FDE's LSDA pointer encoding is not one this reader decodes";

/// The frame description of the row `(start, fde)` of an x86-64 ELF unwind
/// index, when its FDE and CIE read completely and the FDE starts at
/// `start`. `read(address, limit)` returns up to `limit` mapped bytes.
pub(crate) fn describe(
    start: u64,
    fde: u64,
    read: impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<FdeDescription> {
    describe_with(&mut CieCache::default(), start, fde, read)
}

/// The CIEs read so far, by address, for reading many rows.
#[derive(Debug, Default)]
pub(crate) struct CieCache(BTreeMap<u64, Option<Cie>>);

/// [`describe`], with the CIEs read so far.
pub(crate) fn describe_with(
    cies: &mut CieCache,
    start: u64,
    fde: u64,
    read: impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<FdeDescription> {
    describe_as(cies, start, fde, true, Layout::LE64, read)
}

/// [`describe`] for an image of any CPU: the range and the language-specific
/// data area. A part of another function is not made out, since only the
/// entry frame of x86-64 is known here.
pub(crate) fn describe_table(
    start: u64,
    fde: u64,
    layout: Layout,
    read: impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<FdeDescription> {
    describe_table_with(&mut CieCache::default(), start, fde, layout, read)
}

/// [`describe_table`], with the CIEs read so far.
pub(crate) fn describe_table_with(
    cies: &mut CieCache,
    start: u64,
    fde: u64,
    layout: Layout,
    read: impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<FdeDescription> {
    describe_as(cies, start, fde, false, layout, read)
}

/// The largest section [`frame_rows`] reads.
pub(crate) const MAX_FRAME_BYTES: u64 = 64 << 20;

/// The address a `prel31` field at `at` names (ELF for the ARM Architecture):
/// 31 bits, signed, from the field itself.
pub(crate) fn prel31(word: u32, at: u64) -> u64 {
    let offset = i64::from((word << 1) as i32 >> 1);
    at.wrapping_add_signed(offset) & 0xffff_ffff
}

/// Where the records of a frame section end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrameEnd {
    /// At the end of the bytes: they are the whole section. The terminator of
    /// one object's records can stand before those of the next.
    Bytes,
    /// At the first terminator: where the section ends is not known.
    Terminator,
}

/// The address a `.eh_frame_hdr` at `address` gives for the frame section, by
/// its first bytes, whatever its table holds.
pub(crate) fn frame_pointer(header: &[u8], address: u64, layout: Layout) -> Option<u64> {
    let &[1, encoding, _, _, ref field @ ..] = header else {
        return None;
    };
    encoded_pointer(field, encoding, address.checked_add(4)?, layout)
}

/// The rows (function start, FDE address) of the `.eh_frame` records at
/// `address`, sorted by start: what an index would list, for an image without
/// one. A record that does not read names no function and is counted. A start
/// can be listed twice, or be the address a linker gives what it dropped: the
/// caller knows which addresses are code. `Err` when the records do not
/// follow one another to the end.
pub(crate) fn frame_rows(
    bytes: &[u8],
    address: u64,
    layout: Layout,
    end: FrameEnd,
    limit: usize,
) -> Result<(Vec<(u64, u64)>, usize), &'static str> {
    let mut cies: BTreeMap<u64, Option<Cie>> = BTreeMap::new();
    let (mut rows, mut unread, mut at) = (Vec::new(), 0, 0_usize);
    while let Some(raw) = bytes.get(at..).filter(|rest| !rest.is_empty()) {
        let Some(length) = layout.u32(raw) else {
            return Err("the frame section ends inside a record");
        };
        if length == 0 {
            if end == FrameEnd::Terminator {
                break;
            }
            at += 4;
            continue;
        }
        // The 64-bit form, which no linker is known to write: its records are
        // passed over and counted.
        let extended = length == u32::MAX;
        let (head, length) = if extended {
            let long = raw.get(4..).and_then(|raw| layout.u64(raw));
            (12, long.ok_or("the frame section ends inside a record")?)
        } else {
            (4, u64::from(length))
        };
        let next = usize::try_from(length)
            .ok()
            .and_then(|length| at.checked_add(head)?.checked_add(length))
            .filter(|&next| next <= bytes.len())
            .ok_or("a frame record runs past its section")?;
        let record = &bytes[at..next];
        let start = address
            .checked_add(at as u64)
            .ok_or("the frame section's address overflows")?;
        at = next;
        if !extended && layout.u32(record.get(4..).unwrap_or_default()) == Some(0) {
            continue; // a CIE
        }
        // Records that do not read count too: each can name a CIE of its own.
        if rows.len() + unread >= limit {
            return Err("the frame section has more records than the reader reads");
        }
        let named = if extended {
            None
        } else {
            cie_of(record, start, layout)
        };
        let begin = named.and_then(|cie_address| {
            let cie = cies
                .entry(cie_address)
                .or_insert_with(|| {
                    let from = usize::try_from(cie_address.checked_sub(address)?).ok()?;
                    let bytes = bytes.get(from..)?;
                    parse_cie_of(&bytes[..bytes.len().min(ENTRY_BYTES)], false, layout)
                })
                .clone()?;
            let entry = parse_fde(record, start, &cie, layout)?;
            Some((entry.begin, entry.range))
        });
        match begin {
            // The linker clears the record of a function it dropped.
            Some((_, 0)) => {}
            Some((begin, _)) => rows.push((begin, start)),
            None => unread += 1,
        }
    }
    rows.sort_unstable();
    Ok((rows, unread))
}

fn describe_as(
    cies: &mut CieCache,
    start: u64,
    fde: u64,
    x86_64_frame: bool,
    layout: Layout,
    read: impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<FdeDescription> {
    let bytes = read(fde, ENTRY_BYTES)?;
    let cie_address = cie_of(&bytes, fde, layout)?;
    let cie = cies
        .0
        .entry(cie_address)
        .or_insert_with(|| {
            read(cie_address, ENTRY_BYTES)
                .and_then(|bytes| parse_cie_of(&bytes, x86_64_frame, layout))
        })
        .clone()?;
    let entry = parse_fde(&bytes, fde, &cie, layout)?;
    if entry.begin != start || entry.range == 0 {
        return None;
    }
    Some(FdeDescription {
        begin: start,
        end: start.saturating_add(entry.range),
        fde,
        mid_frame: if x86_64_frame && cie.known_entry {
            bytes.get(entry.instructions).and_then(initial_frame_rule)
        } else {
            None
        },
        lsda: entry
            .lsda
            .then(|| entry.lsda_address.ok_or(UNSUPPORTED_LSDA_POINTER)),
        personality: match cie.personality {
            Some((encoding, at)) => Some(PersonalityPointer {
                encoding,
                field: cie_address.checked_add(at as u64)?,
            }),
            None => None,
        },
    })
}

/// The value of a DWARF exception-handling pointer at `field` (its own
/// address) under `encoding`: absolute or PC-relative, of a fixed size.
/// None for an indirect, text-, data- or function-relative pointer, an
/// aligned one, and a LEB128 one, which a pointer field here never is.
fn encoded_pointer(raw: &[u8], encoding: u8, field: u64, layout: Layout) -> Option<u64> {
    let value: i64 = match encoding & 0x0f {
        0x00 if !layout.wide => i64::from(layout.u32(raw)?),
        0x00 | 0x04 | 0x0c => layout.u64(raw)? as i64,
        0x02 => i64::from(layout.u16(raw)?),
        0x0a => i64::from(layout.u16(raw)? as i16),
        0x03 => i64::from(layout.u32(raw)?),
        0x0b => i64::from(layout.u32(raw)? as i32),
        _ => return None,
    };
    let address = match encoding & 0xf0 {
        0x00 => value as u64,
        0x10 if !layout.wide => field.wrapping_add_signed(value),
        0x10 => field.checked_add_signed(value)?,
        _ => return None,
    };
    Some(layout.address(address))
}

/// The DWARF name of an x86-64 register number of a frame rule.
fn register_name(register: u64) -> String {
    const NAMES: [&str; 17] = [
        "rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15", "rip",
    ];
    NAMES
        .get(register as usize)
        .map_or_else(|| format!("r{register}"), |name| (*name).to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Cie {
    /// The `R` augmentation's pointer encoding.
    pointer_encoding: u8,
    /// The `L` augmentation's LSDA pointer encoding, when present.
    lsda_encoding: Option<u8>,
    /// The encoding of the `P` augmentation's personality pointer, and where
    /// the pointer is in the CIE.
    personality: Option<(u8, usize)>,
    /// Whether the augmentation starts with `z` (an augmentation data
    /// length precedes the FDE's instructions).
    has_length: bool,
    /// The CIE starts with the standard rules for the CFA and return address.
    standard_entry: bool,
    /// Those rules are the whole initial state, including any padding.
    known_entry: bool,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn u8(&mut self) -> Option<u8> {
        let byte = *self.bytes.get(self.at)?;
        self.at += 1;
        Some(byte)
    }

    fn u32(&mut self, layout: Layout) -> Option<u32> {
        let end = self.at.checked_add(4)?;
        let raw = self.bytes.get(self.at..end)?;
        self.at = end;
        layout.u32(raw)
    }

    /// An unsigned LEB128 integer; none when it is truncated or does not
    /// fit 64 bits (the shared reader refuses both, it never cuts a value).
    fn uleb(&mut self) -> Option<u64> {
        let (value, length) = crate::leb128::uleb64(self.bytes.get(self.at..)?).ok()?;
        self.at += length;
        Some(value)
    }

    fn sleb(&mut self) -> Option<i64> {
        let (value, length) = crate::leb128::sleb64(self.bytes.get(self.at..)?).ok()?;
        self.at += length;
        Some(value)
    }

    /// An unsigned LEB128 length, and the position that many bytes on. None
    /// when the length does not fit the address space: a wrapped end would
    /// be a position inside the record.
    fn uleb_span(&mut self) -> Option<usize> {
        let length = usize::try_from(self.uleb()?).ok()?;
        self.at.checked_add(length)
    }

    fn skip(&mut self, count: usize) -> Option<()> {
        let end = self.at.checked_add(count)?;
        (end <= self.bytes.len()).then(|| self.at = end)
    }
}

/// The address of the CIE an FDE at `address` refers to.
fn cie_of(bytes: &[u8], address: u64, layout: Layout) -> Option<u64> {
    let mut cursor = Cursor { bytes, at: 0 };
    let length = cursor.u32(layout)?;
    if length == 0 || length == u32::MAX {
        return None;
    }
    let pointer = cursor.u32(layout)?;
    if pointer == 0 {
        return None; // a CIE, not an FDE
    }
    address.checked_add(4)?.checked_sub(u64::from(pointer))
}

fn parse_cie(bytes: &[u8]) -> Option<Cie> {
    parse_cie_of(bytes, true, Layout::LE64)
}

/// A CIE. With `x86_64_frame`, only one whose alignment factors and return
/// column are those of x86-64 code (what [`facts`] reads); without it, the
/// CIE of any target, for the fields an FDE's range
/// and language-specific data pointer need ([`cover`]): AArch64 has code
/// alignment 4 and return column 30, and its augmentation may name the
/// B key (`B`) or memory tagging (`G`), neither of which adds data.
fn parse_cie_of(bytes: &[u8], x86_64_frame: bool, layout: Layout) -> Option<Cie> {
    let mut cursor = Cursor { bytes, at: 0 };
    let length = cursor.u32(layout)?;
    if length == 0 || length == u32::MAX || cursor.u32(layout)? != 0 {
        return None;
    }
    let end = 4 + length as usize;
    let version = cursor.u8()?;
    if !matches!(version, 1 | 3) {
        return None;
    }
    let mut augmentation = Vec::new();
    loop {
        match cursor.u8()? {
            0 => break,
            byte => augmentation.push(byte),
        }
    }
    let code_align = cursor.uleb()?;
    let data_align = cursor.sleb()?;
    let return_column = if version == 1 {
        u64::from(cursor.u8()?)
    } else {
        cursor.uleb()?
    };
    if x86_64_frame && (code_align != 1 || data_align != -8 || return_column != RETURN_ADDRESS) {
        return None;
    }
    let mut pointer_encoding = 0;
    let mut lsda_encoding = None;
    let mut personality = None;
    let has_length = augmentation.first() == Some(&b'z');
    if has_length {
        let data_end = cursor.uleb_span()?;
        for &letter in &augmentation[1..] {
            match letter {
                b'R' => pointer_encoding = cursor.u8()?,
                b'L' => lsda_encoding = Some(cursor.u8()?),
                b'P' => {
                    let encoding = cursor.u8()?;
                    personality = Some((encoding, cursor.at));
                    cursor.skip(pointer_size(encoding, layout)?)?;
                }
                b'S' => {}
                b'B' | b'G' if !x86_64_frame => {}
                _ => return None,
            }
        }
        cursor.at = data_end;
    } else if !augmentation.is_empty() {
        return None;
    }
    // The CIE's own initial instructions: the common entry state is
    // `DW_CFA_def_cfa: rsp+8` and `DW_CFA_offset: r16 at cfa-8`.
    let instructions = bytes.get(cursor.at..end.min(bytes.len()))?;
    let entry = [0x0c, RSP as u8, 8, 0x80 | RETURN_ADDRESS as u8, 1];
    let standard_entry = instructions.starts_with(&entry);
    // A further rule could already save a register or change the CFA.
    // Refuse to infer a split frame from a comparison with an unknown CIE.
    let known_entry = standard_entry
        && end <= bytes.len()
        && instructions[entry.len()..].iter().all(|&byte| byte == 0);
    Some(Cie {
        pointer_encoding,
        lsda_encoding,
        personality,
        has_length,
        standard_entry,
        known_entry,
    })
}

/// Bytes of an encoded pointer, by its DW_EH_PE format (low nibble).
fn pointer_size(encoding: u8, layout: Layout) -> Option<usize> {
    match encoding & 0x0f {
        0x00 => Some(if layout.wide { 8 } else { 4 }), // absptr
        0x02 | 0x0a => Some(2),
        0x03 | 0x0b => Some(4),
        0x04 | 0x0c => Some(8),
        _ => None,
    }
}

/// The FDE at `address`, read under its CIE.
fn parse_fde(bytes: &[u8], address: u64, cie: &Cie, layout: Layout) -> Option<Fde> {
    let mut cursor = Cursor { bytes, at: 0 };
    let length = cursor.u32(layout)? as usize;
    cursor.u32(layout)?;
    let end = 4 + length;
    let encoding = cie.pointer_encoding;
    let field = address.checked_add(cursor.at as u64)?;
    let size = pointer_size(encoding, layout)?;
    let raw = bytes.get(cursor.at..cursor.at.checked_add(size)?)?;
    let value: i64 = match encoding & 0x0f {
        0x03 => i64::from(layout.u32(raw)?),
        0x0b => i64::from(layout.u32(raw)? as i32),
        0x00 if !layout.wide => i64::from(layout.u32(raw)?),
        0x00 | 0x04 | 0x0c => layout.u64(raw)? as i64,
        _ => return None,
    };
    cursor.skip(size)?;
    let begin = layout.address(match encoding & 0x70 {
        0x00 => value as u64,
        0x10 if !layout.wide => field.wrapping_add_signed(value),
        0x10 => field.checked_add_signed(value)?,
        _ => return None,
    });
    let raw = bytes.get(cursor.at..cursor.at.checked_add(size)?)?;
    let range = if size == 4 {
        u64::from(layout.u32(raw)?)
    } else {
        layout.u64(raw)?
    };
    cursor.skip(size)?;
    let mut lsda = false;
    let mut lsda_address = None;
    if cie.has_length {
        let data_end = cursor.uleb_span()?;
        if let Some(lsda_encoding) = cie.lsda_encoding
            && lsda_encoding != 0xff
        {
            let width = pointer_size(lsda_encoding, layout)?;
            let raw = bytes.get(cursor.at..cursor.at.checked_add(width)?)?;
            lsda = raw.iter().any(|&byte| byte != 0);
            if lsda {
                let field = address.checked_add(cursor.at as u64)?;
                lsda_address = encoded_pointer(raw, lsda_encoding, field, layout);
            }
        }
        cursor.at = data_end;
    } else if cie.lsda_encoding.is_some() {
        return None;
    }
    let instructions = cursor.at..end.min(bytes.len());
    // Keep the graph and caller index of released plans byte-compatible.
    // In particular the old reader refused a malformed first def_cfa_offset.
    let mut legacy_fragment = false;
    while cursor.at < instructions.end {
        legacy_fragment = match cursor.u8()? {
            0x00 => continue,
            0x01..=0x04 | 0x40..=0x7f => false,
            0x0e => cursor.uleb()? != 8,
            _ => true,
        };
        break;
    }
    Some(Fde {
        begin,
        range,
        lsda,
        lsda_address,
        legacy_fragment,
        instructions,
    })
}

/// The first entry rule that describes a changed CFA or a saved register
/// relative to a known x86-64 CIE. An undefined return address (e.g.
/// `_start`) says nothing about a containing frame. Stop at an advance or
/// any instruction we cannot interpret, and never read into the next FDE.
fn initial_frame_rule(bytes: &[u8]) -> Option<String> {
    let mut cursor = Cursor { bytes, at: 0 };
    loop {
        match cursor.u8()? {
            0x00 | 0x0a | 0xc0..=0xff => {} // nop, remember_state, restore
            0x06..=0x08 | 0x2e => {
                // restore_extended, undefined, same_value, GNU_args_size
                cursor.uleb()?;
            }
            0x0c => {
                let register = cursor.uleb()?;
                let offset = cursor.uleb()?;
                if (register, offset) != (RSP, 8) {
                    return Some(format!(
                        "DW_CFA_def_cfa {}+{offset}",
                        register_name(register)
                    ));
                }
            }
            0x0d => {
                let register = cursor.uleb()?;
                if register != RSP {
                    return Some(format!(
                        "DW_CFA_def_cfa_register {}",
                        register_name(register)
                    ));
                }
            }
            0x0e => {
                let offset = cursor.uleb()?;
                if offset != 8 {
                    return Some(format!("DW_CFA_def_cfa_offset {offset}"));
                }
            }
            op @ (0x05 | 0x80..=0xbf) => {
                let (name, register) = if op == 0x05 {
                    ("DW_CFA_offset_extended", cursor.uleb()?)
                } else {
                    ("DW_CFA_offset", u64::from(op & 0x3f))
                };
                // The CIE's data alignment is -8, so one means CFA-8.
                let offset = cursor.uleb()?;
                if (register, offset) != (RETURN_ADDRESS, 1) {
                    return Some(format!("{name} {}", register_name(register)));
                }
            }
            _ => return None,
        }
    }
}

/// Call-site rows one exception table may hold before the reader stops.
pub(crate) const MAX_LSDA_ROWS: usize = 4096;
/// Bytes of one exception table the reader reads at most.
pub(crate) const MAX_LSDA_BYTES: usize = 64 * 1024;
/// Records of one action chain the reader follows at most.
const MAX_ACTION_CHAIN: usize = 64;
pub(crate) const LSDA_ROW_LIMIT: &str = "the call-site table has more rows than the reader reads";
pub(crate) const LSDA_CHAIN_LIMIT: &str = "an action chain is longer than the reader follows";
pub(crate) const LSDA_WORK_LIMIT: &str = "landing pad owner scan exceeded its work limit";
pub(crate) const LSDA_BYTE_LIMIT: &str = "exception table exceeds the 64 KiB read limit";

/// One call-site row of an ELF exception table (Itanium C++ ABI LSDA, as
/// GCC and LLVM write it for x86-64).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LsdaRow {
    pub protected_start: u64,
    pub protected_end: u64,
    /// `None` when no landing pad covers the range: what a call there
    /// raises leaves the function.
    pub landing_pad: Option<u64>,
    /// What the action chain asks for at the pad: cleanups, typed catch
    /// clauses, catch-all clauses and exception specifications.
    pub actions: LsdaActions,
}

/// The kinds of clause an action chain names (Itanium C++ ABI, "Exception
/// Handling Tables"): a type filter above zero is a catch clause (its type
/// table entry zero for `catch (...)`), zero a cleanup, below zero an
/// exception specification. A row without an action is a cleanup alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct LsdaActions {
    pub cleanup: bool,
    pub catches: u32,
    pub catch_all: bool,
    pub filters: u32,
}

/// The readable prefix of an exception table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Lsda {
    /// Where landing pad offsets count from: the function start, or the
    /// LPStart the table names (LLVM names one when the pads lie in another
    /// part of the function).
    pub landing_pad_base: u64,
    pub rows: Vec<LsdaRow>,
    /// Offset of the action table shared by the headers of LLVM split parts.
    pub actions_start: usize,
    /// The offset into the table of a row that lies outside the FDE's
    /// range or before the row above it, where the reader stopped.
    pub stopped_at: Option<usize>,
}

/// An unread pad cannot be below LPStart only if its offset is unsigned.
/// Refuse the bound when the call-site encoding is unknown or missing.
pub(crate) fn unsigned_pad_base(bytes: &[u8], address: u64) -> Option<u64> {
    let encoding = *bytes.first()?;
    let layout = Layout::LE64;
    let size = pointer_size(encoding, layout)?;
    let mut cursor = Cursor {
        bytes,
        at: 1 + size,
    };
    let type_encoding = cursor.u8()?;
    if type_encoding != 0xff {
        pointer_size(type_encoding, layout)?;
        cursor.uleb()?;
    }
    if !matches!(cursor.u8()?, 0x01..=0x04) {
        return None;
    }
    encoded_pointer(
        bytes.get(1..1 + size)?,
        encoding,
        address.checked_add(1)?,
        layout,
    )
}

/// Read the exception table at `address`, whose function is the FDE's range
/// `region`: the call-site table with every landing pad, and the kind of
/// each row's action chain. `bytes` are the bytes mapped at `address` (at
/// most [`MAX_LSDA_BYTES`]); the table must end inside them. Encodings that
/// GCC and LLVM do not write for x86-64 ELF are refused, never guessed.
///
/// The rows of a call-site table are in address order and guard calls of
/// the FDE's own range: the personality routine scans them in order and
/// stops at the first that starts past the faulting call. LLVM's split
/// functions (`-fsplit-machine-functions`, basic-block sections) give each
/// part its own header but one action table, and the length of each part's
/// call-site table runs to that action table, over the next part's header.
/// The reader therefore stops at the first row that lies outside the FDE's
/// range or starts before the row above it ends, and says where.
///
/// Each call-site row and each action record spends a step, including
/// malformed records and the first attempt before a larger read.
pub(crate) fn parse_lsda(
    bytes: &[u8],
    address: u64,
    region: std::ops::Range<u64>,
    layout: Layout,
    steps: &mut usize,
) -> Result<Lsda, &'static str> {
    let region_start = region.start;
    const OMIT: u8 = 0xff;
    let mut cursor = Cursor { bytes, at: 0 };
    let start_encoding = cursor.u8().ok_or("the exception table is truncated")?;
    let landing_pad_base = if start_encoding == OMIT {
        region_start
    } else {
        let size = pointer_size(start_encoding, layout).ok_or("unsupported LPStart encoding")?;
        let field = address
            .checked_add(cursor.at as u64)
            .ok_or("the exception table's address overflows")?;
        let raw = bytes
            .get(cursor.at..cursor.at + size)
            .ok_or("the exception table is truncated")?;
        let base = encoded_pointer(raw, start_encoding, field, layout)
            .ok_or("unsupported LPStart encoding")?;
        cursor.at += size;
        base
    };
    let type_encoding = cursor.u8().ok_or("the exception table is truncated")?;
    let type_base = if type_encoding == OMIT {
        None
    } else {
        pointer_size(type_encoding, layout).ok_or("unsupported type table encoding")?;
        let offset = cursor
            .uleb()
            .ok_or("the exception table's type table offset does not read")?;
        Some(
            usize::try_from(offset)
                .ok()
                .and_then(|offset| cursor.at.checked_add(offset))
                .ok_or("the exception table's type table offset overflows")?,
        )
    };
    let site_encoding = cursor.u8().ok_or("the exception table is truncated")?;
    if !matches!(site_encoding, 0x01 | 0x02 | 0x03 | 0x04 | 0x0b) {
        return Err("unsupported call-site encoding");
    }
    let table_end = cursor
        .uleb_span()
        .ok_or("the call-site table length does not read")?;
    if table_end > MAX_LSDA_BYTES {
        return Err(LSDA_BYTE_LIMIT);
    }
    if table_end > bytes.len() || type_base.is_some_and(|base| table_end > base) {
        return Err("the call-site table extends past the bytes read");
    }
    let actions_start = table_end;
    let site = |cursor: &mut Cursor<'_>| -> Option<u64> {
        match site_encoding {
            0x01 => cursor.uleb(),
            0x02 => {
                let raw = cursor.bytes.get(cursor.at..cursor.at + 2)?;
                cursor.at += 2;
                layout.u16(raw).map(u64::from)
            }
            0x03 => cursor.u32(layout).map(u64::from),
            0x0b => {
                let raw = cursor.u32(layout)?;
                u64::try_from(raw as i32).ok()
            }
            _ => {
                let raw = cursor.bytes.get(cursor.at..cursor.at + 8)?;
                cursor.at += 8;
                layout.u64(raw)
            }
        }
    };
    let mut rows: Vec<LsdaRow> = Vec::new();
    let mut stopped_at = None;
    while cursor.at < table_end {
        if rows.len() >= MAX_LSDA_ROWS {
            return Err(LSDA_ROW_LIMIT);
        }
        *steps = steps.checked_sub(1).ok_or(LSDA_WORK_LIMIT)?;
        let row_at = cursor.at;
        let (Some(start), Some(length)) = (site(&mut cursor), site(&mut cursor)) else {
            return Err("a call-site row does not read");
        };
        // A range outside the FDE's, or one out of order, is no row of this
        // table: the reader stops there, before reading the rest of it.
        let protected = region_start.checked_add(start).and_then(|protected_start| {
            Some((protected_start, protected_start.checked_add(length)?))
        });
        let Some((protected_start, protected_end)) = protected.filter(|&(start, end)| {
            end <= region.end && rows.last().is_none_or(|above| start >= above.protected_end)
        }) else {
            stopped_at = Some(row_at);
            break;
        };
        let (Some(pad), Some(action)) = (site(&mut cursor), cursor.uleb()) else {
            return Err("a call-site row does not read");
        };
        if cursor.at > table_end {
            return Err("a call-site row runs past its table");
        }
        let landing_pad = if pad == 0 {
            None
        } else {
            Some(
                landing_pad_base
                    .checked_add(pad)
                    .ok_or("a landing pad address overflows")?,
            )
        };
        let actions = if action == 0 {
            LsdaActions {
                cleanup: true,
                ..LsdaActions::default()
            }
        } else {
            read_actions(
                bytes,
                actions_start,
                action - 1,
                type_base,
                type_encoding,
                layout,
                steps,
            )?
        };
        rows.push(LsdaRow {
            protected_start,
            protected_end,
            landing_pad,
            actions,
        });
    }
    Ok(Lsda {
        landing_pad_base,
        rows,
        actions_start,
        stopped_at,
    })
}

/// The kinds of clause in the action chain that starts `offset` bytes into
/// the action table at `actions_start`.
fn read_actions(
    bytes: &[u8],
    actions_start: usize,
    offset: u64,
    type_base: Option<usize>,
    type_encoding: u8,
    layout: Layout,
    steps: &mut usize,
) -> Result<LsdaActions, &'static str> {
    let mut found = LsdaActions::default();
    let mut at = usize::try_from(offset)
        .ok()
        .and_then(|offset| actions_start.checked_add(offset))
        .ok_or("an action offset overflows")?;
    for _ in 0..MAX_ACTION_CHAIN {
        *steps = steps.checked_sub(1).ok_or(LSDA_WORK_LIMIT)?;
        let limit = type_base.unwrap_or(bytes.len()).min(bytes.len());
        if at >= MAX_LSDA_BYTES {
            return Err(LSDA_BYTE_LIMIT);
        }
        if at >= limit {
            return Err("an action record lies outside the action table");
        }
        let mut cursor = Cursor { bytes, at };
        let filter = cursor.sleb().ok_or("an action record does not read")?;
        let next_at = cursor.at;
        let next = cursor.sleb().ok_or("an action record does not read")?;
        match filter.cmp(&0) {
            std::cmp::Ordering::Equal => found.cleanup = true,
            std::cmp::Ordering::Less => found.filters += 1,
            std::cmp::Ordering::Greater => {
                // The type table entry `filter` (counted from one) below its
                // base: zero for `catch (...)`.
                let base = type_base.ok_or("a catch clause without a type table")?;
                let size =
                    pointer_size(type_encoding, layout).ok_or("unsupported type table encoding")?;
                let entry = usize::try_from(filter)
                    .ok()
                    .and_then(|filter| filter.checked_mul(size))
                    .and_then(|offset| base.checked_sub(offset))
                    .ok_or("a type table entry lies outside the table")?;
                let raw = bytes
                    .get(
                        entry
                            ..entry
                                .checked_add(size)
                                .filter(|&end| end <= MAX_LSDA_BYTES)
                                .ok_or(LSDA_BYTE_LIMIT)?,
                    )
                    .ok_or("a type table entry lies outside the bytes read")?;
                if raw.iter().all(|&byte| byte == 0) {
                    found.catch_all = true;
                } else {
                    found.catches += 1;
                }
            }
        }
        if next == 0 {
            return Ok(found);
        }
        at = isize::try_from(next)
            .ok()
            .and_then(|next| next_at.checked_add_signed(next))
            .ok_or("an action chain leaves the table")?;
    }
    Err(LSDA_CHAIN_LIMIT)
}

/// The address ranges the frame description entries of an unwind index
/// cover, and whether a handler may cover each: what [`cover`] reads.
///
/// The C++ and Rust personality routines find a function's landing pads
/// through the language-specific data area its FDE names, and the unwinder
/// finds the FDE by the address of the call that raised. A call at an
/// address inside an FDE without such an area, or inside no FDE at all,
/// therefore has no landing pad in its own function: what it raises leaves
/// the function.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UnwindCover {
    /// `(start, end, handler)` in start order. `handler` is set for an FDE
    /// with a language-specific data area and for a row that could not be
    /// read, which then reaches to the next row's start.
    rows: Vec<(u64, u64, bool)>,
    /// For each row, the greatest end of the rows up to it that may hold a
    /// handler: rows of a well-formed index do not overlap, and this keeps
    /// the answer right when they do.
    handler_ends: Vec<u64>,
}

impl UnwindCover {
    /// The row with the greatest start at or below `address`.
    fn row_at(&self, address: u64) -> Option<usize> {
        self.rows
            .partition_point(|row| row.0 <= address)
            .checked_sub(1)
    }

    /// Whether no row that may hold a handler covers `address`.
    pub(crate) fn handler_free(&self, address: u64) -> bool {
        self.row_at(address)
            .is_none_or(|index| self.handler_ends[index] <= address)
    }

    /// Whether a row starts at `address`.
    pub(crate) fn starts_at(&self, address: u64) -> bool {
        self.row_at(address)
            .is_some_and(|index| self.rows[index].0 == address)
    }

    /// The range `[start, end)` of the row that covers `address`, when the
    /// row was read and no other row overlaps it there.
    pub(crate) fn range(&self, address: u64) -> Option<(u64, u64)> {
        let index = self.row_at(address)?;
        let (start, end, _) = self.rows[index];
        let before = index
            .checked_sub(1)
            .is_none_or(|previous| self.rows[previous].1 <= start);
        let after = self.rows.get(index + 1).is_none_or(|next| next.0 >= end);
        (address < end && before && after).then_some((start, end))
    }
}

/// What a PE x64 exception directory says about handlers
/// (`Image::pe_x64_handler_cover`): the cover of its rows, a row holding a
/// handler when its `UNWIND_INFO` declares an exception or termination
/// handler, chains to another row, or could not be read; and the starts of
/// the rows that continue another row's function (chained, or not read),
/// which therefore do not start a function of their own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PeHandlerCover {
    pub cover: UnwindCover,
    pub continuing: BTreeSet<u64>,
}

/// The cover of PE x64 `rows`: `(start, end, header)`, with `header` the
/// first byte of the row's `UNWIND_INFO` (version in bits 0 to 2, flags
/// above), or `None` for a row whose unwind information is another row (an
/// odd unwind address) or could not be read. Versions 1 and 2 with no flag
/// (no `UNW_FLAG_EHANDLER`, `UNW_FLAG_UHANDLER` or `UNW_FLAG_CHAININFO`)
/// declare no handler (Microsoft, "x64 exception handling").
pub(crate) fn pe_cover(rows: &[(u64, u64, Option<u8>)]) -> PeHandlerCover {
    const CHAININFO: u8 = 4;
    let mut found = PeHandlerCover::default();
    for &(start, end, header) in rows {
        let (version, flags) = match header {
            Some(byte) => (byte & 7, Some(byte >> 3)),
            None => (0, None),
        };
        let plain = matches!(version, 1 | 2) && flags == Some(0);
        if !matches!(version, 1 | 2) || flags.is_none_or(|flags| flags & CHAININFO != 0) {
            found.continuing.insert(start);
        }
        found.cover.rows.push((start, end, !plain));
    }
    found.cover.rows.sort_unstable();
    let mut greatest = 0;
    for &(_, end, handler) in &found.cover.rows {
        if handler {
            greatest = greatest.max(end);
        }
        found.cover.handler_ends.push(greatest);
    }
    found
}

/// The cover of `rows` (function start, FDE address) of an unwind index,
/// for every machine alike. `read(address, limit)` returns up to `limit`
/// mapped bytes at a virtual address.
pub(crate) fn cover(
    rows: &[(u64, u64)],
    layout: Layout,
    read: impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> UnwindCover {
    let mut cies: BTreeMap<u64, Option<Cie>> = BTreeMap::new();
    let mut found = UnwindCover::default();
    for (index, &(start, fde)) in rows.iter().enumerate() {
        let entry = read(fde, ENTRY_BYTES).and_then(|bytes| {
            let cie_address = cie_of(&bytes, fde, layout)?;
            let cie = cies
                .entry(cie_address)
                .or_insert_with(|| {
                    read(cie_address, ENTRY_BYTES)
                        .and_then(|bytes| parse_cie_of(&bytes, false, layout))
                })
                .clone()?;
            parse_fde(&bytes, fde, &cie, layout)
        });
        let row = match entry {
            Some(entry) if entry.begin == start && entry.range > 0 => {
                (start, start.saturating_add(entry.range), entry.lsda)
            }
            // Not read: anything up to the next row may be covered.
            _ => (
                start,
                rows.get(index + 1).map_or(u64::MAX, |next| next.0),
                true,
            ),
        };
        found.rows.push(row);
    }
    found.rows.sort_unstable();
    let mut greatest = 0;
    for &(_, end, handler) in &found.rows {
        if handler {
            greatest = greatest.max(end);
        }
        found.handler_ends.push(greatest);
    }
    found
}

/// The cover of `rows` (function start, address of its row) of a 32-bit ARM
/// exception index (`.ARM.exidx`, Exception Handling ABI for the ARM
/// Architecture, "Index table entries"), sorted by start. A row covers the
/// code up to the start of the next one. It names a handler only through an
/// entry of the exception-handling table (`.ARM.extab`):
///
/// - `EXIDX_CANTUNWIND` (1) in its second word says that nothing is raised
///   through the function, so nothing in it handles anything;
/// - the unwinding instructions in the row itself (bit 31 set, the short form
///   of personality routine 0) have no room for a descriptor;
/// - an entry of the compact model (personality routines 0 to 2) lists its
///   descriptors behind the unwinding instructions, and a word of zero ends
///   the list: one that is empty names none;
/// - an entry with a personality routine of its own (C++, Rust) may.
///
/// `word` reads four mapped bytes. A row that could not be read, or is none
/// of these, may hold a handler.
pub(crate) fn arm_cover(rows: &[(u64, u64)], word: impl Fn(u64) -> Option<u32>) -> UnwindCover {
    let plain = |row: u64| {
        let second = word(row.checked_add(4)?)?;
        if second == 1 {
            return Some(true);
        }
        if second >> 31 != 0 {
            return Some(second >> 24 == 0x80);
        }
        let entry = prel31(second, row + 4);
        let head = word(entry)?;
        let more = match head >> 24 {
            0x80 => 0,
            0x81 | 0x82 => u64::from(head >> 16 & 0xff),
            _ => return Some(false),
        };
        Some(word(entry.checked_add(4 * (1 + more))?)? == 0)
    };
    let mut found = UnwindCover::default();
    let mut greatest = 0;
    for (index, &(start, row)) in rows.iter().enumerate() {
        let end = rows.get(index + 1).map_or(u64::MAX, |next| next.0);
        let handler = plain(row) != Some(true);
        if handler {
            greatest = greatest.max(end);
        }
        found.rows.push((start, end, handler));
        found.handler_ends.push(greatest);
    }
    found
}

#[cfg(test)]
mod arm_cover_tests {
    use super::{UnwindCover, arm_cover, prel31};
    use std::collections::BTreeMap;

    /// Rows at 0x9000 for functions at 0x1000, 0x1100, ..., each with its
    /// second word, and the words of the table entries they name.
    fn read(seconds: &[u32], entries: &[(u64, &[u32])]) -> UnwindCover {
        let mut memory: BTreeMap<u64, u32> = BTreeMap::new();
        let mut rows = Vec::new();
        for (index, &second) in seconds.iter().enumerate() {
            let row = 0x9000 + 8 * index as u64;
            rows.push((0x1000 + 0x100 * index as u64, row));
            memory.insert(row + 4, second);
        }
        for (at, words) in entries {
            for (index, &word) in words.iter().enumerate() {
                memory.insert(at + 4 * index as u64, word);
            }
        }
        arm_cover(&rows, |at| memory.get(&at).copied())
    }

    /// The second word of row `index` that names the entry at `at`.
    fn entry(index: u32, at: u32) -> u32 {
        at.wrapping_sub(0x9004 + 8 * index) & 0x7fff_ffff
    }

    #[test]
    fn a_row_names_a_handler_only_through_a_table_entry() {
        let seconds = [
            // No unwinding, and the short form in the row.
            1,
            0x80b0_b0b0,
            // The short form of a personality routine that has none.
            0x81b0_b0b0,
            // Entries of the compact model without a descriptor and with.
            entry(3, 0x8000),
            entry(4, 0x8010),
            entry(5, 0x8020),
            entry(6, 0x8030),
            // A personality routine of the program's own.
            entry(7, 0x8040),
            // An entry that is not mapped, and one that ends too early.
            entry(8, 0x7000),
            entry(9, 0x8050),
            1,
        ];
        let entries: [(u64, &[u32]); 6] = [
            (0x8000, &[0x80b0_b0b0, 0]),
            (0x8010, &[0x8102_b0b0, 0xb0b0_b0b0, 0xb0b0_b0b0, 0]),
            (0x8020, &[0x80b0_b0b0, 0x0004_0000]),
            (0x8030, &[0x8101_b0b0, 0, 0x0004_0000]),
            (0x8040, &[0x7fff_f000, 0]),
            (0x8050, &[0x8201_b0b0, 0xb0b0_b0b0]),
        ];
        let cover = read(&seconds, &entries);
        let handlers = [2_u64, 5, 6, 7, 8, 9];
        for index in 0..seconds.len() as u64 {
            for address in [0x1000 + 0x100 * index, 0x10fe + 0x100 * index] {
                assert_eq!(
                    cover.handler_free(address),
                    !handlers.contains(&index),
                    "0x{address:x}"
                );
            }
        }
        // Nothing before the first row, and the last one has no end.
        assert!(cover.handler_free(0xffe));
        assert_eq!(cover.range(0x1000), Some((0x1000, 0x1100)));
        assert_eq!(cover.range(0x1a00), Some((0x1a00, u64::MAX)));
        assert!(cover.starts_at(0x1100) && !cover.starts_at(0x1102) && !cover.starts_at(0xffe));
    }

    #[test]
    fn a_prel31_field_counts_from_itself() {
        assert_eq!(prel31(0x7fff_f000, 0x9000), 0x8000);
        assert_eq!(prel31(0x10, 0x9000), 0x9010);
        // Past the end of the address space it wraps.
        assert_eq!(prel31(0x7fff_0000, 0x9000), 0xffff_9000);
    }
}

#[cfg(test)]
mod leb_tests {
    use super::{Cursor, Layout};

    #[test]
    fn a_uleb_that_does_not_fit_64_bits_is_refused() {
        // Finding 2-L12: the tenth byte carries bit 63 only; 0x7f there used
        // to be cut down to its lowest bit and returned as a value.
        let bytes = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
        assert_eq!(
            Cursor {
                bytes: &bytes,
                at: 0
            }
            .uleb(),
            None
        );
        let max = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
        assert_eq!(Cursor { bytes: &max, at: 0 }.uleb(), Some(u64::MAX));
        // Eleven bytes, truncated input.
        let long = [0x80; 11];
        assert_eq!(
            Cursor {
                bytes: &long,
                at: 0
            }
            .uleb(),
            None
        );
        assert_eq!(
            Cursor {
                bytes: &[0x80],
                at: 0
            }
            .uleb(),
            None
        );
        // The position moves past exactly the integer read, and not at all
        // on a refusal.
        let mut cursor = Cursor {
            bytes: &[0x88, 0x01, 0x78, 0xff],
            at: 0,
        };
        assert_eq!(cursor.uleb(), Some(0x88));
        assert_eq!(cursor.sleb(), Some(-8));
        assert_eq!((cursor.sleb(), cursor.at), (None, 3));
    }

    #[test]
    fn a_length_that_wraps_the_position_is_refused() {
        // Finding 2-L8: `at + length` wrapped in release builds and left
        // the position inside the record.
        let mut bytes = vec![0xff; 9];
        bytes.push(0x01);
        let mut cursor = Cursor {
            bytes: &bytes,
            at: 0,
        };
        assert_eq!(cursor.uleb_span(), None);
        let mut cursor = Cursor {
            bytes: &[0x03, 0, 0, 0],
            at: 0,
        };
        assert_eq!(cursor.uleb_span(), Some(4));
        assert_eq!(
            Cursor {
                bytes: &[0; 8],
                at: usize::MAX - 1
            }
            .u32(Layout::LE64),
            None
        );
        assert_eq!(
            Cursor {
                bytes: &[0; 8],
                at: 2
            }
            .skip(usize::MAX),
            None
        );
        assert_eq!(
            super::cie_of(&[8, 0, 0, 0, 1, 0, 0, 0], u64::MAX - 1, Layout::LE64),
            None
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_lsda(
        bytes: &[u8],
        address: u64,
        region: std::ops::Range<u64>,
    ) -> Result<Lsda, &'static str> {
        let mut steps = usize::MAX;
        super::parse_lsda(bytes, address, region, Layout::LE64, &mut steps)
    }

    #[test]
    fn overlong_call_site_tables_report_the_byte_limit() {
        let bytes = [0xff, 0xff, 1, 0x80, 0x80, 4];
        assert_eq!(parse_lsda(&bytes, 0x9000, 0..1), Err(LSDA_BYTE_LIMIT));
    }

    #[test]
    fn the_lsda_budget_charges_rows_and_action_records_even_on_failure() {
        let table = [0xff, 0xff, 1, 4, 0, 1, 1, 1, 0, 1, 0, 0];
        let mut steps = 5;
        let parsed = super::parse_lsda(&table, 0x9000, 0..1, Layout::LE64, &mut steps).unwrap();
        assert_eq!(parsed.rows.len(), 1);
        assert_eq!(steps, 2);
        assert_eq!(
            super::parse_lsda(&table, 0x9000, 0..1, Layout::LE64, &mut steps),
            Err(LSDA_WORK_LIMIT)
        );
        assert_eq!(steps, 0);
    }

    /// A CIE as GCC writes it: version 1, "zR", code alignment 1, data
    /// alignment -8, return column 16, pcrel|sdata4, def_cfa rsp+8,
    /// offset r16 at cfa-8.
    fn cie() -> Vec<u8> {
        let body = [
            0, 0, 0, 0, // CIE id
            1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b, // version .. augmentation data
            0x0c, 7, 8, 0x90, 1, 0, 0, // def_cfa rsp+8; offset r16 cfa-8; nops
        ];
        let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
        bytes.extend(body);
        bytes
    }

    /// An FDE at `address` for `[begin, begin + range)` whose CIE is at
    /// `cie`, with `instructions`.
    fn fde(address: u64, cie: u64, begin: u64, range: u32, instructions: &[u8]) -> Vec<u8> {
        let mut body = ((address + 4 - cie) as u32).to_le_bytes().to_vec();
        let field = address + 8;
        body.extend(((begin as i64 - field as i64) as i32).to_le_bytes());
        body.extend(range.to_le_bytes());
        body.push(0); // augmentation data length
        body.extend(instructions);
        let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
        bytes.extend(body);
        bytes
    }

    /// The records of a section without an index: several terminators, a
    /// record of a dropped function, the end without a terminator, and every
    /// cut of it.
    #[test]
    fn the_records_of_a_frame_section_are_read_one_after_the_other() {
        const AT: u64 = 0x1000;
        let mut bytes = cie();
        let end = |bytes: &Vec<u8>| AT + bytes.len() as u64;
        let first = end(&bytes);
        bytes.extend(fde(first, AT, 0x4400, 0x20, &[]));
        bytes.extend([0; 8]);
        let second = end(&bytes);
        bytes.extend(fde(second, AT, 0x4000, 0x22, &[]));
        let empty = end(&bytes);
        bytes.extend(fde(empty, AT, 0x4800, 0, &[]));
        let read = |bytes: &[u8], end, limit| frame_rows(bytes, AT, Layout::LE64, end, limit);
        let both = vec![(0x4000, second), (0x4400, first)];
        assert_eq!(read(&bytes, FrameEnd::Bytes, 9), Ok((both, 0)));
        // Where the section ends is not known: the first terminator is it.
        let one = Ok((vec![(0x4400, first)], 0));
        assert_eq!(read(&bytes, FrameEnd::Terminator, 9), one);
        assert!(read(&bytes, FrameEnd::Bytes, 1).is_err());
        for cut in 0..bytes.len() {
            // No cut makes up a row.
            if let Ok((rows, _)) = read(&bytes[..cut], FrameEnd::Bytes, 9) {
                assert!(rows.iter().all(|row| [0x4000, 0x4400].contains(&row.0)));
            }
        }
        // A record that names no CIE is counted, and counts for the limit.
        let mut unread = bytes.clone();
        unread[(second - AT) as usize + 4] ^= 0x40;
        assert_eq!(
            read(&unread, FrameEnd::Bytes, 9),
            Ok((vec![(0x4400, first)], 1))
        );
        assert!(read(&unread, FrameEnd::Bytes, 1).is_err());
        // A record of the 64-bit form is counted, and the ones behind it read.
        let mut long = u32::MAX.to_le_bytes().to_vec();
        long.extend(8_u64.to_le_bytes());
        long.extend([0; 8]);
        long.extend(cie());
        let behind = AT + long.len() as u64;
        long.extend(fde(behind, AT + 20, 0x4000, 0x22, &[]));
        assert_eq!(
            read(&long, FrameEnd::Bytes, 9),
            Ok((vec![(0x4000, behind)], 1))
        );
        // A length past the end, in both forms.
        long[4..12].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(read(&long, FrameEnd::Bytes, 9).is_err());
        unread[..4].copy_from_slice(&0x7fff_ffff_u32.to_le_bytes());
        assert!(read(&unread, FrameEnd::Bytes, 9).is_err());
    }

    /// `prel31` fields are signed and from their own address.
    #[test]
    fn a_prel31_field_counts_from_its_own_address() {
        assert_eq!(prel31(0x10, 0x8000), 0x8010);
        assert_eq!(prel31(0x7fff_fff0, 0x8000), 0x7ff0);
        // The top bit belongs to the caller.
        assert_eq!(prel31(0xffff_fff0, 0x8000), 0x7ff0);
        assert_eq!(prel31(0x7fff_0000, 0x8000), 0xffff_8000);
    }

    #[test]
    fn entry_rules_and_metadata_are_not_evidence_of_a_split_frame() {
        for instructions in [
            &[0x07, 16][..],             // _start: DW_CFA_undefined rip
            &[0x0c, 7, 8],               // def_cfa rsp+8
            &[0x0d, 7],                  // def_cfa_register rsp
            &[0x90, 1],                  // offset rip at cfa-8
            &[0x05, 16, 1],              // offset_extended rip at cfa-8
            &[0x08, 3],                  // same_value rbx
            &[0x0a],                     // remember_state
            &[0x2e, 16],                 // GNU_args_size
            &[0x07, 16, 0x41, 0x0e, 16], // the frame changes after entry
            &[0x0c, 6],                  // truncated def_cfa
            &[0x83],                     // truncated offset
            &[0x3f],                     // unrecognised instruction
        ] {
            let read = |address, _| match address {
                0x1000 => Some(cie()),
                0x1100 => Some(fde(0x1100, 0x1000, 0x4000, 0x22, instructions)),
                _ => None,
            };
            let row = describe(0x4000, 0x1100, read).unwrap();
            assert_eq!(row.mid_frame, None, "{instructions:02x?}");
            // The released graph profile used a broader first-opcode rule.
            assert_eq!(facts(&[(0x4000, 0x1100)], read).fragments[&0x4000], 0x4022);
        }
    }

    #[test]
    fn only_a_known_change_from_the_cie_at_entry_identifies_a_split_frame() {
        let mut extra_save = cie();
        // The CIE already saved rbx at CFA-16 in its initial instructions.
        let at = extra_save.len() - 2;
        extra_save[at..].copy_from_slice(&[0x83, 2]);
        let read = |address, _| match address {
            0x1000 => Some(cie()),
            0x1080 => Some(extra_save.clone()),
            0x1100 => Some(fde(0x1100, 0x1000, 0x4000, 0x22, &[0x0c, 7, 8, 0x83, 2])),
            0x1200 => Some(fde(0x1200, 0x1080, 0x5000, 0x22, &[0x83, 2])),
            _ => None,
        };
        let changed = describe(0x4000, 0x1100, read).unwrap();
        assert_eq!(changed.mid_frame.as_deref(), Some("DW_CFA_offset rbx"));
        let unchanged = describe(0x5000, 0x1200, read).unwrap();
        assert_eq!(unchanged.mid_frame, None);
    }

    #[test]
    fn a_part_entered_in_another_frame_is_a_fragment_and_a_function_is_not() {
        let cie_at = 0x1000;
        // GCC's cold part: def_cfa rbp+16 and saved registers at once.
        let cold = fde(
            0x1100,
            cie_at,
            0x4000,
            0x22,
            &[0x0c, 6, 16, 0x83, 4, 0x86, 2],
        );
        // An ordinary function: advance 1, then def_cfa_offset 16.
        let normal = fde(0x1200, cie_at, 0x5000, 0x40, &[0x41, 0x0e, 16, 0x86, 2]);
        // An entry that only restates the entry CFA offset.
        let restated = fde(0x1300, cie_at, 0x6000, 0x10, &[0x0e, 8]);
        let read = |address: u64, _limit: usize| -> Option<Vec<u8>> {
            match address {
                0x1000 => Some(cie()),
                0x1100 => Some(cold.clone()),
                0x1200 => Some(normal.clone()),
                0x1300 => Some(restated.clone()),
                _ => None,
            }
        };
        let found = facts(
            &[(0x4000, 0x1100), (0x5000, 0x1200), (0x6000, 0x1300)],
            read,
        );
        assert_eq!(
            found.fragments.into_iter().collect::<Vec<_>>(),
            vec![(0x4000, 0x4022)]
        );
        // "zR" names no LSDA: no row has a handler.
        assert_eq!(
            found.without_handlers.into_iter().collect::<Vec<_>>(),
            vec![0x4000, 0x5000, 0x6000]
        );
    }

    /// A CIE with an LSDA pointer, as a C++ compiler writes it ("zPLR"),
    /// with the alignment factors and return column given.
    fn cie_with_lsda(code_align: u8, return_column: u8) -> Vec<u8> {
        let body = [
            0,
            0,
            0,
            0, // CIE id
            1,
            b'z',
            b'P',
            b'L',
            b'R',
            0,
            code_align,
            0x78,
            return_column,
            7,    // augmentation data length
            0x9b, // personality: indirect pcrel sdata4
            0,
            0,
            0,
            0,    // personality pointer
            0x1b, // LSDA: pcrel sdata4
            0x1b, // FDE pointers: pcrel sdata4
            0,
            0,
            0,
        ];
        let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
        bytes.extend(body);
        bytes
    }

    /// An FDE under [`cie_with_lsda`], with the LSDA pointer given.
    fn fde_with_lsda(address: u64, cie: u64, begin: u64, range: u32, lsda: i32) -> Vec<u8> {
        let mut body = ((address + 4 - cie) as u32).to_le_bytes().to_vec();
        let field = address + 8;
        body.extend(((begin as i64 - field as i64) as i32).to_le_bytes());
        body.extend(range.to_le_bytes());
        body.push(4); // augmentation data length
        body.extend(lsda.to_le_bytes());
        let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
        bytes.extend(body);
        bytes
    }

    /// The cover names, for x86-64 and AArch64 frame descriptions alike,
    /// which addresses a handler may cover: those of an FDE with a
    /// language-specific data area and those of a row that was not read.
    /// An address in an FDE without one, or in no row, is free of handlers.
    #[test]
    fn the_cover_tells_addresses_a_handler_may_cover_from_the_rest() {
        // AArch64: code alignment 4, return column 30. `facts` reads no
        // such CIE; the cover does.
        for (code_align, return_column, word) in [(1, 16, 8), (4, 30, 8), (1, 8, 4)] {
            let plain = fde(0x1100, 0x1000, 0x4000, 0x20, &[]);
            let handled = fde_with_lsda(0x1200, 0x1080, 0x5000, 0x40, 0x1234);
            let unhandled = fde_with_lsda(0x1300, 0x1080, 0x6000, 0x10, 0);
            let read = |address: u64, _limit: usize| -> Option<Vec<u8>> {
                match address {
                    0x1000 => {
                        let mut plain_cie = cie();
                        // Version, "zR", then the two factors and the column.
                        plain_cie[12] = code_align;
                        plain_cie[14] = return_column;
                        Some(plain_cie)
                    }
                    0x1080 => Some(cie_with_lsda(code_align, return_column)),
                    0x1100 => Some(plain.clone()),
                    0x1200 => Some(handled.clone()),
                    0x1300 => Some(unhandled.clone()),
                    // The row at 0x7000 names an FDE that cannot be read.
                    _ => None,
                }
            };
            let found = cover(
                &[
                    (0x4000, 0x1100),
                    (0x5000, 0x1200),
                    (0x6000, 0x1300),
                    (0x7000, 0x1400),
                    (0x8000, 0x1100),
                ],
                Layout {
                    big: false,
                    wide: word == 8,
                },
                read,
            );
            // No row below 0x4000; a row without an LSDA; the gap after it.
            for free in [
                0x3fff, 0x4000, 0x401f, 0x4020, 0x4fff, 0x6000, 0x600f, 0x6010,
            ] {
                assert!(found.handler_free(free), "{code_align} 0x{free:x}");
            }
            // The FDE with an LSDA, and the unread row up to the next one.
            for covered in [0x5000, 0x503f, 0x7000, 0x7fff] {
                assert!(!found.handler_free(covered), "{code_align} 0x{covered:x}");
            }
            assert!(found.handler_free(0x5040));
            // The row at 0x8000 names the FDE of 0x4000: its start does not
            // match, so it is not read and reaches to the end.
            assert!(!found.handler_free(0x8000) && !found.handler_free(u64::MAX - 1));
            assert_eq!(found.range(0x4010), Some((0x4000, 0x4020)));
            assert_eq!(found.range(0x4020), None);
            assert_eq!(found.range(0x5001), Some((0x5000, 0x5040)));
            assert_eq!(found.range(0x3000), None);
        }
        // Without rows nothing is covered.
        let empty = cover(&[], Layout::LE64, |_, _| None);
        assert!(empty.handler_free(0x1000));
        assert_eq!(empty.range(0x1000), None);
    }

    /// i386 C++ code that is not position independent names its personality
    /// routine and its LSDA by absolute pointers of four bytes. Read as
    /// eight, the row would be one that cannot be read, or the LSDA pointer
    /// would take in the bytes behind it.
    #[test]
    fn absolute_pointers_of_a_32_bit_target_have_four_bytes() {
        let entry = |id: u32, body: &[u8]| {
            let mut bytes = (body.len() as u32 + 4).to_le_bytes().to_vec();
            bytes.extend(id.to_le_bytes());
            bytes.extend(body);
            bytes
        };
        // "zPLR", factors 1 and -4, column 8, seven bytes of data: the
        // personality (absolute), the encodings of the LSDA (absolute) and
        // of the FDE's pointers.
        let cie = |pointers: u8| {
            let mut body = b"\x01zPLR\0\x01\x7c\x08\x07\x00".to_vec();
            body.extend([0x10, 0x90, 0x04, 0x08, 0x00, pointers]);
            entry(0, &body)
        };
        let fde = |at: u32, cie: u32, begin: u32, lsda: u32| {
            let mut body = begin.to_le_bytes().to_vec();
            body.extend(0x40_u32.to_le_bytes());
            body.push(4);
            body.extend(lsda.to_le_bytes());
            // DW_CFA_advance_loc, as the first instruction.
            body.push(0x41);
            entry(at + 4 - cie, &body)
        };
        let relative = 0x0804_9080_u32.wrapping_sub(0x1300 + 8);
        let read = |address: u64, _limit: usize| match address {
            0x1000 => Some(cie(0x00)),
            0x1080 => Some(cie(0x1b)),
            0x1100 => Some(fde(0x1100, 0x1000, 0x0804_9000, 0x0805_0000)),
            0x1200 => Some(fde(0x1200, 0x1000, 0x0804_9040, 0)),
            0x1300 => Some(fde(0x1300, 0x1080, relative, 0)),
            _ => None,
        };
        let rows = [
            (0x0804_9000, 0x1100),
            (0x0804_9040, 0x1200),
            (0x0804_9080, 0x1300),
        ];
        let narrow = Layout {
            big: false,
            wide: false,
        };
        let found = cover(&rows, narrow, read);
        for (start, _) in rows {
            assert_eq!(found.range(start + 1), Some((start, start + 0x40)));
            assert_eq!(found.handler_free(start), start != 0x0804_9000);
        }
    }

    /// The rows of 64-bit big-endian PowerPC: `zR`, code alignment 4, return
    /// column 65, pointers of four bytes relative to their own address.
    #[test]
    fn a_big_endian_target_is_read_alike() {
        let word = |value: u32| value.to_be_bytes();
        let entry =
            |id: u32, body: &[u8]| [&word(body.len() as u32 + 4)[..], &word(id), body].concat();
        let cie = entry(0, b"\x01zR\0\x04\x78\x41\x01\x1b\x0c\x01\x00");
        let fde = |at: u32, begin: u32, size: u32| {
            let distance = begin.wrapping_sub(at + 8);
            entry(
                at + 4 - 0x1000,
                &[&word(distance)[..], &word(size), &[0; 4]].concat(),
            )
        };
        let target = Layout {
            big: true,
            wide: true,
        };
        let read = |address: u64, _limit: usize| match address {
            0x1000 => Some(cie.clone()),
            0x1100 => Some(fde(0x1100, 0x4000, 0x120)),
            0x1200 => Some(fde(0x1200, 0x0800, 0x40)),
            _ => None,
        };
        let rows = [(0x800, 0x1200), (0x4000, 0x1100)];
        let found = cover(&rows, target, read);
        assert_eq!(found.range(0x411f), Some((0x4000, 0x4120)));
        assert_eq!(found.range(0x800), Some((0x800, 0x840)));
        assert!(found.handler_free(0x800) && found.handler_free(0x4000));
        // Read in the other order the rows are not known, and may be covered.
        let other = cover(&rows, Layout::LE64, read);
        assert!(!other.handler_free(0x800) && !other.handler_free(0x4000));
        assert_eq!(target.u16(&[0x12, 0x34]), Some(0x1234));
        assert_eq!(target.u32(&[0; 3]), None);
    }

    /// `describe` decodes the FDE's LSDA pointer (PC-relative here) and
    /// names the first rule of a part entered in another frame.
    #[test]
    fn a_row_description_gives_the_lsda_address_and_the_first_rule() {
        let handled = fde_with_lsda(0x1200, 0x1080, 0x5000, 0x40, 0x1234);
        let cold = fde(0x1100, 0x1000, 0x4000, 0x22, &[0x0c, 6, 16, 0x83, 4]);
        let read = |address: u64, _limit: usize| -> Option<Vec<u8>> {
            match address {
                0x1000 => Some(cie()),
                0x1080 => Some(cie_with_lsda(1, 16)),
                0x1100 => Some(cold.clone()),
                0x1200 => Some(handled.clone()),
                _ => None,
            }
        };
        let row = describe(0x5000, 0x1200, read).unwrap();
        // The pointer field follows length, CIE pointer, begin, range and
        // the augmentation length: 17 bytes into the FDE.
        assert_eq!(row.lsda, Some(Ok(0x1200 + 17 + 0x1234)));
        assert_eq!((row.begin, row.end, row.fde), (0x5000, 0x5040, 0x1200));
        // Length, id, version, "zPLR", the two factors, the return column, the
        // augmentation length and the encoding stand before the pointer.
        let personality = PersonalityPointer {
            encoding: 0x9b,
            field: 0x1080 + 4 + 4 + 1 + 5 + 3 + 1 + 1,
        };
        assert_eq!(row.personality, Some(personality));
        assert_eq!(row.mid_frame, None);
        let part = describe(0x4000, 0x1100, read).unwrap();
        assert_eq!(part.mid_frame.as_deref(), Some("DW_CFA_def_cfa rbp+16"));
        assert_eq!((part.lsda, part.personality), (None, None));
        // A row whose FDE starts elsewhere is not described.
        assert_eq!(describe(0x4001, 0x1100, read), None);
    }

    /// A GCC-shaped table: typed and catch-all clauses through the type
    /// table, a cleanup, and a range without a pad.
    #[test]
    fn an_exception_table_gives_each_pad_and_the_kind_of_its_clauses() {
        let mut table = vec![0xff, 0x9b, 26, 0x01, 12];
        table.extend([0x04, 0x05, 0x20, 0x01]); // catch clauses
        table.extend([0x10, 0x05, 0x30, 0x00]); // cleanup
        table.extend([0x20, 0x05, 0x00, 0x00]); // no landing pad
        // Action 1: type 2, then (next +1) type 1; type 1 is catch (...).
        table.extend([0x02, 0x01, 0x01, 0x00]);
        table.extend([0x10, 0, 0, 0, 0, 0, 0, 0]);
        let parsed = parse_lsda(&table, 0x9000, 0x1000..0x1100).unwrap();
        assert_eq!(parsed.landing_pad_base, 0x1000);
        assert_eq!(parsed.stopped_at, None);
        let rows: Vec<_> = parsed
            .rows
            .iter()
            .map(|row| {
                (
                    row.protected_start,
                    row.protected_end,
                    row.landing_pad,
                    row.actions,
                )
            })
            .collect();
        assert_eq!(
            rows,
            vec![
                (
                    0x1004,
                    0x1009,
                    Some(0x1020),
                    LsdaActions {
                        catches: 1,
                        catch_all: true,
                        ..LsdaActions::default()
                    }
                ),
                (
                    0x1010,
                    0x1015,
                    Some(0x1030),
                    LsdaActions {
                        cleanup: true,
                        ..LsdaActions::default()
                    }
                ),
                (
                    0x1020,
                    0x1025,
                    None,
                    LsdaActions {
                        cleanup: true,
                        ..LsdaActions::default()
                    }
                ),
            ]
        );
        // An exception specification is a filter below zero.
        let mut filtered = vec![0xff, 0x9b, 10, 0x01, 4, 0x04, 0x05, 0x20, 0x01];
        filtered.extend([0x7f, 0x00, 0, 0, 0, 0, 0, 0]);
        let parsed = parse_lsda(&filtered, 0x9000, 0x1000..0x1100).unwrap();
        assert_eq!(parsed.rows[0].actions.filters, 1);
    }

    /// LLVM's layout of a split function: the table names its LPStart (the
    /// cold part), and the call-site length runs over the next part's
    /// header to the shared action table. The reader stops at the first
    /// row outside the FDE's range.
    #[test]
    fn a_split_function_table_counts_pads_from_its_lpstart_and_stops_at_the_next_header() {
        let address = 0x9000_u64;
        let cold = 0x2000_u64;
        let mut table = vec![0x10];
        table.extend(((cold as i64) - (address as i64 + 1)).to_le_bytes());
        // TType omitted, uleb128 call sites, length 20: this part's row
        // and the next part's header and row.
        table.extend([0xff, 0x01, 20]);
        table.extend([0x01, 0x05, 0x01, 0x00]);
        let next = address + table.len() as u64;
        table.push(0x10);
        table.extend(((cold as i64) - (next as i64 + 1)).to_le_bytes());
        table.extend([0xff, 0x01, 0x04, 0x00, 0x0a, 0x00, 0x00]);
        let parsed = parse_lsda(&table, address, 0x1000..0x1008).unwrap();
        assert_eq!(parsed.landing_pad_base, cold);
        assert_eq!(parsed.rows.len(), 1);
        assert_eq!(parsed.rows[0].landing_pad, Some(cold + 1));
        assert_eq!(
            (parsed.rows[0].protected_start, parsed.rows[0].protected_end),
            (0x1001, 0x1006)
        );
        assert_eq!(parsed.stopped_at, Some(16));
        // Read for the cold part's own row, the second header is a table
        // of one row without a pad.
        let second = parse_lsda(&table[16..], next, cold..cold + 0x0a).unwrap();
        assert_eq!(second.rows.len(), 1);
        assert_eq!(second.rows[0].landing_pad, None);
    }

    /// Encodings no x86-64 ELF compiler writes, a catch clause without a
    /// type table and a table that runs past its bytes are refused.
    #[test]
    fn an_exception_table_the_reader_does_not_understand_is_refused() {
        let region = 0x1000..0x1100;
        // Call-site encoding 0x09 (sleb128) is not a call-site encoding.
        assert!(parse_lsda(&[0xff, 0xff, 0x09, 0x00], 0x9000, region.clone()).is_err());
        // An indirect LPStart.
        assert!(parse_lsda(&[0x9b, 0, 0, 0, 0, 0xff, 0x01, 0], 0x9000, region.clone()).is_err());
        // A catch clause and no type table.
        let catch = [0xff, 0xff, 0x01, 0x04, 0x04, 0x05, 0x20, 0x01, 0x01, 0x00];
        assert_eq!(
            parse_lsda(&catch, 0x9000, region.clone()),
            Err("a catch clause without a type table")
        );
        // The length runs past the bytes.
        assert!(parse_lsda(&[0xff, 0xff, 0x01, 0x40, 0x04], 0x9000, region.clone()).is_err());
        // Truncated.
        assert!(parse_lsda(&[0xff], 0x9000, region).is_err());
    }

    /// The x86-64 reader still refuses a CIE of another machine: its
    /// fragment rule is about the x86-64 entry frame.
    #[test]
    fn the_fragment_reader_still_refuses_a_cie_of_another_machine() {
        let mut other = cie();
        other[12] = 4;
        other[14] = 30;
        assert!(parse_cie(&other).is_none());
        assert!(parse_cie_of(&other, false, Layout::LE64).is_some());
        assert!(parse_cie(&cie()).is_some());
    }
}
