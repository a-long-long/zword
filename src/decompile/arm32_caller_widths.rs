//! What the direct callers of a Thumb function of a linked ARM32 ELF
//! executable put in its argument registers (the caller-widths layer,
//! `PassSet::ARM32_CALLER_WIDTHS`).
//!
//! AAPCS32 (6.5) has the caller extend an argument narrower than a word to
//! 32 bits, so a callee built with optimization reads its `unsigned char`
//! or `unsigned short` parameter as a whole register and shows nothing of
//! the width. The callers show it: each one makes the value with a byte or
//! halfword load (`ldrb`, `ldrh`) or cuts it to those bits (`uxtb`, `uxth`,
//! a mask) just before the call. Where every caller does, the parameter
//! holds that many low bits and zeros above them on every call the image
//! makes.
//!
//! The evidence is observed bytes, read once per image:
//!
//! - Thumb code is swept linearly from the start of each executable
//!   segment, as the index of direct calls reads it (`arm32_calls`). A first
//!   sweep collects every address a direct branch or a `TBB`/`TBH` table
//!   enters. The second follows the registers along straight-line code: at
//!   such an address, at a function start and after any instruction that
//!   is not decoded here, nothing is known of any register. Code after an
//!   unconditional branch, a return or a table is taken as unreachable
//!   until the next such address, a code pointer of the image (below) or
//!   a push of LR (a prologue), and neither what it writes nor a call in it
//!   is evidence: those bytes are literal pools, tables and padding.
//! - At a `BL`, a `BLX` or a branch into a Thumb function start, each of R0
//!   to R3 is classed by the last instruction that wrote it: a byte or
//!   halfword load, a byte or halfword cut, a constant, or anything else.
//!   A signed load or extension is anything else: plain `char` is unsigned
//!   on ARM, and a negative value is no unsigned byte.
//! - A function has unknown callers where its address is data: every
//!   aligned word of every file-backed segment, and every `MOVW`/`MOVT`
//!   pair, is checked for its Thumb code pointer. An image that may hold
//!   A32 code is read for A32 `BLX` instructions that enter it as well.
//!   Either takes away all of its evidence.
//!
//! A position is claimed only when no call disagrees: 16 bits when some
//! caller loads or cuts a halfword and the others pass bytes, halfwords or
//! constants of 16 bits, and 8 bits when some caller cuts a computed value
//! to a byte and the others load bytes or pass byte constants. A byte that
//! every caller only loads is not claimed: code built with
//! `-fshort-enums`, as ARM firmware is, keeps an enumeration in a byte, and
//! a parameter of that type is `int` to C.

use super::arm32_calls::Arm32Calls;
use crate::arm32::{ArmMode, direct};
use crate::image::Image;
use iced_x86::FlowControl;
use std::collections::HashMap;

/// Executable bytes one index reads; more leave no index. The bytes are
/// held while the index is built.
const MAX_CODE_BYTES: u64 = 64 << 20;
/// File-backed bytes read for code pointers; more leave no index.
const MAX_DATA_BYTES: u64 = 256 << 20;
/// Branch destinations one sweep keeps; more leave no index.
const MAX_LABELS: usize = 1 << 22;
/// Functions with direct callers one index keeps; more leave no index.
const MAX_FUNCTIONS: usize = 1 << 20;
/// Readings of the branches before the reached code is settled; more leave
/// no index.
const MAX_ROUNDS: usize = 64;
/// Rows of one `TBB`/`TBH` table.
const MAX_TABLE_ROWS: u64 = 1024;
/// Bytes of data read at once.
const PIECE: usize = 64 * 1024;

/// What one caller put in an argument register, as flags.
const VETO: u8 = 1;
const LOAD8: u8 = 2;
const CUT8: u8 = 4;
const LOAD16: u8 = 8;
const CUT16: u8 = 16;
const CONST8: u8 = 32;
const CONST16: u8 = 64;

/// The widths of the argument registers of Thumb functions, by start.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CallerWidths {
    /// Thumb starts (bit 0 clear) and their answers, sorted by start: two
    /// bits per position from R0 up, 1 for 8 bits and 2 for 16. Functions
    /// without a claim are not kept.
    rows: Vec<(u32, u8)>,
}

impl CallerWidths {
    /// The index of a linked ARM32 ELF executable; `None` for any other
    /// image, or when a bound is reached or a read fails.
    pub fn build(image: &Image, calls: &Arm32Calls) -> Option<Self> {
        if image.info.format != "elf"
            || image.info.architecture != "arm"
            || !image.is_arm32_static_executable()
        {
            return None;
        }
        let segments: Vec<(u64, u64)> = image
            .info
            .segments
            .iter()
            .filter(|segment| segment.executable)
            .map(|segment| (segment.address, segment.file_size.min(segment.memory_size)))
            .filter(|&(_, backed)| backed != 0)
            .collect();
        let total = segments
            .iter()
            .try_fold(0u64, |sum, &(_, backed)| sum.checked_add(backed))?;
        if segments.is_empty() || total > MAX_CODE_BYTES {
            return None;
        }
        let thumb_only = image.arm32_elf_core_mode(segments[0].0).is_some();
        let mut code = Vec::with_capacity(segments.len());
        for &(address, backed) in &segments {
            code.push((
                address,
                super::arm32_calls::read_segment(image, address, backed)?,
            ));
        }
        let called = |address: u64| calls.called(address, ArmMode::Thumb);
        let mut pointers = code_pointers(image, &code)?;
        pointers.extend(built_pointers(&code, &called)?);
        pointers.sort_unstable();
        pointers.dedup();
        let mut index = Index {
            pointers,
            ..Index::default()
        };
        index.sweep(&code, &called)?;
        if !thumb_only {
            for (address, bytes) in &code {
                index.a32_entries(*address, bytes, &called);
            }
        }
        if image.capture_failure().is_some() || super::cancel::requested() {
            return None;
        }
        Some(index.finish())
    }

    /// The answer for the function at `start`, whose bit 0 is set for
    /// Thumb: two bits per argument position from R0 up, 1 for at most the
    /// low 8 bits and 2 for at most the low 16. Zero makes no claim.
    pub fn widths(&self, start: u64) -> u16 {
        if start & 1 == 0 {
            return 0;
        }
        let Ok(start) = u32::try_from(start & !1) else {
            return 0;
        };
        self.rows
            .binary_search_by_key(&start, |row| row.0)
            .map_or(0, |at| u16::from(self.rows[at].1))
    }

    /// The index of Thumb `bytes` at `address`, read as the one executable
    /// segment of an image that holds no data words (tests).
    #[cfg(test)]
    pub(crate) fn of_bytes(address: u64, bytes: &[u8], calls: &Arm32Calls) -> Self {
        let end = address + bytes.len() as u64;
        let mut index = Index::default();
        if address.is_multiple_of(4) {
            index.pointers = bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|w| u32::from_le_bytes(*w))
                .filter(|&w| w & 1 != 0 && (address..end).contains(&u64::from(w & !1)))
                .collect();
        }
        let code = [(address, bytes.to_vec())];
        let called = |target| calls.called(target, ArmMode::Thumb);
        index
            .pointers
            .extend(built_pointers(&code, &called).expect("fixture fits"));
        index.pointers.sort_unstable();
        index.pointers.dedup();
        index.sweep(&code, &called).expect("fixture fits the index");
        index.finish()
    }
}

/// What the straight line knows of a register.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Class {
    #[default]
    Other,
    Load8,
    Cut8,
    Load16,
    Cut16,
    Constant(u32),
}

impl Class {
    fn flags(self) -> u8 {
        match self {
            Self::Other => VETO,
            Self::Load8 => LOAD8,
            Self::Cut8 => CUT8,
            Self::Load16 => LOAD16,
            Self::Cut16 => CUT16,
            Self::Constant(0..=0xff) => CONST8,
            Self::Constant(0x100..=0xffff) => CONST16,
            Self::Constant(_) => VETO,
        }
    }

    /// The class of a value cut to its low `bits`.
    fn cut(bits: u32) -> Self {
        match bits {
            1..=8 => Self::Cut8,
            9..=16 => Self::Cut16,
            _ => Self::Other,
        }
    }

    /// The class of an AND with `mask`.
    fn mask(mask: u32) -> Self {
        Self::cut(32 - mask.leading_zeros())
    }
}

/// What one instruction does, as far as the sweep follows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Effect {
    /// Writes none of R0 to R12.
    Nothing,
    /// A push of LR: the prologue of a function, reached through some call.
    Prologue,
    /// Writes the registers of the mask; one alone takes the class.
    Write(u16, Class),
    /// Copies the second register to the first.
    Copy(u8, u8),
    /// `MOVT`: the high half of the register.
    Top(u8, u16),
    /// A direct call: the destination, the set it enters.
    Call(u64, ArmMode),
    /// A call through a register.
    CallUnknown,
    /// A direct branch; whether it is conditional.
    Branch(u64, bool),
    /// Control does not reach the next instruction.
    End,
    /// `TBB` (false) or `TBH` (true) on the PC.
    Table(bool),
    /// Starts an IT block of this many instructions.
    It(u8),
    /// `ADR`: the register gets a code address.
    Address(u8, u64),
    /// A jump through a table the sweep cannot read: the code after it may
    /// be entered at addresses that are not known.
    Opaque,
    /// Nothing is known of any register after it.
    Unknown,
}

/// Registers R0 to R12 and LR.
const TRACKED: usize = 15;
/// What a call may change: R0 to R3, R12 and LR.
const CALL_CLOBBERS: u16 = 0x500f;

#[derive(Debug, Default)]
struct Index {
    /// Sorted, from the first sweep.
    labels: Vec<u32>,
    flags: HashMap<u32, [u8; 4]>,
    /// The Thumb code pointers among the words of the image, sorted: each
    /// enters code that some caller reaches, and has callers not known.
    pointers: Vec<u32>,
}

impl Index {
    fn sweep(&mut self, code: &[(u64, Vec<u8>)], called: &dyn Fn(u64) -> bool) -> Option<()> {
        // The destinations of branches in reachable code. Reachability
        // depends on them, so they are read again until no more are found:
        // a branch read in bytes that are not code (a literal pool) would
        // break up the lines of real code.
        let mut labels: std::collections::HashSet<u32> =
            self.pointers.iter().map(|&word| word & !1).collect();
        for _ in 0..MAX_ROUNDS {
            let mut labels_cell = std::cell::RefCell::new(labels);
            let again = reach_labels(code, called, &labels_cell)?;
            labels = std::mem::take(labels_cell.get_mut());
            if !again {
                let mut labels: Vec<u32> = labels.into_iter().collect();
                labels.sort_unstable();
                self.labels = labels;
                return self.follow_all(code, called);
            }
        }
        None
    }

    fn follow_all(&mut self, code: &[(u64, Vec<u8>)], called: &dyn Fn(u64) -> bool) -> Option<()> {
        for (address, bytes) in code {
            self.follow(*address, bytes, called)?;
        }
        for word in std::mem::take(&mut self.pointers) {
            self.pointer(word);
        }
        Some(())
    }

    /// The second sweep: the classes of the argument registers at each call.
    fn follow(&mut self, address: u64, bytes: &[u8], called: &dyn Fn(u64) -> bool) -> Option<()> {
        let mut state = [Class::Other; TRACKED];
        let mut dead = true;
        // After a jump through an unknown table: the code is reached, but
        // from where is not known, until the next known entry.
        let mut blind = false;
        let mut it = 0u8;
        let labels = std::mem::take(&mut self.labels);
        let boundary = |at: u64| {
            called(at) || u32::try_from(at).is_ok_and(|at| labels.binary_search(&at).is_ok())
        };
        let result = walk(address, bytes, &boundary, &mut |pc, _, effect, _| {
            if boundary(pc) {
                state = [Class::Other; TRACKED];
                dead = false;
                blind = false;
            }
            let conditional = it > 0;
            it = it.saturating_sub(1);
            if dead || blind {
                // Unreachable bytes are no evidence, nor are bytes entered
                // from places not known.
                state = [Class::Other; TRACKED];
            }
            match effect {
                Effect::Nothing => {}
                // Code that saves its link is a function's entry. Its
                // registers are the arguments, which the line does not know.
                Effect::Prologue => {
                    if dead {
                        dead = false;
                    }
                }
                Effect::Write(mask, class) => {
                    let class = if conditional || mask.count_ones() != 1 {
                        Class::Other
                    } else {
                        class
                    };
                    for reg in 0..TRACKED {
                        if mask >> reg & 1 != 0 {
                            state[reg] = class;
                        }
                    }
                }
                Effect::Copy(d, m) => {
                    let class = if conditional {
                        Class::Other
                    } else {
                        state.get(usize::from(m)).copied().unwrap_or_default()
                    };
                    if let Some(slot) = state.get_mut(usize::from(d)) {
                        *slot = class;
                    }
                }
                // `built_pointers` read these as code pointers.
                Effect::Top(d, _) | Effect::Address(d, _) => {
                    if let Some(slot) = state.get_mut(usize::from(d)) {
                        *slot = Class::Other;
                    }
                }
                Effect::Call(target, mode) => {
                    // Bytes no code reaches are no call.
                    if !dead && mode == ArmMode::Thumb && called(target) {
                        self.site(target, &state)?;
                    }
                    for reg in 0..TRACKED {
                        if CALL_CLOBBERS >> reg & 1 != 0 {
                            state[reg] = Class::Other;
                        }
                    }
                }
                Effect::CallUnknown => {
                    for reg in 0..TRACKED {
                        if CALL_CLOBBERS >> reg & 1 != 0 {
                            state[reg] = Class::Other;
                        }
                    }
                }
                Effect::Branch(target, is_conditional) => {
                    // A branch into a function start passes the registers
                    // on as a call does.
                    if !dead && called(target) {
                        self.site(target, &state)?;
                    }
                    if !is_conditional && !conditional {
                        dead = true;
                    }
                }
                Effect::End | Effect::Table(_) => {
                    if conditional {
                        state = [Class::Other; TRACKED];
                    } else {
                        dead = true;
                    }
                }
                Effect::Opaque => {
                    state = [Class::Other; TRACKED];
                    if !conditional && !dead {
                        blind = true;
                    }
                }
                Effect::It(count) => it = count,
                Effect::Unknown => state = [Class::Other; TRACKED],
            }
            Some(())
        });
        self.labels = labels;
        result
    }

    /// One call of the Thumb function at `target` with `state`.
    fn site(&mut self, target: u64, state: &[Class; TRACKED]) -> Option<()> {
        let target = u32::try_from(target).ok()?;
        if !self.flags.contains_key(&target) && self.flags.len() >= MAX_FUNCTIONS {
            return None;
        }
        let row = self.flags.entry(target).or_default();
        for (flags, class) in row.iter_mut().zip(state) {
            *flags |= class.flags();
        }
        Some(())
    }

    /// `word` may be a code pointer: the Thumb function it enters has
    /// callers that are not known.
    fn pointer(&mut self, word: u32) {
        if word & 1 != 0
            && let Some(row) = self.flags.get_mut(&(word & !1))
        {
            *row = [VETO; 4];
        }
    }

    /// An A32 `BLX` of an image that may hold A32 code enters a Thumb
    /// function from code the Thumb sweep does not read.
    fn a32_entries(&mut self, address: u64, bytes: &[u8], called: &dyn Fn(u64) -> bool) {
        let skip = ((4 - address % 4) % 4) as usize;
        let mut at = skip;
        while at + 4 <= bytes.len() {
            if let Some((target, ArmMode::Thumb, _)) =
                direct(ArmMode::Arm, &bytes[at..at + 4], address + at as u64)
                && called(target)
                && let Ok(target) = u32::try_from(target)
                && let Some(row) = self.flags.get_mut(&target)
            {
                *row = [VETO; 4];
            }
            at += 4;
        }
    }

    fn finish(self) -> CallerWidths {
        let mut rows: Vec<(u32, u8)> = self
            .flags
            .into_iter()
            .filter_map(|(start, flags)| {
                let answer = flags
                    .iter()
                    .enumerate()
                    .fold(0u8, |answer, (i, &flags)| answer | level(flags) << (2 * i));
                (answer != 0).then_some((start, answer))
            })
            .collect();
        rows.sort_unstable();
        rows.shrink_to_fit();
        CallerWidths { rows }
    }
}

/// The Thumb code pointers among the aligned words of every file-backed
/// segment, sorted: odd words that enter the executable bytes read.
fn code_pointers(image: &Image, code: &[(u64, Vec<u8>)]) -> Option<Vec<u32>> {
    let in_code = |address: u64| {
        code.iter()
            .any(|(start, bytes)| (*start..*start + bytes.len() as u64).contains(&address))
    };
    let mut pointers = Vec::new();
    // The aligned words of `bytes` at `address`.
    let mut scan = |address: u64, bytes: &[u8]| {
        let skip = ((4 - address % 4) % 4) as usize;
        for word in bytes.get(skip..).unwrap_or_default().as_chunks::<4>().0 {
            let word = u32::from_le_bytes(*word);
            if word & 1 != 0 && in_code(u64::from(word & !1)) {
                if pointers.len() >= MAX_LABELS {
                    return None;
                }
                pointers.push(word);
            }
        }
        Some(())
    };
    // The executable segments were read already.
    for (address, bytes) in code {
        scan(*address, bytes)?;
    }
    let mut total = 0u64;
    for (index, segment) in image.info.segments.iter().enumerate() {
        let backed = segment.file_size.min(segment.memory_size);
        if segment.executable || !segment.readable || backed == 0 {
            continue;
        }
        total = total.checked_add(backed)?;
        if total > MAX_DATA_BYTES {
            return None;
        }
        // Pieces of whole words, so that every aligned word is read whole.
        let lead = (4 - segment.address % 4) % 4;
        let mut at = 0u64;
        while at < backed {
            if super::cancel::requested() {
                return None;
            }
            let want = if at == 0 && lead != 0 {
                lead.min(backed)
            } else {
                (backed - at).min(PIECE as u64)
            } as usize;
            let bytes = image.read_data_chunk(index, at, want).ok()?;
            if bytes.len() != want {
                return None;
            }
            scan(segment.address.checked_add(at)?, &bytes)?;
            at += want as u64;
        }
    }
    pointers.sort_unstable();
    pointers.dedup();
    Some(pointers)
}

/// One reading of the destinations of the branches in code that is reached
/// from a function start, a code pointer or a destination in `labels`,
/// which takes in those found; whether one found lies before the branch
/// that found it, so that another reading may reach more.
fn reach_labels(
    code: &[(u64, Vec<u8>)],
    called: &dyn Fn(u64) -> bool,
    labels: &std::cell::RefCell<std::collections::HashSet<u32>>,
) -> Option<bool> {
    let mut again = false;
    let known = |at: u64| u32::try_from(at).is_ok_and(|at| labels.borrow().contains(&at));
    let boundary = |at: u64| called(at) || known(at);
    for (address, bytes) in code {
        let mut dead = true;
        let mut it = 0u8;
        walk(*address, bytes, &boundary, &mut |pc, _, effect, table| {
            if boundary(pc) || effect == Effect::Prologue {
                dead = false;
            }
            let conditional = it > 0;
            it = it.saturating_sub(1);
            if dead {
                return Some(());
            }
            let mut keep = |target: u64| {
                let mut labels = labels.borrow_mut();
                if labels.insert(u32::try_from(target).ok()?) {
                    again |= target <= pc;
                    if labels.len() > MAX_LABELS {
                        return None;
                    }
                }
                Some(())
            };
            match effect {
                Effect::Branch(target, is_conditional) => {
                    keep(target)?;
                    dead = !is_conditional && !conditional;
                }
                Effect::Table(_) => {
                    table.iter().try_for_each(|&target| keep(target))?;
                    dead = !conditional;
                }
                Effect::End => dead = !conditional,
                Effect::It(count) => it = count,
                _ => {}
            }
            Some(())
        })?;
    }
    Some(again)
}

/// The code pointers that `MOVW`/`MOVT` pairs and `ADR` put in registers,
/// with the Thumb bit set, read from every byte of the code whether it is
/// reached or not: each enters a function its direct calls do not show.
fn built_pointers(code: &[(u64, Vec<u8>)], called: &dyn Fn(u64) -> bool) -> Option<Vec<u32>> {
    let mut pointers = Vec::new();
    for (address, bytes) in code {
        let mut low: [Option<u32>; TRACKED] = [None; TRACKED];
        walk(*address, bytes, called, &mut |_, _, effect, _| {
            let mut keep = |word: u32| {
                if pointers.len() >= MAX_LABELS {
                    return None;
                }
                pointers.push(word);
                Some(())
            };
            match effect {
                Effect::Write(mask, class) => {
                    for reg in 0..TRACKED {
                        if mask >> reg & 1 != 0 {
                            low[reg] = match class {
                                Class::Constant(value) if mask.count_ones() == 1 => Some(value),
                                _ => None,
                            };
                        }
                    }
                }
                Effect::Copy(d, m) => {
                    let value = low.get(usize::from(m)).copied().flatten();
                    if let Some(slot) = low.get_mut(usize::from(d)) {
                        *slot = value;
                    }
                }
                Effect::Top(d, high) => {
                    if let Some(slot) = low.get_mut(usize::from(d)) {
                        if let Some(value @ 0..=0xffff) = *slot {
                            keep(u32::from(high) << 16 | value | 1)?;
                        }
                        *slot = None;
                    }
                }
                Effect::Address(d, target) => {
                    keep(u32::try_from(target).ok()? | 1)?;
                    if let Some(slot) = low.get_mut(usize::from(d)) {
                        *slot = None;
                    }
                }
                Effect::Nothing | Effect::Prologue | Effect::It(_) => {}
                _ => low = [None; TRACKED],
            }
            Some(())
        })?;
    }
    Some(pointers)
}

/// The claim the calls of one position make (see the module documentation).
fn level(flags: u8) -> u8 {
    if flags & VETO != 0 || flags == 0 {
        0
    } else if flags & (LOAD16 | CUT16 | CONST16) != 0 {
        if flags & (LOAD16 | CUT16) != 0 { 2 } else { 0 }
    } else if flags & CUT8 != 0 {
        1
    } else {
        0
    }
}

/// Visit each Thumb instruction of `bytes` at `address` in order, with its
/// address, length, effect and, for a table, the addresses it enters.
fn walk(
    address: u64,
    bytes: &[u8],
    boundary: &dyn Fn(u64) -> bool,
    visit: &mut dyn FnMut(u64, u8, Effect, &[u64]) -> Option<()>,
) -> Option<()> {
    if !address.is_multiple_of(2) {
        return Some(());
    }
    let half = |at: usize| -> Option<u32> {
        Some(u32::from(u16::from_le_bytes([
            *bytes.get(at)?,
            *bytes.get(at + 1)?,
        ])))
    };
    let mut at = 0usize;
    let mut table = Vec::new();
    while at + 2 <= bytes.len() {
        if at % (1 << 16) == 0 && super::cancel::requested() {
            return None;
        }
        let pc = address + at as u64;
        let first = half(at)?;
        // A 32-bit instruction never spans a function start or a branch
        // destination: the instruction is the one that starts there.
        let wide = first >= 0xe800 && !boundary(pc + 2);
        let (len, effect) = if wide {
            match half(at + 2) {
                Some(second) => (4u8, t32(first, second, &bytes[at..at + 4], pc)),
                None => (2, Effect::Unknown),
            }
        } else if first >= 0xe800 {
            (2, Effect::Unknown)
        } else {
            (2, t16(first, &bytes[at..at + 2], pc))
        };
        table.clear();
        let mut next = at + usize::from(len);
        let mut effect = effect;
        if let Effect::Table(halfwords) = effect {
            // The table follows the instruction; it ends where the first
            // of its destinations begins.
            let base = pc + 4;
            let size = if halfwords { 2 } else { 1 };
            let mut end = u64::MAX;
            let mut row = base;
            while row < end && (row - base) / size < MAX_TABLE_ROWS {
                let offset = (row - address) as usize;
                let entry = if halfwords {
                    half(offset)
                } else {
                    bytes.get(offset).map(|&byte| u32::from(byte))
                };
                let Some(entry) = entry else {
                    break;
                };
                let target = base + 2 * u64::from(entry);
                if target < row + size {
                    // A destination inside the table is no table.
                    break;
                }
                end = end.min(target);
                table.push(target);
                row += size;
            }
            if end != u64::MAX && end > base && row >= end {
                next = usize::try_from(end - address).ok()?;
            } else {
                // A table cut short by a bound or by the bytes: its other
                // destinations are not known.
                table.clear();
                effect = Effect::Opaque;
            }
        }
        visit(pc, len, effect, &table)?;
        at = next;
    }
    Some(())
}

fn bit(reg: u32) -> u16 {
    1 << (reg & 15)
}

/// The registers of a write to `reg`, or the end of the line for the PC.
fn write(reg: u32, class: Class) -> Effect {
    match reg & 15 {
        15 => Effect::End,
        13 => Effect::Nothing,
        reg => Effect::Write(bit(reg), class),
    }
}

fn t16(h: u32, bytes: &[u8], pc: u64) -> Effect {
    let d = h & 7;
    let high = h >> 8 & 7;
    if let Some((target, _, flow)) = direct(ArmMode::Thumb, bytes, pc) {
        return Effect::Branch(target, flow != FlowControl::UnconditionalBranch);
    }
    match h >> 11 {
        // LSL, LSR, ASR by a constant; LSL #0 is a copy.
        0..=2 => {
            let (kind, amount, m) = (h >> 11, h >> 6 & 31, h >> 3 & 7);
            match (kind, amount) {
                (0, 0) => Effect::Copy(d as u8, m as u8),
                (1, 1..=31) => write(d, Class::cut(32 - amount)),
                _ => write(d, Class::Other),
            }
        }
        3 => write(d, Class::Other),
        4 => write(high, Class::Constant(h & 255)),
        5 => Effect::Nothing,
        6 | 7 => write(high, Class::Other),
        8 if h & 0x400 == 0 => match h >> 6 & 15 {
            // TST, CMP, CMN.
            8 | 10 | 11 => Effect::Nothing,
            _ => write(d, Class::Other),
        },
        8 => {
            let rd = h & 7 | h >> 4 & 8;
            let rm = h >> 3 & 15;
            match h >> 8 & 3 {
                // ADD PC, Rm jumps through a computed offset (a case table).
                0 if rd == 15 => Effect::Opaque,
                0 => write(rd, Class::Other),
                1 => Effect::Nothing,
                2 if rd == 15 => Effect::End,
                2 if rm == 15 || rm == 13 || rd == 13 => write(rd, Class::Other),
                2 => Effect::Copy(rd as u8, rm as u8),
                _ if h & 0x80 != 0 => Effect::CallUnknown,
                _ => Effect::End,
            }
        }
        9 => write(high, Class::Other),
        10 | 11 => match h >> 9 & 7 {
            0..=2 => Effect::Nothing,
            5 => write(d, Class::Load16),
            6 => write(d, Class::Load8),
            _ => write(d, Class::Other),
        },
        12 | 14 | 16 | 18 => Effect::Nothing,
        13 | 19 => write(if h >> 11 == 13 { d } else { high }, Class::Other),
        15 => write(d, Class::Load8),
        17 => write(d, Class::Load16),
        20 => Effect::Address(high as u8, ((pc + 4) & !3) + u64::from(h & 255) * 4),
        21 => write(high, Class::Other),
        22 | 23 => t16_other(h),
        // STM writes its base; LDM its list and maybe its base.
        24 => write(high, Class::Other),
        25 => Effect::Write((h & 255) as u16 | bit(high), Class::Other),
        26 | 27 => match h >> 8 & 15 {
            // UDF.
            14 => Effect::End,
            // SVC: a handler may return values in R0 to R3.
            _ => Effect::Write(0xf, Class::Other),
        },
        _ => Effect::Unknown,
    }
}

/// The miscellaneous halfwords, 0xb000 to 0xbfff.
fn t16_other(h: u32) -> Effect {
    let d = h & 7;
    match h >> 8 & 15 {
        0 => Effect::Nothing,
        2 => match h >> 6 & 3 {
            2 => write(d, Class::Cut16),
            3 => write(d, Class::Cut8),
            _ => write(d, Class::Other),
        },
        4 => Effect::Nothing,
        5 => Effect::Prologue,
        12 | 13 => {
            if h & 0x100 != 0 {
                Effect::End
            } else {
                Effect::Write((h & 255) as u16, Class::Other)
            }
        }
        6 => Effect::Nothing,
        10 if h & 0xc0 != 0x80 => write(d, Class::Other),
        // BKPT: a semihosting call returns values in R0 to R3.
        14 => Effect::Write(0xf, Class::Other),
        15 if h & 15 != 0 => {
            // IT: the mask gives the count of what it predicates.
            let mask = h & 15;
            Effect::It((4 - mask.trailing_zeros()) as u8)
        }
        15 => Effect::Nothing,
        _ => Effect::Unknown,
    }
}

/// `ThumbExpandImm` of the 12 bits of a modified immediate.
fn expand(imm: u32) -> u32 {
    let byte = imm & 255;
    match imm >> 8 {
        0 => byte,
        1 => byte << 16 | byte,
        2 => byte << 24 | byte << 8,
        3 => byte << 24 | byte << 16 | byte << 8 | byte,
        _ => (0x80 | byte & 0x7f).rotate_right(imm >> 7),
    }
}

fn t32(a: u32, b: u32, bytes: &[u8], pc: u64) -> Effect {
    let n = a & 15;
    let t = b >> 12 & 15;
    let d = b >> 8 & 15;
    if a & 0xf800 == 0xf000 && b & 0x8000 != 0 {
        return match direct(ArmMode::Thumb, bytes, pc) {
            Some((target, mode, FlowControl::Call)) => Effect::Call(target, mode),
            Some((target, _, flow)) => {
                Effect::Branch(target, flow != FlowControl::UnconditionalBranch)
            }
            // MSR, MRS, hints and the rest of the control space.
            None if a & 0xffe0 == 0xf3e0 => write(d, Class::Other),
            // Hints, barriers and MSR.
            None if matches!(a & 0xfff0, 0xf3a0 | 0xf3b0) || a & 0xffe0 == 0xf380 => {
                Effect::Nothing
            }
            None => Effect::Unknown,
        };
    }
    match a >> 9 & 0x7f {
        // Load and store multiple, dual and exclusive, table branches.
        0x74 => {
            if a & 0x40 == 0 {
                let load = a & 0x10 != 0;
                let back = if a & 0x20 != 0 { bit(n) } else { 0 };
                if load {
                    if b & 0x8000 != 0 {
                        return Effect::End;
                    }
                    Effect::Write((b as u16 & 0x7fff) | back, Class::Other)
                } else if a == 0xe92d && b & 0x4000 != 0 {
                    Effect::Prologue
                } else if back != 0 {
                    write(n, Class::Other)
                } else {
                    Effect::Nothing
                }
            } else if a & 0xfff0 == 0xe8d0 && b & 0xffe0 == 0xf000 {
                if n == 15 && b & 15 < 13 {
                    Effect::Table(b & 0x10 != 0)
                } else {
                    // A table elsewhere: its destinations are not known.
                    Effect::Opaque
                }
            } else if a & 0x10 != 0 || a & 0xfff0 == 0xe840 || a & 0xffe0 == 0xe8c0 {
                // A load, or a store exclusive that writes its status.
                let status = bit(b);
                Effect::Write(bit(t) | bit(d) | bit(n) | status, Class::Other)
            } else if a & 0x20 != 0 {
                write(n, Class::Other)
            } else {
                Effect::Nothing
            }
        }
        // Data processing, shifted register.
        0x75 => {
            let op = a >> 5 & 15;
            let amount = b >> 10 & 28 | b >> 6 & 3;
            let kind = b >> 4 & 3;
            let m = b & 15;
            match op {
                0 | 4 | 8 | 13 if d == 15 => Effect::Nothing,
                2 if n == 15 => match (kind, amount) {
                    (0, 0) if m != 13 && m != 15 && d != 13 => Effect::Copy(d as u8, m as u8),
                    (1, 1..=31) => write(d, Class::cut(32 - amount)),
                    _ => write(d, Class::Other),
                },
                _ => write(d, Class::Other),
            }
        }
        // Coprocessor and vector instructions.
        0x76 | 0x77 | 0x7e | 0x7f => {
            if a & 0xefe0 == 0xec40 {
                // VMOV, MCRR and MRRC (MCRR2 and MRRC2 too) between two
                // core registers and a coprocessor.
                if a & 0x10 != 0 {
                    Effect::Write(bit(t) | bit(n), Class::Other)
                } else {
                    Effect::Nothing
                }
            } else if a & 0xef00 == 0xee00 && b & 0x10 != 0 {
                // A transfer to (MRC, VMOV, VMRS) or from a core register.
                if a & 0x10 != 0 {
                    if t == 15 {
                        Effect::Nothing
                    } else {
                        write(t, Class::Other)
                    }
                } else {
                    Effect::Nothing
                }
            } else if a & 0xee00 == 0xec00 && a & 0x20 != 0 {
                // Load or store multiple with writeback.
                write(n, Class::Other)
            } else if a & 0xef00 == 0xee00 || a & 0xee00 == 0xec00 {
                Effect::Nothing
            } else {
                Effect::Unknown
            }
        }
        _ if a & 0xf800 == 0xf000 && b & 0x8000 == 0 => {
            if a & 0x200 == 0 {
                // Data processing, modified immediate.
                let op = a >> 5 & 15;
                let imm = expand((a & 0x400) << 1 | (b >> 4 & 0x700) | b & 255);
                match op {
                    0 | 4 | 8 | 13 if d == 15 => Effect::Nothing,
                    0 => write(d, Class::mask(imm)),
                    2 if n == 15 => write(d, Class::Constant(imm)),
                    _ => write(d, Class::Other),
                }
            } else {
                // Plain binary immediate.
                let imm16 = (a & 15) << 12 | (a & 0x400) << 1 | (b >> 4 & 0x700) | b & 255;
                match a & 0xfbf0 {
                    0xf240 => write(d, Class::Constant(imm16)),
                    // ADR: ADDW and SUBW of the aligned PC.
                    0xf200 | 0xf2a0 if n == 15 && d != 13 && d != 15 => {
                        let imm12 = u64::from(imm16 & 0xfff);
                        let base = (pc + 4) & !3;
                        let target = if a & 0xfbf0 == 0xf200 {
                            base + imm12
                        } else {
                            base.wrapping_sub(imm12)
                        };
                        Effect::Address(d as u8, target)
                    }
                    0xf2c0 => {
                        if d == 13 || d == 15 {
                            Effect::Unknown
                        } else {
                            Effect::Top(d as u8, imm16 as u16)
                        }
                    }
                    // UBFX: a field of width bits at most.
                    0xf3c0 => write(d, Class::cut((b & 31) + 1)),
                    _ => write(d, Class::Other),
                }
            }
        }
        // Load and store single.
        0x7c => {
            let size = a >> 5 & 3;
            let load = a & 0x10 != 0;
            let signed = a & 0x100 != 0;
            // The 8-bit offset forms with writeback.
            let back = n != 15 && a & 0x80 == 0 && b & 0x800 != 0 && b & 0x100 != 0;
            let base = if back { bit(n) } else { 0 };
            if !load {
                return if back {
                    write(n, Class::Other)
                } else {
                    Effect::Nothing
                };
            }
            if t == 15 {
                return if size == 2 {
                    Effect::End
                } else {
                    Effect::Nothing
                };
            }
            let class = match (size, signed) {
                (0, false) => Class::Load8,
                (1, false) => Class::Load16,
                _ => Class::Other,
            };
            if base != 0 {
                Effect::Write(bit(t) | base, Class::Other)
            } else {
                write(t, class)
            }
        }
        // Data processing register, multiplies, divides.
        0x7d => {
            if a & 0xff00 == 0xfa00 && b & 0xf080 == 0xf080 && n == 15 {
                // The extensions of a register, rotated.
                match a >> 4 & 7 {
                    5 => write(d, Class::Cut8),
                    1 => write(d, Class::Cut16),
                    _ => write(d, Class::Other),
                }
            } else if a & 0xff80 == 0xfb80 && a & 0x70 != 0x10 && a & 0x70 != 0x30 {
                // Long multiplies write two registers.
                Effect::Write(bit(t) | bit(d), Class::Other)
            } else {
                write(d, Class::Other)
            }
        }
        _ => Effect::Unknown,
    }
}

#[cfg(test)]
#[path = "arm32_caller_widths_tests.rs"]
mod tests;
