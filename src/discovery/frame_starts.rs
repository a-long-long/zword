//! Function starts in MIPS and SPARC code, by the instructions a compiler
//! opens a function with.
//!
//! A linked MIPS or SPARC program calls most of its functions through a
//! register, and often has no unwind table that lists them. Without symbols
//! the walk from the entry point then reaches few of them. What opens a
//! function there is hard to mistake for anything else:
//!
//! - MIPS: position-independent code computes `$gp`, or another register,
//!   from `$t9`, which holds the address of the function only at its first
//!   instruction. Other code makes its frame with `addiu $sp, $sp, -N` and
//!   saves `$ra` in it.
//! - SPARC: `save %sp, -N, %sp` makes the frame and the register window.
//!
//! A small MIPS function has neither. When its address is taken, the program
//! keeps it in writable data, most often in its global offset table.
//!
//! The executable segment of such a program also holds its constants and the
//! headers of the file. Only what the section table calls code is searched. In
//! a file without that table the whole segment is searched for the opening
//! sequences, and the addresses in its data are left alone: most of them are
//! those of constants.
//!
//! An optimizing compiler puts a few instructions before these, so the start
//! is looked for from there backwards: behind the code or the padding that
//! ends what stands before. Such a start is speculative, as every start
//! from a pattern is.

use iced_x86::FlowControl;

use super::{CandidateConfidence, CandidateEvidence, ExecutableRange, Traversal};
use crate::analysis::{InstructionDecoder, InstructionSet};

const WORD: u64 = 4;
/// Words of a function before the opening sequence, or before an early return
/// that is known to belong to it, at most.
const BEFORE: usize = 24;
/// Words between the opening sequence and the start of its function, at most.
const FARTHEST: usize = 8 * BEFORE;
/// Words the opening sequence is read from.
const OPENING: usize = 12;
/// Words read at once, the most [`crate::image::Image::read_code`] reads.
const PIECE: usize = 16 * 1024;
/// Words read again in front of the ones that are searched: what a function
/// can have before its opening, and the branches before an early return.
const BACK: usize = FARTHEST + BEFORE + 2;
/// Words searched at once.
const WINDOW: usize = PIECE - BACK - OPENING;
/// Looks at an instruction the ways back from the openings may take, for each
/// word of a piece. Compiled code takes a few; only code that returns every
/// few words, with a branch over each return and an opening behind it, takes
/// hundreds.
const LOOKS: usize = 64;
const MIPS_T9: u32 = 25;
/// The first word of an entry of `.MIPS.stubs`: `lw` or `ld $t9,
/// -0x7ff0($gp)`, the address of the lazy resolver.
const MIPS_STUB: [u32; 2] = [0x8f99_8010, 0xdf99_8010];

/// Whether functions are looked for by this pattern in the code of `isa`.
pub(super) fn searches(isa: InstructionSet) -> bool {
    matches!(isa, InstructionSet::Mips(_) | InstructionSet::Sparc(_))
}

fn word(isa: InstructionSet, bytes: &[u8]) -> u32 {
    let bytes = bytes.first_chunk().copied().unwrap_or_default();
    match isa {
        InstructionSet::Mips(variant) if !variant.big_endian => u32::from_le_bytes(bytes),
        _ => u32::from_be_bytes(bytes),
    }
}

/// Whether `words` begin with what opens a function.
fn opens(isa: InstructionSet, words: &[u32]) -> bool {
    let Some((&first, rest)) = words.split_first() else {
        return false;
    };
    match isa {
        InstructionSet::Sparc(_) => {
            // `save %sp, -N, %sp`, or `save %sp, %g1, %sp` of a large frame.
            (first & 0xffff_f000 == 0x9de3_b000 && first & 7 == 0) || first == 0x9de3_8001
        }
        InstructionSet::Mips(_) => {
            // Not from the function behind this one.
            let returns = |word: &&u32| **word & 0xfc00_003f == 0x08;
            let mut rest = rest.iter().take_while(|word| !returns(word));
            // `lui rX, hi`, then `addu` or `daddu` of rX and $t9.
            if first & 0xffe0_0000 == 0x3c00_0000 {
                let base = first >> 16 & 31;
                return rest.take(4).any(|&word| {
                    let operands = (word >> 21 & 31, word >> 16 & 31);
                    matches!(word & 0xfc00_07ff, 0x21 | 0x2d)
                        && (operands == (base, MIPS_T9) || operands == (MIPS_T9, base))
                });
            }
            // `addiu $sp, $sp, -N` (`daddiu`), then $ra stored in the frame
            // or `lui $gp`.
            matches!(first >> 16, 0x27bd | 0x67bd)
                && first & 0x8007 == 0x8000
                && rest.any(|&word| matches!(word >> 16, 0xafbf | 0xffbf | 0x3c1c))
        }
        _ => false,
    }
}

/// Code read around the words that are searched.
struct Code<'a> {
    isa: InstructionSet,
    bytes: &'a [u8],
    base: u64,
}

/// The way back from the openings in a piece of [`Code`].
struct Walk<'a> {
    code: Code<'a>,
    /// What [`Code::flow`] said of a word, once it was asked.
    flows: &'a mut Vec<Option<(After, bool)>>,
    /// The looks left ([`LOOKS`]).
    left: usize,
}

/// What an instruction does to the words behind it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum After {
    /// The next word follows.
    Next,
    /// The next word follows, or `0`.
    Branch(Option<u64>),
    /// What follows is reached from elsewhere, or only after a return.
    Ends,
    /// Not an instruction.
    Unknown,
}

impl Code<'_> {
    fn at(&self, index: usize) -> &[u8] {
        self.bytes.get(4 * index..).unwrap_or_default()
    }

    fn address(&self, index: usize) -> u64 {
        self.base + WORD * index as u64
    }

    /// The instruction at `index`, and whether the word behind it is its
    /// delay slot.
    fn flow(&self, index: usize) -> (After, bool) {
        let bytes = self.at(index);
        let bytes = &bytes[..bytes.len().min(4)];
        let address = self.address(index);
        let instruction = InstructionDecoder::new(self.isa, bytes, address).decode();
        let after = match instruction.flow() {
            None => After::Unknown,
            Some(FlowControl::Next) => After::Next,
            Some(FlowControl::ConditionalBranch) => {
                After::Branch(instruction.direct_target(address))
            }
            Some(_) => After::Ends,
        };
        (after, instruction.has_delay_slot())
    }

    /// `nop`, or a word of zeros.
    fn is_padding(&self, index: usize) -> bool {
        let word = word(self.isa, self.at(index));
        word == 0 || (matches!(self.isa, InstructionSet::Sparc(_)) && word == 0x0100_0000)
    }
}

impl<'a> Walk<'a> {
    fn new(code: Code<'a>, flows: &'a mut Vec<Option<(After, bool)>>) -> Self {
        let words = code.bytes.len() / WORD as usize;
        flows.clear();
        flows.resize(words, None);
        Self {
            code,
            flows,
            left: LOOKS * words.max(BACK),
        }
    }

    /// [`Code::flow`]; an instruction is decoded once.
    fn flow(&mut self, index: usize) -> (After, bool) {
        self.left = self.left.saturating_sub(1);
        if let Some(Some(known)) = self.flows.get(index) {
            return *known;
        }
        let flow = self.code.flow(index);
        if let Some(known) = self.flows.get_mut(index) {
            *known = Some(flow);
        }
        flow
    }

    /// Whether a branch in the words before `index` goes to one of `targets`.
    fn is_branched_to(&mut self, index: usize, targets: std::ops::Range<usize>) -> bool {
        let targets = self.code.address(targets.start)..self.code.address(targets.end);
        (index.saturating_sub(BEFORE)..index).any(|index| {
            matches!(self.flow(index).0, After::Branch(Some(target)) if targets.contains(&target))
        })
    }

    /// The first word from `index` to `limit` that is not padding.
    fn behind_padding(&self, mut index: usize, limit: usize) -> usize {
        while index < limit && self.code.is_padding(index) {
            index += 1;
        }
        index
    }

    /// The first word of the function whose opening sequence is at `opening`.
    /// The words from 0 on are code nothing reached yet. `None` where a branch
    /// shows that the function begins before the opening and nothing shows
    /// where: a function that saves registers on one of its paths only.
    fn start(&mut self, opening: usize) -> Option<usize> {
        let mut index = opening;
        // Words `index..opening` belong to the function, those from `known`
        // on because a branch leads over the return before them.
        let mut known = opening;
        while index > 0 {
            if known - index >= BEFORE || opening - index >= FARTHEST {
                return (known == opening).then_some(opening);
            }
            let last = index - 1;
            let (after, _) = self.flow(last);
            let slot_of = last.checked_sub(1).map(|index| self.flow(index));
            // The word before is the delay slot of `last - 1`, or `last`
            // has none and ends the code itself.
            let ends = match (slot_of, after) {
                (Some((After::Ends, true)), _) => Some(last - 1),
                (_, After::Ends) if !self.flow(last).1 => Some(last),
                // The opening sequence would stand in a delay slot.
                (_, After::Ends) => return (known == opening).then_some(opening),
                _ => None,
            };
            if let Some(end) = ends {
                let start = self.behind_padding(index, opening);
                // An early return: a branch before it goes on behind it.
                if !self.is_branched_to(end, start..start + 1) {
                    return Some(start);
                }
                index = end;
                known = end;
                continue;
            }
            let in_slot = matches!(slot_of, Some((After::Branch(_), true)));
            if after == After::Unknown
                || (self.code.is_padding(last)
                    && !in_slot
                    && !self.is_branched_to(last, index..(index + 3).min(opening + 1)))
            {
                return Some(self.behind_padding(index, opening));
            }
            index = last;
        }
        Some(self.behind_padding(0, opening))
    }
}

impl Traversal<'_> {
    /// Seed the functions whose address a word of writable data holds, such
    /// as an entry of the global offset table or a member of a structure:
    /// a MIPS program without symbols names its functions without a frame
    /// only so. Nothing must have reached the address, and the code before
    /// it must have ended.
    ///
    /// The address must be in a section of code: the same data holds the
    /// addresses of strings and tables, which stand in the executable segment
    /// too, behind a word of zeros as often as not.
    ///
    /// Read-only data also holds the addresses of the cases of a `switch`,
    /// and is not read. In the global offset table a multiple of 64 KiB is
    /// the page of an address and no address, and the entry of an imported
    /// function can hold the address of its lazy binding stub.
    pub(super) fn seed_stored_addresses(&mut self) {
        let InstructionSet::Mips(variant) = self.isa else {
            return;
        };
        let size = match variant.abi {
            crate::mips64::Abi::N64 => 8,
            _ => 4,
        };
        if self.code_sections.is_none() {
            return;
        }
        let mut scanned = 0_usize;
        for index in 0..self.image.info.segments.len() {
            let segment = &self.image.info.segments[index];
            if segment.executable || !segment.readable || !segment.writable {
                continue;
            }
            let (base, backed) = (segment.address, segment.file_size.min(segment.memory_size));
            let mut delta = base.wrapping_neg() % size as u64;
            while delta
                .checked_add(size as u64)
                .is_some_and(|end| end <= backed)
            {
                if scanned >= self.limits.max_scan_bytes {
                    self.warnings.insert("data pointer scan limit reached");
                    return;
                }
                let wanted = (self.limits.max_scan_bytes - scanned)
                    .min(4 * WINDOW)
                    .max(size);
                let Ok(bytes) = self.image.read_data_chunk(index, delta, wanted) else {
                    self.warnings
                        .insert("could not read data bytes for the pointer scan");
                    break;
                };
                let usable = bytes.len() / size * size;
                if usable == 0 {
                    break;
                }
                for (row, value) in bytes[..usable].chunks_exact(size).enumerate() {
                    let target = match (value.try_into(), value.try_into()) {
                        (Ok(value), _) if variant.big_endian => u64::from_be_bytes(value),
                        (Ok(value), _) => u64::from_le_bytes(value),
                        (_, Ok(value)) if variant.big_endian => u32::from_be_bytes(value).into(),
                        (_, Ok(value)) => u32::from_le_bytes(value).into(),
                        _ => continue,
                    };
                    if target % WORD != 0
                        || target & 0xffff == 0
                        || !self.is_in_code_section(target)
                        || !self.is_code_address(target)
                        || self.decoded.is_start(target)
                        || !self.starts_behind_an_end(target)
                    {
                        continue;
                    }
                    if self.candidates.len() >= self.limits.max_candidates {
                        self.warnings.insert("candidate limit reached");
                        return;
                    }
                    let slot = base + delta + (row * size) as u64;
                    self.candidate(
                        target,
                        CandidateConfidence::Inferred,
                        CandidateEvidence::DataPointer { slot },
                    );
                }
                delta += usable as u64;
                scanned += usable;
            }
        }
    }

    fn is_in_code_section(&self, address: u64) -> bool {
        self.code_sections.as_ref().is_some_and(|sections| {
            sections
                .get(sections.partition_point(|section| section.end <= address))
                .is_some_and(|section| section.start <= address)
        })
    }

    /// The parts of `gaps` in sections of code, or `gaps` as they are for a
    /// file without a section table.
    fn code_of(&self, gaps: &[ExecutableRange]) -> Vec<ExecutableRange> {
        let Some(sections) = &self.code_sections else {
            return gaps.to_vec();
        };
        let mut parts = Vec::new();
        for gap in gaps {
            let first = sections.partition_point(|section| section.end <= gap.start);
            for section in &sections[first..] {
                if section.start >= gap.end {
                    break;
                }
                parts.push(ExecutableRange {
                    start: gap.start.max(section.start),
                    end: gap.end.min(section.end),
                });
            }
        }
        parts
    }

    /// Whether the code before `address` ends there, or is padding, and
    /// `address` is not a lazy binding stub.
    fn starts_behind_an_end(&self, address: u64) -> bool {
        let Some(base) = address.checked_sub(2 * WORD) else {
            return false;
        };
        let Ok(bytes) = self.image.read_code(base, 3 * WORD as usize) else {
            return false;
        };
        let code = Code {
            isa: self.isa,
            bytes: &bytes,
            base,
        };
        if bytes.len() != 3 * WORD as usize || MIPS_STUB.contains(&word(self.isa, code.at(2))) {
            return false;
        }
        match (code.flow(0), code.flow(1)) {
            ((After::Ends, true), _) | (_, (After::Ends, false)) => true,
            ((After::Branch(_), true), _) => false,
            _ => code.is_padding(1),
        }
    }

    /// Look in the words of `gaps`, which nothing has reached, for what
    /// opens a function, and seed the functions. Returns the bytes searched.
    pub(super) fn scan_frame_starts(&mut self, gaps: &[ExecutableRange]) -> usize {
        let mut scanned = 0;
        let mut flows = Vec::new();
        for gap in &self.code_of(gaps) {
            let Some(first) = gap.start.checked_next_multiple_of(WORD) else {
                continue;
            };
            let mut cursor = first;
            while gap.end.saturating_sub(cursor) >= WORD {
                let budget = (self.limits.max_scan_bytes - scanned) / WORD as usize;
                if budget == 0 {
                    self.warnings.insert("executable gap scan limit reached");
                    return scanned;
                }
                let left = usize::try_from((gap.end - cursor) / WORD).unwrap_or(usize::MAX);
                let count = left.min(budget).min(WINDOW);
                let before = usize::try_from((cursor - first) / WORD)
                    .unwrap_or(usize::MAX)
                    .min(BACK);
                let base = cursor - WORD * before as u64;
                let length = before + left.min(count + OPENING);
                let Ok(bytes) = self.image.read_code(base, length * WORD as usize) else {
                    self.warnings
                        .insert("could not read executable bytes for gap scan");
                    break;
                };
                let words: Vec<u32> = bytes
                    .chunks_exact(WORD as usize)
                    .map(|bytes| word(self.isa, bytes))
                    .collect();
                let code = Code {
                    isa: self.isa,
                    bytes: &bytes,
                    base,
                };
                let mut walk = Walk::new(code, &mut flows);
                let end = words.len().min(before + count);
                if end <= before {
                    break;
                }
                let mut starts = Vec::new();
                for index in before..end {
                    let opening = &words[index..words.len().min(index + OPENING)];
                    if opens(self.isa, opening)
                        && let Some(start) = walk.start(index)
                    {
                        starts.push(walk.code.address(start));
                    }
                    if walk.left == 0 {
                        self.warnings
                            .insert("function start search limit reached in dense code");
                        break;
                    }
                }
                starts.dedup();
                for address in starts {
                    if self.candidates.len() >= self.limits.max_candidates {
                        self.warnings
                            .insert("candidate limit reached during executable gap scan");
                        return scanned;
                    }
                    self.candidate(
                        address,
                        CandidateConfidence::Speculative,
                        CandidateEvidence::ProloguePattern,
                    );
                }
                scanned += (end - before) * WORD as usize;
                cursor += WORD * (end - before) as u64;
            }
        }
        scanned
    }
}
