//! Function discovery in a raw ARM32 image whose first instruction is A32.
//!
//! Such an image begins where the processor starts, in A32 state, and most of
//! its code can be Thumb behind a short reset stub. Nothing says where: no
//! symbol, no section. So Thumb code is looked for only once some is known to
//! be there: a decoded transfer changed the instruction set (`BLX` with an
//! immediate, `LDR PC`, or `BX`/`BLX` with a constant the code loaded),
//! the user said so, or a run of pointers names nothing but Thumb functions.
//!
//! From then on, odd constants the code loads, runs of odd pointers in data and
//! Thumb prologues in the gaps name functions, each only if the code there
//! reads as one ([`Traversal::thumb_body`]) and not as A32 code or text. All
//! are inferred. An image that holds only A32 code gives none.

use std::collections::BTreeSet;

use iced_x86::FlowControl;

use super::{
    AddressBits, CandidateConfidence, CandidateEvidence, ExecutableRange, MappedWindow, Traversal,
    gba::{halves_of, thumb_before_push},
    readable_spans, unexplored,
};
use crate::{
    analysis::{InstructionDecoder, InstructionSet},
    arm32::{ArmMode, DecodeProfile},
    thumb_it::{ThumbItState, ThumbItStep},
};

pub(super) const INTO_DATA: &str = "a call leads to bytes the layout of this raw image has as \
                                    data; if code is there, select the image again with --code";

/// How far a function is read to judge it.
const MAX_BODY_BYTES: u64 = 4096;
const MAX_BODY_INSTRUCTIONS: usize = 512;
/// Rounds of the search; each closes gaps with what the last one found.
const ROUNDS: usize = 8;
/// Registers a function gives back as it got them: r4 to r11.
const PRESERVED: u16 = 0x0ff0;
const LR: u16 = 1 << 14;
const PC: u16 = 1 << 15;

/// What the walk of such an image has learned.
pub(super) struct RawA32 {
    /// The bytes of the instruction decoded last.
    pub(super) last: Vec<u8>,
    /// Where A32 instructions were decoded.
    pub(super) code: AddressBits,
    /// Literal pool words that were read: data.
    pools: BTreeSet<u64>,
    /// Odd constants that name code.
    pub(super) pointers: Vec<(u64, Constant)>,
    /// Bytes the search may still read.
    budget: usize,
    read: usize,
}

impl RawA32 {
    pub(super) fn new(budget: usize) -> Self {
        Self {
            last: Vec::new(),
            code: AddressBits::new(0..0),
            pools: BTreeSet::new(),
            pointers: Vec::new(),
            budget,
            read: 0,
        }
    }

    /// Forget what the walk read: it begins again.
    pub(super) fn restart(&mut self) {
        self.code = AddressBits::new(0..0);
        self.pools.clear();
        self.pointers.clear();
    }

    /// Count `bytes` as read; false when the budget has none left.
    fn charge(&mut self, bytes: usize) -> bool {
        self.read = self.read.saturating_add(bytes).min(self.budget);
        self.read < self.budget
    }
}

/// How code came to a constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Constant {
    /// The load at `source` read the literal pool word at `slot`.
    Pool { source: u64, slot: u64 },
    /// The `MOVT` at `source` completed what a `MOVW` before it began.
    Halves { source: u64 },
}

impl Constant {
    fn evidence(self) -> CandidateEvidence {
        match self {
            Self::Pool { source, slot } => CandidateEvidence::Arm32LiteralPool { source, slot },
            Self::Halves { source } => CandidateEvidence::CodeReference { source },
        }
    }
}

#[derive(Clone, Copy)]
enum Held {
    /// What a `MOVW` wrote.
    Low(u16),
    Whole(Constant, Option<u32>),
}

/// The constants a straight run of code holds in registers. In Thumb code
/// only the `MOVW` before a `MOVT` is followed.
#[derive(Default)]
pub(super) struct Constants([Option<Held>; 16]);

impl Constants {
    /// Take the A32 `word` at `address`, which reads the pool word at `pool`.
    /// Returns the constant it transfers to (its value too, unless it stands
    /// in a pool), and the one it completes.
    fn step_a32(
        &mut self,
        word: u32,
        address: u64,
        pool: Option<u64>,
    ) -> (Option<(Constant, Option<u32>)>, Option<(Constant, u32)>) {
        // BX Rm and BLX Rm.
        let transfer = match self.0[(word & 15) as usize] {
            Some(Held::Whole(constant, value)) if word & 0xffff_ffd0 == 0xe12f_ff10 => {
                Some((constant, value))
            }
            _ => None,
        };
        let rd = (word >> 12 & 15) as usize;
        let half = (word >> 4 & 0xf000 | word & 0xfff) as u16;
        let (mut held, mut completed) = (None, None);
        match word & 0xfff0_0000 {
            0xe300_0000 => held = Some(Held::Low(half)),
            0xe340_0000 => {
                completed = self.complete(rd, half, address);
                held = completed.map(|(constant, value)| Held::Whole(constant, Some(value)));
            }
            _ if word & 0xff7f_0000 == 0xe51f_0000 => {
                held = pool.map(|slot| {
                    let source = address;
                    Held::Whole(Constant::Pool { source, slot }, None)
                });
            }
            _ => {}
        }
        let written = writes(word);
        for (register, constant) in self.0.iter_mut().enumerate() {
            if written >> register & 1 != 0 {
                *constant = None;
            }
        }
        if held.is_some() {
            self.0[rd] = held;
        }
        (transfer, completed)
    }

    /// Take a Thumb instruction. Returns the constant it completes.
    fn step_thumb(&mut self, code: &[u8], address: u64) -> Option<(Constant, u32)> {
        let &[a, b, c, d] = code else {
            return None;
        };
        let (first, second) = (u16::from_le_bytes([a, b]), u16::from_le_bytes([c, d]));
        if second & 0x8000 != 0 {
            return None;
        }
        let rd = usize::from(second >> 8 & 15);
        // imm4:i:imm3:imm8
        let half = first << 12 | (first & 0x400) << 1 | (second & 0x7000) >> 4 | second & 0xff;
        match first & 0xfbf0 {
            0xf240 => {
                self.0[rd] = Some(Held::Low(half));
                None
            }
            0xf2c0 => {
                let completed = self.complete(rd, half, address);
                self.0[rd] = None;
                completed
            }
            _ => None,
        }
    }

    fn complete(&self, rd: usize, high: u16, source: u64) -> Option<(Constant, u32)> {
        let Some(Held::Low(low)) = self.0[rd] else {
            return None;
        };
        let value = u32::from(high) << 16 | u32::from(low);
        Some((Constant::Halves { source }, value))
    }
}

/// Registers an A32 instruction may write, never too few. A call may write
/// all.
fn writes(word: u32) -> u16 {
    let at = |shift: u32| 1_u16 << (word >> shift & 15);
    let unconditional = word >> 28 == 15;
    match word >> 25 & 7 {
        // BLX with an immediate; the rest are barriers, hints and CPS, which
        // may change the mode, and coprocessor instructions.
        5 if unconditional => 0xffff,
        0 if unconditional => 1 << 13 | LR,
        _ if word & 0x0fff_fff0 == 0x012f_ff30 => 0xffff,
        // LDRD writes the register after Rt too.
        0 => at(12) | at(12) << 1 | at(16),
        1..=3 => at(12) | at(16),
        4 => word as u16 | at(16),
        5 if word & 0x0100_0000 == 0 => 0,
        5 => 0xffff,
        7 if word & 0x0100_0000 != 0 => 0xffff,
        _ => at(12) | at(16),
    }
}

/// What a Thumb `PUSH` (`true`) or `POP` moves.
fn stack_list(code: &[u8]) -> Option<(bool, u16)> {
    let half = |at: usize| Some(u16::from_le_bytes([*code.get(at)?, *code.get(at + 1)?]));
    let first = half(0)?;
    let low = first & 0xff;
    match (first >> 8, first) {
        (0xb4, _) => Some((true, low)),
        (0xb5, _) => Some((true, low | LR)),
        (0xbc, _) => Some((false, low)),
        (0xbd, _) => Some((false, low | PC)),
        (_, 0xe92d) => Some((true, half(2)?)),
        (_, 0xe8bd) => Some((false, half(2)?)),
        // LDR Rt, [SP], #imm and STR Rt, [SP, #-imm]!
        (_, 0xf85d) if half(2)? & 0x0f00 == 0x0b00 => Some((false, 1 << (half(2)? >> 12))),
        (_, 0xf84d) if half(2)? & 0x0f00 == 0x0d00 => Some((true, 1 << (half(2)? >> 12))),
        _ => None,
    }
}

/// `NOP` and zero fill.
fn is_padding(half: u16) -> bool {
    matches!(half, 0 | 0xbf00)
}

/// Whether a function may run all of these Thumb instructions before its
/// `PUSH`; the last one must end where the halves do.
fn runs_before_push(halves: &[u16]) -> bool {
    let scratch = |register: u16| register < 4 || register == 12;
    let mut halves = halves.iter();
    while let Some(&half) = halves.next() {
        let allowed = if half >= 0xe800 {
            let Some(&second) = halves.next() else {
                return false;
            };
            // With an immediate operand, a comparison too; and loads.
            let rd = second >> 8 & 15;
            half >> 11 == 0x1e && second & 0x8000 == 0 && (scratch(rd) || rd == 15)
                || matches!(half & 0xfff0, 0xf890 | 0xf8b0 | 0xf8d0) && scratch(second >> 12)
        } else {
            // CBZ, CBNZ and conditional branches, or what keeps the registers.
            half & 0xf500 == 0xb100
                || half >> 12 == 0xd && half >> 9 != 0x6f
                || half >> 8 != 0x47 && thumb_before_push(half)
        };
        if !allowed {
            return false;
        }
    }
    true
}

/// Where a pointer may name a function that does not open with a prologue.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unopened {
    Never,
    /// Behind a return.
    BehindReturn,
    /// Behind a jump too.
    BehindAny,
}

/// How the code at an address reads as a Thumb function.
struct ThumbBody {
    /// Where the first straight run ends.
    end: u64,
    /// A path returns.
    returns: bool,
    /// The registers its first `PUSH {..., LR}` saves are loaded again.
    restores: bool,
}

impl Traversal<'_> {
    /// After an instruction of a run was accepted: note A32 code and pools,
    /// the constants that name Thumb code, and seed what an A32 `BX` or `BLX`
    /// jumps to when its register holds one.
    pub(super) fn raw_a32_step(
        &mut self,
        constants: &mut Constants,
        isa: InstructionSet,
        address: u64,
        pool: Option<u64>,
        confidence: CandidateConfidence,
    ) {
        let Some(raw) = &mut self.raw_a32 else {
            return;
        };
        raw.pools.extend(pool.map(|slot| slot & !3));
        let code = std::mem::take(&mut raw.last);
        let (transfer, completed) = match (isa.arm_mode(), &code[..]) {
            (Some(ArmMode::Arm), &[a, b, c, d]) => {
                raw.code.insert(address);
                constants.step_a32(u32::from_le_bytes([a, b, c, d]), address, pool)
            }
            (Some(ArmMode::Thumb), code) => (None, constants.step_thumb(code, address)),
            _ => (None, None),
        };
        if confidence < CandidateConfidence::Inferred {
            return;
        }
        if let Some((constant, value)) = completed
            && value & 1 != 0
            && self.is_code_address(u64::from(value & !1))
            && let Some(raw) = &mut self.raw_a32
        {
            raw.pointers.push((u64::from(value & !1), constant));
        }
        let Some((constant, value)) = transfer else {
            return;
        };
        let value = match (constant, value) {
            (Constant::Pool { slot, .. }, None) => {
                let word = self.image.read_mapped_bytes(slot, 4).ok();
                word.and_then(|word| Some(u32::from_le_bytes(word.bytes.try_into().ok()?)))
            }
            (_, value) => value,
        };
        let (target, mode) = match value {
            Some(value) if value & 1 != 0 => (value & !1, ArmMode::Thumb),
            Some(value) if value & 2 == 0 => (value, ArmMode::Arm),
            _ => return,
        };
        let target = u64::from(target);
        if self.is_layout_data(target) {
            self.warnings.insert(INTO_DATA);
        }
        if self.is_code_address(target) && !self.decoded.is_interior(target) {
            self.inferred_arm_candidate(target, mode, constant.evidence());
        }
    }

    /// Whether `address` is in the image but not in its code.
    pub(super) fn is_layout_data(&self, address: u64) -> bool {
        !self.is_code_address(address) && self.image.read_mapped_bytes(address, 1).is_ok()
    }

    /// Find Thumb functions behind the A32 entry of a raw image; see the
    /// module. Returns the bytes read, and whether the budget ended it.
    pub(super) fn discover_raw_a32(&mut self, ranges: &[ExecutableRange]) -> (usize, bool) {
        let mut known = false;
        for _ in 0..ROUNDS {
            let before = self.candidates.len();
            if !known {
                known = self.enters_thumb();
                self.seed_thumb_pointers(!known);
                known |= self.candidates.len() != before;
            } else {
                self.seed_thumb_pointers(false);
            }
            if !known {
                break;
            }
            self.traverse();
            self.judge_constants();
            self.traverse();
            self.seed_thumb_prologues(&unexplored(ranges, &self.decoded));
            self.traverse();
            if self.candidates.len() == before || self.raw_a32_exhausted() {
                break;
            }
        }
        let read = self.raw_a32.as_ref().map_or(0, |raw| raw.read);
        (read, self.raw_a32_exhausted())
    }

    fn raw_a32_exhausted(&self) -> bool {
        self.raw_a32
            .as_ref()
            .is_none_or(|raw| raw.read >= raw.budget)
    }

    fn charge_raw_a32(&mut self, bytes: usize) -> bool {
        self.raw_a32.as_mut().is_some_and(|raw| raw.charge(bytes))
    }

    /// Whether a start the walk knows, all of which come from decoded
    /// transfers or the user, is Thumb code.
    fn enters_thumb(&mut self) -> bool {
        let starts: Vec<u64> = self
            .candidates
            .values()
            .filter(|start| {
                start.arm_mode == Some(ArmMode::Thumb)
                    && start.confidence >= CandidateConfidence::Inferred
            })
            .map(|start| start.address)
            .collect();
        starts.into_iter().any(|start| {
            self.thumb_body(start)
                .is_some_and(|body| !self.reads_as_other(start, body.end))
        })
    }

    /// Whether a transfer to Thumb code at `target` cannot be one: A32 code
    /// or text stands there. A literal pool behind a call that does not
    /// return can hold a word that reads as `BLX`.
    pub(super) fn refuses_thumb(&self, target: u64) -> bool {
        let Some(raw) = &self.raw_a32 else {
            return false;
        };
        raw.code.contains(target) || self.reads_as_other(target, target.saturating_add(16))
    }

    /// Take the odd constants that name a Thumb function.
    fn judge_constants(&mut self) {
        while let Some(raw) = &mut self.raw_a32
            && !raw.pointers.is_empty()
        {
            let pointers: BTreeSet<_> = std::mem::take(&mut raw.pointers).into_iter().collect();
            for (target, constant) in pointers {
                if self.names_thumb_function(target, Unopened::BehindAny) {
                    self.inferred_arm_candidate(target, ArmMode::Thumb, constant.evidence());
                }
            }
            self.traverse();
        }
    }

    /// Seed the targets of runs of odd code pointers in what the walk has not
    /// decoded: of two, each by itself, or where no Thumb code is known yet
    /// (`strict`) of four, if every one names a function of its own.
    fn seed_thumb_pointers(&mut self, strict: bool) {
        let shortest = if strict { 4 } else { 2 };
        let mut window = MappedWindow::new(self.image);
        for (start, end) in readable_spans(self.image) {
            let mut run: Vec<(u64, u64)> = Vec::new();
            let mut address = start.next_multiple_of(4);
            loop {
                let pointer = (address.saturating_add(4) <= end
                    && !self.decoded.is_start(address)
                    && !self.decoded.is_interior(address))
                .then(|| window.word(address))
                .flatten()
                .filter(|word| word & 1 == 1)
                .map(|word| u64::from(word & !1))
                .filter(|&target| self.is_code_address(target));
                if let Some(target) = pointer {
                    run.push((address, target));
                } else if !run.is_empty() {
                    if run.len() >= shortest {
                        self.seed_pointer_run(&run, strict);
                    }
                    run.clear();
                }
                address += 4;
                if address > end || !self.charge_raw_a32(4) {
                    break;
                }
            }
        }
    }

    fn seed_pointer_run(&mut self, run: &[(u64, u64)], strict: bool) {
        if self.is_jump_table(run[0].0) {
            return;
        }
        let unopened = if strict {
            Unopened::Never
        } else {
            Unopened::BehindReturn
        };
        let mut named = Vec::new();
        for &(slot, target) in run {
            let new = !self.candidates.contains_key(&target);
            if new && self.names_thumb_function(target, unopened) {
                named.push((slot, target));
            } else if strict {
                return;
            }
        }
        if strict {
            let targets: BTreeSet<u64> = named.iter().map(|&(_, target)| target).collect();
            if targets.len() != named.len() {
                return;
            }
        }
        for (slot, target) in named {
            self.inferred_arm_candidate(
                target,
                ArmMode::Thumb,
                CandidateEvidence::DataPointer { slot },
            );
        }
    }

    /// Whether a Thumb `LDR PC, [Rn, Rm, LSL #2]` stands before `table`: then
    /// its odd addresses are the cases of a `switch`.
    fn is_jump_table(&self, table: u64) -> bool {
        let from = table.saturating_sub(6);
        let bytes = self.image.read_code(from, (table - from) as usize);
        let halves = halves_of(&bytes.unwrap_or_default());
        let halves = halves.strip_suffix(&[0xbf00]).unwrap_or(&halves);
        matches!(halves, [.., first, second]
            if first & 0xfff0 == 0xf850 && second & 0xffc0 == 0xf000)
    }

    /// Seed the Thumb prologues in `gaps` whose function gives back what it
    /// saved: nothing but the bytes speaks for these.
    fn seed_thumb_prologues(&mut self, gaps: &[ExecutableRange]) {
        let mut window = MappedWindow::new(self.image);
        for gap in gaps {
            let mut cursor = gap.start.next_multiple_of(2);
            let mut floor = cursor;
            while cursor.saturating_add(4) <= gap.end {
                if !self.charge_raw_a32(2) {
                    return;
                }
                // What the last function of this gap led to.
                if self.decoded.is_start(cursor) || self.decoded.is_interior(cursor) {
                    cursor += 2;
                    floor = cursor;
                    continue;
                }
                if self.thumb_entry_prologue(&mut window, cursor)
                    && let Some(body) = self.judged_thumb_body(cursor)
                    && body.restores
                {
                    let start = self.opening_before(floor, cursor).unwrap_or_else(|| {
                        self.thumb_entry_before(&mut window, cursor, floor, gap.end)
                    });
                    self.inferred_arm_candidate(
                        start,
                        ArmMode::Thumb,
                        CandidateEvidence::ProloguePattern,
                    );
                    // Its literal pools show where the next one begins.
                    self.traverse();
                    cursor = body.end.max(cursor + 2);
                    floor = cursor;
                    continue;
                }
                cursor += 2;
            }
        }
    }

    /// Where the function whose prologue is at `prologue` begins, when it does so
    /// before that: behind the end of another, with a few instructions that may
    /// run before a `PUSH`. They load constants or test arguments, and change
    /// nothing the function must keep. Nothing before `floor` is looked at.
    fn opening_before(&self, floor: u64, prologue: u64) -> Option<u64> {
        const MAX_BYTES: u64 = 32;
        let floor = floor.max(prologue.saturating_sub(MAX_BYTES));
        let bytes = self.image.read_code(floor, (prologue - floor) as usize);
        let halves = halves_of(&bytes.ok()?);
        (0..halves.len()).find_map(|at| {
            let start = floor + 2 * at as u64;
            // An address in a literal pool can read as such instructions.
            let word = [halves[at], halves.get(at + 1).copied().unwrap_or(0)];
            (!is_padding(halves[at])
                && !(start.is_multiple_of(4) && self.is_address(word))
                && runs_before_push(&halves[at..])
                && self.follows_function(start, Unopened::BehindAny))
            .then_some(start)
        })
    }

    /// Whether an odd pointer to `target` names a Thumb function: one that
    /// opens with a prologue, or as `unopened` allows one that returns and
    /// stands behind the end of another. A path from anywhere inside a function
    /// returns too.
    fn names_thumb_function(&mut self, target: u64, unopened: Unopened) -> bool {
        let opens = self.thumb_entry_prologue(&mut MappedWindow::new(self.image), target);
        if self.decoded.is_start(target) {
            let a32 = self
                .raw_a32
                .as_ref()
                .is_some_and(|raw| raw.code.contains(target));
            return opens && !a32;
        }
        if self.decoded.is_interior(target) {
            return false;
        }
        if !opens && !self.follows_function(target, unopened) {
            return false;
        }
        self.judged_thumb_body(target)
            .is_some_and(|body| opens || body.returns)
    }

    /// Whether a word is an address of the image.
    fn is_address(&self, [low, high]: [u16; 2]) -> bool {
        let word = u64::from(high) << 16 | u64::from(low);
        self.image.read_mapped_bytes(word, 1).is_ok()
    }

    /// Whether a function can end before `address`, padding aside: by a return
    /// or a literal pool that was read, and if `ends` allows it by a jump or by
    /// a word that is an address of the image. The cases of a `switch` stand
    /// behind those as well.
    fn follows_function(&self, address: u64, ends: Unopened) -> bool {
        const BEHIND: u64 = 12;
        if ends == Unopened::Never {
            return false;
        }
        let any = ends == Unopened::BehindAny;
        let Some(raw) = &self.raw_a32 else {
            return false;
        };
        let from = address.saturating_sub(BEHIND);
        let Ok(bytes) = self.image.read_code(from, (address - from) as usize) else {
            return true;
        };
        let mut halves = halves_of(&bytes);
        while halves.last().is_some_and(|&half| is_padding(half)) {
            halves.pop();
        }
        let end = from + 2 * halves.len() as u64;
        // A word that was read, or one of eight bytes; or an address.
        if [4, 8]
            .iter()
            .any(|size| raw.pools.contains(&(end.saturating_sub(*size) & !3)))
        {
            return true;
        }
        if any
            && let [.., low, high] = halves[..]
            && end.is_multiple_of(4)
            && self.is_address([low, high])
        {
            return true;
        }
        match halves[..] {
            [] => true,
            // POP.W {..., PC} and B.W
            [.., 0xe8bd, list] if list & PC != 0 => true,
            [.., first, second] if first >> 11 == 0x1e && second & 0xd000 == 0x9000 => any,
            // BX LR, POP {..., PC} and B
            [.., last] => last == 0x4770 || last >> 8 == 0xbd || any && last >> 11 == 0x1c,
        }
    }

    /// [`Self::thumb_body`], unless the bytes read as something else.
    fn judged_thumb_body(&mut self, start: u64) -> Option<ThumbBody> {
        let body = self.thumb_body(start);
        // A failed one ends early, but was read as well.
        let bytes = body.as_ref().map_or(16, |body| body.end - start);
        self.charge_raw_a32(bytes as usize);
        body.filter(|body| !self.reads_as_other(start, body.end))
    }

    /// Whether the bytes from `start` to `end` are rather A32 code, most of
    /// whose instructions have the condition always in their top four bits,
    /// or text.
    fn reads_as_other(&self, start: u64, end: u64) -> bool {
        let first = start & !3;
        let words = |from: u64, count: u64| -> Vec<u8> {
            let bytes = self.image.read_mapped_prefix(from, 4 * count as usize);
            bytes.map(|read| read.bytes).unwrap_or_default()
        };
        let always = |bytes: &[u8]| {
            let words = bytes.as_chunks::<4>().0;
            let always = words.iter().filter(|word| word[3] >> 4 == 14).count();
            (always, words.len())
        };
        let count = (end.next_multiple_of(4) - first).div_ceil(4).min(8);
        let code = words(first, count);
        let (a32, read) = always(&code);
        // Half of a short run says little without what stands before it.
        let before = || {
            let behind = first.checked_sub(16).map(|from| words(from, 4));
            behind.is_some_and(|bytes| always(&bytes).0 >= 3)
        };
        if 2 * a32 > read || 2 * a32 == read && a32 != 0 && before() {
            return true;
        }
        let run = (end - start).min(16) as usize;
        let text = code.iter().skip((start - first) as usize).take(run);
        text.clone().count() >= 4
            && text
                .into_iter()
                .all(|byte| matches!(byte, 0 | b'\t' | b'\n' | b'\r' | 0x20..=0x7e))
    }

    /// Read the function at `start` along its branches. `None` when it is no
    /// Thumb function: an instruction without a known flow, a branch or call
    /// to where no code can be, or a return to an address it did not save. What stands behind a call is not held against
    /// it, for the call may not return.
    fn thumb_body(&self, start: u64) -> Option<ThumbBody> {
        let segment = self.image.info.segments.iter().find(|segment| {
            segment.executable
                && (segment.address..segment.address + segment.file_size).contains(&start)
        })?;
        let end = segment.address + segment.file_size;
        let size = (end - start).min(MAX_BODY_BYTES) as usize;
        let bytes = self.image.read_code(start, size).ok()?;
        let mut body = ThumbBody {
            end: start,
            returns: false,
            restores: false,
        };
        let mut saved = None;
        let mut keeps_return = false;
        let mut seen = BTreeSet::new();
        let mut queue = vec![start];
        let mut next_run = 0;
        while let Some(&run) = queue.get(next_run) {
            next_run += 1;
            let mut address = run;
            let mut it = ThumbItState::default();
            let mut called = false;
            while seen.len() < MAX_BODY_INSTRUCTIONS && seen.insert(address) {
                let rest = bytes.get((address - start) as usize..)?;
                if rest.len() < 4 && size as u64 == MAX_BODY_BYTES {
                    break;
                }
                let mut decoder = InstructionDecoder::with_arm32_profile(
                    InstructionSet::Arm32(ArmMode::Thumb),
                    rest,
                    address,
                    DecodeProfile::RawHints,
                );
                decoder.set_arm32_extra_loads(true);
                let instruction = decoder.decode();
                let code = rest.get(..instruction.len())?;
                let flow = match it.step(address, code, instruction.flow()) {
                    ThumbItStep::Instruction { flow, .. } if !code.is_empty() => flow,
                    _ => None,
                };
                let Some(flow) = flow else {
                    if called {
                        break;
                    }
                    return None;
                };
                match stack_list(code) {
                    Some((true, list)) => keeps_return |= list & LR != 0,
                    // The return address of a function this is only a part of.
                    Some((false, list)) if list & PC != 0 && !keeps_return => return None,
                    _ => {}
                }
                match (stack_list(code), saved) {
                    (Some((true, list)), None) if list & LR != 0 && run == start => {
                        saved = Some(list & PRESERVED);
                    }
                    (Some((false, list)), Some(saved)) => {
                        body.restores |=
                            list & PRESERVED == saved && (saved != 0 || list & (LR | PC) != 0);
                    }
                    _ => {}
                }
                let next = address + code.len() as u64;
                let target = instruction.direct_target(address);
                let leaves = match flow {
                    FlowControl::Next | FlowControl::IndirectCall => false,
                    FlowControl::Call
                    | FlowControl::ConditionalBranch
                    | FlowControl::UnconditionalBranch => {
                        // A return under a condition has no target.
                        let known = target.is_none_or(|target| self.is_code_address(target));
                        if !known && called {
                            break;
                        } else if !known {
                            return None;
                        }
                        if let Some(target) = target
                            && flow != FlowControl::Call
                            && (start..start + bytes.len() as u64).contains(&target)
                        {
                            queue.push(target);
                        }
                        flow == FlowControl::UnconditionalBranch
                    }
                    FlowControl::Return => {
                        body.returns = true;
                        true
                    }
                    _ => true,
                };
                called |= matches!(flow, FlowControl::Call | FlowControl::IndirectCall);
                address = next;
                if leaves {
                    break;
                }
            }
            if run == start {
                body.end = address;
            }
        }
        Some(body)
    }
}

#[cfg(test)]
#[path = "raw_a32_tests.rs"]
mod tests;
