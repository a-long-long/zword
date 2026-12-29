//! Function discovery in a Game Boy Advance ROM (`crate::gba`).
//!
//! A ROM names nothing but its first instruction, and its two instruction
//! sets call each other through `BX`. ARMv4T has no `BLX`, so compiled code
//! reaches the other state, and every function pointer, by loading an
//! address and executing `BX`: directly, after `MOV LR, PC`, or by calling a
//! one-instruction `BX Rn` routine. Those loads are PC-relative reads of
//! constants in the ROM, so the walk can follow them, and bit 0 of the
//! constant is the instruction set the processor switches to.
//!
//! What names a start, strongest first: the entry and the user's entries;
//! direct calls; a constant a `BX` consumes; a branch that leaves the
//! function or a linker veneer; a code pointer in a literal pool; code
//! pointers in data; a Thumb prologue in a gap. All but the first are
//! inferred.

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeSet, HashMap},
    rc::Rc,
};

use iced_x86::FlowControl;

use super::{
    CandidateConfidence, CandidateEvidence, ExecutableRange, MappedWindow, Traversal,
    readable_spans, unexplored,
};
use crate::{
    analysis::{InstructionDecoder, InstructionSet},
    arm32::ArmMode,
    gba_flow::{self, FarBranches},
    image::Image,
};

/// Longest run that is judged by how it ends; a longer one is code, not
/// data that ended.
const MAX_RUN_BYTES: u64 = 4096;
/// Rounds of the gap scan; each closes gaps with what the last one found.
const SCAN_ROUNDS: usize = 4;
/// Instructions read to tell far jumps from calls.
const MAX_FAR_STEPS: u64 = 1 << 21;

/// How a straight run of code ends, wherever in it one starts to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunEnd {
    /// Data: no instruction of the console, fill, or a branch out of code.
    Data,
    Return,
    /// `BX Rn` or `MOV PC, Rn`. `popped`: a `POP {Rn}` precedes it.
    Indirect {
        popped: bool,
        /// It is an ARM `BX Rn`, which 28 bits of the word say.
        exchange: bool,
    },
    Jump(u64),
    /// `BX PC`: goes on in ARM state after the next halfword.
    Arm,
}

/// What the scans of one ROM may still read, and what they learned.
///
/// The scans judge many addresses, and an input chooses how many of them
/// lead into the same long run of code: every answer is kept, and every
/// byte read is counted against one budget, whoever asks.
pub(super) struct Scan {
    budget: Cell<usize>,
    /// Bytes read. Tables count a row as [`Scan::ROW`] bytes, which stand
    /// for the work of queueing it.
    pub(super) read: Cell<usize>,
    /// The end of the run through an ARM or Thumb (`true`) instruction, and
    /// its address: for the
    /// first instruction a run meets in each [`Scan::BLOCK`] bytes.
    ends: RefCell<HashMap<(u64, bool), (u64, RunEnd)>>,
    /// By the registers a Thumb `PUSH {..., LR}` saves: from where to where
    /// no code restores them, and whether what ends that is a restore.
    epilogues: RefCell<HashMap<u8, (u64, u64, bool)>>,
    far: RefCell<FarBranches>,
    pieces: Rc<CodePieces>,
    /// The branches under a condition, as (target, source).
    conditional: BTreeSet<(u64, u64)>,
}

/// The code read last.
#[derive(Default)]
struct CodePieces(RefCell<[CodePiece; CodePieces::COUNT]>);

/// Bytes of code from a multiple of [`CodePieces::SIZE`] on.
#[derive(Default)]
struct CodePiece {
    start: u64,
    bytes: Vec<u8>,
}

impl CodePieces {
    const SIZE: usize = 4096;
    /// Pieces kept, by address: the scans read at most a few places at a
    /// time, each in order.
    const COUNT: usize = 16;

    /// `size` bytes of code at `address`, or those there are.
    fn read(&self, image: &Image, address: u64, size: usize) -> Option<Vec<u8>> {
        let start = address - address % Self::SIZE as u64;
        let offset = (address - start) as usize;
        if offset + size <= Self::SIZE {
            let mut pieces = self.0.borrow_mut();
            let piece = &mut pieces[(start / Self::SIZE as u64) as usize % Self::COUNT];
            if piece.start != start || piece.bytes.is_empty() {
                piece.start = start;
                // Nothing where the piece starts before the code.
                piece.bytes = image.read_code(start, Self::SIZE).unwrap_or_default();
            }
            if let Some(bytes) = piece.bytes.get(offset..offset + size) {
                return Some(bytes.to_vec());
            }
        }
        image.read_code(address, size).ok()
    }
}

impl Scan {
    const BLOCK: u64 = 256;
    const ROW: usize = 32;

    pub(super) fn new(budget: usize) -> Self {
        Self {
            budget: Cell::new(budget),
            read: Cell::new(0),
            ends: RefCell::default(),
            epilogues: RefCell::default(),
            far: RefCell::new(FarBranches::new(MAX_FAR_STEPS)),
            pieces: Rc::default(),
            conditional: BTreeSet::new(),
        }
    }

    /// Count `bytes` as read; false when the budget has none left.
    fn charge(&self, bytes: usize) -> bool {
        let read = self.read.get().saturating_add(bytes);
        self.read.set(read.min(self.budget.get()));
        read <= self.budget.get()
    }

    /// Whether something was left unread for want of budget.
    pub(super) fn exhausted(&self) -> bool {
        self.read.get() >= self.budget.get() || self.far.borrow().exhausted()
    }
}

/// Registers of one straight-line run that hold a word loaded from the ROM.
#[derive(Default)]
pub(crate) struct PoolRegisters {
    /// `(load, slot, word)` by register.
    values: [Option<(u64, u64, u32)>; 16],
}

/// A transfer to an address the run loaded from the ROM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PoolBranch {
    pub source: u64,
    pub slot: u64,
    pub target: u64,
    pub mode: ArmMode,
}

impl PoolRegisters {
    fn branch(&self, register: u32) -> Option<PoolBranch> {
        let (source, slot, word) = self.values[register as usize & 15]?;
        let (target, mode) = if word & 1 != 0 {
            (word & !1, ArmMode::Thumb)
        } else if word & 2 == 0 {
            (word, ArmMode::Arm)
        } else {
            return None;
        };
        Some(PoolBranch {
            source,
            slot,
            target: u64::from(target),
            mode,
        })
    }

    /// Take one decoded instruction. `loaded` is the word at the slot it
    /// loads from its literal pool; `callee` the first bytes at the target
    /// when it is a direct call. Returns where it transfers to, when that is
    /// a word the run loaded.
    pub(crate) fn step(
        &mut self,
        mode: ArmMode,
        code: &[u8],
        address: u64,
        loaded: Option<(u64, u32)>,
        callee: Option<u16>,
    ) -> Option<PoolBranch> {
        let (branch, written, destination) = match (mode, code) {
            (ArmMode::Thumb, &[a, b]) => {
                let half = u16::from_le_bytes([a, b]);
                let branch = bx_register(half).and_then(|register| self.branch(register));
                (
                    branch,
                    gba_flow::thumb_writes(half),
                    u32::from(half >> 8 & 7),
                )
            }
            (ArmMode::Thumb, _) => {
                // `BL` to `BX Rn`: a call of the function Rn points to.
                let branch = callee
                    .and_then(bx_register)
                    .and_then(|register| self.branch(register));
                (branch, 0xffff, 0)
            }
            (ArmMode::Arm, &[a, b, c, d]) => {
                let word = u32::from_le_bytes([a, b, c, d]);
                let branch = (word & 0x0fff_fff0 == 0x012f_ff10)
                    .then(|| self.branch(word & 15))
                    .flatten();
                (branch, arm_writes(word), word >> 12 & 15)
            }
            _ => (None, 0xffff, 0),
        };
        for (register, value) in self.values.iter_mut().enumerate() {
            if written >> register & 1 != 0 {
                *value = None;
            }
        }
        if let Some((slot, word)) = loaded {
            self.values[destination as usize] = Some((address, slot, word));
        }
        branch
    }
}

/// Whether the A32 `word` may stand before the `STMFD SP!, {..., LR}` of a
/// function: it does not change a register the function must keep, which
/// nothing has saved yet.
fn arm_before_push(word: u32) -> bool {
    let store = word >> 26 & 3 == 1 && word & 0x0010_0000 == 0;
    let compare = word >> 26 & 3 == 0 && word >> 23 & 3 == 2 && word & 0x0010_0000 != 0;
    let branch = word >> 25 & 7 == 5;
    store || compare || branch || !matches!(word >> 12 & 15, 4..=11 | 14)
}

fn words_of(bytes: &[u8]) -> Vec<u32> {
    let words = bytes.as_chunks::<4>().0.iter();
    words.map(|word| u32::from_le_bytes(*word)).collect()
}

pub(super) fn halves_of(bytes: &[u8]) -> Vec<u16> {
    let halves = bytes.as_chunks::<2>().0.iter();
    halves.map(|half| u16::from_le_bytes(*half)).collect()
}

/// The part of the A32 `words` that runs before anything ends or leaves
/// them, but for a call.
fn arm_opening(words: &[u32]) -> &[u32] {
    let end = words.iter().position(|&word| {
        let branch = word >> 25 & 7 == 5 && word & 0x0100_0000 == 0;
        let writes_pc = word >> 26 & 3 <= 1 && word >> 12 & 15 == 15 && word & 0x0010_0000 != 0
            || word & 0x0e10_8000 == 0x0810_8000
            || word & 0x0fe0_f000 == 0x01a0_f000;
        word >> 28 == 14 && (branch || writes_pc || word & 0x0fff_fff0 == 0x012f_ff10)
    });
    &words[..end.unwrap_or(words.len())]
}

/// The same for Thumb code: up to `BX`, `B`, `POP {..., PC}`, `MOV PC, Rn`.
fn thumb_opening(halves: &[u16]) -> &[u16] {
    let end = halves.iter().position(|&half| {
        matches!(half >> 8, 0x47 | 0xbd | 0xe0..=0xe7) || half & 0xff87 == 0x4687
    });
    &halves[..end.unwrap_or(halves.len())]
}

/// Whether the A32 code changes a register its caller keeps without a store
/// to the stack before: it is the inside of a function, or data.
fn arm_clobbers(words: &[u32]) -> bool {
    arm_opening(words)
        .iter()
        // STMFD SP!, STR Rd, [SP, #-n]!
        .take_while(|&word| word & 0x0fff_0000 != 0x092d_0000 && word & 0x0fff_0000 != 0x052d_0000)
        .any(|&word| !arm_before_push(word))
}

/// The same for Thumb code. `BL` before a `PUSH` calls what never returns.
fn thumb_clobbers(halves: &[u16]) -> bool {
    thumb_opening(halves)
        .iter()
        .take_while(|&half| !matches!(half >> 8, 0xb4 | 0xb5 | 0xf0..))
        // SWI keeps them.
        .any(|&half| half >> 8 != 0xdf && gba_flow::thumb_writes(half) & 0x0ff0 != 0)
}

/// Whether the A32 code depends on a condition nothing before in it has set:
/// it is no start of a function, whose caller leaves nothing in the flags.
/// A callee may leave its result there.
fn arm_reads_flags(words: &[u32]) -> bool {
    arm_opening(words)
        .iter()
        .find_map(|word| match (word >> 28, word >> 25 & 7) {
            (..14, _) => Some(true),
            (_, 0 | 1) if word & 0x0010_0000 != 0 => Some(false),
            (_, 5) => Some(false),
            _ => None,
        })
        .unwrap_or(false)
}

/// The same for Thumb code, where most instructions set the flags.
fn thumb_reads_flags(halves: &[u16]) -> bool {
    thumb_opening(halves)
        .iter()
        .find_map(|half| match half >> 8 {
            0xd0..=0xdd => Some(true),
            0..=0x43 | 0x45 | 0xf0.. => Some(false),
            _ => None,
        })
        .unwrap_or(false)
}

/// [`arm_before_push`] for Thumb code. `PUSH` and `SUB SP` make room for the
/// variable arguments of a function first.
pub(super) fn thumb_before_push(half: u16) -> bool {
    half & 0xf800 != 0xf000
        && !matches!(half >> 12, 0xd | 0xe)
        && gba_flow::thumb_writes(half) & 0x4ff0 == 0
}

/// `BX Rn` in Thumb state, but for `BX PC`, which switches in place.
fn bx_register(half: u16) -> Option<u32> {
    let register = u32::from(half >> 3 & 15);
    (half & 0xff87 == 0x4700 && register != 15).then_some(register)
}

/// Registers an ARM instruction may write, never too few.
fn arm_writes(word: u32) -> u16 {
    let at = |shift: u32| 1_u16 << (word >> shift & 15);
    match word >> 25 & 7 {
        // Data processing, multiplies, halfword and swap transfers, MRS,
        // word and byte transfers: Rd, Rn (write-back, long multiply).
        0..=3 if word & 0x0fff_fff0 == 0x012f_ff10 => 0,
        0..=3 => at(12) | at(16),
        4 => word as u16 | at(16),
        // Branch: with link, what the callee keeps is unknown here.
        5 if word & 0x0100_0000 == 0 => 0,
        _ => 0xffff,
    }
}

impl Traversal<'_> {
    /// After a run's instruction at `address` was accepted: record the starts
    /// its constants name and follow the sequences `gba_flow` reads. `start`
    /// is where the run began. Returns the instruction's flow.
    #[expect(clippy::too_many_arguments)]
    pub(super) fn gba_step(
        &mut self,
        registers: &mut PoolRegisters,
        isa: InstructionSet,
        start: u64,
        address: u64,
        pool: Option<u64>,
        target: Option<u64>,
        flow: FlowControl,
        confidence: CandidateConfidence,
    ) -> FlowControl {
        let Some(mode) = isa.arm_mode() else {
            return flow;
        };
        let code = std::mem::take(&mut self.gba_code);
        let image = self.image;
        let pieces = Rc::clone(&self.gba_scan.pieces);
        let read = |address: u64, size: usize| pieces.read(image, address, size);
        let refined = {
            let mut far = self.gba_scan.far.borrow_mut();
            let before = far.steps;
            let refined =
                gba_flow::refine(mode, &code, start, address, target, flow, &mut far, &read);
            self.gba_scan.charge((far.steps - before) as usize * 2);
            refined
        };
        let call = target.filter(|_| flow == FlowControl::Call);
        let rows = match mode {
            ArmMode::Thumb if refined == FlowControl::IndirectBranch => {
                gba_flow::scan_table(&code, address, call, &read)
            }
            ArmMode::Arm => <[u8; 4]>::try_from(&code[..]).ok().and_then(|word| {
                gba_flow::scan_arm_table(u32::from_le_bytes(word), address, &read)
            }),
            _ => None,
        };
        if let Some((table, rows)) = rows
            && self.gba_scan.charge(rows.len() * Scan::ROW)
            && rows
                .iter()
                .all(|&row| isa.is_aligned(row) && self.is_code_address(row))
        {
            self.gba_data.extend(table.step_by(2).map(|at| at & !1));
            for row in rows {
                self.enqueue(row, confidence, isa);
            }
            if mode == ArmMode::Arm {
                self.enqueue(address + 4, confidence, isa);
            }
        }
        if let Some(slot) = pool {
            self.gba_data.extend([slot & !3, (slot & !3) + 2]);
        }
        let loaded = pool.and_then(|slot| Some((slot, self.gba_word(slot)?)));
        // An address in code the user mapped to RAM: an interrupt handler
        // or a function whose address is passed on. In the ROM an even
        // address is as likely one of data.
        if let Some((slot, word)) = loaded
            && u64::from(word) < crate::gba::ROM_BASE
            && self.gba_is_cartridge()
            && word.is_multiple_of(4)
            && !self.decoded.is_interior(word.into())
            && self.gba_plausible(word.into(), ArmMode::Arm)
        {
            self.inferred_arm_candidate(
                word.into(),
                ArmMode::Arm,
                CandidateEvidence::Arm32LiteralPool {
                    source: address,
                    slot,
                },
            );
        }
        let callee = call
            .filter(|_| mode == ArmMode::Thumb)
            .and_then(|target| read(target, 2))
            .and_then(|bytes| Some(u16::from_le_bytes(*bytes.first_chunk()?)));
        let branch = registers.step(mode, &code, address, loaded, callee);
        if let Some(branch) = branch
            && confidence >= CandidateConfidence::Inferred
            && self.is_code_address(branch.target)
            && !self.decoded.is_interior(branch.target)
        {
            self.inferred_arm_candidate(
                branch.target,
                branch.mode,
                CandidateEvidence::Arm32LiteralPool {
                    source: branch.source,
                    slot: branch.slot,
                },
            );
        }
        if mode == ArmMode::Arm
            && let Some((target, mode)) = gba_flow::state_change(mode, &code, start, address, &read)
            && self.is_code_address(target)
        {
            self.inferred_arm_candidate(
                target,
                mode,
                CandidateEvidence::TailJump { source: address },
            );
        }
        // A routine that is only `BX Rn` is part of the calls to it.
        if refined == FlowControl::IndirectCall
            && let Some(routine) = call
        {
            self.gba_data.insert(routine);
        }
        // `BX PC` at a word boundary continues in ARM state after the next
        // halfword: the linker's veneer from Thumb to ARM code, whose ARM
        // half is a branch to the function.
        if mode == ArmMode::Arm && code[..] == [0x1f, 0xff, 0x2f, 0xe1] {
            // In ARM state it skips a word.
            self.gba_data.extend([address + 4, address + 6]);
            self.enqueue(address + 8, confidence, isa);
        }
        if mode == ArmMode::Thumb && code[..] == [0x78, 0x47] {
            let arm = (address & !3) + 4;
            if arm == address + 4 {
                self.gba_data.insert(address + 2);
            }
            if self.is_code_address(arm) {
                let isa = InstructionSet::Arm32(ArmMode::Arm);
                let bytes = read(arm, 4).unwrap_or_default();
                let target = (bytes.get(3) == Some(&0xea))
                    .then(|| InstructionDecoder::new(isa, &bytes, arm).decode())
                    .and_then(|branch| branch.direct_target(arm));
                if let Some(target) = target.filter(|&target| self.is_code_address(target)) {
                    self.inferred_arm_candidate(
                        target,
                        ArmMode::Arm,
                        CandidateEvidence::TailJump { source: arm },
                    );
                }
                self.enqueue(arm, confidence, isa);
            }
        }
        refined
    }

    /// A run that began at `start` falls into the instruction at `address`,
    /// which another run read first. When it is a jump through a register,
    /// what comes before it in this run may say more of it: that it is a
    /// call, or where it goes.
    pub(super) fn gba_join(
        &mut self,
        registers: &mut PoolRegisters,
        isa: InstructionSet,
        start: u64,
        address: u64,
        confidence: CandidateConfidence,
    ) {
        let Some(mode) = isa.arm_mode() else {
            return;
        };
        let next = self.decoded.instruction_end(address);
        let Some(code) = self.gba_read(address, next.saturating_sub(address) as usize) else {
            return;
        };
        let decoded = InstructionDecoder::with_arm32_profile(
            isa,
            &code,
            address,
            crate::arm32::DecodeProfile::System,
        )
        .decode();
        let flow = decoded
            .flow()
            .or_else(|| gba_flow::missing_flow(mode, &code));
        let Some(flow @ (FlowControl::IndirectBranch | FlowControl::ConditionalBranch)) = flow
        else {
            return;
        };
        // BX PC goes on the same way whatever comes before it.
        if decoded.len() != code.len()
            || decoded.direct_target(address).is_some()
            || matches!(code[..], [0x78, 0x47] | [0x1f, 0xff, 0x2f, _])
            || !self.gba_scan.charge(code.len())
        {
            return;
        }
        self.gba_code = code;
        let refined = self.gba_step(registers, isa, start, address, None, None, flow, confidence);
        if refined == FlowControl::IndirectCall && self.is_code_address(next) {
            if !self.queued.contains(next) {
                self.arm32_after_call.insert(next);
            }
            self.enqueue(next, confidence, isa);
        }
    }

    /// Walk what is queued, and then the odd words the code loaded: any
    /// number can be one, so a word that names the inside of an instruction,
    /// or an ARM instruction, does not name a function.
    fn traverse_gba(&mut self) {
        self.traverse();
        while !self.gba_pointers.is_empty() {
            for (source, slot, target) in std::mem::take(&mut self.gba_pointers) {
                if self.gba_is_thumb_code(target) && self.gba_plausible(target, ArmMode::Thumb) {
                    self.inferred_arm_candidate(
                        target,
                        ArmMode::Thumb,
                        CandidateEvidence::Arm32LiteralPool { source, slot },
                    );
                    self.traverse();
                }
            }
        }
    }

    /// Whether `target` is not decoded yet, or as a Thumb instruction. Four
    /// bytes there are ARM code, or `BL`.
    fn gba_is_thumb_code(&self, target: u64) -> bool {
        if !self.decoded.is_start(target) {
            return !self.decoded.is_interior(target);
        }
        self.decoded.instruction_end(target) == target + 2
            || self
                .gba_read(target, 2)
                .is_some_and(|half| half[1] & 0xf8 == 0xf0)
    }

    /// Whether the image runs in the ROM, not in work RAM.
    fn gba_is_cartridge(&self) -> bool {
        self.image
            .info
            .segments
            .iter()
            .any(|segment| segment.executable && segment.address >= crate::gba::ROM_BASE)
    }

    /// The word a load from `address` gives: none where it would rotate one.
    pub(super) fn gba_word(&self, address: u64) -> Option<u32> {
        if !address.is_multiple_of(4) {
            return None;
        }
        if let Some(word) = self.gba_read(address, 4)
            && let Ok(word) = word.try_into()
        {
            return Some(u32::from_le_bytes(word));
        }
        let word = self.image.read_mapped_bytes(address, 4).ok()?;
        Some(u32::from_le_bytes(word.bytes.try_into().ok()?))
    }

    /// `size` bytes of code at `address`, or those there are.
    fn gba_read(&self, address: u64, size: usize) -> Option<Vec<u8>> {
        self.gba_scan.pieces.read(self.image, address, size)
    }

    /// The end of the mapped code `address` lies in.
    fn gba_code_end(&self, address: u64) -> Option<u64> {
        self.image
            .info
            .segments
            .iter()
            .filter(|segment| segment.executable)
            .map(|segment| segment.address..segment.address + segment.file_size)
            .find(|range| range.contains(&address))
            .map(|range| range.end)
    }

    /// Whether the bytes at `target` run as `mode` code to a transfer that
    /// ends a function, using instructions of the console only. Text, tables
    /// and graphics seldom do; code always does unless it is very long.
    /// Nor does code that breaks the calling convention start a function.
    /// False once the scan has read all it may.
    pub(super) fn gba_plausible(&self, target: u64, mode: ArmMode) -> bool {
        self.gba_plausible_as(target, mode, false, 0) && !self.gba_clobbers(target, mode)
    }

    /// Whether the first instructions of the code at `target` change a
    /// register its caller keeps.
    fn gba_clobbers(&self, target: u64, mode: ArmMode) -> bool {
        const SIZE: usize = 32;
        let bytes = (0..4)
            .map(|shift| SIZE >> shift)
            .take_while(|&size| self.gba_scan.charge(size))
            .find_map(|size| self.gba_read(target, size))
            .unwrap_or_default();
        match mode {
            ArmMode::Arm => arm_clobbers(&words_of(&bytes)),
            ArmMode::Thumb => thumb_clobbers(&halves_of(&bytes)),
        }
    }

    /// As [`Self::gba_plausible`]; `returns` asks for more, a return as the
    /// end, where nothing but the place says that this is a function. The
    /// return may stand after `jumps` jumps to code near by.
    fn gba_plausible_as(&self, target: u64, mode: ArmMode, returns: bool, jumps: u32) -> bool {
        if !InstructionSet::Arm32(mode).is_aligned(target) || !self.is_code_address(target) {
            return false;
        }
        match self.gba_run_end(target, mode) {
            None => false,
            Some((at, _)) if at - target >= MAX_RUN_BYTES => !returns,
            Some((at, end)) => match end {
                RunEnd::Data => false,
                RunEnd::Return => true,
                RunEnd::Indirect { popped, exchange } => {
                    !returns || (popped || exchange) && at > target
                }
                RunEnd::Jump(to) => {
                    !returns
                        || self.candidates.contains_key(&to)
                        || jumps > 0
                            && to.abs_diff(at) < MAX_RUN_BYTES
                            && if (target..=at).contains(&to) {
                                self.gba_leaves_loop(target, at, mode, jumps - 1)
                            } else {
                                self.gba_plausible_as(to, mode, true, jumps - 1)
                            }
                }
                RunEnd::Arm => self.gba_plausible_as(at + 4, ArmMode::Arm, returns, jumps),
            },
        }
    }

    /// Whether a condition leaves the code from `target` to `end`, whose
    /// last instruction jumps back into it: by a return, or by a branch to
    /// code after it that returns.
    fn gba_leaves_loop(&self, target: u64, end: u64, mode: ArmMode, jumps: u32) -> bool {
        let size = (end - target) as usize;
        if !self.gba_scan.charge(size) {
            return false;
        }
        let Ok(bytes) = self.image.read_code(target, size) else {
            return false;
        };
        let near = |to: u64| to > end && to - end < MAX_RUN_BYTES;
        let exit = if mode == ArmMode::Arm {
            let words = bytes.as_chunks::<4>().0.iter().enumerate();
            let mut exit = None;
            for (index, word) in words {
                let word = u32::from_le_bytes(*word);
                if word & 0x0fff_ffff == 0x012f_ff1e {
                    return true;
                }
                if word >> 24 & 15 == 10 && word >> 28 < 14 {
                    let offset = i64::from((word << 8) as i32 >> 8) * 4;
                    exit = Some(target.wrapping_add_signed(index as i64 * 4 + 8 + offset))
                        .filter(|&to| near(to))
                        .or(exit);
                }
            }
            exit
        } else {
            let halves = bytes.as_chunks::<2>().0.iter().enumerate();
            halves
                .filter_map(|(index, half)| {
                    let half = u16::from_le_bytes(*half);
                    let offset = i64::from(half as u8 as i8) * 2;
                    (half & 0xf000 == 0xd000 && half & 0x0f00 < 0x0e00)
                        .then(|| target.wrapping_add_signed(index as i64 * 2 + 4 + offset))
                })
                .find(|&to| near(to))
        };
        exit.is_some_and(|to| self.gba_plausible_as(to, mode, true, jumps))
    }

    /// Where the run of `mode` code at `target` ends, and how. However long
    /// it is, no part of it is read twice.
    fn gba_run_end(&self, target: u64, mode: ArmMode) -> Option<(u64, RunEnd)> {
        /// Read at a time.
        const PIECE: usize = 256;
        let isa = InstructionSet::Arm32(mode);
        let code_end = self.gba_code_end(target)?;
        let mut passed: smallvec::SmallVec<[u64; 8]> = smallvec::SmallVec::new();
        let mut block = None;
        let mut bytes = Vec::new();
        let mut base = target;
        let mut address = target;
        let mut previous = [0; 2];
        let end = loop {
            if block != Some(address / Scan::BLOCK) {
                block = Some(address / Scan::BLOCK);
                if let Some(&known) = self
                    .gba_scan
                    .ends
                    .borrow()
                    .get(&(address, mode == ArmMode::Thumb))
                {
                    break known;
                }
                passed.push(address);
            }
            if address + 2 > code_end {
                break (address, RunEnd::Data);
            }
            let mut offset = (address - base) as usize;
            if offset + 4 > bytes.len() && base + (bytes.len() as u64) < code_end
                || bytes.is_empty()
            {
                let size = (code_end - address).min(PIECE as u64) as usize;
                if !self.gba_scan.charge(size) {
                    return None;
                }
                bytes = self.gba_read(address, size)?;
                base = address;
                offset = 0;
            }
            match self.gba_run_step(isa, mode, &bytes[offset..], address, previous) {
                Ok(length) => {
                    previous = [bytes[offset + length - 2], bytes[offset + length - 1]];
                    address += length as u64;
                }
                Err(end) => break (address, end),
            }
        };
        let mut ends = self.gba_scan.ends.borrow_mut();
        for address in passed {
            ends.insert((address, mode == ArmMode::Thumb), end);
        }
        Some(end)
    }

    /// The length of the instruction at `address`, with `bytes` from there
    /// on, or how the run ends there. `previous` is the halfword before it
    /// in the run.
    fn gba_run_step(
        &self,
        isa: InstructionSet,
        mode: ArmMode,
        bytes: &[u8],
        address: u64,
        previous: [u8; 2],
    ) -> Result<usize, RunEnd> {
        // Erased flash and zero fill are not functions.
        if matches!(
            bytes.get(..4),
            Some([0, 0, 0, 0] | [0xff, 0xff, 0xff, 0xff])
        ) {
            return Err(RunEnd::Data);
        }
        let instruction = InstructionDecoder::with_arm32_profile(
            isa,
            bytes,
            address,
            crate::arm32::DecodeProfile::System,
        )
        .decode();
        let length = instruction.len();
        let Some(code) = bytes
            .get(..length)
            .filter(|code| length != 0 && gba_flow::on_arm7tdmi(mode, code))
        else {
            return Err(RunEnd::Data);
        };
        // A predicated SWI has no flow of its own in the decoder.
        let call = mode == ArmMode::Arm && crate::gba::is_conditional_swi(code);
        let Some(flow) = instruction
            .flow()
            .or_else(|| call.then_some(FlowControl::Next))
            .or_else(|| gba_flow::missing_flow(mode, code))
        else {
            return Err(RunEnd::Data);
        };
        // A predicated return, indirect branch or reset may go on.
        if mode == ArmMode::Arm
            && code[3] >> 4 != 14
            && instruction.direct_target(address).is_none()
        {
            return Ok(length);
        }
        if crate::gba::is_reset(code) {
            return Err(RunEnd::Return);
        }
        if mode == ArmMode::Thumb && *code == [0x78, 0x47] && address.is_multiple_of(4) {
            return Err(RunEnd::Arm);
        }
        match flow {
            FlowControl::Return => Err(RunEnd::Return),
            FlowControl::IndirectBranch => Err(RunEnd::Indirect {
                popped: mode == ArmMode::Thumb && previous[1] == 0xbc && code[1] == 0x47,
                exchange: mode == ArmMode::Arm && matches!(code, [_, 0xff, 0x2f, 0xe1]),
            }),
            FlowControl::Call
            | FlowControl::ConditionalBranch
            | FlowControl::UnconditionalBranch => match instruction.direct_target(address) {
                Some(to) if !self.is_code_address(to) => Err(RunEnd::Data),
                Some(to) if flow == FlowControl::UnconditionalBranch => Err(RunEnd::Jump(to)),
                Some(_) => Ok(length),
                None => Err(RunEnd::Data),
            },
            _ => Ok(length),
        }
    }

    /// Seed the code pointers in the ROM's data: a word with bit 0 set whose
    /// target opens with a Thumb `PUSH {..., LR}`, or that stands beside
    /// another code pointer (a handler or method table, whose functions may
    /// save nothing), and an even word beside one whose target opens with an
    /// ARM `STMFD SP!, {..., LR}`. Every target must also read as a whole
    /// function.
    fn seed_gba_pointers(&mut self) {
        let mut window = MappedWindow::new(self.image);
        let mut seeds = Vec::new();
        'spans: for (start, end) in readable_spans(self.image) {
            let mut address = (start + 3) & !3;
            let mut previous = false;
            while address + 4 <= end {
                if !self.gba_scan.charge(4) {
                    break 'spans;
                }
                let slot = address;
                address += 4;
                // Words the walk decoded as instructions are not data.
                if self.decoded.is_start(slot) || self.decoded.is_interior(slot) {
                    previous = false;
                    continue;
                }
                let Some(word) = window.word(slot) else {
                    previous = false;
                    continue;
                };
                let target = u64::from(word & !1);
                if !self.is_code_address(target) {
                    previous = false;
                    continue;
                }
                let thumb = word & 1 != 0;
                let next = window.word(address).filter(|_| address + 4 <= end);
                let opens = |word: u32| {
                    let read = self
                        .gba_scan
                        .charge(4)
                        .then(|| self.gba_read(u64::from(word & !1), 4))
                        .flatten();
                    // Fewer bytes where the ROM ends.
                    match read.as_deref() {
                        Some([_, high, ..]) if word & 1 != 0 => *high == 0xb5,
                        // stmfd sp!, {..., lr}
                        Some([_, list, 0x2d, 0xe9]) => word & 1 == 0 && list & 0x40 != 0,
                        _ => false,
                    }
                };
                let prologue = opens(word);
                // An even word alone may be the address of data.
                let beside = previous
                    || next.is_some_and(|next| {
                        self.is_code_address(u64::from(next & !1))
                            && (next & 1 == word & 1 || opens(next))
                    });
                previous = true;
                let mode = if thumb { ArmMode::Thumb } else { ArmMode::Arm };
                if (prologue || beside && thumb)
                    && !self.candidates.contains_key(&target)
                    && !self.decoded.is_interior(target)
                    && (!thumb || self.gba_is_thumb_code(target))
                    && self.gba_plausible(target, mode)
                {
                    seeds.push((slot, target, mode));
                }
            }
        }
        for (slot, target, mode) in seeds {
            if self.candidates.len() >= self.limits.max_candidates {
                break;
            }
            self.inferred_arm_candidate(target, mode, CandidateEvidence::DataPointer { slot });
        }
    }

    /// Where the function whose ARM `STMFD SP!, {..., LR}` stands at `push`
    /// starts. Compilers move instructions before it, up to an early return
    /// or a jump, so it is after whatever ends the code before: an
    /// instruction nothing runs after, or a word that is an address of the
    /// console or a small number, which literal pools hold. `None` when
    /// neither stands near.
    fn gba_arm_start(&self, push: u64) -> Option<u64> {
        const NEAR: u64 = 16;
        let mut start = push;
        for _ in 0..NEAR {
            let Some(before) = start.checked_sub(4) else {
                break;
            };
            if self.gba_data.contains(&before) {
                return Some(start);
            }
            if !self.is_code_address(before) {
                return Some(start);
            }
            if !self.gba_scan.charge(4) {
                break;
            }
            let word = u32::from_le_bytes(self.gba_read(before, 4)?.try_into().ok()?);
            // The end of Thumb code, BX Rn or POP {..., PC}, and a halfword
            // that pads. (B reads as an ARM word that always runs.)
            let thumb_end = |half: u32| half & 0xff87 == 0x4700 || half & 0xff00 == 0xbd00;
            let high = word >> 16;
            if thumb_end(high) || matches!(high, 0 | 0x46c0) && thumb_end(word & 0xffff) {
                return Some(start);
            }
            let instruction = InstructionDecoder::with_arm32_profile(
                InstructionSet::Arm32(ArmMode::Arm),
                &word.to_le_bytes(),
                before,
                crate::arm32::DecodeProfile::System,
            )
            .decode();
            let code = gba_flow::on_arm7tdmi(ArmMode::Arm, &word.to_le_bytes());
            let flow = instruction
                .flow()
                .or_else(|| gba_flow::missing_flow(ArmMode::Arm, &word.to_le_bytes()))
                .filter(|_| code);
            let ends = matches!(
                flow,
                Some(
                    FlowControl::Return
                        | FlowControl::UnconditionalBranch
                        | FlowControl::IndirectBranch
                )
            );
            if word >> 28 == 14 {
                if ends || crate::gba::is_reset(&word.to_le_bytes()) {
                    return Some(start);
                }
                if flow.is_none() || !arm_before_push(word) {
                    return None;
                }
            } else {
                let branch = instruction
                    .direct_target(before)
                    .is_some_and(|to| to.abs_diff(before) < MAX_RUN_BYTES);
                let leaves = word & 0x0fff_ffff == 0x012f_ff1e;
                if !(branch && code || leaves) {
                    let pool = word < 0x1_0000
                        || matches!(word >> 24, 2..=7 | 0xe)
                        || self.is_code_address((word & !1).into());
                    return pool.then_some(start);
                }
            }
            start = before;
        }
        None
    }

    /// [`arm_reads_flags`] of the code at `start`.
    fn gba_reads_flags(&self, start: u64) -> bool {
        const WORDS: usize = 16;
        let words = self
            .gba_scan
            .charge(WORDS * 4)
            .then(|| self.gba_read(start, WORDS * 4))
            .flatten()
            .unwrap_or_default();
        arm_reads_flags(&words_of(&words))
    }

    /// The function that opens at `address`, if its bytes read as one:
    /// where the previous function and its literal pool end (`adjacent`), or
    /// at a prologue anywhere. The start is before a prologue that follows
    /// other instructions of the function.
    fn gba_function_at(&self, address: u64, adjacent: bool) -> Option<(u64, ArmMode)> {
        const OPENING: usize = 5;
        /// Jumps between a start and a return: into a loop, and out of it.
        const JUMPS: u32 = 2;
        let bytes = self
            .gba_scan
            .charge(OPENING * 4)
            .then(|| self.gba_read(address, OPENING * 4))??;
        let words = words_of(&bytes);
        // STMFD SP!, {..., LR} and STR LR, [SP, #-4]!.
        let arm_push = |word: u32| word & 0xffff_4000 == 0xe92d_4000 || word == 0xe52d_e004;
        if address.is_multiple_of(4)
            && let &[first, second, ..] = &words[..]
        {
            // The linker's veneers from ARM code: LDR IP, [PC]; BX IP, and
            // LDR PC, [PC, #-4].
            if first == 0xe59f_c000 && second == 0xe12f_ff1c || first == gba_flow::LONG_VENEER {
                return Some((address, ArmMode::Arm));
            }
            if !adjacent && arm_push(first) {
                return self
                    .gba_arm_start(address)
                    .filter(|&start| !self.decoded.is_start(start) && !self.gba_reads_flags(start))
                    .filter(|&start| self.gba_plausible(start, ArmMode::Arm))
                    .map(|start| (start, ArmMode::Arm));
            }
            let prologue = words
                .iter()
                .position(|&word| arm_push(word))
                .is_some_and(|push| words[..push].iter().all(|&word| arm_before_push(word)));
            if adjacent
                && first >> 28 == 14
                && !arm_reads_flags(&words)
                && (prologue && self.gba_plausible(address, ArmMode::Arm)
                    || !arm_clobbers(&words)
                        && self.gba_plausible_as(address, ArmMode::Arm, true, JUMPS))
            {
                return Some((address, ArmMode::Arm));
            }
        }
        let halves = halves_of(&bytes);
        // PUSH {..., LR}, which may follow a few scheduled instructions or
        // the PUSH of variable arguments.
        let push = |half: &u16| half & 0xff00 == 0xb500;
        let prologue = halves.first().is_some_and(push);
        let scheduled = adjacent
            && halves
                .iter()
                .take(OPENING)
                .position(push)
                .is_some_and(|at| halves[..at].iter().all(|&half| thumb_before_push(half)));
        // A lone PUSH is one halfword in 256 of compressed data: where
        // nothing else says that a function starts here, its POP must
        // follow.
        let paired = |half: &u16| adjacent || self.gba_epilogue(address, *half);
        (prologue
            && halves.first().is_some_and(paired)
            && self.gba_plausible(address, ArmMode::Thumb)
            || scheduled && self.gba_plausible(address, ArmMode::Thumb)
            // An ARM word whose upper half would be a Thumb branch is not
            // the start of a Thumb leaf.
            || adjacent
                && !(address.is_multiple_of(4) && words.first().is_some_and(|word| word >> 28 == 14))
                && !thumb_reads_flags(&halves)
                && !thumb_clobbers(&halves)
                && self.gba_plausible_as(address, ArmMode::Thumb, true, JUMPS))
        .then_some((address, ArmMode::Thumb))
    }

    /// Whether the registers `push` (Thumb `PUSH {..., LR}` at `address`)
    /// saves are restored by the end of a function in the code after it:
    /// `POP {..., PC}`, or on ARMv4T, whose `POP` cannot change the
    /// instruction set, `POP {...}`, `POP {Rn}`, `BX Rn`.
    fn gba_epilogue(&self, address: u64, push: u16) -> bool {
        let saved = push as u8;
        let known = self.gba_scan.epilogues.borrow().get(&saved).copied();
        // The code after a PUSH that asked before is read on, not again.
        let (from, mut at, mut found) = match known {
            Some((from, at, found)) if (from..=at).contains(&address) => (from, at, found),
            _ => (address, address + 2, false),
        };
        let limit = address + MAX_RUN_BYTES;
        if !found && at < limit {
            (at, found) = self.gba_next_epilogue(at, limit, saved);
            self.gba_scan
                .epilogues
                .borrow_mut()
                .insert(saved, (from, at, found));
        }
        found && at > address && at < limit
    }

    /// The first code from `address` on, before `limit`, that restores the
    /// registers `saved`, or where the search stopped.
    fn gba_next_epilogue(&self, address: u64, limit: u64, saved: u8) -> (u64, bool) {
        let Some(end) = self.gba_code_end(address) else {
            return (address, false);
        };
        // The last sequence that starts before the limit ends after it.
        let size = (limit + 4).min(end).saturating_sub(address) as usize;
        if !self.gba_scan.charge(size) {
            return (address, false);
        }
        let Ok(bytes) = self.image.read_code(address, size) else {
            return (address, false);
        };
        let halves = bytes.as_chunks::<2>().0;
        let half = |index: usize| halves.get(index).map(|half| u16::from_le_bytes(*half));
        let saved = u16::from(saved);
        let restores = |index: usize| {
            let Some(pop) = half(index) else {
                return false;
            };
            if pop == 0xbd00 | saved {
                return true;
            }
            let last = if saved == 0 {
                index
            } else if pop == 0xbc00 | saved {
                index + 1
            } else {
                return false;
            };
            // POP {Rn} of one low register, and BX Rn.
            half(last)
                .zip(half(last + 1))
                .is_some_and(|(pop, exchange)| {
                    pop & 0xff00 == 0xbc00
                        && (pop & 0xff).is_power_of_two()
                        && exchange == 0x4700 | ((pop & 0xff).trailing_zeros() as u16) << 3
                })
        };
        let count = ((limit.min(end) - address) / 2) as usize;
        match (0..count).find(|&index| restores(index)) {
            Some(index) => (address + index as u64 * 2, true),
            None => (address + count as u64 * 2, false),
        }
    }

    /// Whether what stands before `address` ends a function: data its code
    /// reads, or an instruction after which nothing runs. Where the walk
    /// stopped for another reason the rest of a function follows.
    fn gba_ends_before(&self, address: u64) -> bool {
        let Some(before) = address.checked_sub(2) else {
            return false;
        };
        if self.gba_data.contains(&before) {
            return true;
        }
        let (at, mode) = if self.decoded.is_start(before) {
            (before, ArmMode::Thumb)
        } else if before >= 2 && self.decoded.is_start(before - 2) {
            // Four bytes: an ARM instruction, or BL, after which code of
            // the same function may stand.
            (before - 2, ArmMode::Arm)
        } else {
            return false;
        };
        let size = if mode == ArmMode::Arm { 4 } else { 2 };
        let code = self.gba_read(at, size);
        let Some(code) = code.filter(|code| code.len() == size) else {
            return false;
        };
        self.gba_scan.charge(size);
        if mode == ArmMode::Arm
            && gba_flow::on_arm7tdmi(ArmMode::Thumb, &code)
            && code[1] & 0xf8 == 0xf0
        {
            return false;
        }
        let always = mode == ArmMode::Thumb || code[3] >> 4 == 14;
        if always && crate::gba::is_reset(&code) {
            return true;
        }
        let flow = InstructionDecoder::with_arm32_profile(
            InstructionSet::Arm32(mode),
            &code,
            at,
            crate::arm32::DecodeProfile::System,
        )
        .decode()
        .flow();
        match flow {
            Some(FlowControl::Return | FlowControl::UnconditionalBranch) => true,
            // MOV PC, Rn and the like jump through a table, and its cases
            // follow. BX Rn, LDM {..., PC} and LDR PC, =address leave.
            Some(FlowControl::IndirectBranch) => match <[u8; 4]>::try_from(&code[..]) {
                Ok(word) => {
                    let word = u32::from_le_bytes(word);
                    word & 0x0fff_fff0 == 0x012f_ff10
                        || word & 0x0e00_0000 == 0x0800_0000
                        || word & 0x0f7f_0000 == 0x051f_0000
                }
                Err(_) => code[1] == 0x47,
            },
            _ => false,
        }
    }

    /// Keep which of the `branches` run under a condition.
    pub(super) fn gba_note_conditions(&mut self, branches: &[(u64, u64, ArmMode)]) {
        for &(source, target, mode) in branches {
            let conditional = match mode {
                ArmMode::Arm => (self.gba_read(source, 4))
                    .is_some_and(|code| code.len() == 4 && code[3] >> 4 < 14),
                ArmMode::Thumb => self
                    .gba_read(source, 2)
                    .is_some_and(|code| code.len() == 2 && code[1] >> 4 == 0xd),
            };
            if conditional {
                self.gba_scan.conditional.insert((target, source));
            }
        }
    }

    /// Whether `target`, which code of another function jumps to, is a part
    /// of the function around it: that function goes on there, from the
    /// instruction before or by a branch under a condition. libgcc's division
    /// and multiplication end in tails that two routines share. Each routine
    /// shows the tail as its own code; alone it would be a function whose
    /// parameters are whatever registers the routines left there.
    ///
    /// A compiler's tail call is a branch without a condition, so the target
    /// of one stays a function.
    pub(super) fn gba_shared_tail(&self, target: u64, starts: &[u64]) -> bool {
        /// Entries of one body, each running into the next.
        const MAX_ENTRIES: usize = 16;
        if self.gba_saves_link(target) {
            return false;
        }
        if self.gba_runs_into(target) {
            return true;
        }
        let mut before = starts[..starts.partition_point(|&start| start < target)]
            .iter()
            .rev();
        let mut body = None;
        for &start in before.by_ref().take(MAX_ENTRIES) {
            body = Some(start);
            if !self.gba_runs_into(start) {
                break;
            }
        }
        body.is_some_and(|body| {
            (self.gba_scan.conditional)
                .range((target, body)..(target, target))
                .next()
                .is_some()
        })
    }

    /// Whether the instruction at `address` is a `PUSH` with LR.
    fn gba_saves_link(&self, address: u64) -> bool {
        let Some(code) = self.gba_read(address, 4) else {
            return false;
        };
        if self.decoded.is_start(address + 2) {
            return code.get(1) == Some(&0xb5);
        }
        <[u8; 4]>::try_from(code).is_ok_and(|code| {
            let word = u32::from_le_bytes(code);
            word & 0xffff_4000 == 0xe92d_4000 || word == 0xe52d_e004
        })
    }

    /// Whether the instruction before `address` goes on to it. A call does
    /// not show that it returns, nor does a NOP that fills up to a word
    /// boundary show that anything runs it.
    fn gba_runs_into(&self, address: u64) -> bool {
        let call =
            |code: &[u8]| gba_flow::on_arm7tdmi(ArmMode::Thumb, code) || code[3] & 0x0f == 0x0b;
        let decoded = |bytes: u64| {
            address.checked_sub(bytes).is_some_and(|before| {
                self.decoded.is_start(before) && self.decoded.instruction_end(before) == address
            })
        };
        if decoded(2) {
            return !self.gba_ends_before(address)
                && self
                    .gba_read(address - 2, 2)
                    .is_some_and(|code| code != [0xc0, 0x46]);
        }
        decoded(4)
            && !self.gba_ends_before(address)
            && (self.gba_read(address - 4, 4)).is_some_and(|code| code.len() == 4 && !call(&code))
    }

    /// Seed functions nothing the walk understands points to, from the bytes
    /// between the decoded ones: right after a function and its literal
    /// pool, and at a prologue.
    fn seed_gba_gaps(&mut self, gaps: &[ExecutableRange]) {
        /// Read at a time: a ROM is mostly data that opens no function.
        const WINDOW: u64 = 64 * 1024;
        let mut window = Vec::new();
        let mut window_start = 0;
        for gap in gaps {
            window.clear();
            let mut cursor = (gap.start + 1) & !1;
            // The code a user mapped to RAM starts with a function.
            let mut adjacent = self.gba_ends_before(cursor)
                || cursor < crate::gba::ROM_BASE
                    && self
                        .image
                        .info
                        .segments
                        .iter()
                        .any(|segment| segment.address == cursor);
            while cursor + 2 <= gap.end {
                if self.gba_scan.exhausted() || self.candidates.len() >= self.limits.max_candidates
                {
                    return;
                }
                // What a function found here has covered since.
                if self.decoded.is_start(cursor) || self.decoded.is_interior(cursor) {
                    cursor += 2;
                    adjacent = self.gba_ends_before(cursor);
                    continue;
                }
                if self.gba_data.contains(&cursor) {
                    cursor += 2;
                    adjacent = true;
                    continue;
                }
                if window.is_empty() || cursor + 2 > window_start + window.len() as u64 {
                    let size = (gap.end - cursor).min(WINDOW) as usize;
                    let Ok(bytes) = self.image.read_code(cursor, size) else {
                        break;
                    };
                    window = bytes;
                    window_start = cursor;
                }
                let at = (cursor - window_start) as usize;
                let half = u16::from_le_bytes([window[at], window[at + 1]]);
                self.gba_scan.charge(2);
                // Away from the end of a function only these open one: PUSH
                // {..., LR}, and in ARM state STMFD SP!, STR LR, [SP, #-4]!
                // and the linker's veneers, by the halfwords at either end.
                if !adjacent
                    && half & 0xff00 != 0xb500
                    && !(cursor.is_multiple_of(4)
                        && window
                            .get(at + 2..at + 4)
                            .is_none_or(|high| matches!(high, [0x2d | 0x9f | 0x1f, 0xe5 | 0xe9])))
                {
                    cursor += 2;
                    continue;
                }
                // NOP (MOV R8, R8) and zeros pad to a word.
                if adjacent && cursor % 4 == 2 && matches!(half, 0 | 0x46c0) {
                    cursor += 2;
                    continue;
                }
                // A table of code addresses. The upper half of one would be a
                // Thumb LSRS #32, which no compiler writes.
                if adjacent
                    && cursor.is_multiple_of(4)
                    && let Some(&[low, high]) = window.get(at + 2..at + 4)
                    && u16::from_le_bytes([low, high]) & 0xffc0 == 0x0800
                    && self.is_code_address(
                        u64::from(half & !1) | u64::from(u16::from_le_bytes([low, high])) << 16,
                    )
                {
                    cursor += 4;
                    continue;
                }
                let Some((start, mode)) = self.gba_function_at(cursor, adjacent) else {
                    // Only a prologue counts from here on.
                    adjacent = false;
                    cursor += 2;
                    continue;
                };
                self.inferred_arm_candidate(start, mode, CandidateEvidence::ProloguePattern);
                self.traverse_gba();
                if !self.decoded.is_start(cursor) {
                    cursor += 2;
                    adjacent = false;
                }
            }
        }
    }

    /// After the walk from the entries. Returns the bytes read and whether
    /// something was left unread at the limit.
    pub(super) fn discover_gba(&mut self, ranges: &[ExecutableRange]) -> (usize, bool) {
        self.traverse_gba();
        self.seed_arm32_crossing_branches();
        self.traverse_gba();
        for _ in 0..SCAN_ROUNDS {
            let before = self.candidates.len();
            self.seed_gba_pointers();
            self.traverse_gba();
            if self.gba_scan.exhausted() {
                break;
            }
            let gaps = unexplored(ranges, &self.decoded);
            self.seed_gba_gaps(&gaps);
            self.seed_arm32_crossing_branches();
            self.traverse_gba();
            if self.candidates.len() == before {
                break;
            }
        }
        let budget = self.gba_scan.budget.get();
        (
            self.gba_scan.read.get(),
            budget != 0 && self.gba_scan.exhausted(),
        )
    }
}

#[cfg(test)]
#[path = "gba_tests.rs"]
mod tests;
