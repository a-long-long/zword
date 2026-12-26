//! Control flow of Game Boy Advance code that the ARM32 decoder alone does
//! not see, shared by function discovery and the control-flow graph.
//!
//! ARMv4T has no `BLX`, `POP {PC}` does not change state, and Thumb has no
//! table branch, so compilers write those three things as sequences:
//!
//! - a return to either state: `POP {Rn}; BX Rn`;
//! - a call through a pointer: `MOV LR, PC; BX Rn` (ARM state), where both
//!   may have the same condition;
//! - a `switch`: a bounds check, then a word loaded from a table of
//!   addresses into PC, or a call to one of libgcc's `__gnu_thumb1_case_*`
//!   routines, which jumps through the table that follows the call;
//! - a Thumb call through a pointer: `BL` to a routine that is only `BX Rn`;
//! - a Thumb jump further than `B` reaches (2 KiB): `BL` to a label of the
//!   same function, which saved LR ([`FarBranches`]).
//!
//! The rules apply to images of format `gba` only.

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeSet, HashMap, VecDeque},
};

use iced_x86::FlowControl;

use crate::{
    analysis::{FunctionGraph, InstructionRecord},
    arm32::ArmMode,
    gba,
    image::Image,
    ir::FunctionIr,
    jump_table::{Dispatch, JumpTableEntry, JumpTableEvidence},
};

/// Rows of one table.
const MAX_ROWS: u32 = 1024;
/// Halfwords before a jump that may hold its bounds check and setup.
const LOOK_BACK: usize = 24;

thread_local! {
    static ACTIVE: Cell<bool> = const { Cell::new(false) };
    static FAR: RefCell<Option<FarBranches>> = const { RefCell::new(None) };
    static SHARED: RefCell<Shared> = const { RefCell::new(Shared::new()) };
}

/// The jumps of this thread's graph that mean one thing after the
/// instruction before them and another where a branch leads past it
/// ([`look_back`]): neither is assumed.
struct Shared {
    jumps: BTreeSet<u64>,
    /// Whether some were found since the graph was last built.
    new: bool,
}

impl Shared {
    const fn new() -> Self {
        Self {
            jumps: BTreeSet::new(),
            new: false,
        }
    }
}

/// Whether the graph was built with the jump at `address` taken for what
/// the instruction before it makes of it, on every way.
pub(crate) fn is_shared(address: u64) -> bool {
    SHARED.with_borrow(|shared| shared.jumps.contains(&address))
}

/// The jump at `address` is reached past the instruction that explains it.
pub(crate) fn share(address: u64) {
    SHARED.with_borrow_mut(|shared| shared.new |= shared.jumps.insert(address));
}

/// Whether the graph must be built again, since [`share`] was told of more
/// jumps. What the code after them was read as may be wrong too.
pub(crate) fn take_shared() -> bool {
    SHARED.with_borrow_mut(|shared| std::mem::take(&mut shared.new))
}

/// Why a function with such a jump is partial.
pub(crate) fn shared_warning(address: u64, first: u64) -> String {
    format!(
        "jump at 0x{address:x} is reached by a branch past the instruction at 0x{first:x} that \
         tells what it is, so it is not known on every path"
    )
}

/// Instructions one graph reads to tell far jumps from calls. The most a
/// function of the ROMs measured needs is 19,815 (newlib, built by GCC);
/// past the limit a far `BL` is undecided and the function partial.
const MAX_FAR_STEPS: u64 = 1 << 17;

/// Restores the previous setting when dropped.
pub(crate) struct Guard(bool);

impl Drop for Guard {
    fn drop(&mut self) {
        let previous = self.0;
        ACTIVE.with(|active| active.set(previous));
    }
}

/// Apply [`refine`] to the graphs this thread builds while the guard lives.
pub(crate) fn enter(active: bool) -> Guard {
    if active {
        FAR.set(Some(FarBranches::new(MAX_FAR_STEPS)));
        SHARED.set(Shared::new());
    }
    Guard(ACTIVE.with(|cell| cell.replace(active)))
}

pub(crate) fn active() -> bool {
    ACTIVE.with(Cell::get)
}

/// Read with what this thread's graph knows of its far branches.
pub(crate) fn with_far<T>(read: impl FnOnce(&mut FarBranches) -> T) -> T {
    FAR.with_borrow_mut(|far| read(far.get_or_insert_with(|| FarBranches::new(MAX_FAR_STEPS))))
}

/// The routine of libgcc that a Thumb `switch` calls with the case in R0
/// and the table after the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CaseHelper {
    I8,
    U8,
    I16,
    U16,
    I32,
}

impl CaseHelper {
    /// Bytes read to recognize one.
    pub(crate) const BYTES: usize = 22;

    /// The routine `code` opens with, by its exact instructions.
    pub(crate) fn of(code: &[u8]) -> Option<Self> {
        const BYTE: [u16; 9] = [
            0xb402, 0x4671, 0x0849, 0x0049, 0, 0x0049, 0x448e, 0xbc02, 0x4770,
        ];
        const HALF: [u16; 10] = [
            0xb403, 0x4671, 0x0849, 0x0040, 0x0049, 0, 0x0049, 0x448e, 0xbc03, 0x4770,
        ];
        const WORD: [u16; 11] = [
            0xb403, 0x4671, 0x3102, 0x0889, 0x0080, 0x0089, 0x5808, 0x1840, 0x4686, 0xbc03, 0x46f7,
        ];
        let half = |index: usize| {
            Some(u16::from_le_bytes([
                *code.get(index * 2)?,
                *code.get(index * 2 + 1)?,
            ]))
        };
        let matches = |pattern: &[u16]| {
            pattern
                .iter()
                .enumerate()
                .all(|(index, &want)| want == 0 || half(index) == Some(want))
        };
        if matches(&BYTE) {
            return match half(4)? {
                0x5609 => Some(Self::I8),
                0x5c09 => Some(Self::U8),
                _ => None,
            };
        }
        if matches(&HALF) {
            return match half(5)? {
                0x5e09 => Some(Self::I16),
                0x5a09 => Some(Self::U16),
                _ => None,
            };
        }
        matches(&WORD).then_some(Self::I32)
    }

    pub(crate) fn width(self) -> u32 {
        match self {
            Self::I8 | Self::U8 => 1,
            Self::I16 | Self::U16 => 2,
            Self::I32 => 4,
        }
    }

    pub(crate) fn signed(self) -> bool {
        matches!(self, Self::I8 | Self::I16 | Self::I32)
    }

    fn encoding(self) -> &'static str {
        match self {
            Self::I8 => "thumb1_case_sqi",
            Self::U8 => "thumb1_case_uqi",
            Self::I16 => "thumb1_case_shi",
            Self::U16 => "thumb1_case_uhi",
            Self::I32 => "thumb1_case_si",
        }
    }

    pub(crate) fn of_encoding(encoding: &str) -> Option<Self> {
        [Self::I8, Self::U8, Self::I16, Self::U16, Self::I32]
            .into_iter()
            .find(|helper| helper.encoding() == encoding)
    }

    /// Where the table after a call that returns to `next` starts, which is
    /// also the base of its rows.
    pub(crate) fn table(self, next: u32) -> u32 {
        match self {
            Self::I32 => next.wrapping_add(2) & !3,
            _ => next,
        }
    }

    fn target(self, table: u32, row: &[u8]) -> Option<u32> {
        let offset = match (self, row) {
            (Self::I8, &[a]) => i32::from(a as i8) * 2,
            (Self::U8, &[a]) => i32::from(a) * 2,
            (Self::I16, &[a, b]) => i32::from(i16::from_le_bytes([a, b])) * 2,
            (Self::U16, &[a, b]) => i32::from(u16::from_le_bytes([a, b])) * 2,
            (Self::I32, &[a, b, c, d]) => i32::from_le_bytes([a, b, c, d]),
            _ => return None,
        };
        Some(table.wrapping_add_signed(offset) & !1)
    }
}

/// `encoding` of a table of absolute Thumb addresses, read by `MOV PC, Rn`.
const ABSOLUTE: &str = "thumb_absolute_u32";

/// A32 `MOV LR, PC` and the same `ADD LR, PC, #0`: the return address of
/// the branch after it. The condition it runs under.
pub(crate) fn link_condition(word: u32) -> Option<u32> {
    matches!(word & 0x0fff_ffff, 0x01a0_e00f | 0x028f_e000).then_some(word >> 28)
}

/// The same, always.
pub(crate) fn sets_link(word: u32) -> bool {
    link_condition(word) == Some(14)
}

/// The flow of an A32 instruction of the console the decoder gives none:
///
/// - a jump through a register or a loaded word under a condition, which
///   goes on when the condition fails (`BXNE Rn`, `MOVNE PC, Rn`, `LDRNE
///   PC, [Rn]`);
/// - an instruction that does not write PC goes on: the decoder rejects
///   valid forms of `LDRSB` and knows no flow of some others under a
///   condition.
pub(crate) fn missing_flow(mode: ArmMode, code: &[u8]) -> Option<FlowControl> {
    let word = u32::from_le_bytes(*code.first_chunk()?);
    if mode != ArmMode::Arm || !on_arm7tdmi(mode, code) {
        return None;
    }
    let jump = word & 0x0fff_fff0 == 0x012f_ff10 && word & 15 != 15
        || word & 0x0fff_fff0 == 0x01a0_f000
        || word & 0x0c10_f000 == 0x0410_f000;
    if jump {
        return (word >> 28 < 14).then_some(FlowControl::ConditionalBranch);
    }
    let destination = word >> 12 & 15;
    let goes_on = match word >> 25 & 7 {
        // Multiplies name their result in another field.
        0 if word & 0xf0 == 0x90 => true,
        0..=3 => destination != 15,
        4 => word & 0x0010_8000 != 0x0010_8000,
        _ => false,
    };
    goes_on.then_some(FlowControl::Next)
}

/// A32 `LDR PC, [PC, #-4]`: a jump to the address in the next word.
pub(crate) const LONG_VENEER: u32 = 0xe51f_f004;

/// What the instruction `code` at `current` does to control flow, given the
/// decoder's `flow`. `read` reads code; `start` is where the straight run
/// that reaches it begins, before which nothing is assumed to have run.
#[expect(clippy::too_many_arguments)]
pub(crate) fn refine(
    mode: ArmMode,
    code: &[u8],
    start: u64,
    current: u64,
    target: Option<u64>,
    flow: FlowControl,
    far: &mut FarBranches,
    read: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
) -> FlowControl {
    let before = |bytes: u64| {
        (current.checked_sub(bytes)? >= start)
            .then(|| read(current - bytes, bytes as usize))
            .flatten()
            .filter(|code| code.len() as u64 == bytes)
    };
    match (mode, flow) {
        // Under a condition both run or neither does.
        (ArmMode::Arm, FlowControl::IndirectBranch | FlowControl::ConditionalBranch)
            if target.is_none()
                && code.last().is_some_and(|last| {
                    before(4).is_some_and(|word| {
                        link_condition(u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
                            == Some(u32::from(last >> 4))
                    })
                }) =>
        {
            FlowControl::IndirectCall
        }
        (ArmMode::Thumb, FlowControl::IndirectBranch) => {
            let &[low, high] = code else {
                return flow;
            };
            let half = u16::from_le_bytes([low, high]);
            if half & 0xffc7 != 0x4700 {
                return flow;
            }
            let pop = 0xbc00 | 1 << (half >> 3 & 7);
            let popped = before(2).is_some_and(|code| {
                let last = u16::from_le_bytes([code[0], code[1]]);
                // ADD SP, #n between them drops saved arguments.
                last == pop
                    || last & 0xff80 == 0xb000
                        && before(4)
                            .is_some_and(|code| u16::from_le_bytes([code[0], code[1]]) == pop)
            });
            if popped { FlowControl::Return } else { flow }
        }
        // BX LR after ADD LR, Rn goes on behind the call by what was added,
        // as the end of a `__gnu_thumb1_case_*` routine does.
        (ArmMode::Thumb, FlowControl::Return) if code == [0x70, 0x47] => {
            let half = |back: u64| {
                let code = before(back)?;
                Some(u16::from_le_bytes([code[0], code[1]]))
            };
            let last = match half(2) {
                // POP of low registers only.
                Some(pop) if pop & 0xff00 == 0xbc00 => half(4),
                last => last,
            };
            if last.is_some_and(|half| half & 0xff87 == 0x4486) {
                FlowControl::IndirectBranch
            } else {
                flow
            }
        }
        (ArmMode::Thumb, FlowControl::Call) => {
            let Some(target) = target else {
                return flow;
            };
            let callee = read(target, CaseHelper::BYTES).unwrap_or_default();
            if CaseHelper::of(&callee).is_some() {
                FlowControl::IndirectBranch
            } else if callee.first_chunk().and_then(register_routine).is_some() {
                FlowControl::IndirectCall
            } else if far.classify(current, target, read) == Some(FarBranch::Jump) {
                FlowControl::UnconditionalBranch
            } else {
                flow
            }
        }
        _ => flow,
    }
}

/// The first instruction before the jump `code` at `current` that
/// [`refine`] and [`state_change`] take its meaning from, when they do. It
/// means that only where control comes from there.
pub(crate) fn look_back(
    mode: ArmMode,
    code: &[u8],
    current: u64,
    flow: FlowControl,
    read: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<u64> {
    if !matches!(
        flow,
        FlowControl::IndirectBranch | FlowControl::ConditionalBranch | FlowControl::Return
    ) {
        return None;
    }
    // Only a call through `BL` asks about far branches.
    let mut far = FarBranches::new(0);
    let mut from = |start: u64| {
        (
            refine(mode, code, start, current, None, flow, &mut far, read),
            state_change(mode, code, start, current, read),
        )
    };
    let alone = from(current);
    let step = if mode == ArmMode::Thumb { 2 } else { 4 };
    (1..=2)
        .filter_map(|back| current.checked_sub(back * step))
        .find(|&first| from(first) != alone)
}

/// Where a jump at `address` whose target the code itself gives goes, and
/// in which instruction set it goes on:
///
/// - the linker's veneer from Thumb to ARM code: `BX PC` at a word
///   boundary, a halfword that never runs, and an ARM `B`, or, to code `B`
///   does not reach, `LDR PC, [PC, #-4]` and the address;
/// - that `LDR PC` alone, the veneer from ARM to ARM code. On ARMv4T it does
///   not change state;
/// - `ADD Rn, PC, #offset` (`ADR Rn, label + 1`) and `BX Rn` in ARM state,
///   which start-up code enters Thumb code with. `start` is where the
///   straight run that reaches the `BX` begins.
pub(crate) fn state_change(
    mode: ArmMode,
    code: &[u8],
    start: u64,
    address: u64,
    read: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<(u64, ArmMode)> {
    let word_at = |at: u64| Some(u32::from_le_bytes(read(at, 4)?.try_into().ok()?));
    let long_veneer = |at: u64| {
        word_at(at + 4)
            .filter(|word| word.is_multiple_of(4))
            .map(|word| (word.into(), ArmMode::Arm))
    };
    if let (ArmMode::Arm, &[a, b, c, d]) = (mode, code) {
        let word = u32::from_le_bytes([a, b, c, d]);
        let before = address.checked_sub(4).filter(|&at| at >= start);
        if word == LONG_VENEER {
            // MOV LR, PC before it makes it a call.
            return if before.and_then(word_at).is_some_and(sets_link) {
                None
            } else {
                long_veneer(address)
            };
        }
        let before = before?;
        let register = word & 15;
        if word & 0xffff_fff0 != 0xe12f_ff10 || register == 15 {
            return None;
        }
        let add = word_at(before)?;
        if add & 0xffff_f000 != 0xe28f_0000 | register << 12 {
            return None;
        }
        let target = made_address(ArmMode::Arm, &add.to_le_bytes(), before)?;
        return (target & 1 == 1).then_some((target & !1, ArmMode::Thumb));
    }
    if mode != ArmMode::Thumb || code != [0x78, 0x47] || !address.is_multiple_of(4) {
        return None;
    }
    let at = address + 4;
    let word = word_at(at)?;
    if word == LONG_VENEER {
        return long_veneer(at);
    }
    (word >> 24 == 0xea)
        .then(|| {
            crate::analysis::InstructionDecoder::new(
                crate::analysis::InstructionSet::Arm32(ArmMode::Arm),
                &word.to_le_bytes(),
                at,
            )
            .decode()
            .direct_target(at)
        })
        .flatten()
        .map(|target| (target, ArmMode::Arm))
}

/// The address that an instruction makes from its own: `ADD Rd, PC, #imm`,
/// in ARM state `SUB` too. Assemblers write both as `ADR`. One that sets PC is
/// a jump.
pub(crate) fn made_address(mode: ArmMode, code: &[u8], address: u64) -> Option<u64> {
    let address = u32::try_from(address).ok()?;
    let made = match (mode, code) {
        (ArmMode::Thumb, &[low, high]) if high & 0xf8 == 0xa0 => {
            (address.wrapping_add(4) & !3).wrapping_add(u32::from(low) * 4)
        }
        (ArmMode::Arm, &[a, b, c, d]) => {
            let word = u32::from_le_bytes([a, b, c, d]);
            let base = address.wrapping_add(8);
            let offset = (word & 0xff).rotate_right((word >> 8 & 15) * 2);
            // Condition 15 is another instruction set of later cores.
            match word & 0x0fff_0000 {
                _ if word >> 28 == 15 || word >> 12 & 15 == 15 => return None,
                0x028f_0000 => base.wrapping_add(offset),
                0x024f_0000 => base.wrapping_sub(offset),
                _ => return None,
            }
        }
        _ => return None,
    };
    Some(made.into())
}

/// The register of a routine that is only `BX Rn`, which Thumb code calls
/// to call the function Rn points to. `BX LR` is an empty function and `BX
/// PC` a veneer.
pub(crate) fn register_routine(code: &[u8; 2]) -> Option<u8> {
    let half = u16::from_le_bytes(*code);
    let register = (half >> 3 & 15) as u8;
    (half & 0xff87 == 0x4700 && register < 14).then_some(register)
}

/// What a `BL` further than `B` reaches is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FarBranch {
    /// A jump within the function: its target releases a stack frame it
    /// never made.
    Jump,
    /// A call: its target saves LR, or returns or leaves by it.
    Call,
    /// The code at the target shows neither.
    Undecided,
}

/// What is known of the targets of far `BL`s, each read once.
///
/// GCC writes a jump further than 2 KiB as `BL`, in a function that saved
/// LR. Nothing in the instruction tells it from a call, and neither does
/// the use of R4 to R11 at the target: a callee may save them with `MOV
/// IP, R4`, or take an argument there. Only the stack does. The code of a
/// function that is already running takes back registers it pushed before
/// the jump, which a callee cannot have. Without that evidence a `BL` is a
/// call, as it is in almost all code.
pub(crate) struct FarBranches {
    targets: HashMap<u64, Target>,
    /// Instructions still read before everything is undecided.
    left: u64,
    /// Instructions read.
    pub(crate) steps: u64,
}

/// What the code from a target on has done to the stack and the registers.
#[derive(Clone, Copy)]
struct Running {
    /// Bytes pushed since the target, less those taken back.
    pushed: i64,
    /// LR is still what it was at the target.
    link: bool,
    /// Registers written since the target.
    written: u16,
    /// Constants the code loaded into R0 to R7.
    constants: [Option<Constant>; 8],
}

#[derive(Clone, Copy)]
enum Constant {
    Word(u32),
    /// What the literal pool holds at an address.
    Pool(u64),
}

impl Running {
    /// `pushed` once SP came from a register that was set before the
    /// target: what the code pops next it did not push.
    const RELEASED: i64 = -(1 << 40);
    /// Registers a call does not keep.
    const CLOBBERED: u16 = 0x500f;

    fn write(&mut self, registers: u16) {
        self.written |= registers;
        for (register, constant) in self.constants.iter_mut().enumerate() {
            if registers >> register & 1 != 0 {
                *constant = None;
            }
        }
    }

    /// Take the registers the Thumb instruction `code` at `at` writes.
    fn step(&mut self, code: u16, at: u64) {
        let register = |shift: u32| usize::from(code >> shift & 7);
        let word = |register: usize| match self.constants[register] {
            Some(Constant::Word(word)) => Some(word),
            _ => None,
        };
        let immediate = u32::from(code & 0xff);
        let constant = match code >> 11 {
            // LSLS Rd, Rm, #n.
            0 => word(register(3)).map(|value| Constant::Word(value << (code >> 6 & 31))),
            // MOVS, ADDS and SUBS Rd, #n.
            4 => Some(Constant::Word(immediate)),
            6 => word(register(8)).map(|value| Constant::Word(value.wrapping_add(immediate))),
            7 => word(register(8)).map(|value| Constant::Word(value.wrapping_sub(immediate))),
            // NEGS Rd, Rm.
            8 if code & 0xffc0 == 0x4240 => {
                word(register(3)).map(|value| Constant::Word(value.wrapping_neg()))
            }
            // LDR Rd, [PC, #n].
            9 => Some(Constant::Pool(((at + 4) & !3) + u64::from(immediate) * 4)),
            _ => None,
        };
        self.write(thumb_writes(code));
        if constant.is_some() {
            let low = matches!(code >> 11, 0 | 8);
            self.constants[register(if low { 0 } else { 8 })] = constant;
        }
    }
}

struct Target {
    verdict: FarBranch,
    /// Of an undecided target, the targets of the far `BL`s its code
    /// reaches with the stack as it was: where one is a jump, the code that
    /// makes it is of the same function too.
    onward: Box<[u64]>,
    /// Of an undecided target, the sorted addresses its code reaches: a
    /// `BL` among them is a jump back into the loop it stands in.
    reached: Box<[u64]>,
}

impl FarBranches {
    /// Instructions followed from one target.
    const MAX_REACHED: usize = 2048;
    /// `B` reaches 2048 bytes. GCC chooses `BL` by the greatest length its
    /// code may have, which counts four bytes for instructions that take
    /// two: what the jump passes over can turn out half as long, not less.
    const NEAR: u64 = 1024;

    pub(crate) fn new(limit: u64) -> Self {
        Self {
            targets: HashMap::new(),
            left: limit,
            steps: 0,
        }
    }

    /// Whether a target was left undecided for want of steps.
    pub(crate) fn exhausted(&self) -> bool {
        self.left == 0
    }

    /// What the `BL` at `address` to `target` is; `None` when `B` reaches
    /// that far and nothing shows a jump, so that it is a call like any
    /// other.
    pub(crate) fn classify(
        &mut self,
        address: u64,
        target: u64,
        read: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
    ) -> Option<FarBranch> {
        let distance = target.abs_diff(address + 4);
        if distance < Self::NEAR {
            return None;
        }
        if !self.targets.contains_key(&target) {
            self.settle(target, read);
        }
        let verdict = match self.targets.get(&target) {
            Some(found) if found.reached.binary_search(&address).is_ok() => FarBranch::Jump,
            Some(found) => found.verdict,
            None => FarBranch::Undecided,
        };
        Some(verdict)
    }

    /// Read `target` and every target its code leads to, and settle what
    /// each is.
    fn settle(&mut self, target: u64, read: &dyn Fn(u64, usize) -> Option<Vec<u8>>) {
        let mut waiting = vec![target];
        // Which targets lead to one.
        let mut sources = HashMap::<u64, Vec<u64>>::new();
        while let Some(target) = waiting.pop() {
            if self.left == 0 || self.targets.contains_key(&target) {
                continue;
            }
            let found = self.follow(target, read);
            for &to in &found.onward {
                sources.entry(to).or_default().push(target);
                waiting.push(to);
            }
            self.targets.insert(target, found);
        }
        let mut jumps = sources
            .keys()
            .copied()
            .filter(|to| {
                self.targets
                    .get(to)
                    .is_some_and(|found| found.verdict == FarBranch::Jump)
            })
            .collect::<Vec<_>>();
        while let Some(to) = jumps.pop() {
            for from in sources.remove(&to).unwrap_or_default() {
                if let Some(found) = self.targets.get_mut(&from)
                    && found.verdict == FarBranch::Undecided
                {
                    found.verdict = FarBranch::Jump;
                    jumps.push(from);
                }
            }
        }
    }

    /// Read the code at `target` in the order it is reached, until some of
    /// it shows what a `BL` there is.
    fn follow(&mut self, target: u64, read: &dyn Fn(u64, usize) -> Option<Vec<u8>>) -> Target {
        let mut window = Vec::new();
        let mut base = 0;
        let mut half = |at: u64| {
            if window.is_empty() || !(base..base + window.len() as u64 - 1).contains(&at) {
                window = read(at, 64).or_else(|| read(at, 2))?;
                base = at;
            }
            let offset = (at - base) as usize;
            Some(u16::from_le_bytes([
                *window.get(offset)?,
                *window.get(offset + 1)?,
            ]))
        };
        let decided = |verdict| Target {
            verdict,
            onward: Box::default(),
            reached: Box::default(),
        };
        let mut queue = VecDeque::from([(
            target,
            Running {
                pushed: 0,
                link: true,
                written: 0,
                constants: [None; 8],
            },
        )]);
        let mut reached = BTreeSet::new();
        let mut onward = Vec::new();
        while let Some((mut cursor, mut state)) = queue.pop_front() {
            while self.left > 0 && reached.len() < Self::MAX_REACHED && reached.insert(cursor) {
                self.left -= 1;
                self.steps += 1;
                let Some(code) = half(cursor) else {
                    break;
                };
                let mut next = cursor + 2;
                let listed = i64::from((code & 0xff).count_ones()) * 4;
                match code {
                    // PUSH {..., LR}: a function of its own, or, once a
                    // call replaced LR, the function after this one.
                    _ if code & 0xff00 == 0xb500 => {
                        if state.link {
                            return decided(FarBranch::Call);
                        }
                        break;
                    }
                    _ if code & 0xff00 == 0xb400 => state.pushed += listed,
                    // POP, with or without PC.
                    _ if code & 0xfe00 == 0xbc00 => {
                        state.pushed -= listed + i64::from(code >> 8 & 1) * 4;
                        if state.pushed < 0 {
                            return decided(FarBranch::Jump);
                        }
                        if code & 0x0100 != 0 {
                            break;
                        }
                        state.write(code & 0xff);
                    }
                    // ADD SP, #n and SUB SP, #n.
                    _ if code & 0xff00 == 0xb000 => {
                        let size = i64::from(code & 0x7f) * 4;
                        state.pushed += if code & 0x80 != 0 { size } else { -size };
                        if (Running::RELEASED / 2..0).contains(&state.pushed) {
                            return decided(FarBranch::Jump);
                        }
                    }
                    // ADD SP, Rn: a frame larger than ADD SP, #n releases.
                    _ if code & 0xff87 == 0x4485
                        && let Some(size) = match state.constants.get(usize::from(code >> 3 & 15)) {
                            Some(&Some(Constant::Word(word))) => Some(word),
                            Some(&Some(Constant::Pool(at))) => half(at)
                                .zip(half(at + 2))
                                .map(|(low, high)| u32::from(low) | u32::from(high) << 16),
                            _ => None,
                        } =>
                    {
                        state.pushed -= i64::from(size as i32);
                        if (Running::RELEASED / 2..0).contains(&state.pushed) {
                            return decided(FarBranch::Jump);
                        }
                    }
                    // MOV SP, Rn of a register that calls keep and nothing
                    // set since the target: the frame pointer of the
                    // function that was running.
                    _ if code & 0xff87 == 0x4685
                        && matches!(code >> 3 & 15, 4..=11)
                        && state.written >> (code >> 3 & 15) & 1 == 0 =>
                    {
                        state.pushed = Running::RELEASED;
                    }
                    // BX Rn and MOV PC, LR: what still has the caller's LR
                    // and stack returns or goes on to another function.
                    _ if code & 0xff80 == 0x4700 || code == 0x46f7 => {
                        if state.link && state.pushed == 0 {
                            return decided(FarBranch::Call);
                        }
                        break;
                    }
                    // A table, or a stack pointer that is not followed.
                    _ if code & 0xfc00 == 0x4400
                        && code & 0x0300 != 0x0100
                        && matches!(code & 0x87, 0x85 | 0x87) =>
                    {
                        break;
                    }
                    // MOV LR, Rn and ADD LR, Rn.
                    _ if code & 0xfd87 == 0x4486 => state.link = false,
                    // B, and B<cond>.
                    _ if code & 0xf800 == 0xe000 => {
                        let offset = i64::from(((code << 5) as i16) >> 5) * 2;
                        next = cursor.wrapping_add_signed(offset + 4);
                    }
                    _ if code & 0xf000 == 0xd000 && code & 0x0f00 < 0x0e00 => {
                        let offset = i64::from((code & 0xff) as u8 as i8) * 2;
                        queue.push_back((cursor.wrapping_add_signed(offset + 4), state));
                    }
                    _ if gba::is_reset(&code.to_le_bytes()) => break,
                    // BL replaces LR.
                    _ if code & 0xf800 == 0xf000 => {
                        if let Some(low) = half(cursor + 2)
                            && low & 0xf800 == 0xf800
                            && state.pushed == 0
                        {
                            let high = i64::from(((code << 5) as i16) >> 5) << 12;
                            let to =
                                cursor.wrapping_add_signed(4 + high + i64::from(low & 0x7ff) * 2);
                            if to.abs_diff(cursor + 4) >= Self::NEAR {
                                onward.push(to);
                            }
                        }
                        state.link = false;
                        state.write(Running::CLOBBERED);
                        next = cursor + 4;
                    }
                    _ if !on_arm7tdmi(ArmMode::Thumb, &code.to_le_bytes()) => break,
                    _ => state.step(code, cursor),
                }
                cursor = next;
            }
        }
        Target {
            verdict: FarBranch::Undecided,
            onward: onward.into(),
            reached: reached.into_iter().collect(),
        }
    }
}

const UNDECIDED_PREFIX: &str = "the BL at 0x";

/// The first `most` [`undecided_warning`]s among the `warnings` of a graph,
/// and how many more there are. A graph keeps a limited number of warnings,
/// and its last one says when some are left out.
pub(crate) fn list_undecided(warnings: &[String], most: usize) -> Vec<String> {
    let undecided = || {
        warnings
            .iter()
            .filter(|warning| warning.starts_with(UNDECIDED_PREFIX))
    };
    let more = undecided().count().saturating_sub(most);
    let cut = warnings
        .last()
        .is_some_and(|last| last == crate::analysis::WARNINGS_OMITTED);
    let rest = match (more, cut) {
        (0, false) => None,
        (0, true) => Some("there may be more: the function has too many warnings to keep".into()),
        (_, false) => Some(format!("and {more} more")),
        (_, true) => Some(format!(
            "and {more} or more others: the function has too many warnings to keep"
        )),
    };
    undecided().take(most).cloned().chain(rest).collect()
}

/// Why a function with an undecided far `BL` is partial.
pub(crate) fn undecided_warning(address: u64, target: u64) -> String {
    format!(
        "{UNDECIDED_PREFIX}{address:x} to 0x{target:x} is shown as a call: it may be a jump within the \
         function, too far for B, and the code there shows neither"
    )
}

/// Whether the console's ARM7TDMI (ARMv4T, no coprocessors) has the
/// instruction `code`. The decoder knows later architectures too.
pub(crate) fn on_arm7tdmi(mode: ArmMode, code: &[u8]) -> bool {
    match (mode, code) {
        (ArmMode::Thumb, &[a, b]) => match b {
            // PUSH, POP and ADD SP are all that ARMv4T has in 0xb0-0xbf.
            0xb0 | 0xb4 | 0xb5 | 0xbc | 0xbd => true,
            0xb1..=0xbf => false,
            // BLX Rn (0x4780) is ARMv5.
            0x47 => a & 0x80 == 0,
            0xde | 0xe8..=0xef => false,
            _ => true,
        },
        (ArmMode::Thumb, &[_, b, _, d]) => b & 0xf8 == 0xf0 && d & 0xf8 == 0xf8,
        (ArmMode::Arm, &[a, b, c, d]) => arm_on_arm7tdmi(u32::from_le_bytes([a, b, c, d])),
        _ => false,
    }
}

fn arm_on_arm7tdmi(word: u32) -> bool {
    let load = word & 0x0010_0000 != 0;
    // TST, TEQ, CMP and CMN without S: MRS, MSR and BX, and later BLX, BXJ,
    // CLZ, BKPT, QADD and its family, SMLAxy and its family, MOVW and MOVT.
    let status = word & 0x0190_0000 == 0x0100_0000;
    // The unconditional space holds BLX, PLD and other later instructions.
    word >> 28 != 15
        && match word >> 25 & 7 {
            0 if word & 0x90 == 0x90 => match word >> 5 & 3 {
                // MUL, MLA and the long multiplies; SWP and SWPB.
                0 => match word >> 20 & 0x1f {
                    0..=3 | 8..=15 => true,
                    0x10 | 0x14 => word & 0x0f00 == 0,
                    _ => false,
                },
                // LDRH and STRH; LDRSB and LDRSH, whose store forms are
                // LDRD and STRD. No form has an unprivileged variant.
                kind => (kind == 1 || load) && word & 0x0120_0000 != 0x0020_0000,
            },
            0 if status => word & 0xf0 == 0 || word & 0x0fff_fff0 == 0x012f_ff10,
            1 if status => word & 0x0020_0000 != 0 && word & 0x000f_0000 != 0,
            3 => word & 0x10 == 0,
            6 => false,
            7 => word & 0x0100_0000 != 0,
            _ => true,
        }
}

/// What a graph records of a `BL` to a `BX Rn` routine, for the lifter: the
/// text after the call's address names the register.
pub(crate) const REGISTER_CALL_PREFIX: &str = "call through a register at 0x";

pub(crate) fn register_call_warning(address: u64, register: u8, routine: u64) -> String {
    format!("{REGISTER_CALL_PREFIX}{address:x}: r{register}, by the routine at 0x{routine:x}")
}

/// The call address and register of a [`register_call_warning`].
pub(crate) fn parse_register_call(warning: &str) -> Option<(u64, u8)> {
    let (address, rest) = warning
        .strip_prefix(REGISTER_CALL_PREFIX)?
        .split_once(": r")?;
    let register = rest.split_once(',')?.0.parse::<u8>().ok()?;
    Some((
        u64::from_str_radix(address, 16).ok()?,
        (register < 14).then_some(register)?,
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    /// The result of an instruction not followed, by number.
    Some(u32),
    /// Four times a value.
    Scaled(u32),
    Constant(u32),
    /// `table + 4 * value`.
    Slot {
        table: u32,
        index: u32,
    },
    /// The word at a slot.
    Row {
        table: u32,
        index: u32,
    },
}

/// Registers through a straight run of 16-bit Thumb instructions.
struct Simulation {
    registers: [Value; 16],
    fresh: u32,
    /// The value last compared with an immediate, and the immediate.
    compared: Option<(u32, u32)>,
}

impl Simulation {
    fn new() -> Self {
        Self {
            registers: std::array::from_fn(|index| Value::Some(index as u32)),
            fresh: 16,
            compared: None,
        }
    }

    fn step(&mut self, half: u16, address: u64, word: &dyn Fn(u64) -> Option<u32>) {
        let low = |shift: u32| self.registers[usize::from(half >> shift & 7)];
        let slot = |a: Value, b: Value| match (a, b) {
            (Value::Constant(table), Value::Scaled(index))
            | (Value::Scaled(index), Value::Constant(table)) => Some(Value::Slot { table, index }),
            _ => None,
        };
        let row = |value: Option<Value>| match value? {
            Value::Slot { table, index } => Some(Value::Row { table, index }),
            _ => None,
        };
        let immediate = u32::from(half & 0xff);
        let (destination, value) = match half {
            // CMP Rn, #imm8.
            _ if half & 0xf800 == 0x2800 => {
                self.compared = match low(8) {
                    Value::Some(id) => Some((id, immediate)),
                    _ => None,
                };
                return;
            }
            // MOVS Rd, Rs (LSLS #0 or ADDS #0), LSLS Rd, Rs, #2.
            _ if half & 0xffc0 == 0 || half & 0xffc0 == 0x1c00 => (half & 7, Some(low(3))),
            _ if half & 0xffc0 == 0x0080 => (
                half & 7,
                match low(3) {
                    Value::Some(id) => Some(Value::Scaled(id)),
                    _ => None,
                },
            ),
            _ if half & 0xf800 == 0x2000 => (half >> 8 & 7, Some(Value::Constant(immediate))),
            // LDR Rd, [PC, #imm] and ADR.
            _ if matches!(half & 0xf800, 0x4800 | 0xa000) => {
                let at = ((address as u32).wrapping_add(4) & !3).wrapping_add(immediate * 4);
                (
                    half >> 8 & 7,
                    if half & 0xf800 == 0xa000 {
                        Some(Value::Constant(at))
                    } else {
                        word(u64::from(at)).map(Value::Constant)
                    },
                )
            }
            // ADDS Rd, Rn, Rm; ADD and MOV of any registers.
            _ if half & 0xfe00 == 0x1800 => (half & 7, slot(low(3), low(6))),
            _ if matches!(half & 0xff00, 0x4400 | 0x4600) => {
                let destination = half & 7 | half >> 4 & 8;
                let source = self.registers[usize::from(half >> 3 & 15)];
                (
                    destination,
                    if half & 0x0200 == 0 {
                        slot(self.registers[usize::from(destination)], source)
                    } else {
                        Some(source)
                    },
                )
            }
            // LDR Rd, [Rn, Rm] and LDR Rd, [Rn].
            _ if half & 0xfe00 == 0x5800 => (half & 7, row(slot(low(3), low(6)))),
            _ if half & 0xffc0 == 0x6800 => (half & 7, row(Some(low(3)))),
            _ => {
                let written = thumb_writes(half);
                for register in 0..16 {
                    if written >> register & 1 != 0 {
                        self.registers[register] = Value::Some(self.fresh);
                        self.fresh += 1;
                    }
                }
                return;
            }
        };
        self.registers[usize::from(destination)] = value.unwrap_or_else(|| {
            self.fresh += 1;
            Value::Some(self.fresh - 1)
        });
    }
}

/// Registers a 16-bit Thumb instruction may write, never too few.
pub(crate) fn thumb_writes(half: u16) -> u16 {
    let low = 1 << (half & 7);
    let high = 1 << (half >> 8 & 7);
    match half >> 12 {
        0 | 1 | 5 | 6 | 7 | 8 => low,
        2 | 3 | 9 | 10 => high,
        4 if half & 0xf800 == 0x4800 => high,
        // BX writes none of R0 to R14; ADD and MOV may name a high one.
        4 if half & 0xff00 == 0x4700 => 0,
        4 if half & 0xfc00 == 0x4400 => 1 << (half & 7 | half >> 4 & 8),
        4 => low,
        // POP writes its list; the rest of the row only SP.
        11 if half & 0xfe00 == 0xbc00 => half & 0xff | 1 << 13,
        11 => 1 << 13,
        12 => high | half & 0xff,
        13 if half & 0x0f00 < 0x0e00 => 0,
        14 if half & 0x0800 == 0 => 0,
        _ => 0xffff,
    }
}

/// Rows admitted by a conditional branch after `CMP Rn, #bound` on the way
/// to the dispatch: `taken` says which edge that is.
fn admitted_rows(half: u16, bound: u32, taken: bool) -> Option<u32> {
    if half & 0xf000 != 0xd000 {
        return None;
    }
    let rows = match (half >> 8 & 15, taken) {
        // BHI leaves, BLS enters.
        (8, false) | (9, true) => bound.checked_add(1)?,
        // BCS leaves, BCC enters.
        (2, false) | (3, true) => bound,
        _ => return None,
    };
    (1..=MAX_ROWS).contains(&rows).then_some(rows)
}

/// A table found from the simulated registers at its jump.
struct Table {
    encoding: &'static str,
    address: u32,
    rows: Vec<(u32, Vec<u8>)>,
}

/// The rows the jump `code` at `address` may take, given the registers and
/// the rows its bounds check admits.
fn read_table(
    simulation: &Simulation,
    rows: u32,
    address: u64,
    code: &[u8],
    callee: Option<u64>,
    read: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<Table> {
    let (selector, _) = simulation.compared?;
    let (encoding, table, width, helper) = if let Some(callee) = callee {
        let helper = CaseHelper::of(&read(callee, CaseHelper::BYTES)?)?;
        if simulation.registers[0] != Value::Some(selector) {
            return None;
        }
        let table = helper.table((address as u32).wrapping_add(4));
        (helper.encoding(), table, helper.width(), Some(helper))
    } else {
        let half = u16::from_le_bytes(code.try_into().ok()?);
        // MOV PC, Rn.
        if half & 0xff87 != 0x4687 {
            return None;
        }
        let Value::Row { table, index } = simulation.registers[usize::from(half >> 3 & 15)] else {
            return None;
        };
        if index != selector || !table.is_multiple_of(4) {
            return None;
        }
        (ABSOLUTE, table, 4, None)
    };
    let size = (rows * width) as usize;
    let bytes = read(u64::from(table), size).filter(|bytes| bytes.len() == size)?;
    let rows = bytes
        .chunks_exact(width as usize)
        .map(|row| {
            let target = match helper {
                Some(helper) => helper.target(table, row)?,
                // MOV PC stays in Thumb state whatever bit 0 says.
                None => u32::from_le_bytes(row.try_into().ok()?) & !1,
            };
            Some((target, row.to_vec()))
        })
        .collect::<Option<Vec<_>>>()?;
    Some(Table {
        encoding,
        address: table,
        rows,
    })
}

/// The bytes a table covers and the destinations of its rows.
pub(crate) type ScannedTable = (std::ops::Range<u64>, Vec<u64>);

/// The table jump `code` at `address`, read back from the instructions
/// before it: for discovery, which has no graph. `callee` is the target when
/// it is a direct call.
pub(crate) fn scan_table(
    code: &[u8],
    address: u64,
    callee: Option<u64>,
    read: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<ScannedTable> {
    let before = (1..=LOOK_BACK as u64).rev().find_map(|halves| {
        read(address.checked_sub(halves * 2)?, halves as usize * 2)
            .filter(|bytes| bytes.len() as u64 == halves * 2)
    })?;
    let start = address - before.len() as u64;
    let halves = before
        .as_chunks::<2>()
        .0
        .iter()
        .map(|half| u16::from_le_bytes(*half))
        .collect::<Vec<_>>();
    let compare = (0..halves.len().checked_sub(1)?)
        .rev()
        .find(|&index| halves[index] & 0xf800 == 0x2800 && halves[index + 1] & 0xf000 == 0xd000)?;
    let branch = halves[compare + 1];
    // The branch enters the dispatch only when it lands before the jump.
    let forward = i64::from((branch & 0xff) as u8 as i8) + 2;
    let landing = usize::try_from(compare as i64 + 1 + forward)
        .ok()
        .filter(|&landing| landing > compare + 1 && landing <= halves.len());
    let (entered, taken) = match (branch >> 8 & 15, landing) {
        (9 | 3, Some(landing)) => (landing, true),
        _ => (compare + 2, false),
    };
    let word = |at: u64| Some(u32::from_le_bytes(read(at, 4)?.try_into().ok()?));
    let mut simulation = Simulation::new();
    for index in (compare.saturating_sub(8)..=compare).chain(entered..halves.len()) {
        simulation.step(halves[index], start + index as u64 * 2, &word);
    }
    let rows = admitted_rows(branch, simulation.compared?.1, taken)?;
    let table = read_table(&simulation, rows, address, code, callee, read)?;
    let start = u64::from(table.address);
    let size = table
        .rows
        .iter()
        .map(|(_, row)| row.len() as u64)
        .sum::<u64>();
    Some((
        start..start + size,
        table
            .rows
            .into_iter()
            .map(|(target, _)| u64::from(target))
            .collect(),
    ))
}

/// The rows of `LDRLS PC, [PC, Rn, LSL #2]` at `address`, the ARM state
/// `switch`, whose bounds check `CMP Rn, #imm` is among the words before it.
pub(crate) fn scan_arm_table(
    word: u32,
    address: u64,
    read: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<ScannedTable> {
    if word & 0xffff_fff0 != 0x979f_f100 {
        return None;
    }
    let bound = (1..=8).find_map(|back| {
        let bytes = read(address.checked_sub(back * 4)?, 4)?;
        let compare = u32::from_le_bytes(bytes.try_into().ok()?);
        (compare & 0xffff_f000 == 0xe350_0000 | (word & 15) << 16)
            .then(|| (compare & 0xff).rotate_right((compare >> 8 & 15) * 2))
    })?;
    let rows = bound.checked_add(1).filter(|&rows| rows <= MAX_ROWS)? as usize;
    let bytes = read(address + 8, rows * 4).filter(|bytes| bytes.len() == rows * 4)?;
    Some((
        address + 8..address + 8 + bytes.len() as u64,
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|row| u64::from(u32::from_le_bytes(*row)))
            .collect(),
    ))
}

fn halfword(record: &InstructionRecord) -> Option<u16> {
    let text = record.bytes.as_str();
    let text: &str = &text;
    (text.len() == 4)
        .then(|| u16::from_str_radix(text, 16).ok())
        .flatten()
        .map(u16::swap_bytes)
}

/// The literal pool words the code of `ir` loads relative to the PC and
/// does not store to that way.
pub(crate) fn literal_pool(ir: &FunctionIr, mode: ArmMode) -> BTreeSet<u64> {
    let mut loaded = BTreeSet::new();
    let mut stored = Vec::new();
    for record in ir.blocks.iter().flat_map(|block| &block.instructions) {
        let mut bytes = [0; 4];
        let Some(length) = crate::ir::decode_hex_into(&record.bytes, &mut bytes) else {
            continue;
        };
        if let Some(slot) =
            crate::quick_refs::arm32_literal_pool(mode, &bytes[..length], record.address)
        {
            loaded.insert(slot);
        } else if mode == ArmMode::Arm {
            // STR and STRB Rd, [PC, #imm]: the same word without the load bit.
            let load = u32::from_le_bytes(bytes) & !0x0040_0000 | 0x0010_0000;
            stored.extend(
                crate::quick_refs::arm32_literal_pool(mode, &load.to_le_bytes(), record.address)
                    .map(|slot| slot & !3),
            );
        }
    }
    for slot in stored {
        loaded.remove(&slot);
    }
    loaded
}

/// The tables of a function's Thumb switches. A table counts when the block
/// that jumps is entered only from the bounds check, both blocks load every
/// address the jump uses, and every row is code.
pub(crate) fn infer_all(image: &Image, graph: &FunctionGraph) -> Vec<Dispatch> {
    if image.info.format != gba::FORMAT {
        return Vec::new();
    }
    graph
        .blocks
        .iter()
        .filter_map(|block| infer_block(image, graph, block))
        .collect()
}

fn infer_block(
    image: &Image,
    graph: &FunctionGraph,
    block: &crate::analysis::Block,
) -> Option<Dispatch> {
    let (jump, setup) = block.instructions.split_last()?;
    if jump.flow != "indirect_branch" {
        return None;
    }
    let mut code = [0; 4];
    let length = crate::ir::decode_hex_into(&jump.bytes, &mut code)?;
    let code = &code[..length];
    let callee = (length == 4)
        .then(|| {
            crate::analysis::InstructionDecoder::new(
                crate::analysis::InstructionSet::Arm32(ArmMode::Thumb),
                code,
                jump.address,
            )
            .decode()
            .direct_target(jump.address)
        })
        .flatten();
    if length == 4 && callee.is_none() {
        return None;
    }
    let mut before = graph
        .blocks
        .iter()
        .filter(|other| other.successors.contains(&block.start));
    let guard = before.next().filter(|guard| guard.start != block.start)?;
    if before.next().is_some() || block.start == graph.entry {
        return None;
    }
    let (branch, checks) = guard.instructions.split_last()?;
    // The comparison is the last thing before its branch.
    let compare = checks.last()?;
    let read = |address: u64, size: usize| image.read_code(address, size).ok();
    let word = |at: u64| Some(u32::from_le_bytes(read(at, 4)?.try_into().ok()?));
    let mut simulation = Simulation::new();
    for record in checks.iter().chain(setup) {
        match halfword(record) {
            Some(half) => simulation.step(half, record.address, &word),
            // A call or another wide instruction: nothing before it holds.
            None => {
                let fresh = simulation.fresh;
                simulation = Simulation::new();
                for (index, value) in simulation.registers.iter_mut().enumerate() {
                    *value = Value::Some(fresh + index as u32);
                }
                simulation.fresh = fresh + 16;
            }
        }
    }
    if halfword(compare)? & 0xf800 != 0x2800 {
        return None;
    }
    let next = branch.address.checked_add(u64::from(branch.size))?;
    let taken = block.start != next;
    let rows = admitted_rows(halfword(branch)?, simulation.compared?.1, taken)?;
    let default_address = if taken {
        next
    } else {
        *branch.successors.iter().find(|&&edge| edge != next)?
    };
    let table = read_table(&simulation, rows, jump.address, code, callee, &read)?;
    let file_offset = image
        .read_code_evidence(u64::from(table.address), 1)
        .ok()?
        .file_offset;
    let width = table.rows.first()?.1.len() as u64;
    let end = jump.address + u64::from(jump.size);
    let entries = table
        .rows
        .iter()
        .enumerate()
        .map(|(index, (target, bytes))| {
            let target = u64::from(*target);
            (image.is_executable_address(target) && !(branch.address..end).contains(&target)).then(
                || JumpTableEntry {
                    index: index as u32,
                    entry_address: u64::from(table.address) + index as u64 * width,
                    file_offset: file_offset + index as u64 * width,
                    bytes: crate::analysis::hex(bytes),
                    target_address: target,
                },
            )
        })
        .collect::<Option<Vec<_>>>()?;
    // The check's only edge into this block was verified above; what is
    // left for the traversal to verify is the rest of the block.
    let first = block.instructions.first()?;
    Some(Dispatch {
        jump_address: jump.address,
        protected_start: first.address + u64::from(first.size),
        compare_address: first.address,
        evidence: JumpTableEvidence {
            encoding: table.encoding.to_owned(),
            selector: format!("arm_r{}", halfword(compare)? >> 8 & 7),
            guard_address: branch.address,
            alternate_guard_address: None,
            reentry_guards: Vec::new(),
            default_address: Some(default_address),
            table_address: u64::from(table.address),
            table_file_offset: file_offset,
            target_base: callee.map(|_| u64::from(table.address)),
            index_remap: None,
            selector_proof: None,
            entries,
            assumptions: Vec::new(),
        },
    })
}

#[cfg(test)]
#[path = "gba_flow_tests.rs"]
mod tests;
