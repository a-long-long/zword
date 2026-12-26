//! Which of the two result registers of an x86-64 function its callers read.
//!
//! A function that returns a `double` often leaves something in RAX too: a
//! pointer, a tag or a comparison it needed on the way. Its own code does not
//! tell which of the two registers is the result, and the pseudocode printed
//! the integer. The callers can tell: one reads XMM0 after its call, and none
//! reads RAX. [`CallerIndex::float_result`] answers for that case alone and
//! stays silent wherever something is open:
//!
//! - every direct call site must be followed to the end for RAX, and so must
//!   the callers of a caller that returns with both registers as the function
//!   left them, by the bounds of `unread_result_handed_on`. A caller that
//!   returns with RAX alone as the function left it may have no result, or
//!   that one: all its own callers must overwrite it unread, and other
//!   modules must not be able to call it. An ELF function calls an export of
//!   its own image through a PLT stub, which counts as a call of the export;
//! - a function that jumps to this one hands its result on as well, so its
//!   callers count;
//! - a caller that reads RAX, also beside XMM0, ends the question;
//! - a call that XMM0 reaches untouched reads it where the callee is code of
//!   the image that uses the register before it writes it, an import whose
//!   declaration has a floating-point parameter there, or a variadic one
//!   under the System V convention with AL not zero ([`CallerIndex::handed`]);
//! - a caller that overwrites RAX and returns with XMM0 as the function left
//!   it hands that one on, and its callers' reads of XMM0 count;
//! - callers are followed only where the bytes right behind a call may use
//!   XMM0, hand it to a call or end the caller ([`CallerIndex::read_near`]),
//!   at most [`MAX_CALL_SITES`] calls of one function and [`MAX_FLOAT_SITES`]
//!   for one question. Past that a read that was seen leaves the question
//!   open, and one behind the calls looked at is not found;
//! - a read counts only when it takes the low lane as a value. `cvtsi2sd`,
//!   `sqrtsd` and the like merge into the old upper half, and `xorps` or
//!   `pxor` of a register with itself names it without using it;
//! - the function must leave XMM0 written on every path to a return, by itself
//!   or by a call it makes. A compiler that sees a local function whose code
//!   never writes XMM0 can keep a value of the caller there over the call, and
//!   a read after it says nothing about a result.
//!
//! A structure of a floating-point value and an integer comes back in XMM0
//! and RAX, and callers that use the one half alone do not show the other.
//! So a value the function itself puts in RAX and nothing reads before the
//! return leaves a question ([`FloatResult::WithInteger`]). What a call left
//! there, what the function uses, and what an instruction wrote on the way
//! to its flags (the check of a stack protector) is no such value.
//!
//! A function whose only ways out are jumps to other functions shows their
//! result and has none of its own. Its type is that of the functions it ends
//! in ([`FloatResult::Handed`]): by their code, where every path leaves a
//! value in XMM0 that nothing read and none in RAX
//! ([`CallerIndex::sets_beside`]), or by the declaration of an import.
//! Through a pointer neither is known, and only the callers can tell. Where
//! the jumps lead back to the function, it says so
//! ([`FloatResult::NotFollowed`]). Code past the bound decides nothing.
//!
//! A function that ends with a call, XMM0 and RAX left alone behind it, hands
//! that call's result on in the same way ([`left`]). What the
//! callee leaves is asked of its code, and of the calls it ends with itself,
//! for as many of them as [`MAX_LEAVES_DEPTH`]. Where one is not followed to
//! its end, the callers are asked, as behind a call through a pointer, and
//! where they do not tell either the text says so ([`ResultOf::Callee`]).
//!
//! The callers of a function that is exported, or whose address may be taken,
//! are not all known. Those of the image decide then, and the text says by how
//! many calls ([`FloatResult::OneOf`]).
//!
//! Where something is open and a caller does read XMM0, the answer is
//! [`FloatResult::Read`]: the pseudocode keeps the result it had, and the
//! function says that this value is not shown.
//!
//! XMM1 is the second half of a `complex double` or of a structure of two
//! under the System V convention; the Microsoft one has no such result.
//! Where a caller reads it after the call, or the function reaches a return
//! with a write of it that nothing has read, the result may be a pair. That
//! holds as well for a function whose own code shows the floating-point
//! result, whatever its callers read in RAX: the answer is then
//! [`FloatResult::SecondAlone`]. As for XMM0, a caller's read says nothing
//! where the function can return with XMM1 as the caller set it.
//!
//! Go returns an integer and a floating-point value side by side, in RAX and
//! XMM0. Its code is known by the function table of the Go runtime. An image
//! with that table is not asked about at all, whatever compiled the function,
//! nor is one where it cannot be ruled out: an ELF file without a section
//! table, or a table that cannot be read.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};

use iced_x86::{
    Code, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
};

use super::super::calls::{CallTable, Callee, CalleeKind, CalleeSource, FloatLane, RecoveredCall};
use super::super::emit;
use super::super::hir::{
    Block, FloatRegister, Function, Issue, IssueKind, Op, PointerResult, ResultOf, RetLoc,
    Terminator, ValueId,
};
use super::super::id_hash::InputSet;
use super::super::protos;
use super::{
    CallerIndex, Kept, MAX_CALL_SITES, MAX_HANDED_ON_DEPTH, MAX_JUMPS, MAX_STEPS, Mode, RAX,
    STATUS_WORD, near_target,
};

mod callers;
mod fields;
mod graphs;
mod left;

pub(super) use graphs::each_arm32_branch;
pub(in super::super) use graphs::{Branches, Known, handed_on, leaves_by, place};
pub(super) use left::Beside;
use left::{Flow, Place, Step, Steps, Stop, Ways};

use crate::arm32::ArmMode;
use crate::decompile::abi::{DataModel, ParamKind};
use crate::ir::CallConvention;

/// What the text of a function shows at its ways out, which decides what is
/// asked about its result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Shown {
    /// An integer, on some path at least.
    Integer,
    /// The floating-point value on every path: a second half is the question.
    Float,
    /// The result of the functions it ends in a jump to or calls last, on some
    /// path at least, and beside those nothing but the floating-point value.
    TailCall,
}

impl Shown {
    /// The place of the question beside the code of its answer
    /// ([`FloatResult::code`]) in one byte.
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Integer => 0,
            Self::Float => 0x20,
            Self::TailCall => 0x40,
        }
    }

    /// The question and the code of the answer in such a byte.
    pub(crate) fn split(byte: u8) -> Option<(Self, u8)> {
        let shown = [Self::Integer, Self::Float, Self::TailCall]
            .into_iter()
            .find(|shown| shown.code() == byte & 0xe0)?;
        Some((shown, byte & 0x1f))
    }
}

/// What the callers of a function read of a floating-point result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloatResult {
    /// XMM0, and never RAX.
    One,
    /// The same by this many calls, where the function, or one that hands its
    /// result on, can have callers that the image does not show: it is
    /// exported, or its address may be taken.
    OneOf(u32),
    /// The same, and XMM1 may hold a second half.
    MayBeTwo,
    /// XMM0, and never RAX, where the function leaves a value of its own.
    WithInteger,
    /// Which of RAX and XMM0 the callers read is not settled. If it is XMM0,
    /// XMM1 may hold a second half.
    SecondAlone,
    /// Not settled either, and a caller does read XMM0.
    Read,
    /// The same, and XMM1 may hold a second half.
    ReadAndSecond,
    /// Every path of a function that ends in tail calls leaves a value in XMM0
    /// that nothing read, of this width, and none in RAX.
    Handed(FloatLane),
    /// It ends in tail calls that lead back to it, so nothing says what it
    /// returns.
    NotFollowed,
    /// Every return hands on what a call through a pointer left, or one of a
    /// function that was not followed to its end, and the callers use a
    /// floating-point value of this width. `stored`: they do no more than
    /// store or copy it. By this many calls where others are possible, else 0.
    ByCallers {
        lane: FloatLane,
        stored: bool,
        calls: u32,
    },
    /// The same function, and its callers do not agree.
    Disagree,
    /// The same function, and no caller says anything.
    OfPointer(PointerResult),
    /// The functions it ends in a jump to or calls last leave a value of their
    /// own in the floating-point register on some paths, and nothing is known
    /// of the others. Or such a value stands there over the last call, whose
    /// callee does not touch the register.
    SomePaths,
}

impl FloatResult {
    /// The code of [`Self::OneOf`].
    const OF_KNOWN_CALLS: u8 = 10;
    /// The first of the six codes of [`Self::ByCallers`].
    const BY_CALLERS: u8 = 12;

    /// Whether a record gives the calls behind this code.
    pub(crate) fn counts_calls(code: u8) -> bool {
        code == Self::OF_KNOWN_CALLS || (Self::BY_CALLERS..Self::BY_CALLERS + 6).contains(&code)
    }

    /// The calls a record gives behind the code, for the codes of
    /// [`Self::counts_calls`].
    pub(crate) fn calls(self) -> u32 {
        match self {
            Self::OneOf(calls) | Self::ByCallers { calls, .. } => calls,
            _ => 0,
        }
    }

    pub(crate) fn code(self) -> u8 {
        match self {
            Self::One => 1,
            Self::MayBeTwo => 2,
            Self::SecondAlone => 3,
            Self::Read => 4,
            Self::ReadAndSecond => 5,
            Self::WithInteger => 6,
            Self::Handed(FloatLane::Register) => 7,
            Self::Handed(FloatLane::Double) => 8,
            Self::Handed(FloatLane::Float) => 9,
            Self::OneOf(_) => Self::OF_KNOWN_CALLS,
            Self::NotFollowed => 11,
            Self::ByCallers { lane, stored, .. } => {
                let lane = match lane {
                    FloatLane::Register => 0,
                    FloatLane::Double => 1,
                    FloatLane::Float => 2,
                };
                Self::BY_CALLERS + lane + if stored { 3 } else { 0 }
            }
            Self::Disagree => 18,
            Self::OfPointer(PointerResult { from, all }) => {
                let from = match from {
                    ResultOf::Pointer => 19,
                    ResultOf::Passed => 21,
                    ResultOf::Callee => 24,
                };
                from + u8::from(!all)
            }
            Self::SomePaths => 23,
        }
    }

    /// The answer of a code, with the calls of [`Self::counts_calls`].
    pub(crate) fn from_code(code: u8, calls: u32) -> Option<Self> {
        if code == Self::OF_KNOWN_CALLS {
            return (calls != 0).then_some(Self::OneOf(calls));
        }
        if Self::counts_calls(code) {
            let kind = code - Self::BY_CALLERS;
            return Some(Self::ByCallers {
                lane: match kind % 3 {
                    0 => FloatLane::Register,
                    1 => FloatLane::Double,
                    _ => FloatLane::Float,
                },
                stored: kind >= 3,
                calls,
            });
        }
        [
            Self::One,
            Self::MayBeTwo,
            Self::SecondAlone,
            Self::Read,
            Self::ReadAndSecond,
            Self::WithInteger,
            Self::Handed(FloatLane::Register),
            Self::Handed(FloatLane::Double),
            Self::Handed(FloatLane::Float),
            Self::NotFollowed,
            Self::Disagree,
            Self::SomePaths,
        ]
        .into_iter()
        .chain(
            [ResultOf::Pointer, ResultOf::Passed, ResultOf::Callee]
                .into_iter()
                .flat_map(|from| [true, false].map(|all| PointerResult { from, all }))
                .map(Self::OfPointer),
        )
        .find(|answer| answer.code() == code)
    }
}

/// Whether the callers of the function at `entry` read its result from XMM0.
pub(crate) fn read_by_callers(entry: u64, callees: &dyn CalleeSource) -> bool {
    callees.prototype(&Callee::Address(entry)).is_none()
        && matches!(
            callees.float_result(entry, Shown::Integer),
            Some(
                FloatResult::One
                    | FloatResult::OneOf(_)
                    | FloatResult::MayBeTwo
                    | FloatResult::WithInteger
            )
        )
}

/// The conventions whose floating-point result register no text shows.
fn hidden(convention: CallConvention) -> bool {
    use CallConvention::*;
    matches!(
        convention,
        Mips32O32
            | Mips32O32Be
            | MipsN32
            | MipsN32Be
            | MipsN64
            | MipsN64Be
            | Ppc32Sysv
            | Ppc64ElfV1
            | Ppc64ElfV2
            | Sparc64
    )
}

/// [`prefer`] under a convention of [`hidden`]: a function that shows the
/// integer its last call left is not complete where that callee leaves a
/// floating-point value and no integer. A SPARC function with a register window
/// has an integer result register that no call writes, so its code tells
/// whether what it shows from there is a value of its own ([`Steps::window`]).
fn name_handed_on(function: &mut Function, convention: CallConvention, callees: &dyn CalleeSource) {
    let window = convention == CallConvention::Sparc64;
    let calls = |function: &Function| {
        let mut values = function.values.iter();
        values.any(|value| matches!(value.op, Op::Call(_)))
    };
    // What a callee without an integer result left in the register is no value
    // of the function either (`void_callees`).
    let nothing_of_its_own = |values: &[(RetLoc, ValueId)]| {
        emit::call_returned(function, values)
            || super::super::void_callees::left_at_return(function, values, false)
                .is_some_and(|left| !left.joined)
    };
    let mut at = None;
    for block in &function.blocks {
        match &block.term {
            Terminator::Return { values, .. }
                if nothing_of_its_own(values) || window && calls(function) =>
            {
                at.get_or_insert(block.start);
            }
            Terminator::TailCall { .. } => {
                at.get_or_insert(block.start);
            }
            Terminator::Return { .. } | Terminator::Unrecovered { .. } => return,
            Terminator::IndirectJump { targets, .. } if targets.is_empty() => return,
            _ => {}
        }
    }
    let Some(at) = at else {
        return;
    };
    let entry = Callee::Address(function.entry);
    if callees.prototype(&entry).is_some() {
        return;
    }
    match callees.float_result(function.entry, Shown::TailCall) {
        Some(FloatResult::Handed(_) | FloatResult::MayBeTwo | FloatResult::SomePaths) => {
            let kind = IssueKind::FloatReturnNotRendered;
            super::super::m68k_results::add_issue(function, kind, at);
        }
        Some(FloatResult::OfPointer(from)) => function.result_of_pointer = Some(from),
        _ => {}
    }
}

/// The same where every result it shows is that of a call through a pointer.
/// Which calls those are is known when their targets have names.
pub(crate) fn name_pointers(
    function: &mut Function,
    convention: Option<CallConvention>,
    calls: &CallTable,
    callees: &dyn CalleeSource,
) {
    let known = |issue: &Issue| issue.kind == IssueKind::FloatReturnNotRendered;
    if !convention.is_some_and(hidden)
        || function.result_of_pointer.is_some()
        || function.issues.iter().any(known)
        || callees
            .prototype(&Callee::Address(function.entry))
            .is_some()
    {
        return;
    }
    let indirect =
        |call: Option<&RecoveredCall>| call.is_some_and(|call| call.kind == CalleeKind::Indirect);
    let mut returns = false;
    for (number, block) in (0..).zip(&function.blocks) {
        let through_a_pointer = match &block.term {
            Terminator::Return { values, .. } => emit::calls_returned(function, values)
                .is_some_and(|all| all.iter().all(|&call| indirect(calls.of_value(call)))),
            Terminator::TailCall { .. } => indirect(calls.of_block(number)),
            Terminator::Unrecovered { .. } => false,
            Terminator::IndirectJump { targets, .. } if targets.is_empty() => false,
            _ => continue,
        };
        if !through_a_pointer {
            return;
        }
        returns = true;
    }
    if returns {
        function.result_of_pointer = Some(PointerResult {
            from: ResultOf::Pointer,
            all: false,
        });
    }
}

/// Print the floating-point result of a function that sets both result
/// registers where its callers say that it is the result: its returns no
/// longer name RAX. Nothing changes unless every return has a value for XMM0.
/// A floating-point result, shown for this reason or already, whose second
/// half may be in XMM1 is an issue of the function, and so is a value a
/// caller reads in XMM0 where the function shows another result.
pub(crate) fn prefer(
    function: &mut Function,
    convention: Option<CallConvention>,
    mode: Option<ArmMode>,
    callees: &dyn CalleeSource,
) {
    let (pairs, half) = match convention {
        Some(CallConvention::SysvAmd64) => (true, IssueKind::SecondFloatResultNotProven),
        Some(CallConvention::MicrosoftX64) => (false, IssueKind::SecondFloatResultNotProven),
        Some(CallConvention::Aapcs64) => (true, IssueKind::FloatLeft(FloatRegister::V1)),
        Some(CallConvention::Aapcs32Vfp) => (true, IssueKind::SecondFloatResultInD1),
        Some(convention) if hidden(convention) => {
            return name_handed_on(function, convention, callees);
        }
        _ => return,
    };
    let mut shown = None;
    let mut beside = None;
    // Whether every return has a value for XMM0 and no way out is unknown.
    let mut whole = true;
    // Whether each return that shows an integer shows what a call left there,
    // and no way out is unknown. A value that the function put in the
    // floating-point register behind that call is then the result, if every
    // way out leaves one.
    let mut called = true;
    let mut tails = false;
    // The callers of an AArch64 or ARM32 function are not read for this.
    let x86 = matches!(
        convention,
        Some(CallConvention::SysvAmd64 | CallConvention::MicrosoftX64)
    );
    // Whether one of them joins such a value with what a call left.
    let mut mixed = false;
    for block in &function.blocks {
        match &block.term {
            Terminator::Return { values, .. } => {
                whole &= values
                    .iter()
                    .any(|(place, _)| matches!(place, RetLoc::Vector(_)));
                if emit::float_returned(function, values).is_some() {
                    shown.get_or_insert(block.start);
                } else {
                    beside.get_or_insert(block.start);
                    called &= emit::call_returned(function, values)
                        && !values.iter().any(|&(place, value)| {
                            matches!(place, RetLoc::Vector(_))
                                && match emit::set_by_function(function, values, value) {
                                    // Its callers tell on x86-64.
                                    Some(true) => x86,
                                    Some(false) => false,
                                    None => {
                                        mixed = true;
                                        x86
                                    }
                                }
                        });
                }
            }
            // It returns what the code it leads to does, in either
            // register, and the text shows the call.
            Terminator::TailCall { .. } => tails = true,
            Terminator::Unrecovered { .. } => (whole, called) = (false, false),
            Terminator::IndirectJump { targets, .. } if targets.is_empty() => {
                (whole, called) = (false, false);
            }
            _ => {}
        }
    }
    // Without another value beside it only a second half is a question.
    let asked = match (beside, shown) {
        (Some(at), _) if called => Some((at, Shown::TailCall)),
        (Some(at), _) => Some((at, Shown::Integer)),
        (None, Some(at)) if pairs && whole && !tails => Some((at, Shown::Float)),
        (None, None) if whole && tails => Some((function.entry, Shown::TailCall)),
        _ => None,
    };
    let Some((at, asked)) = asked else {
        return;
    };
    if !x86 && asked != Shown::TailCall {
        return;
    }
    // The callees of all its tail calls are known (`float_returns`).
    let known = |block: &(usize, &Block)| {
        let block = block.0 as u32;
        function.float_tails.iter().any(|&(at, _)| at == block)
    };
    if asked == Shown::TailCall
        && beside.is_none()
        && function
            .blocks
            .iter()
            .enumerate()
            .filter(|(_, block)| matches!(block.term, Terminator::TailCall { .. }))
            .all(|block| known(&block))
    {
        return;
    }
    if callees
        .prototype(&Callee::Address(function.entry))
        .is_some()
    {
        return;
    }
    let entry = mode.map_or(function.entry, |mode| place((function.entry, mode)));
    // The text shows no width where the register is as a call left it.
    let open = |block: &Block| match &block.term {
        Terminator::Return { values, .. } => {
            emit::float_returned_lane(function, values) == Some(FloatLane::Register)
        }
        _ => true,
    };
    if asked == Shown::Float
        && function.blocks.iter().all(open)
        && let Some(FloatResult::Handed(lane) | FloatResult::ByCallers { lane, .. }) =
            callees.float_result(entry, Shown::TailCall)
        && lane != FloatLane::Register
    {
        function.float_tail = Some(lane);
    }
    let Some(result) = callees.float_result(entry, asked) else {
        return;
    };
    if asked == Shown::TailCall {
        match result {
            // Another path has no such value.
            FloatResult::SomePaths => {
                let kind = IssueKind::FloatReturnNotRendered;
                super::super::m68k_results::add_issue(function, kind, at);
                return;
            }
            // No statement shows the one or the other.
            FloatResult::Handed(_) | FloatResult::ByCallers { .. } if mixed => {
                let kind = IssueKind::FloatReturnNotRendered;
                super::super::m68k_results::add_issue(function, kind, at);
                return;
            }
            FloatResult::Handed(lane) => function.float_tail = Some(lane),
            FloatResult::One
            | FloatResult::OneOf(_)
            | FloatResult::MayBeTwo
            | FloatResult::WithInteger => {
                function.float_tail = Some(FloatLane::Register);
            }
            // The integer of a call is the text of before.
            FloatResult::NotFollowed if beside.is_some() => return,
            FloatResult::NotFollowed => {
                let kind = IssueKind::TailResultNotFollowed;
                super::super::m68k_results::add_issue(function, kind, at);
                return;
            }
            FloatResult::Read | FloatResult::ReadAndSecond => {
                let kind = IssueKind::FloatResultReadByCaller;
                super::super::m68k_results::add_issue(function, kind, at);
                return;
            }
            FloatResult::ByCallers { lane, calls, .. } => {
                function.float_tail = Some(lane);
                function.float_result_calls = (calls != 0).then_some(calls);
            }
            FloatResult::Disagree => {
                let kind = IssueKind::CallersDisagree;
                super::super::m68k_results::add_issue(function, kind, at);
                return;
            }
            FloatResult::OfPointer(from) => {
                function.result_of_pointer = Some(from);
                return;
            }
            FloatResult::SecondAlone => return,
        }
    }
    if beside.is_some() && asked == Shown::Integer {
        // A register that holds a vector on some path has no scalar to show.
        let shows = |block: &Block| match &block.term {
            Terminator::Return { values, .. } => {
                let mut values = values.clone();
                values.retain(|(place, _)| matches!(place, RetLoc::Vector(_)));
                emit::float_returned(function, &values).is_some()
            }
            _ => true,
        };
        match result {
            FloatResult::SecondAlone
            | FloatResult::Handed(_)
            | FloatResult::NotFollowed
            | FloatResult::ByCallers { .. }
            | FloatResult::Disagree
            | FloatResult::OfPointer(_)
            | FloatResult::SomePaths => return,
            FloatResult::One
            | FloatResult::OneOf(_)
            | FloatResult::MayBeTwo
            | FloatResult::WithInteger
                if whole && function.blocks.iter().all(shows) => {}
            // The callers read a value the text does not return.
            _ => {
                let kind = IssueKind::FloatResultReadByCaller;
                super::super::m68k_results::add_issue(function, kind, at);
                return;
            }
        }
        for block in &mut function.blocks {
            if let Terminator::Return { values, .. } = &mut block.term {
                values
                    .retain(|(place, _)| !matches!(place, RetLoc::Integer(_) | RetLoc::Second(_)));
            }
        }
        // A return that shows the register as a call left it has the width of
        // the others.
        if function.float_tail.is_none() {
            function.float_tail = shown_beside_whole(function);
        }
        function.recount();
    }
    // The callers decided, and there can be more of them.
    if let FloatResult::OneOf(calls) = result
        && asked != Shown::Float
    {
        function.float_result_calls = Some(calls);
    }
    if result == FloatResult::WithInteger {
        let kind = IssueKind::IntegerBesideFloatResult;
        super::super::m68k_results::add_issue(function, kind, at);
    }
    let second = matches!(
        result,
        FloatResult::MayBeTwo | FloatResult::SecondAlone | FloatResult::ReadAndSecond
    );
    if pairs && second {
        super::super::m68k_results::add_issue(function, half, at);
    }
}

/// The width of the floating-point results of a function, some of which show
/// none, where the others agree.
fn shown_beside_whole(function: &Function) -> Option<FloatLane> {
    let mut whole = false;
    let mut shown = None;
    for block in &function.blocks {
        let Terminator::Return { values, .. } = &block.term else {
            continue;
        };
        match emit::float_returned_lane(function, values) {
            Some(FloatLane::Register) => whole = true,
            Some(lane) if shown.is_none_or(|shown| shown == lane) => shown = Some(lane),
            _ => return None,
        }
    }
    shown.filter(|_| whole)
}

const XMM0: u8 = 1;
const XMM1: u8 = 2;
/// Beside the two registers: AL counts one vector register or more, which a
/// call of a variadic function under the System V convention then passes.
const PASSED: u8 = 4;

fn bit(register: Register) -> u8 {
    match register.full_register() {
        Register::ZMM0 => XMM0,
        Register::ZMM1 => XMM1,
        _ => 0,
    }
}

/// What an instruction does with XMM0 and XMM1: the ones whose low lane it
/// takes as a value, and the ones whose low lane it writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Access {
    reads: u8,
    writes: u8,
}

/// `xorps xmm0, xmm0` and its like: a constant, whatever the register held.
fn constant(instruction: &Instruction) -> bool {
    use Mnemonic::*;
    if !matches!(
        instruction.mnemonic(),
        Xorps | Xorpd | Pxor | Vxorps | Vxorpd | Vpxor | Pcmpeqb | Pcmpeqw | Pcmpeqd
    ) {
        return false;
    }
    let last = instruction.op_count() - 1;
    instruction.op_kind(last) == OpKind::Register
        && instruction.op_kind(last - 1) == OpKind::Register
        && instruction.op_register(last) == instruction.op_register(last - 1)
}

/// A scalar operation whose first operand's old value (whose second
/// operand's, for the three-operand form) only fills the lanes above.
fn merges(mnemonic: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(
        mnemonic,
        Cvtsi2sd
            | Cvtsi2ss
            | Cvtss2sd
            | Cvtsd2ss
            | Sqrtsd
            | Sqrtss
            | Rcpss
            | Rsqrtss
            | Roundsd
            | Roundss
            | Movsd
            | Movss
            | Movlps
            | Movlpd
            | Vcvtsi2sd
            | Vcvtsi2ss
            | Vcvtusi2sd
            | Vcvtusi2ss
            | Vcvtss2sd
            | Vcvtsd2ss
            | Vsqrtsd
            | Vsqrtss
            | Vrcpss
            | Vrsqrtss
            | Vroundsd
            | Vroundss
            | Vmovsd
            | Vmovss
            | Vmovlps
            | Vmovlpd
    )
}

fn access(factory: &mut InstructionInfoFactory, instruction: &Instruction) -> Access {
    let mut access = Access::default();
    // It clears the upper halves alone, and the decoder lists the lower ones
    // as read and written.
    if instruction.mnemonic() == Mnemonic::Vzeroupper {
        return access;
    }
    let count = instruction.op_count();
    let register = |index: u32| {
        (index < count && instruction.op_kind(index) == OpKind::Register)
            .then(|| instruction.op_register(index))
    };
    if count > 0 && constant(instruction) {
        access.writes = register(0).map_or(0, bit);
        return access;
    }
    if let Some(destination) = register(0)
        && merges(instruction.mnemonic())
    {
        access.writes = bit(destination);
        // The value is the last register operand, or in memory; an
        // immediate (`roundsd`) stands behind it. The operand between, in
        // the three-operand form, only fills the lanes above.
        let value = (1..count)
            .rev()
            .find(|&index| {
                matches!(
                    instruction.op_kind(index),
                    OpKind::Register | OpKind::Memory
                )
            })
            .and_then(register);
        access.reads = value.map_or(0, bit);
        return access;
    }
    // A load or an insertion of the upper half alone.
    let upper = matches!(
        instruction.mnemonic(),
        Mnemonic::Movhps | Mnemonic::Movhpd | Mnemonic::Movlhps
    ) && register(0).is_some();
    let info = factory.info(instruction);
    for used in info.used_registers() {
        let bit = bit(used.register());
        if bit == 0 || upper && register(0).map(|own| self::bit(own)) == Some(bit) {
            continue;
        }
        match used.access() {
            OpAccess::Read | OpAccess::CondRead => access.reads |= bit,
            OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                access.reads |= bit;
                access.writes |= bit;
            }
            OpAccess::Write => access.writes |= bit,
            _ => {}
        }
    }
    access
}

/// What the code after one call does with the two registers.
#[derive(Debug, Clone, Default)]
pub(super) struct Use {
    reads: u8,
    /// The returns reached with XMM0 as the call left it.
    returns: Vec<u64>,
}

/// What a body leaves in XMM0, or in XMM1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leaves {
    /// A write of its own or of a call, on every path to a return.
    Written,
    /// On some path what it found there.
    Kept,
    Unknown,
}

/// Calls looked at for one question, those of the callers that hand the
/// result on included.
const MAX_FLOAT_SITES: usize = 256;

/// Instructions followed through a whole body, on all paths together.
const MAX_BODY_STEPS: usize = 2048;

/// The answer for a function that hands a result on and was not followed to
/// every return itself.
const NOT_READ: PointerResult = PointerResult {
    from: ResultOf::Callee,
    all: false,
};

/// How far down [`CallerIndex::leaves`] follows calls.
const MAX_LEAVES_DEPTH: usize = 4;

/// Bytes behind a call [`CallerIndex::read_near`] looks at.
const NEAR: usize = 48;

/// Whether some bytes look like an SSE or AVX instruction, by the map of its
/// opcode; in the oldest one the general instructions stand between.
fn vector_instruction(bytes: &[u8]) -> bool {
    let vector = |opcode: Option<&u8>| {
        matches!(
            opcode,
            Some(
                0x10..=0x17
                | 0x28..=0x2f
                | 0x38
                | 0x3a
                | 0x50..=0x7f
                | 0xc2
                | 0xc4..=0xc6
                | 0xd0..=0xfe,
            )
        )
    };
    bytes.iter().enumerate().any(|(at, byte)| match byte {
        0x0f | 0xc5 => vector(bytes.get(at + if *byte == 0x0f { 1 } else { 2 })),
        0xc4 => match bytes.get(at + 1).map(|map| map & 0x1f) {
            Some(1) => vector(bytes.get(at + 3)),
            map => matches!(map, Some(2 | 3)),
        },
        // EVEX: two bits of it are fixed.
        0x62 => matches!(
            bytes[at..],
            [_, map, prefix, ..] if map & 8 == 0 && map & 7 != 0 && prefix & 4 != 0
        ),
        _ => false,
    })
}

/// Whether a function may end in some bytes: a `ret` behind the frame taken
/// down or a register read back, or a jump right behind the call.
fn ends(bytes: &[u8]) -> bool {
    matches!(bytes, [0xc3 | 0xc2 | 0xe9 | 0xeb, ..])
        || bytes.iter().enumerate().any(|(at, byte)| {
            matches!(byte, 0xc3 | 0xc2)
                && (matches!(bytes[..at], [.., 0x58..=0x5f | 0xc9 | 0xf3])
                    || matches!(bytes[..at], [.., 0x48, 0x83, 0xc4, _])
                    || matches!(bytes[..at], [.., 0x48, 0x81, 0xc4, _, _, _, _]))
        })
}

/// What the tables of the image say about a function.
pub(crate) struct Links<'a> {
    /// The convention returns a pair of floating-point values in the first two
    /// registers of the kind.
    pub pairs: bool,
    /// Whether other modules can call it.
    pub exported: &'a dyn Fn(u64) -> bool,
    /// The PLT stubs of the image whose slot is bound to it.
    pub stubs: &'a dyn Fn(u64) -> Vec<u64>,
    /// The floating-point argument an import takes in the first register of
    /// the kind ([`takes_float`]).
    pub takes: &'a dyn Fn(&Callee<'_>, bool) -> Option<FloatLane>,
    /// The width of the floating-point result an import is declared with
    /// ([`returns_float`]).
    pub returns: &'a dyn Fn(&Callee<'_>) -> Option<FloatLane>,
    /// The function of the image that a PLT stub, or a slot, is bound to.
    pub own: &'a dyn Fn(&Callee<'_>) -> Option<u64>,
    /// Whether the function at the first address leaves by the jump at the
    /// second one, through a pointer.
    pub leaves: &'a dyn Fn(u64, u64) -> bool,
    /// Whether the function has a name in the image, declared or not.
    pub named: &'a dyn Fn(&Callee<'_>) -> bool,
    /// Whether the instructions of a function, and of those it calls so many
    /// levels down, show that none uses a vector register as its caller left
    /// it (`float_look::may_take`). The last says whether the call passes one
    /// to a variable argument list: then putting it away is a use.
    pub untaken: &'a dyn Fn(u64, u8, bool) -> bool,
}

/// The width of the floating-point result that a function is declared with.
pub(crate) fn returns_float(declared: protos::Prototype) -> Option<FloatLane> {
    match declared.return_type().param_kind(DataModel::Lp64) {
        ParamKind::Float { bytes: 4 } => Some(FloatLane::Float),
        ParamKind::Float { bytes: 8 } => Some(FloatLane::Double),
        _ => None,
    }
}

/// The width of the argument that a function is declared to take in the first
/// floating-point register: the first of the kind wherever it stands, and
/// under the Microsoft x64 convention (`pairs` is false) the first of all. A
/// variadic function takes one there when the call `passes` a vector register,
/// which only the System V convention tells.
pub(crate) fn takes_float(
    declared: protos::Prototype,
    pairs: bool,
    passes: bool,
) -> Option<FloatLane> {
    let float = |kind: &ParamKind| match kind {
        ParamKind::Float { bytes: 4 } => Some(FloatLane::Float),
        ParamKind::Float { bytes: 8 } => Some(FloatLane::Double),
        ParamKind::Float { .. } => Some(FloatLane::Register),
        _ => None,
    };
    if !pairs {
        let kinds = declared.param_kinds(DataModel::Llp64);
        return kinds.first().and_then(float);
    }
    let variadic = declared.is_unprototyped() || declared.is_variadic();
    let kinds = declared.param_kinds(DataModel::Lp64);
    kinds
        .iter()
        .find_map(float)
        .or((passes && variadic).then_some(FloatLane::Double))
}

/// One question about the callers of a function and of those that hand its
/// result on.
#[derive(Default)]
struct Asked {
    /// What they read.
    reads: u8,
    /// The call sites looked at.
    sites: usize,
    /// The calls among them.
    calls: usize,
    /// One of the functions can have callers that the image does not show.
    more: bool,
    /// The functions on the way up from the one asked about.
    asking: Vec<u64>,
    /// The functions whose callers are all looked at.
    done: InputSet<u64>,
}

impl CallerIndex {
    /// Whether the callers of the function at `entry` read its result from
    /// XMM0 and never from RAX, and whether XMM1 may hold a second half of
    /// it (see the module documentation); `None` where neither is told.
    /// `asked` says what the text of the function shows without the answer.
    pub(crate) fn float_result(
        &self,
        entry: u64,
        asked: Shown,
        links: &Links<'_>,
    ) -> Option<FloatResult> {
        if !self.no_go {
            return None;
        }
        let shown = asked == Shown::Float;
        let last = asked == Shown::TailCall;
        // Where it ends in jumps, the code it leads to says what is left.
        let mut lost = false;
        let mut open = None;
        let beside = if asked == Shown::TailCall {
            let beside = self.sets_beside(entry, links);
            if let Some(handed) = left::handed(&beside, links.pairs) {
                // A last write that shows no width leaves it to the callers.
                if handed == FloatResult::Handed(FloatLane::Register)
                    && let Some(lane) = callers::width(&self.reader(), entry, links)
                {
                    return Some(FloatResult::Handed(lane));
                }
                return Some(handed);
            }
            if let Some(from) = beside.ok().and_then(|beside| beside.of_pointers()) {
                return callers::of_pointer(&self.reader(), entry, from, links);
            }
            lost = left::lost(&beside);
            open = beside.is_err().then_some(FloatResult::OfPointer(NOT_READ));
            beside.ok()
        } else {
            None
        };
        let near = self.read_near(entry, links);
        let wanted = if shown { XMM0 | XMM1 } else { XMM0 };
        let mut reads = if near {
            self.reads_above(entry, wanted, links)
        } else {
            0
        };
        let left = if reads & XMM0 != 0 {
            self.leaves(entry, XMM0, 0, &mut HashMap::new())
        } else {
            Leaves::Kept
        };
        let read = left != Leaves::Kept;
        if !read && !shown {
            return lost.then_some(FloatResult::NotFollowed).or(open);
        }
        let mut asked = Asked::default();
        let settled =
            left == Leaves::Written && self.float_callers(entry, links, &mut asked).is_some();
        reads |= asked.reads;
        let beside = beside.or_else(|| self.sets_beside(entry, links).ok());
        let second = beside.is_some_and(|beside| beside.second)
            || reads & XMM1 != 0
                && self.leaves(entry, XMM1, 0, &mut HashMap::new()) != Leaves::Kept;
        // Where the text shows the register as a call left it, the callers
        // alone know the width.
        let width = (settled && !second && last)
            .then(|| callers::width(&self.reader(), entry, links))
            .flatten();
        match (settled, second) {
            (true, true) => Some(FloatResult::MayBeTwo),
            (true, false) => Some(match (beside, width) {
                (Some(Beside { integer: true, .. }), _) => FloatResult::WithInteger,
                (Some(_), Some(lane)) => FloatResult::ByCallers {
                    lane,
                    stored: false,
                    calls: if asked.more { asked.calls as u32 } else { 0 },
                },
                (Some(_), None) if asked.more => FloatResult::OneOf(asked.calls as u32),
                (Some(_), None) => FloatResult::One,
                // A body that cannot be followed may set the others.
                (None, _) => FloatResult::Read,
            }),
            (false, true) if read => Some(FloatResult::ReadAndSecond),
            (false, false) if read => Some(FloatResult::Read),
            (false, true) => Some(FloatResult::SecondAlone),
            (false, false) => None,
        }
    }

    /// Whether the code right behind a call of `entry` may read XMM0 or hand
    /// it on, by its bytes: a vector instruction, the end of a function, or a
    /// call of something that takes the register. Most functions return no
    /// floating-point value, and following their callers would cost far more
    /// than this look. What is further away is not found.
    fn read_near(&self, entry: u64, links: &Links<'_>) -> bool {
        self.names(entry, links).iter().any(|&name| {
            let sites = self.calls.targeting(name);
            let mut sites = sites.iter().take(MAX_CALL_SITES);
            !self.jumps.targeting(name).is_empty()
                || sites.any(|(_, next)| {
                    let (bytes, length) = self.bytes_at::<NEAR>(next);
                    let bytes = &bytes[..length];
                    vector_instruction(bytes) || ends(bytes) || self.call_takes(next, bytes, links)
                })
        })
    }

    /// Up to `N` bytes of code from `address` on, and how many there are.
    fn bytes_at<const N: usize>(&self, address: u64) -> ([u8; N], usize) {
        self.code.bytes(address).unwrap_or(([0; N], 0))
    }

    /// Whether some bytes of the code at `address` look like a call or a jump
    /// that takes XMM0 as an argument.
    fn call_takes(&self, address: u64, bytes: &[u8], links: &Links<'_>) -> bool {
        let near = |at: usize, from: usize| {
            let distance = bytes.get(at + from..at + from + 4)?;
            let distance = i32::from_le_bytes(distance.try_into().ok()?);
            Some((address + (at + from + 4) as u64).wrapping_add_signed(distance.into()))
        };
        // `mov eax, n` in front of a variadic call.
        let passed = |at: usize| {
            bytes[..at]
                .windows(5)
                .any(|code| matches!(code, [0xb8, 1..=8, 0, 0, 0]))
        };
        bytes.iter().enumerate().any(|(at, byte)| match byte {
            0xe8 | 0xe9 => near(at, 1)
                .is_some_and(|target| self.taken_by(target, XMM0, passed(at), links) != 0),
            0xff if matches!(bytes.get(at + 1), Some(0x15 | 0x25)) => {
                near(at, 2).is_some_and(|slot| {
                    let callee = Callee::Slot(slot);
                    match (links.own)(&callee) {
                        Some(own) => self.taken_by(own, XMM0, passed(at), links) != 0,
                        None => (links.takes)(&callee, passed(at)).is_some(),
                    }
                })
            }
            _ => false,
        })
    }

    /// The addresses calls of the function at `entry` use.
    fn names(&self, entry: u64, links: &Links<'_>) -> Vec<u64> {
        let mut names = (links.stubs)(entry);
        names.push(entry);
        names
    }

    /// Which of `wanted` the callers of the function at `entry` read, and
    /// those of a caller that returns with XMM0 as the function left it. A
    /// caller that cannot be followed says nothing, and at most
    /// [`MAX_FLOAT_SITES`] calls are looked at.
    fn reads_above(&self, entry: u64, wanted: u8, links: &Links<'_>) -> u8 {
        let mut reads = 0;
        let mut left = MAX_FLOAT_SITES;
        let mut seen = InputSet::from_iter([entry]);
        let mut waiting = VecDeque::from([entry]);
        while let Some(function) = waiting.pop_front() {
            let mut above = Vec::new();
            for name in self.names(function, links) {
                for (_, next) in self.calls.targeting(name).iter() {
                    if left == 0 {
                        return reads;
                    }
                    left -= 1;
                    let Some(used) = self.float_use(next, links) else {
                        continue;
                    };
                    reads |= used.reads;
                    if reads & wanted == wanted {
                        return reads;
                    }
                    above.extend(used.returns);
                }
                let jumps = self.jumps.targeting(name);
                above.extend(jumps.iter().map(|(_, jump)| jump).take(MAX_JUMPS));
            }
            for at in above {
                if let Some(caller) = self.function_of(at)
                    && seen.insert(caller)
                {
                    waiting.push_back(caller);
                }
            }
        }
        reads
    }

    /// Adds to `asked` what the callers of `entry` read; `None` when one
    /// reads RAX, or may, or more calls would have to be looked at than one
    /// question is worth.
    fn float_callers(&self, entry: u64, links: &Links<'_>, asked: &mut Asked) -> Option<()> {
        if asked.done.contains(&entry) {
            return Some(());
        }
        if asked.asking.len() > MAX_HANDED_ON_DEPTH || asked.asking.contains(&entry) {
            return None;
        }
        let names = self.names(entry, links);
        let (mut sites, mut jumps) = (Vec::new(), Vec::new());
        // Behind another call of the function the registers hold what that
        // call left, which is looked at on its own: none reaches past it.
        let left = Kept {
            keeps: false,
            named_only: false,
        };
        let again: HashMap<_, _> = names.iter().map(|&name| (name, Some(left))).collect();
        for name in names {
            let (calls, tails) = (self.calls.targeting(name), self.jumps.targeting(name));
            if calls.len() > MAX_CALL_SITES || tails.len() > MAX_JUMPS {
                return None;
            }
            sites.extend(calls.iter().map(|(_, next)| next));
            jumps.extend(tails.iter().map(|(_, jump)| jump));
        }
        if sites.is_empty() && jumps.is_empty()
            || sites.len() > MAX_CALL_SITES
            || jumps.len() > MAX_JUMPS
        {
            return None;
        }
        asked.sites += sites.len() + jumps.len();
        if asked.sites > MAX_FLOAT_SITES {
            return None;
        }
        asked.calls += sites.len();
        asked.more |= (links.exported)(entry) || self.taken.binary_search(&entry).is_ok();
        // Whoever returns with both registers as the function left them
        // hands the result on, whichever it is.
        let mut above = Vec::new();
        for next in sites {
            let caller = self.function_of(next - 5);
            let mut used = self.float_use(next, links)?;
            asked.reads |= used.reads;
            let mut returns = Vec::new();
            self.walk(
                next,
                RAX | STATUS_WORD,
                Mode::Caller,
                false,
                0,
                &mut InstructionInfoFactory::new(),
                &mut again.clone(),
                Some(&mut returns),
            )?;
            returns.sort_unstable();
            returns.dedup();
            used.returns.sort_unstable();
            used.returns.dedup();
            // XMM0 alone, or on other paths, as a caller with a result in
            // RAX leaves it, unless its own callers read XMM0.
            if used.returns != returns
                && !used.returns.is_empty()
                && let Some(caller) = caller
            {
                asked.reads |= self.reads_above(caller, XMM0 | XMM1, links);
            }
            if returns.is_empty() {
                continue;
            }
            let caller = caller?;
            if returns
                .iter()
                .any(|&at| self.function_of(at) != Some(caller))
            {
                return None;
            }
            // RAX alone, or on other paths, as a caller without a result
            // leaves it: that is no use of it where nobody reads what the
            // caller leaves there.
            if used.returns != returns {
                if (links.exported)(caller) || !self.ignored(caller) {
                    return None;
                }
                continue;
            }
            above.push(caller);
        }
        for jump in jumps {
            match self.function_of(jump)? {
                own if own == entry => {}
                caller => above.push(caller),
            }
        }
        above.sort_unstable();
        above.dedup();
        asked.asking.push(entry);
        for caller in above {
            self.float_callers(caller, links, asked)?;
        }
        asked.asking.pop();
        asked.done.insert(entry);
        Some(())
    }

    /// Whether every caller of the function at `entry`, which leaves RAX as a
    /// callee set it, overwrites it unread.
    fn ignored(&self, entry: u64) -> bool {
        self.unread_result_handed_on_without_float_calls(entry)
            .is_some_and(|answer| {
                !answer.past_switch
                    && !answer.entered_above
                    && answer.handed_on.is_empty()
                    && (answer.jumps.is_empty() || answer.jumps_in_own_row)
            })
    }

    /// Follow every path behind a call until both registers are written or
    /// another call may take them; `None` when a path cannot be followed.
    fn float_use(&self, next: u64, links: &Links<'_>) -> Option<Use> {
        let held = || self.uses.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(known) = held().get(&next) {
            return known.clone();
        }
        let found = self.follow_use(next, links);
        let mut uses = held();
        if uses.len() < super::MAX_KNOWN_USES {
            uses.insert(next, found.clone());
        }
        drop(uses);
        found
    }

    fn follow_use(&self, next: u64, links: &Links<'_>) -> Option<Use> {
        let mut found = Use::default();
        let mut factory = InstructionInfoFactory::new();
        self.follow(next, XMM0 | XMM1, MAX_STEPS, |instruction, state| {
            let mut access = access(&mut factory, instruction);
            // A caller that ends in a jump to a variadic function: its prologue
            // saves the registers where the call passes one.
            if access.reads & state != 0
                && state & PASSED == 0
                && super::saves_vector(instruction)
                && self.function_of(instruction.ip()) != self.function_of(next - 5)
            {
                access.reads = 0;
            }
            found.reads |= access.reads & state;
            let state = passes(&mut factory, instruction, state & !access.writes);
            match instruction.flow_control() {
                FlowControl::Return => {
                    if state & XMM0 != 0 {
                        found.returns.push(instruction.ip());
                    }
                    Some(0)
                }
                _ if self.hands_over(instruction) => {
                    found.reads |= self.handed(instruction, state, 0, links);
                    Some(0)
                }
                FlowControl::IndirectBranch => None,
                _ => Some(live(state)),
            }
        })
        .ok()?;
        Some(found)
    }

    /// Whether an instruction gives control to another function under the
    /// convention: a call, or a jump to an import or through its slot.
    fn hands_over(&self, instruction: &Instruction) -> bool {
        match instruction.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall => true,
            FlowControl::UnconditionalBranch => {
                near_target(instruction).is_some_and(|target| self.import_stub(target))
            }
            FlowControl::IndirectBranch => slot(instruction).is_some(),
            _ => false,
        }
    }

    /// Which registers of `state` the function `instruction` hands over to
    /// ([`Self::hands_over`]) takes as arguments, as far as its code or its
    /// declaration says.
    fn handed(&self, instruction: &Instruction, state: u8, depth: usize, links: &Links<'_>) -> u8 {
        if live(state) == 0 {
            return 0;
        }
        let passed = state & PASSED != 0;
        match near_target(instruction) {
            Some(target) if depth == 0 => {
                self.taken_by(target, state & (XMM0 | XMM1), passed, links)
            }
            Some(target) => self.takes(target, state, depth, links),
            None => slot(instruction).map_or(0, |slot| {
                let callee = Callee::Slot(slot);
                match (links.own)(&callee) {
                    Some(own) if depth <= super::MAX_CALL_DEPTH => {
                        self.takes(own, state, depth, links)
                    }
                    _ if (links.takes)(&callee, passed).is_some() => state & XMM0,
                    _ => 0,
                }
            }),
        }
    }

    /// [`Self::takes`] for the callee of a caller, remembered.
    fn taken_by(&self, entry: u64, handed: u8, passed: bool, links: &Links<'_>) -> u8 {
        if !self.code.contains(entry) {
            return 0;
        }
        let state = handed | if passed { PASSED } else { 0 };
        let known = self
            .takers
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&(entry, state))
            .copied();
        if let Some(taken) = known {
            return taken;
        }
        let taken = self.takes(entry, state, 0, links);
        let mut takers = self
            .takers
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if takers.len() < super::MAX_KNOWN_USES {
            takers.insert((entry, state), taken);
        }
        taken
    }

    /// Which registers of `state` the code at `entry`, called with them,
    /// uses before it writes them. A path that cannot be followed says
    /// nothing. The prologue of a variadic function saves the registers for
    /// `va_arg`; that is a use of XMM0 where the call passes it.
    fn takes(&self, entry: u64, state: u8, depth: usize, links: &Links<'_>) -> u8 {
        let passed = state & PASSED != 0;
        // The instructions of most functions show that they take none.
        if super::MAX_CALL_DEPTH
            .checked_sub(depth)
            .is_some_and(|calls| (links.untaken)(entry, calls as u8, passed))
        {
            return 0;
        }
        let entry = (links.own)(&Callee::Address(entry)).unwrap_or(entry);
        if self.import_stub(entry) {
            let takes = (links.takes)(&Callee::Address(entry), passed);
            return if takes.is_some() { state & XMM0 } else { 0 };
        }
        if depth > super::MAX_CALL_DEPTH {
            return 0;
        }
        let mut taken = 0;
        let mut factory = InstructionInfoFactory::new();
        let _ = self.follow(entry, state, MAX_STEPS, |instruction, state| {
            let access = access(&mut factory, instruction);
            let used = match super::saved_vector(instruction) {
                Some(_) if passed => XMM0,
                Some(_) => 0,
                None => XMM0 | XMM1,
            };
            taken |= access.reads & state & used;
            let state = passes(&mut factory, instruction, state & !access.writes);
            if self.hands_over(instruction) {
                taken |= self.handed(instruction, state, depth + 1, links);
                return Some(0);
            }
            match instruction.flow_control() {
                FlowControl::Return | FlowControl::IndirectBranch => Some(0),
                _ => Some(live(state)),
            }
        });
        taken
    }

    /// Follow every path from `start`, giving each instruction and the state
    /// it is reached with to `visit`, which answers the state behind it: zero
    /// ends the path, `None` the walk, and so do more than `most` steps
    /// ([`Stop`]). The code behind a call that is the last instruction of its function
    /// belongs to another one, so a call there does not return.
    fn follow<S: Copy + Default + Eq + std::hash::Hash>(
        &self,
        start: u64,
        state: S,
        most: usize,
        mut visit: impl FnMut(&Instruction, S) -> Option<S>,
    ) -> Result<(), Stop> {
        left::walk(
            (start, state),
            most,
            |address| {
                self.decode_at(address)
                    .filter(|instruction| instruction.code() != Code::INVALID)
            },
            |instruction| self.ways(instruction),
            |_, next| next,
            |_, instruction, state| visit(instruction, state),
        )
    }

    /// Where a path goes on behind `instruction`.
    fn ways(&self, instruction: &Instruction) -> Ways {
        let next = instruction.next_ip();
        match instruction.flow_control() {
            FlowControl::Next => Ways::One(next),
            FlowControl::Call | FlowControl::IndirectCall => {
                let own = self.function_of(instruction.ip());
                if own.is_none() || own == self.function_of(next) {
                    Ways::One(next)
                } else {
                    Ways::None
                }
            }
            FlowControl::ConditionalBranch => {
                near_target(instruction).map_or(Ways::Unknown, |target| Ways::Two(target, next))
            }
            FlowControl::UnconditionalBranch => {
                near_target(instruction).map_or(Ways::Unknown, Ways::One)
            }
            FlowControl::Exception | FlowControl::Return => Ways::None,
            FlowControl::Interrupt if instruction.mnemonic() == Mnemonic::Int3 => Ways::None,
            _ => Ways::Unknown,
        }
    }

    /// What the body at `entry` leaves in `register`, [`XMM0`] or [`XMM1`].
    fn leaves(
        &self,
        entry: u64,
        register: u8,
        depth: usize,
        known: &mut HashMap<u64, Leaves>,
    ) -> Leaves {
        if let Some(&answer) = known.get(&entry) {
            return answer;
        }
        if depth > MAX_LEAVES_DEPTH {
            return Leaves::Unknown;
        }
        // A call cycle leaves the question open for its members.
        known.insert(entry, Leaves::Unknown);
        let mut factory = InstructionInfoFactory::new();
        let (mut kept, mut open) = (false, false);
        let walked = self.follow(entry, register, MAX_BODY_STEPS, |instruction, live| {
            if access(&mut factory, instruction).writes & register != 0 {
                return Some(0);
            }
            match instruction.flow_control() {
                FlowControl::Return => {
                    kept = true;
                    Some(0)
                }
                // The convention gives the register up at a call that leaves the
                // image or goes through a pointer, and no compiler counts
                // on it afterwards.
                FlowControl::IndirectCall => Some(0),
                FlowControl::IndirectBranch if self.import_stub(instruction.ip()) => Some(0),
                FlowControl::Call => {
                    let target = near_target(instruction)?;
                    if self.import_stub(target) || !self.code.contains(target) {
                        return Some(0);
                    }
                    match self.leaves(target, register, depth + 1, known) {
                        Leaves::Written => Some(0),
                        Leaves::Kept => Some(live),
                        Leaves::Unknown => {
                            open = true;
                            Some(0)
                        }
                    }
                }
                _ => Some(live),
            }
        });
        let answer = match walked {
            _ if kept => Leaves::Kept,
            Ok(()) if !open => Leaves::Written,
            _ => Leaves::Unknown,
        };
        known.insert(entry, answer);
        answer
    }

    /// What the body at `entry` leaves at its returns ([`left::sets_beside`]).
    fn sets_beside(&self, entry: u64, links: &Links<'_>) -> Result<Beside, Stop> {
        left::sets_beside(&self.reader(), entry, links)
    }

    fn reader(&self) -> Reader<'_> {
        Reader {
            index: self,
            factory: RefCell::new(InstructionInfoFactory::new()),
        }
    }
}

/// The instructions of an x86-64 image, for the walk of a body ([`left`]).
struct Reader<'a> {
    index: &'a CallerIndex,
    factory: RefCell<InstructionInfoFactory>,
}

impl Steps for Reader<'_> {
    fn home(&self, own: u64, _: u64, _: u64) -> u64 {
        // The code has one reading, whatever function it is in.
        own
    }

    fn step(&self, (_, address): Place) -> Option<(Step, Ways)> {
        let instruction = &self.index.decode_at(address)?;
        if instruction.code() == Code::INVALID {
            return None;
        }
        let flow = match instruction.flow_control() {
            FlowControl::Return => Flow::Return,
            FlowControl::Call | FlowControl::IndirectCall => Flow::Call(
                near_target(instruction)
                    .map(Callee::Address)
                    .or_else(|| slot(instruction).map(Callee::Slot)),
            ),
            FlowControl::IndirectBranch => {
                slot(instruction).map_or(Flow::Pointer, |slot| Flow::Leave(Callee::Slot(slot)))
            }
            FlowControl::UnconditionalBranch => {
                near_target(instruction).map_or(Flow::Lost, Flow::Jump)
            }
            _ => Flow::On,
        };
        let step = effects(&mut self.factory.borrow_mut(), instruction, flow);
        Some((step, self.index.ways(instruction)))
    }

    fn body(&self, address: u64) -> bool {
        self.index.code.contains(address) && !self.index.import_stub(address)
    }

    fn known(&self, entry: u64) -> Option<Beside> {
        let left = self.index.left.lock();
        let left = left.unwrap_or_else(|error| error.into_inner());
        left.get(&entry).copied()
    }

    fn remember(&self, entry: u64, found: Beside) {
        let left = self.index.left.lock();
        let mut left = left.unwrap_or_else(|error| error.into_inner());
        if left.len() < super::MAX_KNOWN_USES {
            left.insert(entry, found);
        }
    }

    fn holder(&self, (own, address): Place) -> u64 {
        self.index.function_of(address).unwrap_or(own)
    }

    fn enters(&self, (_, address): Place, target: u64) -> bool {
        // A part of the function that lies elsewhere has an unwind record of
        // its own, but no call.
        self.index.function_of(target) == Some(target)
            && self.index.function_of(address) != Some(target)
            && !self.index.calls.targeting(target).is_empty()
    }

    fn second_read(&self, entry: u64, links: &Links<'_>) -> bool {
        let index = self.index;
        index.read_near(entry, links)
            && index.reads_above(entry, XMM1, links) & XMM1 != 0
            && index.leaves(entry, XMM1, 0, &mut HashMap::new()) != Leaves::Kept
    }
}

impl callers::Calls for Reader<'_> {
    fn calls(&self, entry: u64) -> Vec<(u64, Place)> {
        let rows = self.index.calls.targeting(entry);
        // A direct call has five bytes.
        let calls = rows.iter().take(MAX_CALL_SITES + 1);
        calls.map(|(_, next)| (next - 5, (next, next))).collect()
    }

    fn jumps(&self, entry: u64) -> Vec<u64> {
        // Some of the rows are bytes in the middle of an instruction.
        let rows = self.index.jumps.targeting(entry);
        let jumps = rows.iter().take(MAX_CALL_SITES + 1).map(|row| row.1);
        jumps
            .filter(|&jump| callers::Calls::function_of(self, jump).is_some())
            .collect()
    }

    fn function_of(&self, address: u64) -> Option<u64> {
        // A return address may be the start of the next function.
        let start = self.index.function_of(address)?;
        left::reaches(self, start, address).then_some(start)
    }

    fn more(&self, entry: u64, links: &Links<'_>) -> bool {
        (links.exported)(entry) || self.index.taken.binary_search(&entry).is_ok()
    }

    fn passes_integer(&self) -> bool {
        false
    }
}

/// What `instruction` does with RAX, XMM0, XMM1 and the flags. A `pop` moves
/// the stack pointer and leaves no value, and a copy of RAX to itself says
/// nothing.
fn effects(factory: &mut InstructionInfoFactory, instruction: &Instruction, flow: Flow) -> Step {
    let bits = |used: u8| {
        let first = if used & XMM0 != 0 { left::FLOAT } else { 0 };
        first | if used & XMM1 != 0 { left::SECOND } else { 0 }
    };
    let access = access(factory, instruction);
    let (mut reads, mut writes) = (bits(access.reads), bits(access.writes));
    if !copies_rax(instruction) {
        let (read, written) = rax(factory, instruction);
        let pop = instruction.mnemonic() == Mnemonic::Pop;
        if read || written && pop {
            reads |= left::INTEGER;
        }
        if written && !pop {
            writes |= left::INTEGER;
        }
        if instruction.rflags_read() != 0 {
            reads |= left::FLAGS;
        }
        if instruction.rflags_modified() != 0 {
            writes |= left::FLAGS;
        }
    }
    let mut step = Step::new(flow);
    (step.reads, step.writes) = (reads, writes);
    if access.writes & XMM0 != 0 {
        step.width = width(instruction);
    }
    if access.reads & XMM0 != 0 {
        step.taken = taken(instruction);
    }
    step.moves = moves(instruction);
    step
}

/// The width of the scalar that an instruction reads from a vector register.
/// The name of a conversion ends in that of its result.
fn taken(instruction: &Instruction) -> u8 {
    let name = Name::of(instruction);
    if name.as_str().contains("sd2") {
        left::DOUBLE
    } else if name.as_str().contains("ss2") {
        left::SINGLE
    } else {
        width(instruction)
    }
}

/// The name of an instruction's mnemonic, `Vcvtsd2ss`, without an allocation.
struct Name {
    bytes: [u8; 32],
    length: usize,
}

impl Name {
    fn of(instruction: &Instruction) -> Self {
        use std::fmt::Write;
        let mut name = Self {
            bytes: [0; 32],
            length: 0,
        };
        // A longer name is no scalar one, and is left out.
        let _ = write!(name, "{:?}", instruction.mnemonic());
        name
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.length]).unwrap_or_default()
    }
}

impl std::fmt::Write for Name {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        let end = self.length + text.len();
        let room = self.bytes.get_mut(self.length..end);
        room.ok_or(std::fmt::Error)?
            .copy_from_slice(text.as_bytes());
        self.length = end;
        Ok(())
    }
}

/// Whether an instruction only moves XMM0 somewhere else, or stores another
/// vector register ([`Step::moves`]).
fn moves(instruction: &Instruction) -> u8 {
    use Mnemonic::*;
    let plain = matches!(
        instruction.mnemonic(),
        Movss
            | Movsd
            | Movd
            | Movq
            | Movaps
            | Movapd
            | Movups
            | Movupd
            | Movdqa
            | Movdqu
            | Vmovss
            | Vmovsd
            | Vmovd
            | Vmovq
            | Vmovaps
            | Vmovapd
            | Vmovups
            | Vmovupd
            | Vmovdqa
            | Vmovdqu
    );
    let source = instruction.op_count().saturating_sub(1);
    if !plain || source == 0 || instruction.op_kind(source) != OpKind::Register {
        return 0;
    }
    let register = instruction.op_register(source);
    if bit(register) == XMM0 {
        left::RESULT
    } else if register.is_vector_register() && instruction.op0_kind() == OpKind::Memory {
        left::ANOTHER
    } else {
        0
    }
}

/// [`left::SINGLE`] or [`left::DOUBLE`] for an instruction that writes a scalar
/// of that width to a vector register, by the suffix of its name. `pabsd`, `pmaxsd`
/// and `vpdpbusd` have that suffix too, and work on packed integers.
fn width(instruction: &Instruction) -> u8 {
    let name = Name::of(instruction);
    let name = name.as_str();
    if name.starts_with('P') || name.starts_with("Vp") || name.contains("roadcast") {
        0
    } else if name.ends_with("sd") || name.ends_with("Movq") || name.ends_with("movq") {
        left::DOUBLE
    } else if name.ends_with("ss") || name.ends_with("Movd") || name.ends_with("movd") {
        left::SINGLE
    } else {
        0
    }
}

/// Whether an instruction copies RAX, or a part of it, to itself.
fn copies_rax(instruction: &Instruction) -> bool {
    let rax = |register: Register| register.full_register() == Register::RAX;
    instruction.mnemonic() == Mnemonic::Mov
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Register
        && rax(instruction.op0_register())
        && rax(instruction.op1_register())
}

/// Whether an instruction reads RAX, and whether it writes it.
fn rax(factory: &mut InstructionInfoFactory, instruction: &Instruction) -> (bool, bool) {
    let (mut reads, mut writes) = (false, false);
    for used in factory.info(instruction).used_registers() {
        if used.register().full_register() == Register::RAX {
            let access = used.access();
            reads |= !matches!(access, OpAccess::Write | OpAccess::CondWrite);
            writes |= !matches!(access, OpAccess::Read | OpAccess::CondRead);
        }
    }
    (reads, writes)
}

/// The state of a walk while one of the two registers is live, else none.
fn live(state: u8) -> u8 {
    if state & (XMM0 | XMM1) == 0 { 0 } else { state }
}

/// `state` behind `instruction`, for [`PASSED`]: set by `mov eax, n` of the
/// one to eight registers a call can pass, cleared by any other write.
fn passes(factory: &mut InstructionInfoFactory, instruction: &Instruction, state: u8) -> u8 {
    let rax = |register: Register| register.full_register() == Register::RAX;
    let count = instruction.mnemonic() == Mnemonic::Mov
        && instruction.op0_kind() == OpKind::Register
        && rax(instruction.op0_register())
        && matches!(
            instruction.op1_kind(),
            OpKind::Immediate8 | OpKind::Immediate32
        )
        && matches!(instruction.immediate(1), 1..=8);
    if count {
        return state | PASSED;
    }
    let written = state & PASSED != 0
        && factory
            .info(instruction)
            .used_registers()
            .iter()
            .any(|used| {
                rax(used.register())
                    && !matches!(used.access(), OpAccess::Read | OpAccess::CondRead)
            });
    if written { state & !PASSED } else { state }
}

/// The slot that `call [rip + slot]` or `jmp [rip + slot]` goes through.
fn slot(instruction: &Instruction) -> Option<u64> {
    (instruction.op0_kind() == OpKind::Memory
        && instruction.memory_base() == Register::RIP
        && instruction.memory_index() == Register::None)
        .then(|| instruction.ip_rel_memory_address())
}

#[cfg(test)]
#[path = "float_results_tests.rs"]
pub(in crate::decompile) mod tests;
