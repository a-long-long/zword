//! Calls of an ARM32 ELF image to imports that are declared to return a
//! floating-point value.
//!
//! The base variant of AAPCS32 returns a `double` as the two words of its
//! representation in R0 (the low one) and R1, a `float` as its bits in R0
//! ([`Held`]). As C, `uint32_t v1 = atof(s);` converts the `double`, and the
//! code does not. So the text takes the word out of the representation,
//! `(uint32_t)zw_bits64(atof(s))`, and shows the other one as it does for
//! every 64-bit result, `__result_arm_r1()`. A function that returns such a
//! `double` itself shows the low word only and is partial ([`report`]).
//!
//! The hard-float variant returns both in D0 (S0) and says nothing of R0 and
//! R1. What they hold behind such a call is unknown ([`forget`]). What the
//! text reads in D0 is the result of the call, `__result_arm_d0()`
//! ([`name_results`]), and a function that returns the value and does not show
//! it is partial. It is a variant for functions
//! with a fixed argument list: the run-time helpers (`__aeabi_dadd`) and
//! functions with a variable one (AAPCS32, 6.1.2.3) return in R0 and R1 in
//! hard-float code, too. The table has no declaration of a helper, and none
//! of a variadic function that returns a floating-point value, so their R0 and
//! R1 are results like those of any other function.
//!
//! Under the hard-float variant the text can show it. Where a function ends in
//! such a call, `return /*double*/ sin(...)` hands on what is in D0
//! (`return_uses::float_results`, and [`hand_on`] for a jump), and what the
//! function goes on with is named ([`name_results`]).
//!
//! Whether a function hands it on is not always in its code. `void f(s) {
//! kept = atof(s); }` and `double f(s) { return kept = atof(s); }` are the
//! same instructions: the value is still in the result register at the
//! return because nothing had to overwrite it. The callers would tell, but no
//! index says what the callers of an ARM32 function read. So the text says
//! that it is not decided ([`at_returns`]).
//!
//! AArch64 returns both in V0 and says nothing of X0 in the same way, and
//! [`forget_beside`] answers for both.

use std::collections::{BTreeMap, BTreeSet};

use super::abi::AbiId;
use super::arm_vectors::FloatResult;
use super::calls::{
    self, ArgPlace, CallTable, Callee, CalleeKind, CalleeSource, FloatLane, RecoveredCall, Source,
};
use super::hir::{
    ArgLoc, Block, BlockId, CallSite, Function, IssueKind, LeftFloat, Op, RetLoc, Target,
    Terminator, ValueId, VarId,
};
use super::id_hash::{IdMap, IdSet};
use super::origin::{Basis, InsnIx};
use super::protos::{self, Family, FloatKind, TypeKind, TypeRef};
use super::readable_declarations::Users;
use super::second_registers::AfterCall;
use super::summary::real_uses;
use super::{emit, float_returns, m68k_results, second_registers, shared_results};
use crate::arm32::ArmMode;
use crate::ir::{BinaryOp, CallConvention, ControlTarget, Effect, FunctionIr, InstructionIr};
use crate::ssa::Variable;

/// The structures and unions the prototype table returns by value; it does
/// not record their members. None holds a floating-point one.
const AGGREGATES_WITHOUT_FLOATS: [&str; 7] = [
    "XML_Expat_Version",
    "div_t",
    "imaxdiv_t",
    "in_addr",
    "ldiv_t",
    "lldiv_t",
    "selinux_callback",
];

/// Where a call leaves its floating-point value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// Its 32 bits in R0.
    Word,
    /// Its 64 bits in R0 and R1.
    Words,
    /// Not in R0 and R1, or not known how.
    Elsewhere,
}

/// Where a value of type `ty` is behind a call under the base variant, if it
/// is a floating-point one or may hold one.
fn held(ty: TypeRef) -> Option<Held> {
    match ty.resolved().kind() {
        TypeKind::Float(FloatKind::Float) => Some(Held::Word),
        // `long double` is a `double` on 32-bit ARM.
        TypeKind::Float(FloatKind::Double | FloatKind::LongDouble) => Some(Held::Words),
        TypeKind::Float(FloatKind::Float128) => Some(Held::Elsewhere),
        TypeKind::Struct(tag) | TypeKind::Union(tag) => {
            (!AGGREGATES_WITHOUT_FLOATS.contains(&tag)).then_some(Held::Elsewhere)
        }
        // `_Complex` and vectors.
        TypeKind::Unsupported(_) => Some(Held::Elsewhere),
        _ => None,
    }
}

fn declared_float(symbol: &str) -> Option<Held> {
    held(
        protos::lookup(Family::Posix, None, symbol)?
            .prototype
            .return_type(),
    )
}

/// Where a transfer to `target` under `convention` leaves its value, if it
/// reaches an import stub whose import is declared to return a
/// floating-point one.
fn float_result(
    target: u64,
    convention: Option<CallConvention>,
    callees: &dyn CalleeSource,
) -> Option<Held> {
    let base = match convention? {
        CallConvention::Aapcs32 => true,
        CallConvention::Aapcs32Vfp => false,
        _ => return None,
    };
    let held = declared_float(&callees.pe32_import_thunk(target)?.name?)?;
    Some(if base { held } else { Held::Elsewhere })
}

/// The calls that leave both words of such a value in R0 and R1, by address:
/// R1 is a result of these calls for the builder (`xmm_results::Sites::words`).
pub(super) fn word_calls(ir: &FunctionIr, callees: &dyn CalleeSource) -> BTreeSet<u64> {
    let mut found = BTreeSet::new();
    for instruction in ir.blocks.iter().flat_map(|block| &block.instructions) {
        for effect in &instruction.effects {
            if let Effect::AbiCall {
                target: ControlTarget::Direct { address },
                convention,
                ..
            } = effect
                && float_result(*address, Some(*convention), callees) == Some(Held::Words)
            {
                found.insert(instruction.address);
            }
        }
    }
    found
}

/// Tell the function which of its jumps lead to such an import, and the width
/// of the value in D0 that it hands on, as `float_returns::hand_on` does for
/// the CPUs it knows.
pub(super) fn hand_on(function: &mut Function, callees: &dyn CalleeSource) {
    let lane = |site: &CallSite| {
        let Target::Direct { address } = site.target else {
            return None;
        };
        if site.convention != Some(CallConvention::Aapcs32Vfp) {
            return None;
        }
        let name = callees.pe32_import_thunk(address)?.name?;
        let found = protos::lookup(Family::Posix, None, &name)?;
        super::return_uses::float_results::returns_float(found.prototype)
    };
    let tails: Vec<_> = (0..)
        .zip(&function.blocks)
        .filter_map(|(index, block)| match &block.term {
            Terminator::TailCall { site, .. } => Some((index, lane(site)?)),
            _ => None,
        })
        .collect();
    function.float_tails.extend(tails);
}

/// Make what such a call leaves in R0 and R1 unknown where that is no part of
/// its value. Returns how many results that were. With `returned`, a result
/// under the hard-float variant stays that only a return reads: it stands there
/// for the call, and whether the text shows the call as the result is decided
/// later.
pub(super) fn forget(function: &mut Function, callees: &dyn CalleeSource, returned: bool) -> u32 {
    let mut floats: IdMap<ValueId, (InsnIx, Held)> = IdMap::default();
    let mut hard = false;
    for (id, value) in function.values.iter().enumerate() {
        if let Op::Call(site) = &value.op
            && let Target::Direct { address } = site.target
            && let Some(held) = float_result(address, site.convention, callees)
            && held != Held::Words
            && let Some(&cause) = function.origins.members(value.origin).first()
        {
            floats.insert(id as ValueId, (cause, held));
            hard |= site.convention == Some(CallConvention::Aapcs32Vfp);
        }
    }
    if floats.is_empty() {
        return 0;
    }
    // One variant of the convention holds for the whole image.
    let kept = if returned && hard {
        returned_only(function)
    } else {
        IdSet::default()
    };
    let mut changed = 0;
    for (id, value) in function.values.iter_mut().enumerate() {
        if kept.contains(&(id as ValueId)) {
            continue;
        }
        if let Op::CallResult {
            call,
            loc: loc @ (RetLoc::Integer(var) | RetLoc::Live(var)),
        } = value.op
            && let Some(&(cause, held)) = floats.get(&call)
            // The bits of a `float` are R0.
            && !(held == Held::Word && matches!(loc, RetLoc::Integer(_)))
        {
            value.op = Op::Unknown { var, cause };
            value.basis = Basis::Unknown;
            changed += 1;
        }
    }
    if changed > 0 {
        function.recount();
    }
    changed
}

/// The results of calls in R0 that nothing but a return reads, directly or
/// through joins of such results alone, and these joins.
fn returned_only(function: &Function) -> IdSet<ValueId> {
    let (users, ends) = (Users::new(function), Users::ends(function));
    let mut found: IdSet<ValueId> = IdSet::default();
    let mut work: Vec<ValueId> = (0..)
        .zip(&function.values)
        .filter(|(_, value)| {
            matches!(
                value.op,
                Op::CallResult {
                    loc: RetLoc::Integer(_),
                    ..
                }
            )
        })
        .map(|(id, _)| id)
        .collect();
    while let Some(id) = work.pop() {
        if found.insert(id) {
            let joins = |&&user: &&ValueId| matches!(function.value(user).op, Op::Phi { .. });
            work.extend(users.of(id).iter().filter(joins));
        }
    }
    let returns = |&at: &u32| {
        let block = function.blocks.get(at as usize);
        block.is_some_and(|block| matches!(block.term, Terminator::Return { .. }))
    };
    loop {
        let stays = |&id: &ValueId| {
            let (readers, ends) = (users.of(id), ends.of(id));
            let joined = match &function.value(id).op {
                Op::Phi { inputs, .. } => inputs.iter().all(|(_, input)| found.contains(input)),
                _ => true,
            };
            joined
                && !(readers.is_empty() && ends.is_empty())
                && ends.iter().all(returns)
                && readers.iter().all(|user| found.contains(user))
        };
        let left: IdSet<ValueId> = found.iter().copied().filter(stays).collect();
        if left.len() == found.len() {
            return found;
        }
        found = left;
    }
}

/// Give the results of calls that the function hands on the width of D0. The
/// text has the call where such a value is returned (`Function::float_tail`),
/// and R0 stands for it: a variable that keeps the result over the check of a
/// stack protector had 32 bits.
pub(super) fn widen(function: &mut Function) {
    if !matches!(
        function.float_tail,
        Some(FloatLane::Double | FloatLane::Register)
    ) {
        return;
    }
    for id in returned_only(function) {
        function.values[id as usize].bits = 64;
    }
}

/// What D0 holds at the returns of a function that show a value in R0.
#[derive(Default)]
struct BesideInteger {
    /// The returns that D0 reaches as calls left it, by block, with its value.
    handed: Vec<(BlockId, ValueId)>,
    /// Those that a value of the function's own in D0 reaches.
    own: Vec<BlockId>,
    /// These calls, each with what stands for D0 behind it. `None` for one
    /// that shares it with another.
    calls: BTreeMap<InsnIx, Option<ValueId>>,
    /// The joins of such values.
    joins: Vec<ValueId>,
    /// Every way out is a return with a value, or a jump whose result the text
    /// shows.
    whole: bool,
}

impl BesideInteger {
    /// `None` where no return has the question, or one shows what a call left
    /// in R0, which stands for the call (`return_uses::float_results`).
    fn of(function: &Function) -> Option<Self> {
        let mut found = Self {
            whole: true,
            ..Self::default()
        };
        for (at, block) in (0..).zip(&function.blocks) {
            let values = match &block.term {
                Terminator::Return { values, .. } => values,
                Terminator::TailCall { .. } => {
                    found.whole &= function.float_tails.iter().any(|&(tail, _)| tail == at);
                    continue;
                }
                Terminator::Unrecovered { .. } => {
                    found.whole = false;
                    continue;
                }
                Terminator::IndirectJump { targets, .. } => {
                    found.whole &= !targets.is_empty();
                    continue;
                }
                _ => continue,
            };
            let integer = |&(loc, _): &(RetLoc, ValueId)| matches!(loc, RetLoc::Integer(_));
            match emit::returned_at(function, values) {
                Some((RetLoc::Integer(_), _)) => {}
                Some((RetLoc::Vector(_), _)) => continue,
                // The code says that D0 alone is returned (`float_returns`).
                None if !values.iter().any(integer) => {}
                _ => {
                    found.whole = false;
                    continue;
                }
            }
            if emit::call_returned(function, values) {
                return None;
            }
            let d0 = |&&(loc, _): &&(RetLoc, ValueId)| function.var_is(loc.var(), "arm_d0");
            match values.iter().find(d0) {
                Some(&(_, value)) if found.left_by_calls(function, value) => {
                    found.handed.push((at, value));
                }
                Some(_) if emit::float_returned(function, &without_integer(values)).is_some() => {
                    found.own.push(at);
                }
                _ => found.whole = false,
            }
        }
        (!found.handed.is_empty() || !found.own.is_empty()).then_some(found)
    }

    /// Whether `value` is, on every path, what an instruction left in D0 in a
    /// way that is not modeled, as a call does.
    fn left_by_calls(&mut self, function: &Function, value: ValueId) -> bool {
        let mut joins: Vec<ValueId> = Vec::new();
        let mut calls: Vec<(InsnIx, Option<ValueId>)> = Vec::new();
        let mut work = vec![value];
        while let Some(id) = work.pop() {
            match &function.value(id).op {
                Op::Phi { inputs, .. } if joins.len() < Goes::MOST => {
                    if !joins.contains(&id) {
                        joins.push(id);
                        work.extend(inputs.iter().map(|&(_, input)| input));
                    }
                }
                Op::Unknown { var, .. } if function.var_is(*var, "arm_d0") => {
                    let causes = function.origins.members(function.value(id).origin);
                    let alone = (causes.len() == 1).then_some(id);
                    calls.extend(causes.iter().map(|&cause| (cause, alone)));
                }
                _ => return false,
            }
        }
        for (cause, value) in calls {
            let kept = self.calls.entry(cause).or_insert(value);
            if *kept != value {
                *kept = None;
            }
        }
        self.joins.extend(joins);
        true
    }
}

/// What a return holds, but for the integer result registers.
fn without_integer(values: &[(RetLoc, ValueId)]) -> Vec<(RetLoc, ValueId)> {
    let mut values = values.to_vec();
    values.retain(|(loc, _)| !matches!(loc, RetLoc::Integer(_) | RetLoc::Second(_)));
    values
}

/// The width of the one floating-point value a call of `address` leaves in D0
/// under the hard-float convention: by its declaration or its code. `Some(None)`
/// where that is more than one value, and `None` where nothing says that it
/// returns one.
fn width_left(address: u64, callees: &dyn CalleeSource) -> Option<Option<FloatLane>> {
    if is_run_time_helper(address, callees) {
        return None;
    }
    if let Some(import) = callees.pe32_import_thunk(address) {
        let found = protos::lookup(Family::Posix, None, &import.name?)?;
        held(found.prototype.return_type())?;
        let width = super::return_uses::float_results::returns_float(found.prototype);
        return Some(width);
    }
    let reads = callees.vector_argument_reads(address, CallConvention::Aapcs32Vfp)?;
    match reads.result {
        FloatResult::One(lane) => Some(Some(lane)),
        FloatResult::Two => Some(None),
        _ => None,
    }
}

/// Settles which of two values a hard-float function returns where R0 holds one
/// at a return that the code reads as well: the address of `calls` in
/// `double f(x) { double r = g(x); calls++; return r; }`, which the text would
/// show as the result.
///
/// - The function puts a value in D0 that nothing reads (`vmov d0, d8`): that is
///   the result.
/// - What `g` left is still there, and nothing uses it: the text shows it, and
///   says that this is not decided. `void f(x) { g(x); calls++; }` has the same
///   code, and so has a function that returns the address.
/// - The code uses that value as well: the text keeps the one in R0, and says the
///   same.
///
/// An R0 that is set for the return alone is the result, and D0 a leftover.
pub(super) fn settle_beside_integer(
    function: &mut Function,
    ir: &FunctionIr,
    callees: &dyn CalleeSource,
) {
    if function.float_tail.is_some() {
        return;
    }
    let Some(beside) = BesideInteger::of(function) else {
        return;
    };
    let mut sites: BTreeMap<InsnIx, (usize, ValueId)> = BTreeMap::new();
    let mut widths: Vec<Option<FloatLane>> = Vec::new();
    for (index, block) in function.blocks.iter().enumerate() {
        for &id in &block.body {
            if let Op::Call(site) = &function.value(id).op
                && let [cause] = function.origins.members(function.value(id).origin)
                && beside.calls.contains_key(cause)
            {
                let Target::Direct { address } = site.target else {
                    return;
                };
                if site.convention != Some(CallConvention::Aapcs32Vfp) {
                    return;
                }
                let Some(width) = width_left(address, callees) else {
                    return;
                };
                sites.insert(*cause, (index, id));
                widths.push(width);
            }
        }
    }
    // An instruction that is no call left something else there.
    if sites.len() != beside.calls.len()
        || callees
            .prototype(&Callee::Address(function.entry))
            .is_some()
        || shared_results::written_unread(ir, second_registers::FIRST, true) == Some(true)
    {
        return;
    }
    let placed = shared_results::written_unread(ir, "arm_d0", true) == Some(true);
    if !placed && beside.handed.is_empty() {
        return;
    }
    let floats: BTreeSet<InsnIx> = beside.calls.keys().copied().collect();
    let left = left_values(function, &floats, false);
    let used = !left.is_empty() && !uses(function, &left).is_empty();
    let shown = beside.whole
        && (placed || !used && beside.own.is_empty())
        && (beside.handed.is_empty() || hand_back(function, &beside, &sites, &widths, used));
    if !placed
        && let Some(&cause) = floats.first()
        && let Some(insn) = function.insns.get(cause as usize)
    {
        let shown = if shown {
            LeftFloat::Shown
        } else {
            LeftFloat::Integer
        };
        function.float_result_left = Some((insn.address, shown));
    }
    if !shown {
        return;
    }
    for &at in &beside.own {
        if let Terminator::Return { values, .. } = &mut function.blocks[at as usize].term {
            values.retain(|(loc, _)| !matches!(loc, RetLoc::Integer(_) | RetLoc::Second(_)));
        }
    }
    function.recount();
}

/// Shows D0 at every return of a function that puts a value there for one return
/// alone. That is the type of the function's result, so the others have theirs in
/// D0 as well: `if (k == 1) return p;` moves nothing, and what R0 holds is no
/// result (`ceil` of the GNU libm has the high word there).
///
/// What a call or an instruction that is not modeled left in D0 on some path is
/// not known to be the result, and what the function received there may be no
/// parameter where its code never reads it. Then nothing changes, and
/// `float_returns::settle_others` reports these returns.
pub(super) fn settle_others(function: &mut Function, ir: &FunctionIr) {
    if function.float_tail.is_some() {
        return;
    }
    let mut lane = None;
    let mut others: Vec<(usize, (RetLoc, ValueId))> = Vec::new();
    for (index, block) in function.blocks.iter().enumerate() {
        let Terminator::Return { values, .. } = &block.term else {
            continue;
        };
        match emit::float_returned_lane(function, values) {
            Some(here) if lane.is_none_or(|lane| lane == here) => lane = Some(here),
            Some(_) => return,
            None => {
                let d0 = |&&(loc, _): &&(RetLoc, ValueId)| matches!(loc, RetLoc::Vector(var) if function.var_is(var, "arm_d0"));
                let Some(&found) = values.iter().find(d0) else {
                    return;
                };
                others.push((index, found));
            }
        }
    }
    let Some(lane @ (FloatLane::Float | FloatLane::Double)) = lane else {
        return;
    };
    // What the function received in D0, where it reaches one of them.
    let mut received = None;
    if others.is_empty()
        || !others
            .iter()
            .all(|&(_, returned)| holds_number(function, returned, lane, &mut received))
        || shared_results::written_unread(ir, "arm_d0", true) != Some(true)
        || received.is_some_and(|id| !is_read(function, id))
    {
        return;
    }
    function.result_in_d0 = Some(lane);
    for (index, _) in others {
        if let Terminator::Return { values, .. } = &mut function.blocks[index].term {
            values.retain(|(loc, _)| !matches!(loc, RetLoc::Integer(_) | RetLoc::Second(_)));
        }
    }
    function.recount();
}

/// Whether `value` of D0 at a return is, on every path, one number of `lane` that
/// the function put there, or what it `received` there.
fn holds_number(
    function: &Function,
    (loc, value): (RetLoc, ValueId),
    lane: FloatLane,
    received: &mut Option<ValueId>,
) -> bool {
    let mut seen: IdSet<ValueId> = IdSet::default();
    let mut work = vec![value];
    while let Some(id) = work.pop() {
        if !seen.insert(id) {
            continue;
        }
        match &function.value(id).op {
            Op::Phi { inputs, .. } => work.extend(inputs.iter().map(|&(_, input)| input)),
            Op::LiveIn(var) if *var == loc.var() => *received = Some(id),
            _ if emit::float_returned_lane(function, &[(loc, id)]) == Some(lane) => {}
            _ => return false,
        }
    }
    true
}

/// Whether the function does anything with a value but join and return it.
fn is_read(function: &Function, id: ValueId) -> bool {
    Users::new(function).of(id).iter().any(|&user| {
        let value = function.value(user);
        !matches!(value.op, Op::Phi { .. }) && (value.uses > 0 || function.is_root(user))
    })
}

/// Names a value in D0 that the function needs itself. `void f(p) { p->area =
/// p->a * p->b; }` leaves the product there, and so does a loop the one it made
/// for its next round. Where each value of the function's own that a return
/// shows is stored, compared or handed to a call as well, on the way to the
/// return or on another path, the code does not say that it is a result: the
/// text shows it, and the function is partial. One that is written for a return
/// alone is a result, and what a call left there is not asked about here.
///
/// `float_returns::find` has the same rule for AArch64 and x86-64.
pub(super) fn settle_used(function: &mut Function, ir: &FunctionIr, callees: &dyn CalleeSource) {
    let told = [
        IssueKind::FloatReturnNotRendered,
        IssueKind::SecondFloatResultInD1,
    ];
    if function.float_tail.is_some() || told.iter().any(|&kind| function.has_issue(kind)) {
        return;
    }
    let mut shown: Vec<(u64, ValueId)> = Vec::new();
    for block in &function.blocks {
        if let Terminator::Return { values, .. } = &block.term
            && let Some(value) = emit::float_returned(function, values)
            && let Some(last) = (block.first_insn + block.insn_count).checked_sub(1)
            && let Some(insn) = function.insns.get(last as usize)
        {
            shown.push((insn.address, value));
        }
    }
    let takes = |instruction: &InstructionIr| {
        float_returns::may_take_first(instruction, CallConvention::Aapcs32Vfp, callees)
    };
    if shown.is_empty()
        || !needed_elsewhere(function, &shown)
        || shared_results::written_unread_but(ir, "arm_d0", &takes) != Some(false)
        || callees
            .prototype(&Callee::Address(function.entry))
            .is_some()
    {
        return;
    }
    for (address, _) in shown {
        m68k_results::add_issue(function, IssueKind::UsedResultNotProven, address);
    }
    function
        .issues
        .sort_by_key(|issue| (issue.kind, issue.address));
}

/// Whether the function does something with each value of its own that `shown`
/// returns, or that is joined in one of them, other than to compute the next one
/// (`x = x * y + *p++` in a loop).
fn needed_elsewhere(function: &Function, shown: &[(u64, ValueId)]) -> bool {
    let mut own = Vec::new();
    let mut seen: IdSet<ValueId> = IdSet::default();
    let mut work: Vec<ValueId> = shown.iter().map(|&(_, value)| value).collect();
    while let Some(id) = work.pop() {
        if !seen.insert(id) {
            continue;
        }
        let value = function.value(id);
        match &value.op {
            Op::Phi { inputs, .. } => work.extend(inputs.iter().map(|&(_, input)| input)),
            Op::LiveIn(_) => {}
            Op::Unknown { .. } | Op::CallResult { .. } => return false,
            // The return alone takes it, as in nearly every function.
            _ if value.uses == 1 && shown.iter().any(|&(_, value)| value == id) => return false,
            _ => own.push(id),
        }
    }
    if own.is_empty() {
        return false;
    }
    let (users, ends) = (Users::new(function), Users::ends(function));
    let returns = |&block: &u32| {
        let term = &function.blocks[block as usize].term;
        matches!(term, Terminator::Return { .. })
    };
    own.into_iter().all(|id| {
        let mut seen: IdSet<ValueId> = IdSet::default();
        let mut work = vec![id];
        while let Some(id) = work.pop() {
            if !ends.of(id).iter().all(returns) {
                return true;
            }
            for &user in users.of(id) {
                if function.is_root(user) {
                    return true;
                }
                if function.value(user).uses > 0 && seen.insert(user) {
                    work.push(user);
                }
            }
        }
        false
    })
}

/// Lets the returns of `beside.handed` show the calls whose value they hand on,
/// as `return_uses::float_results` does: the value in R0 stands for the call, and
/// `Function::float_tail` has the width of the one in D0. Nothing changes where
/// the text cannot show it so.
fn hand_back(
    function: &mut Function,
    beside: &BesideInteger,
    sites: &BTreeMap<InsnIx, (usize, ValueId)>,
    widths: &[Option<FloatLane>],
    used: bool,
) -> bool {
    let [Some(width), others @ ..] = widths else {
        return false;
    };
    let single = *width == FloatLane::Float;
    let ways = function
        .blocks
        .iter()
        .filter_map(|block| match &block.term {
            Terminator::Return { values, .. } => emit::float_returned_lane(function, values),
            _ => None,
        });
    let jumps = function.float_tails.iter().map(|&(_, lane)| lane);
    if others.iter().any(|other| *other != Some(*width))
        || ways.chain(jumps).any(|lane| lane != *width)
        || beside.calls.values().any(Option::is_none)
        // What reads S0 takes it out of the whole register.
        || single && used
    {
        return false;
    }
    let Some(register) = (0..function.vars.len() as VarId)
        .find(|&var| function.var_is(var, second_registers::FIRST))
    else {
        return false;
    };
    // The value of R0 behind the same calls has no reader. What they leave in
    // memory is a result of theirs, too, and stays.
    let calls: IdMap<ValueId, InsnIx> = sites
        .iter()
        .map(|(&cause, &(_, call))| (call, cause))
        .collect();
    let mut stale: IdMap<ValueId, InsnIx> = IdMap::default();
    for (id, value) in (0..).zip(&function.values) {
        if let Op::CallResult { call, loc } = value.op
            && !matches!(loc, RetLoc::Memory(_))
            && let Some(&cause) = calls.get(&call)
        {
            if value.uses > 0 {
                return false;
            }
            stale.insert(id, cause);
        }
    }
    for block in &mut function.blocks {
        block.body.retain(|id| !stale.contains_key(id));
    }
    for (&id, &cause) in &stale {
        let value = &mut function.values[id as usize];
        value.op = Op::Unknown {
            var: register,
            cause,
        };
        value.basis = Basis::Unknown;
    }
    for (cause, value) in &beside.calls {
        if let (&(block, call), Some(id)) = (&sites[cause], *value) {
            calls::make_result(function, block, call, id, register);
            if single {
                function.values[id as usize].bits = 32;
            }
        }
    }
    if single {
        for &join in &beside.joins {
            function.values[join as usize].bits = 32;
        }
    }
    for &(at, shown) in &beside.handed {
        if let Terminator::Return { values, .. } = &mut function.blocks[at as usize].term {
            values.retain(|(loc, _)| !matches!(loc, RetLoc::Integer(_) | RetLoc::Second(_)));
            values.insert(0, (RetLoc::Integer(register), shown));
        }
    }
    function.float_tail = Some(*width);
    true
}

/// The register of an integer result, where the calls of a function follow a
/// convention that returns a floating-point value in another one.
#[derive(Clone, Copy)]
struct Integer {
    convention: CallConvention,
    register: &'static str,
    /// The instruction set of ARM32 code.
    mode: Option<ArmMode>,
}

impl Integer {
    /// `mode` is that of ARM32 code, and `None` for any other.
    const fn of(mode: Option<ArmMode>) -> Self {
        let (convention, register) = match mode {
            Some(_) => (CallConvention::Aapcs32Vfp, second_registers::FIRST),
            None => (CallConvention::Aapcs64, "x0"),
        };
        Self {
            convention,
            register,
            mode,
        }
    }

    /// What the code of the function at `callee` leaves in the register, and
    /// whether that function reads it, where the instruction `at` calls it.
    fn at_call(
        self,
        ir: &FunctionIr,
        function: &Function,
        (at, callee): (InsnIx, u64),
        callees: &dyn CalleeSource,
    ) -> (Option<AfterCall>, bool) {
        let Some(mode) = self.mode else {
            let reads = callees.vector_argument_reads(callee, self.convention);
            return (reads.map(|reads| reads.integer), false);
        };
        let called = (at, callee, self.convention);
        second_registers::at_instruction(ir, mode, function, called, callees)
            .map_or((None, false), |answer| {
                (Some(answer.first_after), answer.first_read)
            })
    }
}

/// Takes what a call left in R0 out of the arguments and operands of `function`,
/// built from `ir`, where the code of the callee says that its result is in D0.
/// `mode` is that of ARM32 code, whose calls follow the hard-float convention.
/// AArch64 code has none, and there the same is said of X0 and V0. R0 then holds
/// no result of that call, and what it does hold the callee's code says as well
/// ([`SecondRegister::first_after`](super::second_registers::SecondRegister),
/// [`Reads::integer`](super::arm_vectors::Reads)):
///
/// - Nothing it runs writes R0: the caller's value from before the call is still
///   there, and a compiler that has seen the callee goes on with it.
/// - It writes R0, or calls code the image does not hold: nobody can go on with
///   what is there, and no call takes it for an argument. Where an instruction
///   does read it, or a callee that gets it, the two disagree, and the text stays
///   as it is.
/// - Neither is known: the text stays as it is.
///
/// A return keeps what the last call left in R0: that says which call it hands
/// on (`emit::call_returned`).
pub(super) fn forget_beside(
    function: &mut Function,
    ir: &FunctionIr,
    mode: Option<ArmMode>,
    callees: &dyn CalleeSource,
) {
    let integer = Integer::of(mode);
    let convention = integer.convention;
    let mut left: Vec<Beside> = Vec::new();
    for (id, value) in function.values.iter().enumerate() {
        if value.uses > 0
            && let Op::CallResult {
                call,
                loc: RetLoc::Integer(register),
            } = value.op
            && let Op::Call(site) = &function.value(call).op
            && site.convention == Some(convention)
            && let Target::Direct { address } = site.target
            && function.var_is(register, integer.register)
            && super::calls::arm::passes_floats(callees, address, convention)
        {
            left.push(Beside {
                value: id as ValueId,
                call,
                callee: address,
            });
        }
    }
    if left.is_empty() {
        return;
    }
    let reads_first = |function: &Function, &call: &(InsnIx, u64)| {
        let counted = callees.argument_reads(call.1, convention);
        counted.is_some_and(|reads| reads & 1 != 0)
            || integer.at_call(ir, function, call, callees).1
    };
    let mut takers = Takers::new(function);
    // The question needs the body of the callee and of what that calls, so it
    // comes last.
    left.retain(|beside| {
        Goes::of(ir, function, &takers, beside.value, integer).anywhere()
            && super::calls::arm::returns_float(callees, beside.callee, convention)
    });
    let mut kept: IdMap<ValueId, PutBack> = IdMap::default();
    // The calls that take R0 for an argument: the callee reads it, or the
    // function put the value there for them.
    let mut taking: IdSet<InsnIx> = IdSet::default();
    left.retain(|beside| {
        let origin = function.value(beside.call).origin;
        let Some(&at) = function.origins.members(origin).first() else {
            return false;
        };
        let called = (at, beside.callee);
        match integer.at_call(ir, function, called, callees).0 {
            Some(AfterCall::GivenUp) => true,
            Some(AfterCall::Kept) => match before(function, beside.call, integer.register) {
                Some(put_back) => {
                    kept.insert(beside.value, put_back);
                    let goes = Goes::of(ir, function, &takers, beside.value, integer);
                    let read = goes
                        .callees
                        .iter()
                        .filter(|call| reads_first(function, call));
                    taking.extend(read.map(|&(at, _)| at).chain(goes.set));
                    false
                }
                // It was unknown in front of the call as well.
                None => true,
            },
            Some(AfterCall::Unsettled) | None => false,
        }
    });
    let mut changed = false;
    if !kept.is_empty() {
        changed |= put_back(function, &kept, &taking, integer.register);
        if !left.is_empty() {
            takers = Takers::new(function);
        }
    }
    let mut dropped: IdSet<ValueId> = IdSet::default();
    for beside in &left {
        let goes = Goes::of(ir, function, &takers, beside.value, integer);
        let taken = goes.callees.iter().any(|call| reads_first(function, call));
        if !goes.read && !taken && goes.set.is_empty() {
            dropped.extend(goes.values);
        }
    }
    if !dropped.is_empty() {
        let leave_out = |site: &mut CallSite| {
            let count = site.args.len();
            site.args.retain(|arg| !dropped.contains(&arg.value));
            site.args.len() != count
        };
        for value in &mut function.values {
            if let Op::Call(site) = &mut value.op {
                changed |= leave_out(site);
            }
        }
        for block in &mut function.blocks {
            if let Terminator::TailCall { site, .. } = &mut block.term {
                changed |= leave_out(site);
            }
        }
    }
    if changed {
        function.recount();
    }
}

/// What a call left in the integer result register beside a floating-point
/// result.
struct Beside {
    value: ValueId,
    call: ValueId,
    callee: u64,
}

/// The value the integer result register held in front of a call that keeps it.
#[derive(Clone, Copy)]
struct PutBack {
    value: ValueId,
    /// `Arg::written`.
    written: bool,
}

fn before(function: &Function, call: ValueId, register: &str) -> Option<PutBack> {
    let Op::Call(site) = &function.value(call).op else {
        return None;
    };
    let mut args = site.args.iter();
    let arg = args.find(|arg| {
        let ArgLoc::Register(var) = arg.loc;
        function.var_is(var, register)
    })?;
    Some(PutBack {
        value: arg.value,
        written: arg.written,
    })
}

/// Who takes each value of a function: other values, and the ends of blocks.
struct Takers {
    values: Users,
    ends: Users,
}

impl Takers {
    fn new(function: &Function) -> Self {
        Self {
            values: Users::new(function),
            ends: Users::ends(function),
        }
    }
}

/// Where the value of a register behind a call goes, but for the returns.
#[derive(Default)]
struct Goes {
    /// An instruction reads it, or more joins take it than are followed.
    read: bool,
    /// A call or a jump finds it in a register for an argument.
    passed: bool,
    /// Such calls and jumps, and where they lead, if they say so.
    callees: Vec<(InsnIx, u64)>,
    /// Those for which the function put it in the register itself.
    set: Vec<InsnIx>,
    /// The value itself and the joins it is in.
    values: Vec<ValueId>,
}

impl Goes {
    /// Values one question follows.
    const MOST: usize = 64;

    fn of(
        ir: &FunctionIr,
        function: &Function,
        takers: &Takers,
        value: ValueId,
        integer: Integer,
    ) -> Self {
        let set = |at| is_set(ir, function, at, integer.register);
        let mut found = Self {
            values: vec![value],
            ..Self::default()
        };
        let mut at = 0;
        while let Some(&id) = found.values.get(at) {
            at += 1;
            for &user in takers.values.of(id) {
                match &function.value(user).op {
                    Op::Phi { .. } if found.values.contains(&user) => {}
                    Op::Phi { .. } if found.values.len() < Self::MOST => found.values.push(user),
                    Op::Call(site) => {
                        let origin = function.value(user).origin;
                        let at = function.origins.members(origin).first();
                        found.call(&set, at.copied(), site, id);
                    }
                    _ => found.read = true,
                }
            }
            for &block in takers.ends.of(id) {
                let block = &function.blocks[block as usize];
                match &block.term {
                    Terminator::TailCall { site, .. } => {
                        found.call(&set, last(block), site, id);
                    }
                    Terminator::Return { target, .. } => found.read |= *target == Some(id),
                    // What other exits leave is listed, and nothing reads it.
                    Terminator::IndirectJump { target, .. } => found.read |= *target == id,
                    Terminator::Unrecovered { .. } => {}
                    _ => found.read = true,
                }
            }
        }
        found
    }

    fn call(
        &mut self,
        is_set: &dyn Fn(InsnIx) -> bool,
        at: Option<InsnIx>,
        site: &CallSite,
        id: ValueId,
    ) {
        let target = match site.target {
            Target::Direct { address } => Some(address),
            Target::Indirect { value } => {
                self.read |= value == id;
                None
            }
        };
        if site.args.iter().any(|arg| arg.value == id) {
            let Some(at) = at else {
                self.read = true;
                return;
            };
            self.passed = true;
            self.callees.extend(target.map(|callee| (at, callee)));
            if is_set(at) {
                self.set.push(at);
            }
        }
    }

    fn anywhere(&self) -> bool {
        self.read || self.passed
    }
}

/// The last instruction of a block, where a tail call stands.
fn last(block: &Block) -> Option<InsnIx> {
    (block.first_insn + block.insn_count).checked_sub(1)
}

/// Whether an instruction puts a value in `register` for the call at `at`, and
/// it is not what the call before that one left there. An instruction that does
/// not say what it writes may do it.
fn is_set(ir: &FunctionIr, function: &Function, at: InsnIx, register: &str) -> bool {
    /// Blocks one question looks at.
    const MOST: usize = 64;
    let within =
        |block: &Block| (block.first_insn..block.first_insn + block.insn_count).contains(&at);
    let Some(first) = function.blocks.iter().position(within) else {
        return true;
    };
    let mut seen: Vec<BlockId> = Vec::new();
    let mut work = vec![(first as BlockId, at)];
    'blocks: while let Some((block, end)) = work.pop() {
        let block = &function.blocks[block as usize];
        for index in (block.first_insn..end).rev() {
            let instruction = function.insns.get(index as usize).and_then(|insn| {
                let block = ir.blocks.get(insn.ir_block as usize)?;
                block.instructions.get(insn.ir_index as usize)
            });
            let Some(instruction) = instruction else {
                return true;
            };
            let calls =
                |effect: &Effect| matches!(effect, Effect::AbiCall { .. } | Effect::Call { .. });
            if instruction.effects.iter().any(calls) {
                continue 'blocks;
            }
            let access = second_registers::access(instruction, ir.schema_version, register);
            if access.is_none_or(|access| access.writes) {
                return true;
            }
        }
        for &before in &block.preds {
            if seen.contains(&before) {
                continue;
            }
            if seen.len() == MOST {
                return true;
            }
            seen.push(before);
            let block = &function.blocks[before as usize];
            work.push((before, block.first_insn + block.insn_count));
        }
    }
    false
}

/// Puts the value of `register` from before a call in the place of the one it was
/// thought to leave, for the calls in `kept`. The calls and jumps `taking` have
/// an argument there. For another one it is what happens to stand in it.
///
/// A return keeps the latter, also in a join that nothing else reads: it says
/// which calls the function ends with. A join with a path on which the register
/// is as the function received it does not, and there the value from before the
/// call is put back as well, if it is what the function received too.
fn put_back(
    function: &mut Function,
    kept: &IdMap<ValueId, PutBack>,
    taking: &IdSet<InsnIx>,
    register: &str,
) -> bool {
    let first = before_all(kept);
    let returned = joins_returned(function, register);
    let mut own: IdSet<ValueId> = IdSet::default();
    if !returned.is_empty() {
        let received = |id: &ValueId| is_received(function, *id, kept, register);
        own.extend(kept.keys().copied().filter(|id| !received(id)));
    }
    let mut changed = false;
    let mut replace = |value: &mut ValueId| {
        let found = first.get(&*value).copied();
        if let Some(found) = found {
            *value = found.value;
            changed = true;
        }
        found
    };
    let first_register = function
        .vars
        .iter()
        .position(|var| matches!(&var.variable, Variable::Register { root } if *root == register))
        .map(|var| ArgLoc::Register(var as VarId));
    let call = |site: &mut CallSite,
                at: Option<InsnIx>,
                replace: &mut dyn FnMut(&mut ValueId) -> Option<PutBack>| {
        if let Target::Indirect { value } = &mut site.target {
            replace(value);
        }
        let taken = at.is_some_and(|at| taking.contains(&at));
        for arg in &mut site.args {
            if let Some(found) = replace(&mut arg.value) {
                arg.written = found.written;
            }
            arg.written |= taken && Some(arg.loc) == first_register;
        }
    };
    for (id, value) in function.values.iter_mut().enumerate() {
        match &mut value.op {
            Op::Call(site) => {
                let at = function.origins.members(value.origin).first();
                call(site, at.copied(), &mut replace);
            }
            Op::Phi { inputs, .. } => {
                let received = returned.get(&(id as ValueId));
                for (_, input) in inputs {
                    if received.is_none_or(|&received| received && !own.contains(&*input)) {
                        replace(input);
                    }
                }
            }
            op => op.map_operands(|mut operand| {
                replace(&mut operand);
                operand
            }),
        }
    }
    for block in &mut function.blocks {
        let at = last(block);
        match &mut block.term {
            Terminator::TailCall { site, .. } => call(site, at, &mut replace),
            Terminator::Return { .. } | Terminator::Unrecovered { .. } => {}
            Terminator::IndirectJump { target, .. } => {
                replace(target);
            }
            term => term.map_operands(|mut operand| {
                replace(&mut operand);
                operand
            }),
        }
    }
    changed
}

/// The value of the register in front of all the kept calls that stand behind
/// each other, for each of them.
fn before_all(kept: &IdMap<ValueId, PutBack>) -> IdMap<ValueId, PutBack> {
    let mut found: IdMap<ValueId, PutBack> = IdMap::default();
    let mut way: Vec<ValueId> = Vec::new();
    for &last in kept.keys() {
        let mut id = last;
        let first = loop {
            if let Some(&first) = found.get(&id) {
                break first;
            }
            let before = kept[&id];
            way.push(id);
            if !kept.contains_key(&before.value) || way.len() > kept.len() {
                break before;
            }
            id = before.value;
        };
        found.extend(way.drain(..).map(|id| (id, first)));
    }
    found
}

/// The joins whose value goes to a return and nowhere else, each with whether
/// `register` is as the function received it on a path to it.
fn joins_returned(function: &Function, register: &str) -> IdMap<ValueId, bool> {
    let mut found: IdSet<ValueId> = IdSet::default();
    let mut work: Vec<ValueId> = Vec::new();
    for block in &function.blocks {
        if let Terminator::Return { values, .. } = &block.term {
            work.extend(values.iter().map(|&(_, value)| value));
        }
    }
    while let Some(id) = work.pop() {
        if let Op::Phi { inputs, .. } = &function.value(id).op
            && found.insert(id)
        {
            work.extend(inputs.iter().map(|&(_, input)| input));
        }
    }
    let takers = Takers::new(function);
    loop {
        let alone = |&id: &ValueId| {
            takers.values.of(id).iter().all(|user| found.contains(user))
                && takers.ends.of(id).iter().all(|&block| {
                    let term = &function.blocks[block as usize].term;
                    matches!(term, Terminator::Return { target, .. } if *target != Some(id))
                })
        };
        let left: IdSet<ValueId> = found.iter().copied().filter(alone).collect();
        if left.len() == found.len() {
            break;
        }
        found = left;
    }
    let received = |join: ValueId| {
        let mut seen: Vec<ValueId> = Vec::new();
        let mut work = vec![join];
        while let Some(id) = work.pop() {
            if seen.contains(&id) || seen.len() == Goes::MOST {
                continue;
            }
            seen.push(id);
            match &function.value(id).op {
                Op::Phi { inputs, .. } => work.extend(inputs.iter().map(|&(_, input)| input)),
                Op::LiveIn(var) if function.var_is(*var, register) => return true,
                _ => {}
            }
        }
        false
    };
    found.iter().map(|&join| (join, received(join))).collect()
}

/// Whether `register` behind the call that left `value` is, on every path, as
/// the function received it.
fn is_received(
    function: &Function,
    value: ValueId,
    kept: &IdMap<ValueId, PutBack>,
    register: &str,
) -> bool {
    let mut seen: Vec<ValueId> = Vec::new();
    let mut work = vec![value];
    while let Some(id) = work.pop() {
        if seen.contains(&id) {
            continue;
        }
        if seen.len() == Goes::MOST {
            return false;
        }
        seen.push(id);
        match &function.value(id).op {
            Op::Phi { inputs, .. } => work.extend(inputs.iter().map(|&(_, input)| input)),
            Op::LiveIn(var) if function.var_is(*var, register) => {}
            _ => match kept.get(&id) {
                Some(before) => work.push(before.value),
                None => return false,
            },
        }
    }
    true
}

/// The call that `value` is a word of the result of, if that is one register
/// of a floating-point value in R0 and R1.
fn words_of(function: &Function, value: ValueId, callees: &dyn CalleeSource) -> Option<ValueId> {
    let Op::CallResult { call, .. } = function.value(value).op else {
        return None;
    };
    let Op::Call(site) = &function.value(call).op else {
        return None;
    };
    let Target::Direct { address } = site.target else {
        return None;
    };
    (float_result(address, site.convention, callees) == Some(Held::Words)).then_some(call)
}

/// The register pairs that pass 8 bytes under the base variant.
const PAIRS: [[&str; 2]; 2] = [["arm_r0", "arm_r1"], ["arm_r2", "arm_r3"]];

fn pair_at(function: &Function, site: &CallSite, pair: [&str; 2]) -> Option<[ValueId; 2]> {
    let [low, high] = pair.map(|root| {
        site.args.iter().find_map(|arg| {
            let ArgLoc::Register(var) = arg.loc;
            function.var_is(var, root).then_some(arg.value)
        })
    });
    Some([low?, high?])
}

/// Whether R0 and R1, and R2 and R3, hold both words of such a value at the
/// call `site`: then it takes both, or neither.
pub(super) fn passed_words(
    function: &Function,
    site: &CallSite,
    callees: &dyn CalleeSource,
) -> [bool; 2] {
    PAIRS.map(|pair| {
        pair_at(function, site, pair).is_some_and(|[low, high]| {
            low != high
                && words_of(function, high, callees).is_some_and(|call| {
                    words_of(function, low, callees) == Some(call)
                        && matches!(
                            function.value(low).op,
                            Op::CallResult {
                                loc: RetLoc::Integer(_),
                                ..
                            }
                        )
                        && matches!(
                            function.value(high).op,
                            Op::CallResult {
                                loc: RetLoc::Live(_),
                                ..
                            }
                        )
                })
        })
    })
}

/// Give the function a reason where the value of such a call goes and the
/// text does not show it: to a return ([`at_returns`]), to another call as an
/// argument, or by a tail call to the caller. An instruction that reads one
/// of the registers prints the unknown, which is a reason of its own.
///
/// Where R0 and R1 hold the value, the text shows them, and the call says how
/// many bits it takes R0 out of ([`RecoveredCall::float_bits`]). One reason is
/// left for a tail call and a return: the text shows R0 alone there, which is
/// half of a `double`. And the list of arguments of another call may not hold
/// a word that is in one of its registers.
pub(super) fn report(
    function: &mut Function,
    table: &mut CallTable,
    ir: &FunctionIr,
    callees: &dyn CalleeSource,
) {
    let mut floats: BTreeSet<InsnIx> = BTreeSet::new();
    let mut words: BTreeSet<InsnIx> = BTreeSet::new();
    let mut reasons: BTreeSet<(InsnIx, IssueKind)> = BTreeSet::new();
    // Whether the value is left in core registers: one variant of the
    // convention holds for the whole image.
    let mut core = false;
    // Every way out hands on what a call left in D0, and the text shows it.
    if function.float_tail.is_some() {
        return;
    }
    // The returns show a floating-point value, as the jumps do.
    let shown = function.blocks.iter().all(|block| match &block.term {
        Terminator::Return { values, .. } => emit::float_returned_lane(function, values).is_some(),
        _ => true,
    });
    for call in &mut table.calls {
        let Some(held) = call
            .target
            .and_then(|target| float_result(target, call.convention, callees))
        else {
            continue;
        };
        call.float_bits = match held {
            Held::Word => Some(32),
            Held::Words if !call.tail => Some(64),
            _ => None,
        };
        if held == Held::Word {
            continue;
        }
        if call.tail {
            if shown && !function.float_tails.is_empty() {
                continue;
            }
            call.float_result = true;
            reasons.insert((call.instruction, IssueKind::FloatReturnNotRendered));
        } else {
            core = call.convention == Some(CallConvention::Aapcs32);
            floats.insert(call.instruction);
            if held == Held::Words {
                words.insert(call.instruction);
            }
        }
    }
    if !floats.is_empty() {
        let mut left = left_values(function, &floats, core);
        shown_values(function, table, &words, &mut left);
        // The hard-float variant leaves nothing in core registers, where
        // another call would look for its arguments.
        let blocks = if core { &function.blocks[..] } else { &[] };
        for (index, block) in blocks.iter().enumerate() {
            for &id in &block.body {
                if let Op::Call(site) = &function.value(id).op
                    && let Some(call) = table.of_value(id)
                    && takes_float(function, site, call, callees, &left)
                {
                    reasons.insert((call.instruction, IssueKind::FloatCallArgumentNotRendered));
                }
            }
            if let Terminator::TailCall { site, .. } = &block.term
                && let Some(call) = table.of_block(index as BlockId)
                && takes_float(function, site, call, callees, &left)
            {
                reasons.insert((call.instruction, IssueKind::FloatCallArgumentNotRendered));
            }
        }
        // R1 is no part of the result of a function that returns such a value
        // whole: one that returns the high word has moved it to R0 for that.
        left.retain(|_, (from, cause)| {
            !(words.contains(cause) && function.var_is(*from, "arm_r1"))
        });
        let (returned, open) = at_returns(function, ir, &floats, &left, core);
        if core && returned.is_empty() && open.is_some() {
            leave_returns(function, &left);
        }
        for cause in returned {
            reasons.insert((cause, IssueKind::FloatReturnNotRendered));
        }
        let open = open.and_then(|(cause, integer)| {
            let shown = if integer {
                LeftFloat::Integer
            } else {
                LeftFloat::Used
            };
            Some((function.insns.get(cause as usize)?.address, shown))
        });
        function.float_result_left = open.or(function.float_result_left);
    }
    if reasons.is_empty() {
        return;
    }
    for (instruction, kind) in reasons {
        if let Some(insn) = function.insns.get(instruction as usize) {
            let address = insn.address;
            super::m68k_results::add_issue(function, kind, address);
        }
    }
    function
        .issues
        .sort_by_key(|issue| (issue.kind, issue.address));
}

/// Names what the text reads in D0 behind a call under the hard-float
/// convention as the result of that call, `__result_arm_d0()`, as
/// `call_results` does with the registers of the other conventions.
///
/// A compiler that has seen the code of a callee may keep a value of the caller
/// in D0 over the call (`second_registers` has this for R1). So the callee
/// decides ([`returns_in_d0`]): its declaration or its code says that it returns
/// a floating-point value, or no compiler can have seen its code and an
/// instruction reads D0 behind the call. Behind any other call the register
/// stays unknown, and the function partial.
///
/// A function returns one result. Where the text reads R0 behind the same call,
/// one of the two is a leftover, and the function is partial.
pub(super) fn name_results(function: &mut Function, table: &CallTable, callees: &dyn CalleeSource) {
    let mut left: Vec<(ValueId, VarId, InsnIx)> = Vec::new();
    for (id, value) in function.values.iter().enumerate() {
        if let Op::Unknown { var, cause } = value.op
            && value.bits == 64
            && function.var_is(var, "arm_d0")
            && function.origins.members(value.origin) == [cause]
        {
            left.push((id as ValueId, var, cause));
        }
    }
    if left.is_empty() {
        return;
    }
    let shown = real_uses(function, table, true);
    left.retain(|&(id, ..)| shown[id as usize]);
    if left.is_empty() {
        return;
    }
    let mut calls: IdMap<InsnIx, (ValueId, usize)> = IdMap::default();
    for (index, block) in function.blocks.iter().enumerate() {
        for &id in &block.body {
            let value = function.value(id);
            if matches!(value.op, Op::Call(_))
                && let [instruction] = function.origins.members(value.origin)
            {
                calls.insert(*instruction, (id, index));
            }
        }
    }
    let mut reads = None;
    let mut both = Vec::new();
    let mut named = Vec::new();
    for (id, var, cause) in left {
        let Some(&(call, block)) = calls.get(&cause) else {
            continue;
        };
        let Some(recovered) = table.of_value(call) else {
            continue;
        };
        if !returns_in_d0(recovered, callees).unwrap_or_else(|| {
            let reads = reads.get_or_insert_with(|| Shown::new(function, table, &shown));
            reads.read(id)
        }) {
            continue;
        }
        named.push((id, var, call, block));
        if recovered
            .result
            .is_some_and(|result| shown[result as usize])
            && let Some(insn) = function.insns.get(cause as usize)
        {
            both.push(insn.address);
        }
    }
    let mut changed = false;
    for (id, var, call, block) in named {
        changed |= super::call_results::make_result(function, block, call, id, var);
    }
    if changed {
        function.recount();
    }
    if both.is_empty() {
        return;
    }
    for address in both {
        super::m68k_results::add_issue(function, IssueKind::BothResultsRead, address);
    }
    function
        .issues
        .sort_by_key(|issue| (issue.kind, issue.address));
}

/// Gives the function a reason at each call under the hard-float convention of
/// an import that is declared with a floating-point parameter, where the text
/// shows no floating-point argument: `sin(f(x))` leaves the value in D0 between
/// the calls, and the text shows R0. A jump whose text says that it hands on
/// what the function received needs none.
pub(super) fn report_hidden_arguments(
    function: &mut Function,
    table: &CallTable,
    callees: &dyn CalleeSource,
) {
    let hidden = |call: &&RecoveredCall| {
        call.convention == Some(CallConvention::Aapcs32Vfp)
            && call.args.iter().all(|arg| arg.float.is_none())
            && !(call.tail && call.args.is_empty())
            && call
                .target
                .and_then(|target| callees.pe32_import_thunk(target))
                .and_then(|import| import.name)
                .and_then(|name| protos::lookup(Family::Posix, None, &name))
                .is_some_and(|found| {
                    calls::arm::declared(found.prototype, AbiId::Aapcs32Vfp).is_some()
                })
    };
    let mut changed = false;
    for call in table.calls.iter().filter(hidden) {
        if let Some(insn) = function.insns.get(call.instruction as usize) {
            let address = insn.address;
            let kind = IssueKind::FloatCallArgumentNotRendered;
            super::m68k_results::add_issue(function, kind, address);
            changed = true;
        }
    }
    if changed {
        function
            .issues
            .sort_by_key(|issue| (issue.kind, issue.address));
    }
}

/// Whether the callee of `call` returns a floating-point value in D0. `None`
/// where nothing says so and no compiler can have seen its code: a call through
/// a pointer, or of an import that nothing declares.
fn returns_in_d0(call: &RecoveredCall, callees: &dyn CalleeSource) -> Option<bool> {
    let convention = CallConvention::Aapcs32Vfp;
    if call.convention != Some(convention) {
        return Some(false);
    }
    let Some(target) = call.target else {
        return (call.kind != CalleeKind::Indirect).then_some(false);
    };
    if is_run_time_helper(target, callees) {
        return Some(false);
    }
    if float_result(target, call.convention, callees).is_some()
        || callees
            .vector_argument_reads(target, convention)
            .is_some_and(|reads| reads.result.floating())
    {
        return Some(true);
    }
    let undeclared = callees.pe32_import_thunk(target).is_some()
        && callees.prototype(&Callee::Address(target)).is_none();
    (!undeclared).then_some(false)
}

/// Whether the function at `address`, an import or one of the image's own, has the
/// name of a helper of the run-time ABI. Those follow the base convention in
/// hard-float code too (AAPCS32, 6.1.2.3): `__aeabi_l2d` returns its `double` in
/// R0 and R1, and what it leaves in D0 is a leftover.
fn is_run_time_helper(address: u64, callees: &dyn CalleeSource) -> bool {
    let import = callees.pe32_import_thunk(address);
    let name = import
        .and_then(|import| import.name)
        .or_else(|| callees.name(address));
    name.is_some_and(|name| name.starts_with("__aeabi_"))
}

/// Whether what the instruction `cause` left in D0 under the hard-float
/// convention may be a result: not where it calls a function whose declaration
/// says that it returns none there, or whose code neither takes a value there nor
/// leaves one. One that takes a value may hand it back as it is.
pub(super) fn may_leave_result(
    function: &Function,
    cause: InsnIx,
    callees: &dyn CalleeSource,
) -> bool {
    let site = function.values.iter().find_map(|value| match &value.op {
        Op::Call(site) if function.origins.members(value.origin).first() == Some(&cause) => {
            Some(site)
        }
        _ => None,
    });
    let Some(Target::Direct { address }) = site.map(|site| &site.target) else {
        return true;
    };
    let callee = Callee::Address(*address);
    if callees.returns_void(&callee)
        || callees.declared_void(&callee)
        || is_run_time_helper(*address, callees)
    {
        return false;
    }
    if let Some(row) = callees
        .prototype(&callee)
        .and_then(|prototype| protos::by_row_id(protos::RowId(prototype.row)))
    {
        return held(row.return_type()).is_some();
    }
    callees
        .vector_argument_reads(*address, CallConvention::Aapcs32Vfp)
        .is_none_or(|reads| reads.result != FloatResult::No || reads.read & 1 != 0)
}

/// What the text of a function reads. The condition of a branch is a value like
/// the others, whether or not a block lists it.
#[derive(Default)]
struct Shown {
    /// The values an instruction or a condition reads.
    read: IdSet<ValueId>,
    /// The joins and the copies of a part each value is in.
    parts: IdMap<ValueId, Vec<ValueId>>,
}

impl Shown {
    fn new(function: &Function, table: &CallTable, shown: &[bool]) -> Self {
        let mut found = Self::default();
        let mut operands = Vec::new();
        for (id, value) in function
            .values
            .iter()
            .enumerate()
            .filter(|&(id, _)| shown[id])
        {
            let id = id as ValueId;
            match value.op {
                Op::Call(_) => {}
                Op::Phi { .. }
                | Op::Select { .. }
                | Op::Ext { .. }
                | Op::Extract { .. }
                | Op::Insert { .. } => value.op.for_each_operand(|operand| {
                    found.parts.entry(operand).or_default().push(id);
                }),
                _ => {
                    emit::printed_operands(function, table, id, &mut operands);
                    found.read.extend(operands.iter().copied());
                }
            }
        }
        for (index, block) in function.blocks.iter().enumerate() {
            if matches!(
                block.term,
                Terminator::TailCall { .. } | Terminator::Return { .. }
            ) {
                continue;
            }
            emit::terminator_operands(function, table, index as u32, &mut operands);
            found.read.extend(operands.iter().copied());
        }
        found
    }

    /// Whether an instruction or a condition of the text takes `value`, on some
    /// path. A list of arguments is not one, and a copy of a part of it decides
    /// nothing.
    fn read(&self, value: ValueId) -> bool {
        let mut seen: IdSet<ValueId> = IdSet::default();
        let mut work = vec![value];
        while let Some(id) = work.pop() {
            if self.read.contains(&id) {
                return true;
            }
            let parts = self.parts.get(&id).into_iter().flatten();
            work.extend(parts.filter(|&&part| seen.insert(part)));
        }
        false
    }
}

/// Take the values `left` out of the returns. Under the base variant R0 holds
/// one word of a `double` there: a function that returns the value returns both,
/// and one that does not returns nothing. Where that is not decided, neither
/// reading has the one word as the result.
fn leave_returns(function: &mut Function, left: &IdMap<ValueId, (VarId, InsnIx)>) {
    for block in &mut function.blocks {
        if let Terminator::Return { values, .. } = &mut block.term {
            values.retain(|(loc, value)| {
                !(matches!(loc, RetLoc::Integer(_)) && left.contains_key(value))
            });
        }
    }
    function.recount();
}

/// The calls among `floats` whose value the function returns and no return
/// names, and the first one of which that is not decided, with whether the text
/// shows an integer as the result instead.
///
/// Both have their value in the result register at a return: R0 under the
/// base variant, D0 under the hard-float one, where R0 and R1 say nothing.
///
/// - The function returns a floating-point value where it puts one in that
///   register for a return, or shows one at another return: all the calls are
///   returned.
/// - Nothing uses the value: the return is the one place it can go.
/// - The function keeps the value in memory: that explains the call, and the
///   register may hold a leftover. Not decided. Under the base variant an
///   instruction that takes the words apart is no such use (arithmetic is
///   a call there, which overwrites R0); under the hard-float one every
///   instruction that reads D0 is.
///
/// Under the hard-float variant a function that returns an integer has none
/// in D0. It returns one where it puts a value in R0 that nothing else reads.
/// A value that the code reads as well may be a leftover, as the address of
/// `calls` is in `void f(s) { stored = atof(s); calls++; }`: the text shows it
/// as the result, and that is not decided ([`settle_beside_integer`]). Both
/// rules end where the function puts a value in D0 for a return.
fn at_returns(
    function: &Function,
    ir: &FunctionIr,
    floats: &BTreeSet<InsnIx>,
    left: &IdMap<ValueId, (VarId, InsnIx)>,
    core: bool,
) -> (BTreeSet<InsnIx>, Option<(InsnIx, bool)>) {
    let mut reached: BTreeSet<InsnIx> = BTreeSet::new();
    // A jump that hands one on shows it.
    let (mut integer, mut float) = (false, !core && !function.float_tails.is_empty());
    for block in &function.blocks {
        let Terminator::Return { values, .. } = &block.term else {
            continue;
        };
        let mut named = None;
        match emit::returned_at(function, values) {
            Some((RetLoc::Vector(_), value)) => (float, named) = (true, Some(value)),
            // The low word of such a value is no integer result.
            Some((_, value)) if core && left.contains_key(&value) => {}
            Some(_) => integer = true,
            None => {}
        }
        for (loc, value) in values {
            let result = if core {
                matches!(loc, RetLoc::Integer(_))
            } else {
                function.var_is(loc.var(), "arm_d0")
            };
            if result
                && named != Some(*value)
                && let Some(&(_, cause)) = left.get(value)
            {
                reached.insert(cause);
            }
        }
    }
    let (shown, root) = if core {
        (integer, "arm_r0")
    } else {
        (float, "arm_d0")
    };
    let placed = shared_results::written_unread(ir, root, true);
    if !core {
        if placed != Some(true) && shared_results::written_unread(ir, "arm_r0", true) == Some(true)
        {
            return (BTreeSet::new(), None);
        }
        // The builder makes no value of a D0 that nothing reads.
        let last = shared_results::calls_before_returns(ir, "arm_d0");
        reached.extend(floats.iter().copied().filter(|&cause| {
            function
                .insns
                .get(cause as usize)
                .is_some_and(|insn| last.contains(&insn.address))
        }));
        if integer && !shown && placed != Some(true) {
            let first = reached.first().map(|&cause| (cause, true));
            return (BTreeSet::new(), first);
        }
    }
    if reached.is_empty() || shown || placed != Some(false) {
        return (reached, None);
    }
    let used = uses(function, left);
    let (open, returned): (BTreeSet<_>, BTreeSet<_>) =
        reached
            .into_iter()
            .partition(|cause| match used.get(cause) {
                Some(&stored_only) => stored_only || !core,
                None => false,
            });
    (returned, open.first().map(|&cause| (cause, false)))
}

/// The calls whose value an instruction uses, each with whether all of these
/// uses are stores outside the function's own frame. A store in the frame is
/// a local variable and no use; what becomes of a value that another call may
/// take is [`takes_float`]'s question.
fn uses(function: &Function, left: &IdMap<ValueId, (VarId, InsnIx)>) -> BTreeMap<InsnIx, bool> {
    let users = Users::new(function);
    let stack = calls::stack_pointer(CallConvention::Aapcs32)
        .and_then(|root| (0..function.vars.len() as VarId).find(|&var| function.var_is(var, root)));
    let mut found: BTreeMap<InsnIx, bool> = BTreeMap::new();
    let mut work: Vec<(ValueId, InsnIx)> =
        left.iter().map(|(&id, &(_, cause))| (id, cause)).collect();
    work.sort_unstable();
    let mut seen: IdSet<ValueId> = left.keys().copied().collect();
    while let Some((id, cause)) = work.pop() {
        for &user in users.of(id) {
            let value = function.value(user);
            let stored = match value.op {
                Op::Call(_) => continue,
                Op::Store { addr, .. } if addr != id => {
                    if stack.is_some_and(|sp| calls::sp_entry_offset(function, addr, sp).is_some())
                    {
                        continue;
                    }
                    true
                }
                _ if value.uses == 0 => continue,
                // The same bits in another place: `vmov d16, r0, r1`.
                Op::Phi { .. }
                | Op::Ext { .. }
                | Op::Extract { .. }
                | Op::Insert { .. }
                | Op::Bin(BinaryOp::Or | BinaryOp::ShiftLeft, ..) => {
                    if seen.insert(user) {
                        work.push((user, cause));
                    }
                    continue;
                }
                Op::Select { c, .. } if c != id => {
                    if seen.insert(user) {
                        work.push((user, cause));
                    }
                    continue;
                }
                _ => false,
            };
            found
                .entry(cause)
                .and_modify(|only| *only &= stored)
                .or_insert(stored);
        }
    }
    for block in &function.blocks {
        // A branch or a switch on such a value.
        if matches!(
            block.term,
            Terminator::Branch { .. } | Terminator::Switch { .. }
        ) {
            block.term.for_each_operand(|operand| {
                if let Some(&(_, cause)) = left.get(&operand) {
                    found.insert(cause, false);
                }
            });
        }
    }
    found
}

/// The values that hold what one of the calls `floats` left in its result
/// registers, on some path at least, each with that register and the call:
/// R0 and R1, or D0 where the value is not in core registers.
fn left_values(
    function: &Function,
    floats: &BTreeSet<InsnIx>,
    core: bool,
) -> IdMap<ValueId, (VarId, InsnIx)> {
    let registers: &[&str] = if core {
        &["arm_r0", "arm_r1"]
    } else {
        &["arm_d0"]
    };
    let mut left: IdMap<ValueId, (VarId, InsnIx)> = IdMap::default();
    let mut work = Vec::new();
    for (id, value) in function.values.iter().enumerate() {
        if let Op::Unknown { var, cause } = value.op
            && floats.contains(&cause)
            && registers.iter().any(|root| function.var_is(var, root))
        {
            left.insert(id as ValueId, (var, cause));
            work.push(id as ValueId);
        }
    }
    join(function, work, &mut left);
    left
}

/// Add to `left` the values that take one of `work` where paths join.
fn join(function: &Function, mut work: Vec<ValueId>, left: &mut IdMap<ValueId, (VarId, InsnIx)>) {
    let mut joins: IdMap<ValueId, Vec<ValueId>> = IdMap::default();
    for &phi in function.blocks.iter().flat_map(|block| &block.phis) {
        if let Op::Phi { inputs, .. } = &function.value(phi).op {
            for &(_, input) in inputs {
                joins.entry(input).or_default().push(phi);
            }
        }
    }
    while let Some(id) = work.pop() {
        let from = left[&id];
        for &phi in joins.get(&id).map_or(&[][..], Vec::as_slice) {
            if !left.contains_key(&phi) {
                left.insert(phi, from);
                work.push(phi);
            }
        }
    }
}

/// Add to `left` the values that hold what one of the calls `words` left in R0
/// and R1 and the text shows, on some path at least.
fn shown_values(
    function: &Function,
    table: &CallTable,
    words: &BTreeSet<InsnIx>,
    left: &mut IdMap<ValueId, (VarId, InsnIx)>,
) {
    if words.is_empty() {
        return;
    }
    let mut work = Vec::new();
    for (id, value) in function.values.iter().enumerate() {
        if let Op::CallResult {
            call,
            loc: RetLoc::Integer(var) | RetLoc::Live(var),
        } = value.op
            && let Some(call) = table.of_value(call)
            && words.contains(&call.instruction)
        {
            left.insert(id as ValueId, (var, call.instruction));
            work.push(id as ValueId);
        }
    }
    join(function, work, left);
}

/// Whether `call` may take such a value as an argument that its list does not
/// show. A register the earlier call left as it is proves none beyond the
/// first: a callee of one parameter leaves R1 alone.
fn takes_float(
    function: &Function,
    site: &CallSite,
    call: &RecoveredCall,
    callees: &dyn CalleeSource,
    left: &IdMap<ValueId, (VarId, InsnIx)>,
) -> bool {
    let Some(convention) = site.convention else {
        return false;
    };
    let declared = call
        .target
        .and_then(|target| callees.prototype(&Callee::Address(target)))
        .filter(|prototype| !prototype.variadic)
        .map(|prototype| usize::from(prototype.parameters));
    calls::argument_registers(convention)
        .iter()
        .enumerate()
        .any(|(position, root)| {
            let Some((register, value)) = site.args.iter().find_map(|arg| {
                let ArgLoc::Register(var) = arg.loc;
                function.var_is(var, root).then_some((var, arg.value))
            }) else {
                return false;
            };
            let Some(&(from, _)) = left.get(&value) else {
                return false;
            };
            if call
                .args
                .iter()
                .any(|arg| !arg.unknown && arg.place == ArgPlace::Register(register))
            {
                return false;
            }
            match declared {
                Some(count) => position < count,
                None => from != register || position == 0 && call.arity != Source::Summary,
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_floating_point_results() {
        for (name, held) in [
            ("atof", Held::Words),
            ("strtod", Held::Words),
            ("strtold", Held::Words),
            ("sin", Held::Words),
            ("strtof", Held::Word),
            ("powf", Held::Word),
            ("cexp", Held::Elsewhere),
        ] {
            assert_eq!(declared_float(name), Some(held), "{name}");
        }
        for name in ["atoi", "atoll", "strlen", "div", "inet_makeaddr", "free"] {
            assert_eq!(declared_float(name), None, "{name}");
        }
        assert_eq!(declared_float("private_import"), None);
    }

    /// The run-time helpers and the variadic functions return in R0 and R1 in
    /// hard-float code, too. A row for one of them decides here.
    #[test]
    fn no_function_of_the_base_standard_is_taken_for_a_hard_float_one() {
        for name in ["__aeabi_dadd", "__aeabi_l2d", "__aeabi_ui2f", "__aeabi_d2f"] {
            assert_eq!(declared_float(name), None, "{name}");
        }
        for prototype in Family::Posix.table().prototypes() {
            assert!(
                !prototype.is_variadic() || held(prototype.return_type()).is_none(),
                "{} returns in R0 and R1 under both variants",
                prototype.symbol()
            );
        }
    }

    /// A new row of the table may return a structure that holds a
    /// floating-point value: whoever adds one decides here.
    #[test]
    fn every_aggregate_the_table_returns_is_classified() {
        for prototype in Family::Posix.table().prototypes() {
            if let TypeKind::Struct(tag) | TypeKind::Union(tag) =
                prototype.return_type().resolved().kind()
            {
                let symbol = prototype.symbol();
                assert!(
                    AGGREGATES_WITHOUT_FLOATS.contains(&tag),
                    "{symbol} returns {tag}: does it hold a float?"
                );
            }
        }
    }
}
