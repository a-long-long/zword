//! The floating-point arguments of an AArch64 (Go's included) or hard-float
//! ARM32 call (semantic profile bit 60, `PassSet::OUTPUTS_025_LATER`).
//!
//! These conventions number their vector argument registers by value class,
//! so a call's integer arguments say nothing about them, and the recovery
//! before this layer showed none. A register is shown as an argument on the
//! callee's evidence, never because it merely holds something:
//!
//! - a declaration (a library function an import binds): every parameter,
//!   in the order declared, where the procedure call standard puts it;
//! - a printf-style callee under the standard AAPCS64: the floating-point
//!   conversions of its constant format string, in V0 on. Apple passes
//!   every variadic argument in a stack slot of its own, in order, and the
//!   format string gives their number. Microsoft and AAPCS32 pass variadic
//!   floating-point arguments in the core registers, where they are among
//!   the integer arguments;
//! - otherwise what the callee's own body reads (`arm_vectors::Reads`),
//!   after the integer arguments, in register order, which is the order of
//!   the callee's own header.
//!
//! A register the function wrote for the call and that no evidence rules in
//! is shown as `Low` (`/*?*/`). Where the callee may take one the text
//! cannot show, or shows only so, the call is [`Outcome::Open`]: the text
//! says that arguments may be missing and the function is not complete.

use std::collections::BTreeMap;

use super::super::abi::Place;
use super::super::arm_vectors::{
    FloatResult, Reads, SiteState, at_calls, registers, registers_of, slots_of, without_gaps,
};
use super::super::protos;
use super::*;

/// What the text of a call says about its floating-point arguments.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Nothing was asked, or nothing is known and the function set none:
    /// `xmm_results` decides.
    #[default]
    Unasked,
    /// Every argument the callee takes is shown.
    Placed,
    /// The same, but an earlier call left one of them, and nothing has said
    /// yet that it is the result of that call
    /// (`arm32_float_results::name_results`). [`settle`] looks again.
    Unnamed,
    /// The callee may take one the text does not show, or marks.
    Open,
}

/// The layer's facts about one function.
#[derive(Debug, Clone)]
pub(crate) struct ArmFloats {
    pub abi: AbiId,
    pub states: BTreeMap<u64, SiteState>,
    /// Under System V AMD64, what the callee of a call without a
    /// declaration reads (`x64::callee_sites`).
    pub called: BTreeMap<u64, Reads>,
}

impl ArmFloats {
    pub(crate) const fn convention(&self) -> CallConvention {
        match self.abi {
            AbiId::Aapcs32Vfp => CallConvention::Aapcs32Vfp,
            AbiId::GoInternalArm64 => CallConvention::GoInternalArm64,
            AbiId::SysvAmd64 => CallConvention::SysvAmd64,
            _ => CallConvention::Aapcs64,
        }
    }

    const fn vfp(&self) -> bool {
        matches!(self.abi, AbiId::Aapcs32Vfp)
    }

    /// Go's functions have no declaration here: a C function of that name is
    /// another one.
    const fn declares(&self) -> bool {
        !matches!(self.abi, AbiId::GoInternalArm64)
    }

    /// Whether a variadic function takes its floating-point arguments in the
    /// core registers, by position.
    pub(super) const fn variadic_by_position(&self) -> bool {
        matches!(self.abi, AbiId::Aapcs64Windows)
    }

    /// Whether every variable argument is on the stack.
    pub(super) const fn variadic_on_stack(&self) -> bool {
        matches!(self.abi, AbiId::Aapcs64Darwin)
    }
}

/// The platform conventions this layer knows.
pub(crate) const ABIS: [AbiId; 4] = [
    AbiId::Aapcs64,
    AbiId::Aapcs64Darwin,
    AbiId::Aapcs64Windows,
    AbiId::Aapcs32Vfp,
];

/// Where a declaration puts one parameter, or one member of a homogeneous
/// floating-point aggregate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Piece {
    /// The core register at this position.
    Core(usize),
    /// The first argument slot (`arm_vectors`) and what it holds.
    Vector(usize, FloatLane),
    /// On the stack, or in a place this layer does not follow.
    Elsewhere,
}

fn vector_piece(name: &str, bytes: u8, vfp: bool) -> Option<Piece> {
    let lane = FloatLane::of_bits(u16::from(bytes) * 8)?;
    let (file, number) = name.split_at_checked(1)?;
    let number: usize = number.parse().ok()?;
    match (vfp, file) {
        (false, "v") if number < 8 => Some(Piece::Vector(number, lane)),
        (true, "s") if number < 16 && lane == FloatLane::Float => Some(Piece::Vector(number, lane)),
        (true, "d") if number < 8 && lane == FloatLane::Double => {
            Some(Piece::Vector(number * 2, lane))
        }
        _ => None,
    }
}

/// The places of the parameters of `row`; `None` where one is not certain.
fn pieces(row: protos::Prototype, abi: AbiId) -> Option<Vec<Piece>> {
    use super::super::abi::ParamKind;
    if row.is_unprototyped() {
        return None;
    }
    let assignment = row.assign(abi)?;
    let kinds = row.param_kinds(abi.model().data_model);
    if assignment.status != super::super::abi::AssignStatus::Complete
        || kinds.len() != assignment.params.len()
        || kinds.len() > usize::from(u8::MAX)
    {
        return None;
    }
    let core = argument_registers(CallConvention::Aapcs64);
    let core32 = argument_registers(CallConvention::Aapcs32);
    let vfp = abi == AbiId::Aapcs32Vfp;
    let mut found = Vec::with_capacity(kinds.len());
    for (kind, loc) in kinds.iter().zip(&assignment.params) {
        if !loc.certain {
            return None;
        }
        let bytes = match *kind {
            ParamKind::Float { bytes } => bytes,
            ParamKind::LongDouble if abi != AbiId::Aapcs64 => 8,
            ParamKind::Aggregate(aggregate) => match aggregate.composition {
                super::super::abi::Composition::HomogeneousFloat { member_bytes, .. } => {
                    member_bytes
                }
                _ => 0,
            },
            _ => 0,
        };
        match &loc.place {
            Place::Regs(list) if !list.is_empty() => {
                for name in list.as_slice() {
                    let piece = if bytes == 0 {
                        let names = if vfp { core32 } else { core };
                        let position = names.iter().position(|root| {
                            root == name || vfp && root.strip_prefix("arm_") == Some(name)
                        });
                        position.map_or(Piece::Elsewhere, Piece::Core)
                    } else {
                        vector_piece(name, bytes, vfp).unwrap_or(Piece::Elsewhere)
                    };
                    found.push(piece);
                }
            }
            _ => found.push(Piece::Elsewhere),
        }
    }
    Some(found)
}

/// The platform convention of an ARM image: the hard-float AAPCS32 only
/// where the image declares it.
pub(crate) fn platform(format: &str, architecture: &str, hard_float: bool) -> Option<AbiId> {
    match architecture {
        "arm" => hard_float.then_some(AbiId::Aapcs32Vfp),
        _ => AbiId::default_for(format, architecture).filter(|abi| {
            matches!(
                abi,
                AbiId::Aapcs64 | AbiId::Aapcs64Darwin | AbiId::Aapcs64Windows
            )
        }),
    }
}

/// `prototype` in the terms of call recovery when it names a parameter
/// passed in a vector register under `abi` (`CalleeSource::fixed_prototype`).
pub(crate) fn declared(prototype: protos::Prototype, abi: AbiId) -> Option<Prototype> {
    if prototype.is_variadic() {
        return None;
    }
    let pieces = pieces(prototype, abi)?;
    pieces
        .iter()
        .any(|piece| matches!(piece, Piece::Vector(..)))
        .then(|| Prototype {
            parameters: pieces.len() as u8,
            variadic: false,
            row: prototype.row_id().0,
        })
}

/// `prototype` in the words of the base AAPCS32, which passes a number in the
/// core registers: the parameters are its words, in R0 to R3 and then on the
/// stack (`CalleeSource::fixed_prototype`). Only a declaration with a number:
/// the others are `CalleeSource::prototype`'s. `None` where a word between
/// them is empty, as R1 is between an `int` and a `double`, and where a
/// variable part follows.
pub(crate) fn core_words(prototype: protos::Prototype) -> Option<Prototype> {
    use super::super::abi::{AssignStatus, ParamKind};
    let model = AbiId::Aapcs32.model();
    let number = |kind: &ParamKind| matches!(kind, ParamKind::Float { .. } | ParamKind::LongDouble);
    if prototype.is_unprototyped()
        || prototype.is_variadic()
        || !prototype.param_kinds(model.data_model).iter().any(number)
    {
        return None;
    }
    let assignment = prototype.assign(AbiId::Aapcs32)?;
    if assignment.status != AssignStatus::Complete {
        return None;
    }
    let mut words = 0;
    for loc in &assignment.params {
        match &loc.place {
            Place::Regs(list) if loc.certain => {
                for name in list.as_slice() {
                    if model.int_args.get(words) != Some(name) {
                        return None;
                    }
                    words += 1;
                }
            }
            Place::Stack(slot) if loc.certain => {
                let first = words.checked_sub(model.int_args.len())?;
                if usize::try_from(slot.call_sp_offset).ok()? != first * 4 {
                    return None;
                }
                words += slot.bytes.div_ceil(4) as usize;
            }
            _ => return None,
        }
    }
    Some(Prototype {
        parameters: u8::try_from(words).ok()?,
        variadic: false,
        row: prototype.row_id().0,
    })
}

/// The argument slots a declared library function reads, for a function
/// that hands its own arguments on to it (`arm_vectors::resolve`).
pub(crate) fn declared_reads(prototype: Prototype, abi: AbiId) -> Option<Reads> {
    let row = protos::by_row_id(protos::RowId(prototype.row))?;
    let vfp = abi == AbiId::Aapcs32Vfp;
    let mut reads = Reads {
        result: declared_result(row, abi),
        ..Reads::default()
    };
    for piece in pieces(row, abi)? {
        if let Piece::Vector(slot, lane) = piece {
            reads.read |= lane_slots(slot, lane, vfp);
            match lane {
                FloatLane::Double if vfp => reads.double |= 1 << (slot / 2),
                FloatLane::Double => reads.double |= 1 << slot,
                FloatLane::Float if !vfp => reads.single |= 1 << slot,
                _ => {}
            }
        }
    }
    if row.is_variadic() && abi == AbiId::Aapcs64 {
        reads.open = !reads.read & 0xff;
    }
    Some(reads)
}

/// What a declared function returns in the first vector registers: one
/// `float` or `double`, a complex number or structure of two, or something
/// this layer does not follow.
pub(super) fn declared_result(row: protos::Prototype, abi: AbiId) -> FloatResult {
    use super::super::abi::{Composition, ParamKind};
    match row.result_kinds(abi.model().data_model).as_slice() {
        [ParamKind::Float { bytes }] => {
            FloatLane::of_bits(u16::from(*bytes) * 8).map_or(FloatResult::Open, FloatResult::One)
        }
        [ParamKind::Aggregate(aggregate)] => match aggregate.composition {
            Composition::HomogeneousFloat { count: 2, .. } => FloatResult::Two,
            Composition::Integers => FloatResult::No,
            _ => FloatResult::Open,
        },
        [ParamKind::LongDouble | ParamKind::Unknown] => FloatResult::Open,
        _ => FloatResult::No,
    }
}

const fn lane_slots(slot: usize, lane: FloatLane, vfp: bool) -> u16 {
    if vfp && matches!(lane, FloatLane::Double) {
        3 << slot
    } else {
        1 << slot
    }
}

/// The slots of a site the function wrote and nothing read since, which were
/// written for the call, and those that may have been. What an earlier call
/// left on another path is no argument, except in the first register, and
/// there only a floating-point result of that call.
pub(super) fn written_for(
    state: &SiteState,
    convention: CallConvention,
    callees: &dyn CalleeSource,
) -> (u16, u16) {
    let result = |to| returns_float(callees, to, convention);
    let written = state.written & !state.mixed & !state.read;
    let first = state.mixed & !state.read & 1;
    match state.left {
        _ if first == 0 => (written, 0),
        None => (written, first),
        Some(to) if result(to) => (written | first, 0),
        Some(_) => (written, 0),
    }
}

/// The slots of a site that hold something the callee may take and the text
/// cannot say whether it does: of those `strong` names, which the callee's
/// body leaves open, what the function wrote, its own parameters where it
/// read them, and what an earlier call left. `doubtful` is the second
/// answer of [`written_for`]. Bytes a register only carries from one place
/// in memory to another say nothing: `ldp q0, q1, [x1]; stp q0, q1, [sp];
/// bl f` copies a structure in front of the call. Nor does [`scratch`].
pub(super) fn unsettled(
    state: &SiteState,
    strong: u16,
    doubtful: u16,
    convention: CallConvention,
    callees: &dyn CalleeSource,
) -> u16 {
    // The result of the call before it, which nothing else has used, may be
    // one in `f(g(x))`.
    let left = state
        .left
        .filter(|_| strong & 1 != 0)
        .is_some_and(|to| returns_float(callees, to, convention));
    let written = state.written & !state.mixed & !state.carried & !scratch(state, convention);
    strong & (written | state.entry & state.read | doubtful | u16::from(left))
}

/// The slots of D4 to D7 that the function wrote and read again, under the
/// hard-float AAPCS32, where it left D0 to D3 alone, neither written nor read
/// since it was entered or since its last call: `vmov.f64 d7, #2.0; vstr d7,
/// [sp]; bl f`. A callee that takes one of them takes D0 to D3 as well, so the
/// function would hand on four numbers it received and never looks at.
/// Compilers use D7 and those below it as scratch.
fn scratch(state: &SiteState, convention: CallConvention) -> u16 {
    const LOW: u16 = 0x00ff;
    let used = state.written | state.read;
    if convention == CallConvention::Aapcs32Vfp && used & LOW == 0 {
        state.read & !LOW
    } else {
        0
    }
}

/// The calls and outward jumps of `ir` with what their argument slots hold,
/// and, in `sites`, the registers the builder keeps at each: those the
/// function wrote, and those the callee's evidence says it reads, also when
/// they are unknown.
pub(crate) fn sites(
    ir: &FunctionIr,
    abi: AbiId,
    callees: &dyn CalleeSource,
    sites: &mut super::super::xmm_results::Sites,
) -> Option<ArmFloats> {
    let mut plan = ArmFloats {
        abi,
        states: BTreeMap::new(),
        called: BTreeMap::new(),
    };
    let vfp = plan.vfp();
    let convention = plan.convention();
    plan.states = at_calls(ir, convention)?;
    let instructions = ir.blocks.iter().flat_map(|block| {
        let all = block.instructions.as_slice();
        all.iter().enumerate().map(|(at, this)| (&all[..at], this))
    });
    for (before, instruction) in instructions {
        let Some(state) = plan.states.get(&instruction.address) else {
            continue;
        };
        let direct = instruction.effects.iter().find_map(|effect| match effect {
            Effect::Call { target, .. }
            | Effect::AbiCall { target, .. }
            | Effect::Branch { target, .. } => match target {
                ControlTarget::Direct { address } => Some(*address),
                ControlTarget::Indirect { .. } => None,
            },
            _ => None,
        });
        // A call through an import slot, and the jump of an import stub.
        let imported = instruction.pe_import.as_ref().map(|import| Callee::Import {
            library: &import.target.library.text,
            name: import.target.name.as_ref().map(|name| name.text.as_str()),
            ordinal: import.target.ordinal,
        });
        let needed = imported
            .or(direct.map(Callee::Address))
            .map_or(0, |callee| {
                let fixed = callees.fixed_prototype(&callee, None);
                match fixed.filter(|_| plan.declares()) {
                    Some(prototype) => declared_reads(prototype, abi).map_or(0, |reads| reads.read),
                    None if plan.declares() && callees.prototype(&callee).is_some() => 0,
                    None => direct
                        .filter(|&address| passes_floats(callees, address, convention))
                        .and_then(|address| callees.vector_argument_reads(address, convention))
                        .map_or(0, |reads| reads.read),
                }
            });
        // The constant format string of a variadic call asks for registers
        // the function received and does not touch.
        let needed = needed
            | direct
                .filter(|_| abi == AbiId::Aapcs64)
                .and_then(|address| {
                    formatted_registers(address, before, ir.schema_version, callees)
                })
                .map_or(0, |asked| received(asked, state));
        // A register below a used one is an argument too, whatever it holds.
        let (fresh, _) = written_for(state, convention, callees);
        let read = u16::from(registers_of(without_gaps(needed | fresh, vfp), vfp));
        let listed = state.written & !state.mixed | fresh;
        let mask = u16::from(registers_of(listed, vfp)) | read | read << 8;
        if mask != 0 {
            sites.needed.insert(instruction.address, mask);
        }
    }
    Some(plan)
}

/// Whether the function at `address` may take or return a floating-point value,
/// as far as that is cheaper to ask than what it takes.
pub(in super::super) fn passes_floats(
    callees: &dyn CalleeSource,
    address: u64,
    convention: CallConvention,
) -> bool {
    super::super::float_look::Code::of(convention).is_none()
        || callees.passes_floats(address, convention)
}

/// Whether the function at `address` returns a floating-point value.
pub(in super::super) fn returns_float(
    callees: &dyn CalleeSource,
    address: u64,
    convention: CallConvention,
) -> bool {
    passes_floats(callees, address, convention)
        && callees
            .vector_argument_reads(address, convention)
            .is_some_and(|reads| reads.result.floating())
}

/// The first `asked` vector registers, where each of them holds what the
/// function received or wrote itself; none where an earlier call or an
/// unmodeled instruction may have left one of them.
fn received(asked: usize, state: &SiteState) -> u16 {
    let asked = (1u16 << asked.min(8)) - 1;
    let known = state.entry | state.written & !state.mixed;
    if asked & !known == 0 { asked } else { 0 }
}

/// How many numbers a call of the printf-style function at `address` takes,
/// by the constant format string whose address the instructions `before` it
/// form.
fn formatted_registers(
    address: u64,
    before: &[InstructionIr],
    schema: u32,
    callees: &dyn CalleeSource,
) -> Option<usize> {
    let prototype = callees
        .prototype(&Callee::Address(address))
        .filter(|prototype| prototype.variadic)?;
    let family = format_family(&callees.name(address)?)?;
    let position = usize::from(prototype.parameters).checked_sub(1)?;
    let root = argument_registers(CallConvention::Aapcs64).get(position)?;
    let (text, wide) = callees.string_at(constant_in(root, before, schema)?)?;
    let (_, floats) = format_conversions(&text, family).filter(|_| !wide)?;
    Some(floats)
}

/// The address the core register `root` holds behind the instructions
/// `before` of one block: `adrp x0, page; add x0, x0, #low`, also through
/// other registers. `None` when anything else goes into it.
fn constant_in(root: &str, before: &[InstructionIr], schema: u32) -> Option<u64> {
    let register = |value: &IrValue| match value {
        IrValue::Read { location } => match location.as_ref() {
            Location::Register { slice } if slice.low_bit == 0 && slice.bits == 64 => {
                Some(slice.root.clone())
            }
            _ => None,
        },
        _ => None,
    };
    let (mut root, mut offset) = (crate::ir::RegisterName::from(root), 0u64);
    // The address is formed close to the call.
    for effect in before
        .iter()
        .rev()
        .take(64)
        .flat_map(|instruction| instruction.effects.iter().rev())
    {
        match effect {
            Effect::Write {
                destination: Location::Register { slice },
                value,
                ..
            } if slice.root == root => match value {
                _ if slice.low_bit != 0 || slice.bits != 64 => return None,
                IrValue::Constant { value, .. } => return Some(value.wrapping_add(offset)),
                IrValue::Address { address, .. } => {
                    return address
                        .absolute
                        .filter(|_| address.segment.is_none())
                        .map(|address| address.wrapping_add(offset));
                }
                IrValue::Binary {
                    op: BinaryOp::Add,
                    left,
                    right,
                    ..
                } => {
                    let IrValue::Constant { value, .. } = right.as_ref() else {
                        return None;
                    };
                    root = register(left)?;
                    offset = offset.wrapping_add(*value);
                }
                value => root = register(value)?,
            },
            Effect::Write { .. } => {}
            Effect::AbiCall { .. } | Effect::Call { .. } => return None,
            _ => {
                let kept = crate::ssa::effect_variables(effect, schema)
                    .or_else(|| super::super::ssa_build::registers_of(effect))
                    .is_some_and(|(_, written)| {
                        !written.iter().any(|variable| {
                            matches!(variable, Variable::Register { root: name } if **name == *root)
                        })
                    });
                if !kept {
                    return None;
                }
            }
        }
    }
    None
}

/// Give each register `needed` names that the function itself never does
/// its entry value at a jump out of the function (as
/// `x64::name_declared_inputs`).
pub(super) fn name_inputs(
    function: &mut Function,
    block: usize,
    needed: u8,
    convention: CallConvention,
    values: &mut Vec<(RetLoc, ValueId)>,
) {
    let Some(names) = registers(convention) else {
        return;
    };
    let bits = if convention == CallConvention::Aapcs32Vfp {
        64
    } else {
        128
    };
    for (index, root) in names.iter().enumerate().take(8) {
        if needed & (1 << index) == 0 || unnamed_may_change(function, block) {
            continue;
        }
        // A register the builder names is among the values it observed.
        if register(function, root).is_some_and(|var| {
            values.iter().any(|(loc, _)| loc.var() == var)
                || function
                    .values
                    .iter()
                    .any(|value| matches!(value.op, Op::LiveIn(live) if live == var))
        }) {
            continue;
        }
        let variable = Variable::Register {
            root: (*root).into(),
        };
        let (var, value) = entry_value(function, variable, bits, Class::Int);
        if !values.iter().any(|(loc, _)| loc.var() == var) {
            values.push((RetLoc::Live(var), value));
        }
    }
}

/// What one slot holds at the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shown {
    Value(ValueId, FloatLane),
    Unknown,
}

impl Outcome {
    /// With one more argument of the call shown as `arg`, which `shown` says
    /// something of.
    fn with(self, shown: Shown, arg: Option<&RecoveredArg>) -> Self {
        match (shown, arg) {
            (Shown::Value(..), Some(_)) => self,
            (Shown::Unknown, Some(arg)) if !arg.unknown && self != Self::Open => Self::Unnamed,
            _ => Self::Open,
        }
    }
}

/// The value in one half of a D register's value: the 32-bit value an
/// instruction wrote there, or the whole for the low half.
fn half(function: &Function, value: ValueId, high: bool) -> Option<ValueId> {
    let mut at = value;
    for _ in 0..16 {
        let bits = function.value(at).bits;
        match function.value(at).op {
            _ if bits == 32 && !high => return Some(at),
            Op::Insert { into, lo, v } => {
                let written = function.value(v).bits;
                let (from, to) = (u16::from(lo), u16::from(lo) + written);
                let (low, end) = if high { (32, 64) } else { (0, 32) };
                if to <= low || from >= end {
                    at = into;
                } else if from == low && to == end {
                    return Some(v);
                } else {
                    return None;
                }
            }
            Op::Ext { v, .. } if !high && function.value(v).bits == 32 => return Some(v),
            Op::Unknown { .. } => return None,
            // The printer casts a wider value to its low lane.
            _ if !high => return Some(at),
            _ => return None,
        }
    }
    None
}

struct Placer<'a> {
    function: &'a Function,
    site: &'a CallSite,
    names: &'static [&'static str],
    vfp: bool,
}

impl Placer<'_> {
    fn arg(&self, root: &str) -> Option<(VarId, &Arg)> {
        let var = register(self.function, root)?;
        self.site
            .args
            .iter()
            .find(|arg| arg.loc == ArgLoc::Register(var))
            .map(|arg| (var, arg))
    }

    /// What `slot` holds, read as `lane` (`Register`: as the function wrote
    /// it).
    fn shown(&self, slot: usize, lane: FloatLane) -> Shown {
        let index = if self.vfp { slot / 2 } else { slot };
        let Some((_, arg)) = self.arg(self.names[index]) else {
            return Shown::Unknown;
        };
        if float_held(self.function, arg) == Held::Unknown {
            return Shown::Unknown;
        }
        if self.vfp {
            return match lane {
                FloatLane::Float => half(self.function, arg.value, slot % 2 == 1)
                    .map_or(Shown::Unknown, |value| Shown::Value(value, lane)),
                _ => Shown::Value(arg.value, FloatLane::Double),
            };
        }
        match (float_lane(self.function, arg.value), lane) {
            // A lane of the other width is not what the callee takes.
            (Some((_, held)), FloatLane::Float | FloatLane::Double)
                if held != FloatLane::Register && held != lane =>
            {
                Shown::Unknown
            }
            (Some((value, FloatLane::Register)), FloatLane::Float | FloatLane::Double) => {
                Shown::Value(value, lane)
            }
            (Some((value, held)), _) => Shown::Value(value, held),
            (None, _) if float_held(self.function, arg) == Held::Entry => {
                Shown::Value(arg.value, lane)
            }
            // The low lane of a vector: declared or read by the callee.
            (None, FloatLane::Float | FloatLane::Double) => Shown::Value(arg.value, lane),
            (None, FloatLane::Register) => Shown::Value(arg.value, lane),
        }
    }

    fn recovered(
        &self,
        slot: usize,
        shown: Shown,
        lane: FloatLane,
        confidence: Confidence,
    ) -> Option<RecoveredArg> {
        let index = if self.vfp { slot / 2 } else { slot };
        let var = register(self.function, self.names[index])?;
        let (value, float, unknown) = match shown {
            Shown::Value(value, held) => (value, held, false),
            // A register that an earlier call or instruction left unknown
            // is shown as that unknown. The upper half of one, and what the
            // function wrote in another width, is an unknown of this call.
            Shown::Unknown => {
                let arg = self.arg(self.names[index])?.1;
                let named = float_held(self.function, arg) == Held::Unknown
                    && !(self.vfp && lane == FloatLane::Float && slot % 2 == 1);
                (arg.value, lane, !named)
            }
        };
        Some(RecoveredArg {
            place: ArgPlace::Register(var),
            value,
            confidence,
            float: Some(float),
            unknown,
        })
    }

    /// The width the function wrote `slot` with, for a callee whose own
    /// reads are not known: a D register written as one, or one half.
    fn written_lane(&self, slot: usize) -> FloatLane {
        if !self.vfp {
            return FloatLane::Register;
        }
        let single = self.arg(self.names[slot / 2]).is_some_and(|(_, arg)| {
            let mut at = arg.value;
            for _ in 0..16 {
                match self.function.value(at).op {
                    Op::Insert { v, .. } if self.function.value(v).bits == 32 => return true,
                    Op::Insert { into, .. } => at = into,
                    _ => return false,
                }
            }
            false
        });
        if single {
            FloatLane::Float
        } else {
            FloatLane::Double
        }
    }
}

/// What `os_log()` expands to, and how many arguments it takes. `<os/log.h>`
/// declares `void _os_log_impl(void *dso, os_log_t log, os_log_type_t type,
/// const char *format, uint8_t *buf, uint32_t size)`: the variable arguments
/// of the log are in the buffer. The prototype table does not have it.
const OS_LOG_IMPL: (&str, usize) = ("_os_log_impl", 6);

/// The values the function stored for the call in the outgoing stack slots.
fn stacked(
    function: &Function,
    site: &CallSite,
    frame: Option<&Frame>,
    convention: CallConvention,
    call_boundaries: bool,
) -> Vec<ValueId> {
    let (Some(frame), Some(base)) = (frame, outgoing_stack_base(convention)) else {
        return Vec::new();
    };
    let (slots, _) = outgoing_slots(
        function,
        site,
        frame,
        convention,
        base,
        MAX_STACK_ARGUMENTS,
        call_boundaries,
        false,
        &StackEvidence::default(),
    );
    slots
        .into_iter()
        .map_while(|slot| slot.filter(|&value| !saved(function, value)))
        .collect()
}

/// Whether `value` is what a register the function has to keep held at its
/// entry. The function stores that to save it, also where it never loads it
/// back, on a path that ends in a `throw`; it is no argument of a call.
fn saved(function: &Function, value: ValueId) -> bool {
    let var = match function.value(value).op {
        Op::LiveIn(var) => var,
        // D8 of V8.
        Op::Extract { v, lo: 0 } => match function.value(v).op {
            Op::LiveIn(var) => var,
            _ => return false,
        },
        _ => return false,
    };
    let root = function.var_name_ref(var);
    let numbered = |prefix: &str| root.strip_prefix(prefix)?.parse::<u8>().ok();
    matches!(numbered("x"), Some(19..=30))
        || matches!(numbered("v"), Some(8..=15))
        || matches!(numbered("arm_r"), Some(4..=11 | 14))
        || matches!(numbered("arm_d"), Some(8..=15))
}

fn stack_argument(
    convention: CallConvention,
    index: usize,
    value: ValueId,
    confidence: Confidence,
    float: Option<FloatLane>,
) -> RecoveredArg {
    let base = outgoing_stack_base(convention).unwrap_or_default();
    RecoveredArg {
        place: ArgPlace::Stack {
            offset: (base + stack_argument_slot_bytes(convention) * index as i64) as u32,
        },
        value,
        confidence,
        float,
        unknown: false,
    }
}

/// Add the floating-point arguments of one call to `args`.
#[allow(clippy::too_many_arguments)]
pub(super) fn arguments(
    function: &Function,
    site: &CallSite,
    address: u64,
    plan: &ArmFloats,
    callee: Option<&Callee<'_>>,
    name: Option<&str>,
    prototype: Option<Prototype>,
    callees: &dyn CalleeSource,
    frame: Option<&Frame>,
    tail: bool,
    calls_at: &BTreeSet<InsnIx>,
    call_boundaries: bool,
    args: &mut Vec<RecoveredArg>,
    source: &mut Source,
    incomplete: &mut bool,
) -> Outcome {
    let convention = plan.convention();
    if site.convention != Some(convention) {
        return Outcome::Unasked;
    }
    let (Some(names), Some(state)) = (registers(convention), plan.states.get(&address)) else {
        return Outcome::Unasked;
    };
    let vfp = plan.vfp();
    let placer = Placer {
        function,
        site,
        names,
        vfp,
    };
    if plan.declares()
        && let Some(prototype) = callee.and_then(|callee| callees.fixed_prototype(callee, None))
        && let Some(row) = protos::by_row_id(protos::RowId(prototype.row))
        && let Some(pieces) = pieces(row, plan.abi)
    {
        let core = argument_registers(convention);
        let mut shown = Vec::with_capacity(pieces.len());
        let mut outcome = Outcome::Placed;
        for piece in pieces {
            let arg = match piece {
                Piece::Core(position) => core
                    .get(position)
                    .and_then(|root| placer.arg(root))
                    .filter(|(_, arg)| held(function, arg) != Held::Unknown)
                    .map(|(var, arg)| RecoveredArg {
                        place: ArgPlace::Register(var),
                        value: narrow_argument(function, arg.value, calls_at),
                        confidence: Confidence::High,
                        float: None,
                        unknown: false,
                    }),
                Piece::Vector(slot, lane) => {
                    let value = placer.shown(slot, lane);
                    let arg = placer.recovered(slot, value, lane, Confidence::High);
                    outcome = outcome.with(value, arg.as_ref());
                    arg
                }
                Piece::Elsewhere => None,
            };
            // Without this one the later ones would stand in its place.
            let Some(arg) = arg else {
                *incomplete = true;
                outcome = Outcome::Open;
                break;
            };
            shown.push(arg);
        }
        *args = shown;
        *source = Source::Prototype;
        return outcome;
    }
    let declared = prototype.filter(|prototype| {
        plan.declares() && protos::by_row_id(protos::RowId(prototype.row)).is_some()
    });
    let darwin = plan.abi == AbiId::Aapcs64Darwin;
    if darwin && name == Some(OS_LOG_IMPL.0) && args.len() >= OS_LOG_IMPL.1 {
        args.truncate(OS_LOG_IMPL.1);
        return Outcome::Placed;
    }
    if let Some(prototype) = declared.filter(|prototype| darwin && prototype.variadic) {
        let on_stack = || stacked(function, site, frame, convention, call_boundaries);
        let kinds = formatted(function, name, prototype, args, callees);
        // No register holds a variable argument.
        args.truncate(usize::from(prototype.parameters));
        let Some(kinds) = kinds else {
            // Not how many, but that there are some.
            if tail || on_stack().is_empty() {
                return Outcome::Placed;
            }
            *incomplete = true;
            return Outcome::Open;
        };
        if kinds.is_empty() {
            return Outcome::Placed;
        }
        let values = if tail { Vec::new() } else { on_stack() };
        for (index, (&value, &float)) in values.iter().zip(&kinds).enumerate() {
            let float = float.then_some(FloatLane::Double);
            args.push(stack_argument(
                convention,
                index,
                value,
                Confidence::Medium,
                float,
            ));
        }
        if values.len() >= kinds.len() {
            return Outcome::Placed;
        }
        *incomplete = true;
        return Outcome::Open;
    }
    if let Some(prototype) = declared {
        // By position, in the core registers: all of them are listed, or
        // some are not known.
        if prototype.variadic
            && plan.variadic_by_position()
            && let Some(kinds) = formatted(function, name, prototype, args, callees)
            && args.len() < usize::from(prototype.parameters) + kinds.len()
        {
            *incomplete = true;
            return Outcome::Open;
        }
        // Only integers and pointers, and no variable part that travels in
        // vector registers.
        if !prototype.variadic || plan.abi != AbiId::Aapcs64 {
            return Outcome::Placed;
        }
        if let Some(kinds) = formatted(function, name, prototype, args, callees) {
            let count = kinds.iter().filter(|float| **float).count();
            let mut floats = Vec::with_capacity(count);
            let mut outcome = Outcome::Placed;
            for slot in 0..count {
                let shown = (slot < 8).then(|| placer.shown(slot, FloatLane::Double));
                let Some(arg) = shown.and_then(|shown| {
                    let arg = placer.recovered(slot, shown, FloatLane::Double, Confidence::Medium);
                    outcome = outcome.with(shown, arg.as_ref());
                    arg
                }) else {
                    *incomplete = true;
                    outcome = Outcome::Open;
                    break;
                };
                floats.push(arg);
            }
            in_format_order(args, usize::from(prototype.parameters), &kinds, floats);
            return outcome;
        }
    }
    // The registers hold only what the function received, or what a call left
    // that returns no number.
    let idle = state.written | state.read == 0
        && !state
            .left
            .is_some_and(|to| passes_floats(callees, to, convention));
    let reads = match (declared, site.target) {
        (None, Target::Direct { address })
            if idle && !passes_floats(callees, address, convention) =>
        {
            Reads::default()
        }
        (None, Target::Direct { address }) => callees
            .vector_argument_reads(address, convention)
            .unwrap_or(Reads::UNKNOWN),
        _ => Reads::UNKNOWN,
    };
    // A value nothing read since the function wrote it was written for the
    // call. One that was read may be a temporary, and one the function
    // received and read is its own parameter.
    let (fresh, doubtful) = written_for(state, convention, callees);
    // Of a callee whose body does not read a register and only may hand it
    // on, a value the function also uses elsewhere is no evidence.
    let strong = reads.strong(vfp);
    let fresh = fresh & !(state.shared & reads.open & !strong);
    let unsettled = unsettled(state, strong, doubtful, convention, callees);
    // A variadic function of the image takes its variable arguments there
    // too, and nothing in the registers tells.
    let stack_only = darwin
        && !tail
        && !args
            .iter()
            .any(|arg| matches!(arg.place, ArgPlace::Stack { .. }))
        && !stacked(function, site, frame, convention, call_boundaries).is_empty();
    if stack_only {
        *incomplete = true;
    }
    if reads.read == 0 && fresh == 0 && unsettled == 0 {
        return if stack_only {
            Outcome::Open
        } else if strong == 0 {
            Outcome::Placed
        } else {
            Outcome::Unasked
        };
    }
    let listed = without_gaps(reads.read | fresh, vfp);
    let mut outcome = if stack_only {
        Outcome::Open
    } else {
        Outcome::Placed
    };
    let mut added = 0usize;
    let mut slot = 0usize;
    let count = if vfp { 16 } else { names.len() };
    while slot < count {
        let index = if vfp { slot / 2 } else { slot };
        let whole = slots_of(index, vfp);
        let read = reads.read & whole != 0;
        // Both halves at once, or one at a time.
        let lane = match (vfp, read) {
            (false, true) => {
                let known = |widths: u8| u16::from(widths) >> slot & 1 != 0;
                match (known(reads.double), known(reads.single)) {
                    (true, false) => FloatLane::Double,
                    (false, true) => FloatLane::Float,
                    _ => FloatLane::Register,
                }
            }
            (false, false) => FloatLane::Register,
            (true, true) if reads.double & (1 << index) != 0 => FloatLane::Double,
            (true, true) => FloatLane::Float,
            (true, false) => placer.written_lane(slot),
        };
        let own = if vfp && lane == FloatLane::Double {
            whole
        } else {
            1 << slot
        };
        let next = slot + own.count_ones() as usize;
        if reads.read & own != 0 {
            let shown = placer.shown(slot, lane);
            let arg = placer.recovered(slot, shown, lane, Confidence::Medium);
            outcome = outcome.with(shown, arg.as_ref());
            match arg {
                Some(arg) => {
                    args.push(arg);
                    added += 1;
                }
                // Later ones would stand in its place.
                None => {
                    *incomplete = true;
                    outcome = Outcome::Open;
                    break;
                }
            }
        } else if fresh & own != 0 {
            let open = reads.open & own != 0;
            if open {
                outcome = Outcome::Open;
            }
            let shown = placer.shown(slot, lane);
            match shown {
                Shown::Value(..) => {
                    if let Some(arg) = placer.recovered(slot, shown, lane, Confidence::Low) {
                        args.push(arg);
                        added += 1;
                    }
                }
                // Later ones would stand in its place.
                Shown::Unknown => {
                    if let Some(arg) = placer.recovered(slot, shown, lane, Confidence::Low) {
                        args.push(arg);
                        added += 1;
                    } else {
                        *incomplete = true;
                        outcome = Outcome::Open;
                        break;
                    }
                }
            }
        } else if listed & own != 0 {
            // An argument, since a later register holds one; the callee is
            // not seen to read it.
            let shown = placer.shown(slot, lane);
            if reads.open & own != 0 {
                outcome = Outcome::Open;
            }
            match placer.recovered(slot, shown, lane, Confidence::Low) {
                Some(arg) => {
                    args.push(arg);
                    added += 1;
                }
                None => {
                    *incomplete = true;
                    outcome = Outcome::Open;
                    break;
                }
            }
        } else if unsettled & own != 0 {
            *incomplete = true;
            outcome = Outcome::Open;
        }
        slot = next;
    }
    // Once the vector registers are used up the next one is on the stack.
    let all = u16::MAX >> (16 - count);
    if (reads.read | fresh) & all == all && !tail {
        let values = stacked(function, site, frame, convention, call_boundaries);
        for (index, value) in values.into_iter().enumerate() {
            outcome = Outcome::Open;
            args.push(stack_argument(
                convention,
                index,
                value,
                Confidence::Low,
                None,
            ));
        }
        if outcome != Outcome::Open {
            *incomplete = true;
            outcome = Outcome::Open;
        }
    }
    if added != 0 && matches!(source, Source::Heuristic | Source::Unknown) && declared.is_none() {
        *source = Source::Summary;
    }
    outcome
}

/// The integer arguments of a call in front of whose floating-point ones the
/// text would list nothing, although it does not know that there is nothing:
/// what the code of the callee reads, with what the caller left there. A PLT
/// stub reads no register itself. The image's own definition of its symbol does.
///
/// And whether these are all: not where the callee reads every register, since the
/// next ones are on the stack.
///
/// `None` where nothing is known, or the caller does not know what one of the
/// registers holds. A list of the numbers alone would then hide that the others
/// are missing. Nor is anything known of a body that nobody read to its end where
/// it seems to read the last register: it may store them all for variable
/// arguments, or push R3 to align the stack.
pub(super) fn integers(
    function: &Function,
    site: &CallSite,
    callees: &dyn CalleeSource,
    calls_at: &BTreeSet<InsnIx>,
    stack: &StackEvidence<'_>,
) -> Option<(Vec<RecoveredArg>, bool)> {
    let (Target::Direct { address }, Some(convention)) = (site.target, site.convention) else {
        return None;
    };
    // The core registers are the same, and the lift gives the calls in the code
    // of the callee this convention. What they hand on is not seen under another.
    let convention = match convention {
        CallConvention::Aapcs32Vfp => CallConvention::Aapcs32,
        _ => convention,
    };
    let code = callees.export_definition(address).unwrap_or(address);
    let closed = stack.closed_reads(callees, code, convention);
    // The first answer takes a stub in ARM32 code for a function without arguments.
    let (behind_stubs, whole) = callees.guarded_reads(code, convention).unwrap_or_default();
    let read = closed.unwrap_or_default() | behind_stubs;
    let count = (u32::BITS - read.leading_zeros()) as usize;
    let all = argument_registers(convention);
    if closed.is_none() && !whole {
        // Of ARM32 code an empty answer is an exact one.
        let none = || {
            convention == CallConvention::Aapcs32
                && callees.argument_reads(code, convention) == Some(0)
                || callees.argument_reads_at_most(code, convention) == Some(0)
        };
        if count == all.len() || read == 0 && !none() {
            return None;
        }
    }
    let argument = |(index, root): (usize, &&str)| {
        let var = register(function, root)?;
        let known = |arg: &&Arg| held(function, arg) != Held::Unknown;
        let mut held_there = site.args.iter();
        let arg = held_there
            .find(|arg| arg.loc == ArgLoc::Register(var))
            .filter(known)
            .or_else(|| leftover_argument(function, site, convention, index))?;
        Some(RecoveredArg {
            unknown: false,
            place: ArgPlace::Register(var),
            float: None,
            value: narrow_argument(function, arg.value, calls_at),
            confidence: match read >> index & 1 {
                0 => Confidence::Low,
                _ => Confidence::Medium,
            },
        })
    };
    let registers = all.get(..count)?.iter().enumerate();
    let arguments: Option<Vec<_>> = registers.map(argument).collect();
    Some((arguments?, count < all.len()))
}

/// Marks the arguments in R0 to R3 of a direct ARM32 call that the code of the
/// callee does not show (`/*?*/`), and says whether there are any. A function
/// computes in these registers, too, and what it left in one for itself looks
/// like an argument behind the others: `luaL_checkstack(L, n, text, v3)`. The
/// callee uses no register from there on, except that it may push R3 to make
/// room, and a call in it might take that word from the stack. What it hands on
/// through a pointer as received is an argument. Of an import nothing is known,
/// and nothing is marked.
pub(super) fn mark_unused(
    function: &Function,
    site: &CallSite,
    callees: &dyn CalleeSource,
    stack: &StackEvidence<'_>,
    args: &mut [RecoveredArg],
) -> bool {
    let Some(convention @ (CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp)) = site.convention
    else {
        return false;
    };
    if stack.read_since.is_none() || args.is_empty() {
        return false;
    }
    let registers = argument_registers(convention);
    let position = |arg: &RecoveredArg| match arg.place {
        ArgPlace::Register(var) => registers.iter().position(|root| function.var_is(var, root)),
        ArgPlace::Stack { .. } => None,
    };
    let known = |arg: &&RecoveredArg| arg.confidence > Confidence::Low;
    // What is on the stack stands behind all of them.
    let on_stack = |arg: &RecoveredArg| matches!(arg.place, ArgPlace::Stack { .. });
    if args.iter().filter(known).any(on_stack) {
        return false;
    }
    let seen = Seen::new(site, convention, callees, stack.closed).least();
    let Some(mut used) = shown_use(seen) else {
        return false;
    };
    let mut listed = 0;
    for arg in args.iter().filter(known) {
        if let Some(at) = position(arg) {
            // The bits of a number are in one register or in two.
            used |= if arg.float.is_some() { 0b11 << at } else { 0 };
            listed |= 1 << at;
        }
    }
    // The list has them as one argument, unless the callee only pushes R3.
    if listed & (R1 | PAIR) == PAIR && used & PAIR != 0 && seen.open & PAIR == 0 {
        used |= PAIR;
    }
    let end = (u32::BITS - used.leading_zeros()) as usize;
    let mut marked = false;
    for arg in args.iter_mut().filter(|arg| arg.float.is_none()) {
        if position(arg).is_some_and(|at| at >= end) {
            arg.confidence = Confidence::Low;
            marked = true;
        }
    }
    marked
}

const R1: u32 = 1 << 1;
/// R2 and R3.
const PAIR: u32 = 0b11 << 2;

/// The registers of which the code of a callee shows a use, a bit each. `None`
/// where nothing is known of it.
fn shown_use(seen: UsedReads) -> Option<u32> {
    let used = seen.used | seen.moved | seen.through;
    // More than one that it only stores: those are kept for `va_arg`.
    let kept = seen.registers & !used;
    let kept = if kept.count_ones() > 1 { kept } else { 0 };
    (seen != UsedReads::default()).then_some(used | kept)
}

/// Whether the function at `address` shows a use of R2 and R3 and none of R1,
/// as where an argument of 8 bytes stands behind one word.
pub(crate) fn leaves_a_gap(
    callees: &dyn CalleeSource,
    address: u64,
    convention: CallConvention,
) -> bool {
    let code = callees.export_definition(address).unwrap_or(address);
    let used = callees.used_reads(code, convention).and_then(shown_use);
    used.is_some_and(|used| used & (R1 | PAIR) == PAIR)
}

/// What stands behind R1 at an ARM32 call that finds R1 unknown.
pub(super) enum Behind<'a> {
    /// An argument of 8 bytes in R2 and R3. AAPCS32 passes it there behind one
    /// word in R0, and R1 is empty.
    Pair([&'a Arg; 2]),
    /// The callee reads what the function put there, and one of the two
    /// registers is not known. Or nobody knows what the callee reads, and the
    /// function did not use R3 for anything else.
    Open,
    /// Nothing that shows an argument.
    Nothing,
}

/// What R2 and R3 hold at a call in front of which the function set R0 and
/// left R1 unknown, as an earlier call does. `count` is where the registers
/// end that the function set for the call.
///
/// The code of the callee settles it: both registers are an argument where it
/// reads one of them and not R1. Whatever is in R1 then is none.
pub(super) fn behind_empty<'a>(
    function: &Function,
    site: &'a CallSite,
    callees: &dyn CalleeSource,
    count: usize,
    stack: &StackEvidence<'_>,
) -> Behind<'a> {
    const R1: u32 = 1 << 1;
    const PAIR: u32 = 0b11 << 2;
    let set = |root: &str| {
        let var = register(function, root)?;
        let arg = site
            .args
            .iter()
            .find(|arg| arg.loc == ArgLoc::Register(var))?;
        put_there(function, arg).then_some(arg)
    };
    let pair = set("arm_r2").zip(set("arm_r3"));
    if pair.is_none() && count <= 2 {
        return Behind::Nothing;
    }
    // If the function has read R3 again, a temporary was in it. R2 is read
    // where R3 is the sign of it.
    let spent = |since: SinceHere<'_>| since.read(CallConvention::Aapcs32, 3) & 1 << 3 != 0;
    let open = if pair.is_some() && count > 3 && !stack.read_since.is_some_and(spent) {
        Behind::Open
    } else {
        Behind::Nothing
    };
    let Target::Direct { address } = site.target else {
        return open;
    };
    // As in `integers`: the calls in the code of the callee have this
    // convention, and what they hand on is not seen under another.
    let convention = CallConvention::Aapcs32;
    let code = callees.export_definition(address).unwrap_or(address);
    let closed = stack.closed_reads(callees, code, convention);
    let (behind_stubs, whole) = callees.guarded_reads(code, convention).unwrap_or_default();
    let read = closed.unwrap_or_default() | behind_stubs;
    let may = match closed {
        None if !whole => callees.argument_reads_at_most(code, convention),
        _ => Some(read),
    };
    match may {
        Some(may) if may & PAIR == 0 => Behind::Nothing,
        // A push of R3 alone may only align the stack.
        Some(may) if read & 1 << 2 != 0 => match pair {
            Some((low, high)) if may & R1 == 0 => Behind::Pair([low, high]),
            _ => Behind::Open,
        },
        _ => open,
    }
}

/// Whether a hard-float ARM32 call with arguments on the stack may pass a number
/// that the text does not show: the function is only this call, with D0 as it
/// received it, and the callee may hand D0 on, through a pointer for one. And its
/// code reads arguments on the stack, but neither R1 nor R2 nor R3, which are
/// arguments as well then: it is seen to hand on what it does not use.
pub(super) fn hands_on_a_number(
    site: &CallSite,
    address: u64,
    plan: &ArmFloats,
    args: &[RecoveredArg],
    callees: &dyn CalleeSource,
) -> bool {
    let Target::Direct { address: callee } = site.target else {
        return false;
    };
    let convention = plan.convention();
    let d0 = slots_of(0, true);
    let state = plan.states.get(&address);
    plan.vfp()
        && site.convention == Some(convention)
        && plan.states.len() == 1
        && args
            .iter()
            .any(|arg| matches!(arg.place, ArgPlace::Stack { .. }))
        && state.is_some_and(|state| state.entry & d0 == d0)
        && callees
            .stack_argument_reads_for(callee, convention, false)
            .is_some_and(|reads| reads.slots != 0)
        && callees
            .used_reads(callee, convention)
            .is_some_and(|reads| reads.registers & 0b1110 == 0)
        && callees
            .vector_argument_reads(callee, convention)
            .is_some_and(|reads| reads.open & d0 != 0)
}

/// The arguments on the stack that the code of the callee reads
/// (`CalleeSource::stack_argument_reads`) and the list so far leaves out. That
/// list takes what the function stored for the call behind four registers, and
/// ends at the first word without a store. But an argument of 8 bytes begins at
/// an even word: it leaves R3 empty behind three registers, and a word between
/// two arguments.
///
/// Where the callee reads a word and no store for it is found, the list stays
/// open. A jump that hands on words the function got itself is such a call.
#[allow(clippy::too_many_arguments)]
pub(super) fn stack_arguments(
    function: &Function,
    site: &CallSite,
    frame: Option<&Frame>,
    callees: &dyn CalleeSource,
    tail: bool,
    calls_at: &BTreeSet<InsnIx>,
    args: &mut Vec<RecoveredArg>,
    source: &mut Source,
    stack: &mut StackEvidence<'_>,
) {
    const R3: usize = 3;
    let aapcs32 = |convention: &CallConvention| {
        matches!(
            convention,
            CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp
        )
    };
    let Some(convention) = site.convention.filter(aapcs32) else {
        return;
    };
    let (Target::Direct { address }, Some(frame)) = (site.target, frame) else {
        return;
    };
    if stack.read_since.is_none() || *source == Source::Prototype || args.is_empty() {
        return;
    }
    let words = |value: ValueId| usize::from(function.value(value).bits.div_ceil(32)).max(1);
    let listed = args.iter().filter_map(|arg| match arg.place {
        ArgPlace::Stack { offset } => Some(offset as usize / 4 + words(arg.value)),
        _ => None,
    });
    let listed = listed.max().unwrap_or(0);
    let (slots, _) = outgoing_slots(
        function,
        site,
        frame,
        convention,
        0,
        MAX_STACK_ARGUMENTS,
        true,
        tail,
        stack,
    );
    let slot = |index: usize| slots.get(index).copied().flatten();
    let at_call = |var| {
        site.args
            .iter()
            .find(|arg| arg.loc == ArgLoc::Register(var))
    };
    let as_received = || {
        let sp = at_call(frame.sp);
        sp.and_then(|sp| entry_stack_offset(function, sp.value, frame.sp)) == Some(0)
    };
    if !(listed..slots.len()).any(|index| slot(index).is_some()) && !(tail && as_received()) {
        return;
    }
    let Some(reads) = callees.stack_argument_reads_for(address, convention, false) else {
        return;
    };
    let wanted = (u32::BITS - reads.slots.leading_zeros()) as usize;
    if wanted <= listed {
        return;
    }
    let confidence = |read: bool| match read {
        true => Confidence::Medium,
        false => Confidence::Low,
    };
    let is_read = |index: usize, words: usize| {
        (index..index + words)
            .any(|index| reads.slots.checked_shr(index as u32).unwrap_or(0) & 1 != 0)
    };
    let shown = |root: &str| {
        let var = register(function, root);
        var.is_some_and(|var| args.iter().any(|arg| arg.place == ArgPlace::Register(var)))
    };
    let registers = argument_registers(convention);
    let last = registers.iter().rposition(|root| shown(root));
    let mut open = last.is_none_or(|last| last + 1 < R3);
    let mut found = Vec::new();
    if last == Some(R3 - 1) {
        let read = reads.registers & 1 << R3 != 0;
        let var = register(function, registers[R3]);
        let arg = var.and_then(at_call);
        match arg.filter(|&arg| matches!(held(function, arg), Held::Set | Held::Entry)) {
            // The function stored it for this call, or passes it in R2.
            Some(arg)
                if !read
                    && (slots.contains(&Some(arg.value))
                        || args.iter().any(|shown| shown.value == arg.value)) => {}
            Some(arg) => {
                let ArgLoc::Register(var) = arg.loc;
                found.push(RecoveredArg {
                    unknown: false,
                    place: ArgPlace::Register(var),
                    float: None,
                    value: narrow_argument(function, arg.value, calls_at),
                    confidence: confidence(read),
                });
            }
            None => open |= read,
        }
    }
    let mut index = listed;
    while !open && index < wanted {
        if let Some(value) = slot(index) {
            found.push(RecoveredArg {
                unknown: false,
                place: ArgPlace::Stack {
                    offset: index as u32 * 4,
                },
                float: None,
                value,
                confidence: confidence(is_read(index, words(value))),
            });
            index += words(value);
        } else if index % 2 == 1 && !is_read(index, 1) && slot(index + 1).is_some() {
            index += 1;
        } else {
            open = true;
        }
    }
    for arg in args.iter_mut() {
        if let ArgPlace::Stack { offset } = arg.place
            && arg.confidence == Confidence::Low
            && is_read(offset as usize / 4, words(arg.value))
        {
            arg.confidence = Confidence::Medium;
        }
    }
    if !found.is_empty() {
        args.append(&mut found);
        *source = Source::Summary;
    }
    stack.incomplete |= open;
    stack.slot_open = open;
}

/// Whether the function put the value of an argument register there on every
/// path. What an earlier call returned in R1 and the function moved to R3 is
/// such a value, which is no evidence of an argument by itself ([`held`]).
fn put_there(function: &Function, arg: &Arg) -> bool {
    let ArgLoc::Register(var) = arg.loc;
    let mut seen: smallvec::SmallVec<[ValueId; 16]> = smallvec::SmallVec::new();
    let mut work: smallvec::SmallVec<[ValueId; 16]> = smallvec::smallvec![arg.value];
    while let Some(id) = work.pop() {
        if seen.contains(&id) {
            continue;
        }
        if seen.len() == 64 {
            return false;
        }
        seen.push(id);
        match &function.value(id).op {
            Op::Unknown { .. } => return false,
            Op::LiveIn(same) if *same == var => {
                // A copy that was moved back.
                if id != arg.value || !arg.written {
                    return false;
                }
            }
            Op::CallResult {
                loc: RetLoc::Live(same),
                ..
            } if *same == var => return false,
            Op::Phi { inputs, .. } => work.extend(inputs.iter().map(|&(_, input)| input)),
            _ => {}
        }
    }
    true
}

/// Whether a floating-point argument is made of something unknown, or of more
/// joins than are followed.
fn holds_unknown(function: &Function, value: ValueId) -> bool {
    let mut seen: smallvec::SmallVec<[ValueId; 16]> = smallvec::SmallVec::new();
    let mut work: smallvec::SmallVec<[ValueId; 16]> = smallvec::smallvec![value];
    while let Some(id) = work.pop() {
        if seen.contains(&id) {
            continue;
        }
        if seen.len() == 64 {
            return true;
        }
        seen.push(id);
        match &function.value(id).op {
            Op::Unknown { .. } => return true,
            Op::Phi { inputs, .. } => work.extend(inputs.iter().map(|&(_, input)| input)),
            Op::Extract { v, .. } | Op::Ext { v, .. } => work.push(*v),
            _ => {}
        }
    }
    false
}

/// Settle the floating-point argument issues of `function` by what the text
/// of each call says: an issue of a placed call goes, an open call has one.
/// `kept` are the entries behind the issues `xmm_results` left, when known.
pub(crate) fn settle(
    function: &mut Function,
    table: &CallTable,
    kept: Option<&[super::super::xmm_results::Hidden]>,
) {
    // Every function without such a call, those of other architectures too.
    if table
        .calls
        .iter()
        .all(|call| call.arm_floats == Outcome::Unasked)
    {
        return;
    }
    let mut outcomes: BTreeMap<u64, Outcome> = BTreeMap::new();
    for call in &table.calls {
        if let Some(insn) = function.insns.get(call.instruction as usize) {
            let unknown = |arg: &RecoveredArg| {
                arg.float.is_some() && (arg.unknown || holds_unknown(function, arg.value))
            };
            let outcome = match call.arm_floats {
                Outcome::Unnamed if call.args.iter().any(unknown) => Outcome::Open,
                Outcome::Unnamed => Outcome::Placed,
                outcome => outcome,
            };
            outcomes.insert(insn.address, outcome);
        }
    }
    let argument = IssueKind::FloatCallArgumentNotRendered;
    if let Some(kept) = kept {
        function.issues.retain(|issue| {
            issue.kind != argument
                || !kept
                    .iter()
                    .any(|entry| entry.kind == argument && Some(entry.definition) == issue.address)
                || kept.iter().any(|entry| {
                    entry.kind == argument
                        && Some(entry.definition) == issue.address
                        && outcomes.get(&entry.site).copied().unwrap_or_default() != Outcome::Placed
                })
        });
    }
    let open = outcomes
        .iter()
        .filter(|(_, outcome)| **outcome == Outcome::Open);
    super::report(function, argument, open.map(|(&address, _)| address));
}

#[cfg(test)]
#[path = "calls_arm_tests.rs"]
mod tests;
