//! Calls on x86-64 of library functions whose declaration has a
//! floating-point parameter (semantic profile bit 60:
//! `PassSet::WIN64_DECLARED_FLOATS` for Microsoft x64, the 0.2.5 outputs
//! for System V AMD64).
//!
//! Microsoft x64 passes parameter N in the Nth integer register (RCX,
//! RDX, R8, R9) or, a `float` or `double`, in XMM N: the position decides
//! the number and the type decides the file ("x64 calling convention",
//! "Parameter passing"). System V numbers the two files apart: the integer
//! parameters take RDI, RSI, RDX, RCX, R8 and R9 in order, the
//! floating-point ones XMM0 to XMM7 (psABI 3.2.3). A caller's registers
//! alone say neither which file a position uses nor where a floating-point
//! argument stands among the others, and call recovery infers the first
//! (`super::float_arguments`, `super::sysv_float_arguments`) and cannot
//! know the second. A fixed declaration says both for every position, so
//! nothing is inferred: an integer register is never shown for a
//! floating-point parameter, nor an XMM register for an integer one, and
//! `ldexp(x, n)` keeps its order.
//!
//! A declaration is taken only from `CalleeSource::fixed_prototype`: in a
//! PE file where the image binds the symbol to a library whose export list
//! holds it, in ELF and Mach-O files, whose imports name no library or are
//! known by the symbol, where an import has the name, as for a declaration
//! without a floating-point parameter. A function of the image that merely
//! has the name keeps the inferred list.
//!
//! A variadic function has no fixed position behind its named parameters.
//! Under System V its caller says in AL how many vector registers it used
//! (psABI 3.2.3, "%al is used to indicate the number of vector arguments"):
//! those are listed, and a constant printf format puts them in their order
//! ([`variadic_floats`]).
//!
//! A function of the image has no declaration. Under System V its own code
//! says which vector registers it takes (`arm_vectors`), whatever the
//! caller put there: a number it computed, one it received itself, or the
//! result of the call before ([`callee_sites`]).
//!
//! The parameter is the low lane of the register. What the function wrote
//! there may contradict the declaration: a scalar of the other width. Such
//! an argument is shown as unknown in its position.

use super::super::abi::{AssignStatus, ParamKind, Place, RetLoc as ResultPlace};
use super::super::arm_vectors::{Reads, SiteState, at_calls, without_gaps};
use super::super::protos;
use super::*;

/// The integer argument registers of both conventions. Their place here is
/// their bit in [`declared_sites`].
pub(crate) const INTEGERS: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];

/// The bit of the first of [`INTEGERS`], behind those of XMM0 to XMM7.
pub(crate) const INTEGER_BIT: usize = SYSV_VECTOR_ARGUMENTS.len();

/// The bit of an argument register in [`declared_sites`].
pub(crate) fn register_bit(root: &str) -> Option<usize> {
    let place = |registers: &[&str]| registers.iter().position(|name| *name == root);
    place(&SYSV_VECTOR_ARGUMENTS).or_else(|| Some(place(&INTEGERS)? + INTEGER_BIT))
}

/// Where a declaration puts one parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Position {
    /// An integer register.
    Integer(&'static str),
    /// An XMM register, with this lane.
    Float(&'static str, FloatLane),
    /// The next stack slot; the lane of a floating-point parameter.
    Stack(Option<FloatLane>),
}

/// The platform convention these declarations are assigned under.
fn abi(convention: CallConvention) -> Option<AbiId> {
    match convention {
        CallConvention::MicrosoftX64 => Some(AbiId::MicrosoftX64),
        CallConvention::SysvAmd64 => Some(AbiId::SysvAmd64),
        _ => None,
    }
}

/// Where each parameter of `row` is passed under `convention`. `None` for
/// a function without a prototype or with a variable part, and where any
/// location is not certain or is not one register or one stack slot in
/// order: a structure returned through a hidden pointer moves every
/// integer parameter by one, a `long double` takes two slots.
fn positions(row: protos::Prototype, convention: CallConvention) -> Option<Vec<Position>> {
    if row.is_unprototyped() || row.is_variadic() {
        return None;
    }
    let abi = abi(convention)?;
    let assignment = row.assign(abi)?;
    if assignment.status != AssignStatus::Complete
        || assignment.params.len() > usize::from(u8::MAX)
        || assignment
            .results
            .iter()
            .any(|place| matches!(place, ResultPlace::Memory { .. } | ResultPlace::Unknown))
    {
        return None;
    }
    let integers = argument_registers(convention);
    let vectors = super::super::ssa_build::float_argument_registers(convention)?;
    let kinds = row.param_kinds(abi.model().data_model);
    if kinds.len() != assignment.params.len() {
        return None;
    }
    let by_position = convention == CallConvention::MicrosoftX64;
    let (mut integer, mut vector, mut slots) = (0, 0, 0);
    let mut positions = Vec::with_capacity(kinds.len());
    for (index, (param, kind)) in assignment.params.iter().zip(kinds).enumerate() {
        let lane = match kind {
            ParamKind::Float { bytes } => Some(FloatLane::of_bits(u16::try_from(bytes).ok()? * 8)?),
            ParamKind::LongDouble => return None,
            _ => None,
        };
        if !param.certain {
            return None;
        }
        if by_position {
            (integer, vector) = (index, index);
        }
        positions.push(match &param.place {
            Place::Regs(list) => {
                let &[root] = list.as_slice() else {
                    return None;
                };
                let (next, registers) = match lane {
                    Some(_) => (&mut vector, vectors),
                    None => (&mut integer, integers),
                };
                if registers.get(*next) != Some(&root) {
                    return None;
                }
                *next += 1;
                match lane {
                    Some(lane) => Position::Float(root, lane),
                    None => Position::Integer(root),
                }
            }
            Place::Stack(slot) => {
                let base = outgoing_stack_base(convention)?;
                if i64::from(slot.call_sp_offset) != base + 8 * slots {
                    return None;
                }
                slots += 1;
                Position::Stack(lane)
            }
            _ => return None,
        });
    }
    Some(positions)
}

/// The declaration `row` in the terms of call recovery, when it fixes
/// every position.
pub(crate) fn fixed(row: protos::Prototype, convention: CallConvention) -> Option<Prototype> {
    fixed_and_floats(row, convention).map(|(prototype, _)| prototype)
}

/// [`fixed`], and whether the declaration passes a parameter in an XMM
/// register ([`passes_floats`]).
pub(crate) fn fixed_and_floats(
    row: protos::Prototype,
    convention: CallConvention,
) -> Option<(Prototype, bool)> {
    let positions = positions(row, convention)?;
    let prototype = Prototype {
        parameters: positions.len() as u8,
        variadic: false,
        row: row.row_id().0,
    };
    Some((prototype, in_xmm(&positions)))
}

fn in_xmm(positions: &[Position]) -> bool {
    positions
        .iter()
        .any(|position| matches!(position, Position::Float(..)))
}

/// Whether a prototype [`fixed`] gave passes a parameter in an XMM
/// register.
pub(crate) fn passes_floats(prototype: Prototype, convention: CallConvention) -> bool {
    declared_positions(prototype, convention).is_some_and(|positions| in_xmm(&positions))
}

fn declared_positions(prototype: Prototype, convention: CallConvention) -> Option<Vec<Position>> {
    let row = protos::by_row_id(protos::RowId(prototype.row))?;
    positions(row, convention)
}

/// The calls and jumps out of the function `ir` whose callee may be such a
/// library function with a floating-point parameter, by address: the
/// registers its declaration reads, by [`register_bit`]. The builder keeps
/// what these hold at the call, also when it is unknown.
///
/// The callee of a call through a register is known only once the function
/// is built. Every such call of a function that loads a register from the
/// slot of such an import is listed; recovery reads the registers listed
/// for it only if the callee turns out to be one (`Arg::declared`).
///
/// `direct` takes every call, and every jump that leaves the function, with
/// a known target, and that target.
pub(crate) fn declared_sites(
    ir: &FunctionIr,
    convention: CallConvention,
    callees: &dyn CalleeSource,
    uncounted: &mut BTreeSet<u64>,
    direct: &mut Vec<(u64, u64)>,
) -> BTreeMap<u64, u16> {
    // Whether AL counts the vector registers of a call of it.
    let counted = |callee: &Callee<'_>| {
        convention == CallConvention::SysvAmd64
            && callees
                .prototype(callee)
                .is_some_and(|prototype| prototype.variadic)
    };
    let mask = |callee: &Callee<'_>| {
        let prototype = callees.fixed_prototype(callee, Some(convention))?;
        let mask = declared_positions(prototype, convention)?
            .iter()
            .filter_map(|position| match position {
                Position::Integer(root) | Position::Float(root, _) => register_bit(root),
                Position::Stack(_) => None,
            })
            .fold(0u16, |mask, bit| mask | 1 << bit);
        Some(mask)
    };
    // The registers a slot of such an import is loaded into anywhere.
    let mut held: Vec<(&str, u16)> = Vec::new();
    // The transfers through a register, which `held` answers after the walk.
    let mut through: Vec<(&[InstructionIr], &InstructionIr, &str)> = Vec::new();
    // The registers the slot of a variadic import is loaded into.
    let mut variadic: Vec<&str> = Vec::new();
    let mut sites = BTreeMap::new();
    // The starts of the blocks in order, from the first jump that asks.
    let mut starts: Option<Vec<u64>> = None;
    let instructions = ir.blocks.iter().flat_map(|block| {
        let all = block.instructions.as_slice();
        all.iter()
            .enumerate()
            .map(|(at, this)| (block.successors.as_slice(), &all[..at], this))
    });
    for (successors, before, instruction) in instructions {
        let mut target = None;
        for effect in &instruction.effects {
            match effect {
                Effect::Write {
                    destination: Location::Register { slice },
                    value: IrValue::Read { location },
                    ..
                } => {
                    if let Location::Memory { address, bits: 64 } = location.as_ref()
                        && let Some(slot) = fixed_address(address)
                    {
                        let callee = Callee::Slot(slot);
                        if let Some(mask) = mask(&callee) {
                            held.push((slice.root.as_str(), mask));
                        } else if counted(&callee) {
                            variadic.push(slice.root.as_str());
                        }
                    }
                }
                // A call, or a jump no condition guards.
                Effect::AbiCall {
                    target: to,
                    convention: under,
                    ..
                } if *under == convention => {
                    target.get_or_insert(to);
                }
                Effect::Branch {
                    target: to,
                    condition: None,
                } => {
                    target.get_or_insert(to);
                }
                _ => {}
            }
        }
        let Some(target) = target else {
            continue;
        };
        let mut used = |before: &[InstructionIr], instruction: &InstructionIr| {
            vectors_used(before, ir.schema_version).unwrap_or_else(|| {
                uncounted.insert(instruction.address);
                0
            })
        };
        let found = if let Some(import) = &instruction.pe_import {
            mask(&Callee::Import {
                library: &import.target.library.text,
                name: import.target.name.as_ref().map(|name| name.text.as_str()),
                ordinal: import.target.ordinal,
            })
        } else {
            let mut register = None;
            let mut mask = |callee: &Callee<'_>| {
                mask(callee).or_else(|| counted(callee).then(|| used(before, instruction)))
            };
            let named = match target {
                ControlTarget::Direct { address } => {
                    // A jump within the function leads to one of its blocks.
                    let within = successors.contains(address)
                        && starts
                            .get_or_insert_with(|| {
                                let mut all: Vec<u64> =
                                    ir.blocks.iter().map(|block| block.start).collect();
                                all.sort_unstable();
                                all
                            })
                            .binary_search(address)
                            .is_ok();
                    if !within {
                        direct.push((instruction.address, *address));
                    }
                    mask(&Callee::Address(*address))
                }
                ControlTarget::Indirect {
                    value: IrValue::Read { location },
                } => match location.as_ref() {
                    Location::Register { slice } => {
                        register = Some(slice.root.as_str());
                        None
                    }
                    Location::Memory { address, .. } => {
                        fixed_address(address).and_then(|slot| mask(&Callee::Slot(slot)))
                    }
                },
                ControlTarget::Indirect { .. } => None,
            };
            if named.is_none() {
                through.push((before, instruction, register.unwrap_or("rax")));
            }
            named
        };
        if let Some(found) = found.filter(|mask| *mask != 0) {
            sites.insert(instruction.address, found);
        }
    }
    if !held.is_empty() || !variadic.is_empty() {
        let all = |root: &str| {
            held.iter()
                .filter(|(held, _)| *held == root)
                .fold(0, |all, (_, mask)| all | mask)
        };
        for (before, instruction, root) in through {
            // The Control Flow Guard dispatcher takes its target in RAX.
            let mut found = match all(root) {
                0 => all("rax"),
                found => found,
            };
            if found == 0 && variadic.contains(&root) {
                found = vectors_used(before, ir.schema_version).unwrap_or_else(|| {
                    uncounted.insert(instruction.address);
                    0
                });
            }
            if found != 0 {
                sites.insert(instruction.address, found);
            }
        }
    }
    sites
}

/// What a declared function of an import reads of its vector registers under
/// System V AMD64 and returns in them (`CalleeSource::vector_argument_reads`).
pub(crate) fn declared_reads(prototype: Prototype) -> Option<Reads> {
    let row = protos::by_row_id(protos::RowId(prototype.row))?;
    let mut reads = Reads {
        result: arm::declared_result(row, AbiId::SysvAmd64),
        ..Reads::default()
    };
    // Without positions nothing is known of the parameters: a variable
    // part, a `long double`.
    let Some(positions) = positions(row, CallConvention::SysvAmd64) else {
        reads.open = 0xff;
        return Some(reads);
    };
    for position in positions {
        let Position::Float(root, lane) = position else {
            continue;
        };
        let bit = 1u8 << register_bit(root)?;
        reads.read |= u16::from(bit);
        match lane {
            FloatLane::Float => reads.single |= bit,
            _ => reads.double |= bit,
        }
    }
    Some(reads)
}

/// The System V calls of `ir` whose callee is a function of the image, for
/// a function that has one which takes or returns a floating-point value;
/// `direct` are the calls and outward jumps with a known target
/// ([`declared_sites`]). The registers the callees read are added to
/// `sites`: the builder lists them whatever they hold.
pub(crate) fn callee_sites(
    ir: &FunctionIr,
    direct: &[(u64, u64)],
    callees: &dyn CalleeSource,
    sites: &mut super::super::xmm_results::Sites,
) -> Option<arm::ArmFloats> {
    let convention = CallConvention::SysvAmd64;
    // A row of calls of one function asks once.
    let mut before = None;
    if !direct
        .iter()
        .any(|&(_, to)| before.replace(to) != Some(to) && callees.passes_floats(to, convention))
    {
        return None;
    }
    let states = at_calls(ir, convention)?;
    let mut called = BTreeMap::new();
    for &(site, to) in direct {
        let callee = Callee::Address(to);
        if !states.contains_key(&site)
            || sites.declared(site) != 0
            || callees.prototype(&callee).is_some()
            || callees.fixed_prototype(&callee, None).is_some()
        {
            continue;
        }
        let Some(reads) = callees.vector_argument_reads(to, convention) else {
            continue;
        };
        // A register below one the callee reads is an argument too.
        let taken = without_gaps(reads.read, false);
        if taken != 0 {
            sites.needed.insert(site, taken | taken << 8);
        }
        called.insert(site, reads);
    }
    Some(arm::ArmFloats {
        abi: AbiId::SysvAmd64,
        states,
        called,
    })
}

/// Add the floating-point arguments of a System V call to `args`, which has
/// the integer ones and those on the stack: the registers the callee
/// `reads`, in order, behind the integer registers. Returns what the text
/// then says, and whether an argument it cannot show is missing.
pub(super) fn callee_arguments(
    function: &Function,
    site: &CallSite,
    state: &SiteState,
    reads: Reads,
    callees: &dyn CalleeSource,
    args: &mut Vec<RecoveredArg>,
) -> (arm::Outcome, bool) {
    let convention = CallConvention::SysvAmd64;
    let (fresh, doubtful) = arm::written_for(state, convention, callees);
    let strong = reads.strong(false);
    let mut missing = arm::unsettled(state, strong, doubtful, convention, callees) != 0;
    let mut open = missing;
    let mut shown = Vec::new();
    let count = 16 - reads.read.leading_zeros() as usize;
    for (index, root) in SYSV_VECTOR_ARGUMENTS.iter().enumerate().take(count) {
        let listed = register(function, root).and_then(|var| {
            let arg = site
                .args
                .iter()
                .find(|arg| arg.loc == ArgLoc::Register(var))?;
            Some((var, arg))
        });
        // Without this one the later ones would stand in its place.
        let Some((var, arg)) = listed else {
            (missing, open) = (true, true);
            break;
        };
        let bit = |mask: u8| mask & 1 << index != 0;
        let read = reads.read & 1 << index != 0;
        let lane = match (bit(reads.double), bit(reads.single)) {
            (true, false) => FloatLane::Double,
            (false, true) => FloatLane::Float,
            _ => FloatLane::Register,
        };
        let confidence = match read {
            true => Confidence::Medium,
            false => Confidence::Low,
        };
        let mut found = vector_argument(function, var, arg, lane, confidence);
        if lane == FloatLane::Register {
            // The width the function wrote, where it wrote one.
            let (value, float) = float_lane(function, arg.value).unwrap_or((arg.value, lane));
            found = RecoveredArg {
                value,
                float: Some(float),
                unknown: false,
                ..found
            };
        }
        open |= read && (found.unknown || float_held(function, arg) == Held::Unknown);
        shown.push(found);
    }
    let behind = args
        .iter()
        .position(|arg| !matches!(arg.place, ArgPlace::Register(_)))
        .unwrap_or(args.len());
    args.splice(behind..behind, shown);
    let outcome = if open {
        arm::Outcome::Open
    } else if fresh & reads.open != 0 {
        // Written for the call, and no more is known: `xmm_results` says so.
        arm::Outcome::Unasked
    } else {
        arm::Outcome::Placed
    };
    (outcome, missing)
}

/// The XMM registers the caller of a variadic function says it used, by
/// [`register_bit`]: as many as the constant it wrote into AL in the
/// instructions `before` the call. `None` when that is not known, or no
/// count.
fn vectors_used(before: &[InstructionIr], schema: u32) -> Option<u16> {
    fn constant(value: &IrValue) -> Option<u64> {
        match value {
            IrValue::Constant { value, .. } => Some(*value),
            IrValue::Extend {
                value,
                signed: false,
                ..
            } => constant(value),
            // `xor eax, eax`.
            IrValue::Binary {
                op: BinaryOp::Xor,
                left,
                right,
                ..
            } if left == right => Some(0),
            _ => None,
        }
    }
    // The count stands close to the call.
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
            } => {
                if slice.root.as_str() == "rax" && slice.low_bit < 8 {
                    let count = constant(value).filter(|_| slice.low_bit == 0)? as u8;
                    return (count <= 8).then(|| (1u16 << count) - 1);
                }
            }
            Effect::Write { .. } => {}
            Effect::AbiCall { .. } | Effect::Call { .. } => return None,
            _ => {
                // The flags of `xor eax, eax` among them.
                let kept = crate::ssa::effect_variables(effect, schema)
                    .or_else(|| super::super::ssa_build::registers_of(effect))
                    .is_some_and(|(_, written)| {
                        !written.iter().any(
                            |variable| matches!(variable, Variable::Register { root } if &**root == "rax"),
                        )
                    });
                if !kept {
                    return None;
                }
            }
        }
    }
    None
}

/// Give each register `declared` names (as [`declared_sites`]) that the
/// function itself never does its entry value at a jump out of the
/// function: an import stub is one jump and names no register. After a
/// call or an unmodeled instruction the register is not known to hold it.
pub(super) fn name_declared_inputs(
    function: &mut Function,
    block: usize,
    declared: u16,
    built: Option<usize>,
    values: &mut Vec<(RetLoc, ValueId)>,
    inputs: &mut Vec<VarId>,
) {
    let roots = SYSV_VECTOR_ARGUMENTS.iter().chain(&INTEGERS);
    let unnamed: Vec<(usize, &str)> = roots
        .enumerate()
        .filter(|&(bit, root)| {
            declared & (1 << bit) != 0
                && register(function, root)
                    .is_none_or(|var| built.is_some_and(|built| usize::from(var) >= built))
        })
        .map(|(bit, root)| (bit, *root))
        .collect();
    if unnamed.is_empty() || unnamed_may_change(function, block) {
        return;
    }
    for (bit, root) in unnamed {
        let bits = if bit < INTEGER_BIT { 128 } else { 64 };
        let variable = Variable::Register { root: root.into() };
        let (var, value) = entry_value(function, variable, bits, Class::Int);
        if !values.iter().any(|(loc, _)| loc.var() == var) {
            values.push((RetLoc::Live(var), value));
        }
        if bit >= INTEGER_BIT && !inputs.contains(&var) {
            inputs.push(var);
        }
    }
}

/// The address of an operand that names no register.
pub(crate) fn fixed_address(address: &EffectiveAddress) -> Option<u64> {
    (address.segment.is_none() && address.base.is_none() && address.index.is_none())
        .then_some(address.absolute)?
        .map(|base| base.wrapping_add_signed(address.displacement))
}

/// Whether an instruction of the function wrote something else than a
/// scalar of `lane` into the low end of `value`: a scalar of the other
/// width, or integers. A register handed on whole (an entry value, a
/// reload of a saved register, what a call left) and the lanes of a vector
/// say nothing against it: the callee reads the low lane.
fn contradicts(function: &Function, value: ValueId, lane: FloatLane) -> bool {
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
            Op::Ext { v, .. } | Op::Insert { lo: 0, v, .. } => {
                let bits = function.value(*v).bits;
                if bits < 128 && bits != lane.bits() {
                    return true;
                }
            }
            Op::Phi { inputs, .. } => work.extend(inputs.iter().map(|&(_, input)| input)),
            Op::Bin(BinaryOp::And | BinaryOp::Or | BinaryOp::Xor, a, b) => work.extend([*a, *b]),
            Op::Result { of, index } => {
                let Op::Intrinsic { name, .. } = &function.value(*of).op else {
                    continue;
                };
                let Some(super::super::hir::IntrinsicDef::Effect { effect, writes, .. }) =
                    function.intrinsics.get(*name as usize)
                else {
                    continue;
                };
                if let Effect::X86Float {
                    op, bits, register, ..
                } = effect.as_ref()
                    && writes
                        .get(usize::from(*index))
                        .is_some_and(|&written| function.var_is(written, &register.root))
                    && (op.to_integer() || op.is_comparison() || *bits != lane.bits())
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// What the call passes in the XMM register `var` as a scalar of `lane`.
fn vector_argument(
    function: &Function,
    var: VarId,
    arg: &Arg,
    lane: FloatLane,
    confidence: Confidence,
) -> RecoveredArg {
    let (value, unknown) = match &function.value(arg.value).op {
        Op::Ext { signed: false, v }
            if function.value(*v).class == Class::Int && function.value(*v).bits == lane.bits() =>
        {
            (*v, false)
        }
        _ => (arg.value, contradicts(function, arg.value, lane)),
    };
    RecoveredArg {
        place: ArgPlace::Register(var),
        value,
        confidence,
        float: Some(lane),
        unknown,
    }
}

/// Add the floating-point arguments of a System V call of the variadic
/// function `prototype` to `args`, which holds the others: the XMM
/// registers the caller counted in AL, each a `double` (C11 6.5.2.2: a
/// `float` is promoted). A constant printf format says how many of them the
/// function takes and where they stand among the others; without one they
/// stand behind the others, marked where one of those is variable too.
/// `incomplete` is set when the format takes an argument that is not found.
pub(super) fn variadic_floats(
    function: &Function,
    site: &CallSite,
    name: Option<&str>,
    prototype: Prototype,
    callees: &dyn CalleeSource,
    args: &mut Vec<RecoveredArg>,
    incomplete: &mut bool,
) {
    let counted: Vec<(VarId, &Arg)> = SYSV_VECTOR_ARGUMENTS
        .iter()
        .map_while(|root| {
            let var = register(function, root)?;
            site.args
                .iter()
                .find(|arg| arg.loc == ArgLoc::Register(var) && !arg.declared.is_no())
                .map(|arg| (var, arg))
        })
        .collect();
    let fixed = usize::from(prototype.parameters);
    let format = format_arguments(function, name, prototype, args, callees);
    // A `long double` travels in two stack slots, which nothing here finds.
    if format.is_some_and(|format| format.contains(&FormatArgument::LongDouble)) {
        *incomplete = true;
        return;
    }
    let kinds = formatted(function, name, prototype, args, callees);
    let taken = kinds.as_ref().map_or(counted.len(), |kinds| {
        kinds.iter().filter(|float| **float).count()
    });
    if taken == 0 {
        return;
    }
    // More than AL says, or on the stack.
    if taken > counted.len() {
        *incomplete = true;
        return;
    }
    let confidence = match kinds {
        None if args.len() > fixed => Confidence::Low,
        _ => Confidence::Medium,
    };
    let floats = counted
        .into_iter()
        .take(taken)
        .map(|(var, arg)| vector_argument(function, var, arg, FloatLane::Double, confidence))
        .collect();
    match kinds {
        Some(kinds) => in_format_order(args, fixed, &kinds, floats),
        None => args.extend(floats),
    }
}

/// The argument list `prototype` declares for the call, position by
/// position. An argument the function left unknown is shown as the unknown
/// it is, one it wrote another kind of value for as unknown
/// (`RecoveredArg::unknown`). The list ends early, and the text says so,
/// only at a stack slot whose store is not found and at a register the
/// site does not list.
#[allow(clippy::too_many_arguments)]
pub(super) fn arguments(
    function: &Function,
    site: &CallSite,
    frame: Option<&Frame>,
    prototype: Prototype,
    calls_at: &BTreeSet<InsnIx>,
    call_boundaries: bool,
    stack: &mut StackEvidence<'_>,
) -> Option<Vec<RecoveredArg>> {
    let convention = site.convention?;
    let positions = declared_positions(prototype, convention)?;
    let listed = |root: &str| {
        let var = register(function, root)?;
        site.args
            .iter()
            .find(|arg| arg.loc == ArgLoc::Register(var))
            .map(|arg| (var, arg))
    };
    let on_stack: Vec<Option<FloatLane>> = positions
        .iter()
        .filter_map(|position| match position {
            Position::Stack(lane) => Some(*lane),
            _ => None,
        })
        .collect();
    let base = outgoing_stack_base(convention)?;
    let slots = match frame {
        Some(frame) if !on_stack.is_empty() => {
            let (slots, cut) = outgoing_slots(
                function,
                site,
                frame,
                convention,
                base,
                on_stack.len(),
                call_boundaries,
                false,
                stack,
            );
            stack.incomplete |= cut;
            slots
        }
        _ => Vec::new(),
    };
    let mut slots = slots.into_iter().enumerate();
    let mut args = Vec::with_capacity(positions.len());
    for position in &positions {
        let (root, lane) = match *position {
            Position::Integer(root) => (root, None),
            Position::Float(root, lane) => (root, Some(lane)),
            Position::Stack(lane) => {
                let Some((index, Some(value))) = slots.next() else {
                    break;
                };
                let offset = base + stack_argument_slot_bytes(convention) * index as i64;
                args.push(RecoveredArg {
                    place: ArgPlace::Stack {
                        offset: offset as u32,
                    },
                    value,
                    confidence: Confidence::Medium,
                    float: lane,
                    unknown: lane.is_some_and(|lane| function.value(value).bits != lane.bits()),
                });
                continue;
            }
        };
        let Some((var, arg)) = listed(root) else {
            break;
        };
        args.push(match lane {
            None => RecoveredArg {
                place: ArgPlace::Register(var),
                value: narrow_argument(function, arg.value, calls_at),
                confidence: Confidence::High,
                float: None,
                unknown: false,
            },
            Some(lane) => vector_argument(function, var, arg, lane, Confidence::High),
        });
    }
    Some(args)
}
