//! Floating-point results no return shows (semantic profile bit 60).
//!
//! A function whose text shows no result, or an integer, is not complete
//! while a value of its own reaches a return in a register that returns a
//! floating-point result. Only the pseudocode of some CPUs can show such a
//! register: XMM0, V0 and, under the hard-float AAPCS32, D0. For the others
//! ([`registers`]) the builder observes the registers of the convention
//! (`AbiModel::fp_ret`) at every return, and [`settle`] names the ones that
//! hold a value.
//!
//! The first registers of a result are also the first argument registers
//! under most conventions, so a value the function received can be one of
//! three things at a return:
//!
//! - the entry value of the register itself: the function left it alone, and
//!   it says nothing;
//! - the entry value of another register: the function moved it there
//!   (`vmov.f64 d0, d1`, the whole of `double second(double a, double b) {
//!   return b; }`), and it is a result as any value it computed is;
//! - a join of the two: the result is open.
//!
//! The hard-float AAPCS32 returns a `float` in S0, a `double` in D0 and a
//! structure of up to four members of one of the two in S0 to S3 or D0 to D3
//! (AAPCS32 6.1.2.1). D1 to D3 are judged where the function is built
//! (`ssa_build::arm32_vfp_result`), since no return statement shows them, and
//! once more by [`settle_joins`], which sees the joins whole. D0
//! is judged by [`settle`], once simplification has shown which writes put
//! back what was there; a return shows a moved value
//! (`Function::late_float_results`).

use std::cell::OnceCell;

use super::abi::AbiId;
use super::calls::{CalleeSource, FloatLane};
use super::emit;
use super::hir::{
    Block, FloatRegister, Function, Issue, IssueKind, Op, RetLoc, Status, Terminator, ValueId,
    VarId,
};
use super::origin::InsnIx;
use super::pipeline::GraphSideInfo;
use crate::ir::FunctionIr;

/// Every register a reason can name.
pub(super) const REGISTERS: [FloatRegister; 11] = [
    FloatRegister::D0,
    FloatRegister::S1,
    FloatRegister::D1,
    FloatRegister::D2,
    FloatRegister::D3,
    FloatRegister::V1,
    FloatRegister::Fa0,
    FloatRegister::Fa1,
    FloatRegister::F0,
    FloatRegister::F1,
    FloatRegister::F2,
];

/// The joins and values looked at behind one return.
const VALUES: usize = 64;

/// The register the IR root `root` stands for in a reason.
pub(super) fn register(root: &str) -> Option<FloatRegister> {
    Some(match root {
        "arm_d0" => FloatRegister::D0,
        "arm_d1" => FloatRegister::D1,
        "arm_d2" => FloatRegister::D2,
        "arm_d3" => FloatRegister::D3,
        "v1" => FloatRegister::V1,
        "fa0" => FloatRegister::Fa0,
        "fa1" => FloatRegister::Fa1,
        "mips32_f0" | "mips64_f0" => FloatRegister::F0,
        "ppc_f1" => FloatRegister::F1,
        "mips64_f2" | "ppc_f2" => FloatRegister::F2,
        _ => return None,
    })
}

/// The registers in which the convention of an image returns a
/// floating-point result and no return statement of its CPU shows one.
/// XMM0, V0 and D0 have layers of their own (`xmm_results`,
/// `calls::arm32_vfp_returns`). V1 holds the second member of a structure
/// whose first one a return shows.
pub(super) fn registers(side: Option<&GraphSideInfo>) -> &'static [&'static str] {
    let Some(side) = side else {
        return &[];
    };
    if crate::aarch64::is_aarch64(&side.architecture) {
        return &["v1"];
    }
    convention(&side.format, &side.architecture).map_or(&[], |id| id.model().fp_ret)
}

fn convention(format: &str, architecture: &str) -> Option<AbiId> {
    AbiId::default_for(format, architecture).filter(|id| {
        matches!(
            id,
            AbiId::RiscvLp64d
                | AbiId::Mips32O32
                | AbiId::MipsN32
                | AbiId::MipsN64
                | AbiId::Ppc32Sysv
                | AbiId::Ppc64ElfV1
                | AbiId::Ppc64ElfV2
        )
    })
}

/// The first four bytes of an instruction, as a little-endian word.
fn word(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.first_chunk()?))
}

/// The lane an AArch64 FMOV writes: of an immediate, a scalar register or a
/// general-purpose one (Arm ARM, C7.2). The rest of the register is zero.
fn scalar_move(word: u32) -> Option<FloatLane> {
    let moves = word & 0xff20_1fe0 == 0x1e20_1000
        || word & 0xff3f_fc00 == 0x1e20_4000
        || matches!(word & 0xffff_fc00, 0x1e27_0000 | 0x9e67_0000);
    match word >> 22 & 3 {
        0 if moves => Some(FloatLane::Float),
        1 if moves => Some(FloatLane::Double),
        _ => None,
    }
}

/// Finds the instructions that made the constants the returns of an AArch64
/// function show in V0, and the lane each wrote: a constant in a vector
/// register no longer says which part of it is the value.
pub(super) fn name_constants(ir: &FunctionIr, function: &mut Function) {
    let mut moves = Vec::new();
    for block in &function.blocks {
        let Terminator::Return { values, .. } = &block.term else {
            continue;
        };
        let v0 = values.iter().find_map(|&(loc, value)| match loc {
            RetLoc::Vector(var) if function.var_is(var, "v0") => Some(value),
            _ => None,
        });
        let mut seen: Vec<ValueId> = Vec::new();
        let mut work = Vec::from_iter(v0);
        while let Some(id) = work.pop() {
            if seen.contains(&id) || seen.len() == VALUES {
                continue;
            }
            seen.push(id);
            let value = function.value(id);
            match &value.op {
                Op::Phi { inputs, .. } => work.extend(inputs.iter().map(|&(_, input)| input)),
                Op::Const(_) => {
                    moves.extend(
                        function
                            .origins
                            .members(value.origin)
                            .iter()
                            .filter_map(|&at| {
                                let insn = function.insns.get(at as usize)?;
                                let block = ir.blocks.get(insn.ir_block as usize)?;
                                let insn = block.instructions.get(insn.ir_index as usize)?;
                                let mut bytes = [0; 4];
                                crate::ir::decode_hex_into(&insn.bytes, &mut bytes)?;
                                Some((at, scalar_move(word(&bytes)?)?))
                            }),
                    );
                }
                _ => {}
            }
        }
    }
    moves.sort_unstable_by_key(|&(at, _)| at);
    moves.dedup();
    function.float_moves = moves;
}

/// The lane the instructions that made a constant agree on
/// ([`name_constants`]).
pub(super) fn constant_lane(function: &Function, value: ValueId) -> Option<FloatLane> {
    if function.float_moves.is_empty() || !matches!(function.value(value).op, Op::Const(_)) {
        return None;
    }
    let mut lanes = function
        .origins
        .members(function.value(value).origin)
        .iter()
        .filter_map(|at| {
            let row = function.float_moves.binary_search_by_key(at, |row| row.0);
            Some(function.float_moves[row.ok()?].1)
        });
    let lane = lanes.next()?;
    lanes.all(|other| other == lane).then_some(lane)
}

/// The part of a register a return does not show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unshown {
    /// The return shows nothing of it.
    Whole,
    /// The return shows S0, the low half of D0: S1.
    High,
}

/// How many of the paths to a return have to leave a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Paths {
    Some,
    Every,
}

/// Corrects what the builder said of D1 to D3 at the returns of a function under
/// the hard-float AAPCS32. A join is not finished when the builder meets the
/// return behind it, so one of what the function received in the register and
/// what calls left there counted as a value of its own.
///
/// A join of nothing but what calls left is one unknown value when it is whole,
/// and the builder takes an unknown value in D1 to D3 out of the list of a
/// return: a register the return does not list holds nothing of the function's.
///
/// Such a reason goes. But what a call left may be the result on that path
/// (`while (x > least) x = halve(x); return x;`), and a result is in D0 first:
/// where the return does not show D0, one of the calls that left something there
/// may return a floating-point value, and another path has there what the
/// function received or made, D0 has the reason instead. Where every path has
/// what a call left, that is no value of the function's, as behind a single call.
pub(super) fn settle_joins(function: &mut Function, callees: &dyn CalleeSource) {
    let further = |kind| {
        matches!(
            kind,
            IssueKind::FloatLeft(FloatRegister::D1 | FloatRegister::D2 | FloatRegister::D3)
        )
    };
    if !function.issues.iter().any(|issue| further(issue.kind)) {
        return;
    }
    // Each such register at each return, and whether it may hold a value of the
    // function's own.
    let mut judged: Vec<(IssueKind, u64, bool)> = Vec::new();
    // What left something in D0 at the returns that do not show it.
    let mut causes: Vec<(u64, InsnIx)> = Vec::new();
    for block in &function.blocks {
        let Terminator::Return { values, .. } = &block.term else {
            continue;
        };
        let Some(address) = end_address(function, block) else {
            continue;
        };
        let shown = emit::float_returned_lane(function, values).is_some();
        let first = d0(function, &block.term).and_then(|(_, value)| joined_whole(function, value));
        for member in [FloatRegister::D1, FloatRegister::D2, FloatRegister::D3] {
            let listed = values.iter().find_map(|&(loc, value)| match loc {
                RetLoc::Live(var) if register(&function.var_name(var)) == Some(member) => {
                    Some((var, value))
                }
                _ => None,
            });
            let own = listed.is_some_and(|(var, value)| {
                joined_whole(function, value).is_none_or(|values| {
                    values.iter().any(|&id| match function.value(id).op {
                        Op::LiveIn(source) => source != var,
                        Op::Unknown { .. } | Op::CallResult { .. } => false,
                        _ => true,
                    })
                })
            });
            let own = own || !shown && first.is_none();
            judged.push((IssueKind::FloatLeft(member), address, own));
        }
        let first = first.unwrap_or_default();
        let left = |&id: &ValueId| {
            let op = &function.value(id).op;
            matches!(op, Op::Unknown { .. } | Op::CallResult { .. })
        };
        if !shown && !first.iter().all(left) {
            // One unknown value can stand for what several calls left.
            for id in first {
                let value = function.value(id);
                if matches!(value.op, Op::Unknown { .. }) {
                    let calls = function.origins.members(value.origin);
                    causes.extend(calls.iter().map(|&cause| (address, cause)));
                }
            }
        }
    }
    let wrong = |issue: &Issue| {
        let of = |own: bool| {
            judged
                .iter()
                .any(|row| (row.0, Some(row.1), row.2) == (issue.kind, issue.address, own))
        };
        of(false) && !of(true)
    };
    let returns: Vec<u64> = function
        .issues
        .iter()
        .filter(|issue| wrong(issue))
        .filter_map(|issue| issue.address)
        .collect();
    if returns.is_empty() {
        return;
    }
    function.issues.retain(|issue| !wrong(issue));
    // Many returns can stand behind one call.
    let mut may_leave: std::collections::BTreeMap<InsnIx, bool> = Default::default();
    for (address, cause) in causes {
        if returns.contains(&address)
            && *may_leave.entry(cause).or_insert_with(|| {
                super::arm32_float_results::may_leave_result(function, cause, callees)
            })
        {
            let kind = IssueKind::FloatLeft(FloatRegister::D0);
            super::m68k_results::add_issue(function, kind, address);
        }
    }
    function
        .issues
        .sort_by_key(|issue| (issue.kind, issue.address));
    // The status as simplification derives it, which these reasons alone may
    // have made partial.
    let partial = !function.issues.is_empty()
        || function.omitted_issues > 0
        || function.unknown_count() > 0
        || function.blocks.iter().any(|block| {
            matches!(
                block.term,
                Terminator::Unrecovered { .. } | Terminator::IndirectJump { .. }
            )
        });
    if function.status == Status::Partial && !partial {
        function.status = Status::Complete;
    }
}

/// The address of the last instruction of a block.
fn end_address(function: &Function, block: &Block) -> Option<u64> {
    let last = (block.first_insn + block.insn_count).checked_sub(1)?;
    Some(function.insns.get(last as usize)?.address)
}

/// The values joined in `value`; `None` for more than [`VALUES`].
fn joined_whole(function: &Function, value: ValueId) -> Option<Vec<ValueId>> {
    let mut found = Vec::new();
    let mut seen: Vec<ValueId> = Vec::new();
    let mut work = vec![value];
    while let Some(id) = work.pop() {
        if seen.contains(&id) {
            continue;
        }
        if seen.len() == VALUES {
            return None;
        }
        seen.push(id);
        match &function.value(id).op {
            Op::Phi { inputs, .. } => work.extend(inputs.iter().map(|&(_, input)| input)),
            _ => found.push(id),
        }
    }
    Some(found)
}

/// Makes a function partial at each return that leaves a value of the
/// function's own in one of `registers`, or in D0, and does not show it.
/// `read_members`: [`read_members`] of the function as it was built.
pub(super) fn settle(function: &mut Function, registers: &[&str], read_members: &[InsnIx]) {
    let mut issues = Vec::new();
    let reads = Reads::default();
    // The registers observed for this judgement alone, in the order of the
    // blocks, and whether the return is reported for them.
    let mut observed: Vec<(usize, VarId, bool)> = Vec::new();
    for (index, block) in function.blocks.iter().enumerate() {
        let Terminator::Return { values, .. } = &block.term else {
            continue;
        };
        let Some(address) = end_address(function, block) else {
            continue;
        };
        // A return that shows an integer states a result: a value beside it is
        // named only where no path is without one. A return that shows
        // nothing may be missing its result where one path has a value.
        let paths = if emit::declared_returned(function, values).is_some() {
            Paths::Every
        } else {
            Paths::Some
        };
        if let Some((var, value)) = d0(function, &block.term) {
            let part = match emit::float_returned_lane(function, values) {
                Some(FloatLane::Float) => Some((FloatRegister::S1, Unshown::High, Paths::Some)),
                Some(_) => None,
                None => Some((FloatRegister::D0, Unshown::Whole, paths)),
            };
            if let Some((register, part, paths)) = part
                && left(function, &reads, var, value, part, paths)
            {
                issues.push((register, address));
            }
        }
        for &(loc, value) in values {
            if let RetLoc::Live(var) = loc
                && !registers.is_empty()
                && let name = function.var_name(var)
                && registers.contains(&name.as_str())
                && let Some(register) = register(&name)
            {
                // The second member of a structure whose first the return
                // shows. Beside another result V1 is what V0 is there.
                let member = register == FloatRegister::V1;
                let shown = emit::float_returned_lane(function, values).is_some();
                let paths = if member { Paths::Every } else { paths };
                let reported = (shown || !member)
                    && !(member && written_by(function, value, read_members))
                    && left(function, &reads, var, value, Unshown::Whole, paths);
                observed.push((index, var, reported));
                if reported {
                    issues.push((register, address));
                }
            }
        }
    }
    // Where nothing is reported the text is as it is without the question.
    if observed.iter().any(|&(.., reported)| !reported) {
        for rows in observed.chunk_by(|one, other| one.0 == other.0) {
            if let Terminator::Return { values, .. } = &mut function.blocks[rows[0].0].term {
                values.retain(|&(loc, _)| {
                    !matches!(loc, RetLoc::Live(var)
                        if rows.iter().any(|&(_, own, reported)| own == var && !reported))
                });
            }
        }
        function.recount();
    }
    if issues.is_empty() {
        return;
    }
    for (register, address) in issues {
        super::m68k_results::add_issue(function, IssueKind::FloatLeft(register), address);
    }
    function
        .issues
        .sort_by_key(|issue| (issue.kind, issue.address));
    if function.status == Status::Complete {
        function.status = Status::Partial;
    }
}

/// D0 and its value at a return of a function under the hard-float AAPCS32.
fn d0(function: &Function, term: &Terminator) -> Option<(VarId, ValueId)> {
    let Terminator::Return { values, .. } = term else {
        return None;
    };
    values.iter().find_map(|&(loc, value)| match loc {
        RetLoc::Vector(var) if function.var_is(var, "arm_d0") => Some((var, value)),
        _ => None,
    })
}

/// Whether `paths` of the paths to a return leave a value of the function's
/// own in `part` of `var`: one it moved there, or one it made and reads
/// nowhere else. A value it also reads is a step of a computation, and what
/// a call or an unmodeled instruction left is not the function's. Past the
/// bound of the walk the answer is yes: what was not looked at may be such a
/// value.
fn left(
    function: &Function,
    reads: &Reads,
    var: VarId,
    value: ValueId,
    part: Unshown,
    paths: Paths,
) -> bool {
    let own = |id: ValueId, lo: u8| {
        // A half put back where it was.
        if let Op::Extract { lo: from, v } = &function.value(id).op
            && *from == lo
            && matches!(function.value(*v).op, Op::LiveIn(source) if source == var)
        {
            return false;
        }
        // The register a half was taken from.
        let mut source = id;
        while let Op::Extract { v, .. } = &function.value(source).op {
            source = *v;
        }
        match &function.value(source).op {
            Op::LiveIn(_) if source != id => true,
            Op::LiveIn(source) => *source != var,
            Op::Unknown { .. } | Op::CallResult { .. } => false,
            _ => !reads.of(function, id),
        }
    };
    // The answer that ends the walk: a path with a value, or one without.
    let wanted = paths == Paths::Some;
    let mut seen: Vec<ValueId> = Vec::new();
    let mut work = vec![value];
    while let Some(id) = work.pop() {
        if seen.contains(&id) {
            continue;
        }
        if seen.len() == VALUES {
            return true;
        }
        seen.push(id);
        let here = match &function.value(id).op {
            Op::Phi { inputs, .. } => {
                work.extend(inputs.iter().map(|&(_, input)| input));
                continue;
            }
            // S0 is shown, and says nothing of S1.
            Op::Insert { lo: 0, into, .. } if part == Unshown::High => {
                work.push(*into);
                continue;
            }
            // One half is the function's own, or what lies below decides.
            Op::Insert { lo, into, v } => {
                let half = own(*v, *lo);
                if !half && part == Unshown::Whole {
                    work.push(*into);
                    continue;
                }
                half
            }
            _ => own(id, 0),
        };
        if here == wanted {
            return wanted;
        }
    }
    !wanted
}

/// The instructions that wrote a value in V1 which reaches a return and which
/// another instruction reads. Asked before simplification: `fmul d0, d0, d1`
/// of a constant in D1 then has the constant for its operand, and nothing
/// reads the register any more.
pub(super) fn read_members(function: &Function, registers: &[&str]) -> Vec<InsnIx> {
    let mut found = Vec::new();
    if !registers.contains(&"v1") {
        return found;
    }
    let mut members = Vec::new();
    for block in &function.blocks {
        if let Terminator::Return { values, .. } = &block.term {
            for &(loc, value) in values {
                if matches!(loc, RetLoc::Live(var) if function.var_is(var, "v1")) {
                    joined(function, value, |id| members.push(id));
                }
            }
        }
    }
    if members.is_empty() {
        return found;
    }
    members.sort_unstable();
    members.dedup();
    for &id in function.blocks.iter().flat_map(|block| &block.body) {
        match &function.value(id).op {
            Op::Phi { .. } | Op::Insert { .. } | Op::Call(_) => {}
            op => op.for_each_operand(|operand| {
                if members.binary_search(&operand).is_ok() {
                    found.extend(function.origins.members(function.value(operand).origin));
                }
            }),
        }
    }
    found.sort_unstable();
    found.dedup();
    found
}

/// Whether one of the values joined in `value` was written by an instruction
/// of `instructions`.
fn written_by(function: &Function, value: ValueId, instructions: &[InsnIx]) -> bool {
    let mut found = false;
    if !instructions.is_empty() {
        joined(function, value, |id| {
            let mut origins = function.origins.members(function.value(id).origin).iter();
            found |= origins.any(|at| instructions.binary_search(at).is_ok());
        });
    }
    found
}

/// Calls `visit` for each value joined in `value`, for [`VALUES`] at most.
fn joined(function: &Function, value: ValueId, mut visit: impl FnMut(ValueId)) {
    let mut seen: Vec<ValueId> = Vec::new();
    let mut work = vec![value];
    while let Some(id) = work.pop() {
        if seen.contains(&id) || seen.len() == VALUES {
            continue;
        }
        seen.push(id);
        match &function.value(id).op {
            Op::Phi { inputs, .. } => work.extend(inputs.iter().map(|&(_, input)| input)),
            _ => visit(id),
        }
    }
}

/// The values an instruction of the function reads, found at the first
/// question. A write of half a register keeps the other half and reads
/// neither.
#[derive(Default)]
struct Reads(OnceCell<Vec<bool>>);

impl Reads {
    fn of(&self, function: &Function, value: ValueId) -> bool {
        self.0.get_or_init(|| {
            let mut read = vec![false; function.values.len()];
            let body = function.blocks.iter().flat_map(|block| &block.body);
            for &id in body {
                match &function.value(id).op {
                    Op::Phi { .. } | Op::Insert { .. } | Op::Call(_) => {}
                    op => op.for_each_operand(|operand| read[operand as usize] = true),
                }
            }
            read
        })[value as usize]
    }
}
