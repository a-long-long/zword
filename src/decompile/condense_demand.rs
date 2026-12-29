//! Unknown bits nothing observes.
//!
//! A register a call left unknown is often written in part afterwards and
//! then only read in that part: `mov cl, 1` over what a call left in RCX,
//! with only CL compared or passed on; a call preserving the low half of
//! an AArch64 V8 (D8) and only D8 read again. The merged value then still
//! names the unknown, `(unknown_rcx & ~0xff) | 1`, although no bit of the
//! unknown reaches anything the function computes, stores, compares,
//! returns or passes on.
//!
//! This pass computes, for every value, the bits its readers demand,
//! backwards from everything that observes a value whole (a store, a call,
//! a comparison, an exit, an effect intrinsic) through the operations that
//! read only some bits of an operand (a partial insert, an extract, a
//! mask, a low-bit arithmetic result, a join). An unknown of which no bit
//! is demanded reaches nothing observable: it is replaced by zero, and
//! simplification folds the merges it was part of. An unknown of which
//! some bit is demanded stays as it is. Every value takes part, including
//! values nothing reads any more, so the demand is an over-approximation.
//!
//! From semantic profile bit 60 on, a merge of which only the written part
//! is demanded is that part, whatever stood above it: `mov al, 1` over a
//! pointer still in RAX, with only AL read again.

use super::hir::{
    self, Class, Function, IntrinsicDef, IssueKind, Op, RetLoc, Status, Terminator, ValueId,
};
use super::origin::{Basis, EMPTY_ORIGIN};
use crate::ir::{BinaryOp, Effect, Location, RegisterSlice, Value, X86FloatOp};
use crate::ssa::Variable;

/// Rounds of demand propagation over the function at most; joins around
/// loops settle in a few.
const MAX_ROUNDS: usize = 64;

fn mask(bits: u16) -> u128 {
    if bits >= 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    }
}

/// The bits at and below the highest demanded one: what addition,
/// subtraction, multiplication and negation need of their operands.
fn low_fill(demand: u128) -> u128 {
    if demand == 0 {
        0
    } else {
        mask(128 - demand.leading_zeros() as u16)
    }
}

/// Replace every unknown of which no bit is demanded by zero. Returns
/// whether anything changed.
///
/// `float_slices` (profile bit 66) takes an A64 scalar floating-point
/// operation to demand only the operand slices of the registers it reads
/// as operands ([`slice_reads`]). `merges` (profile bit 60) also replaces
/// a merge into the low bits of an integer, of which only those are
/// demanded, by their zero extension.
pub fn run(function: &mut Function, float_slices: bool, merges: bool) -> bool {
    if !function.values.iter().any(|value| match value.op {
        Op::Unknown { .. } => true,
        Op::Insert { lo: 0, .. } => merges && value.class == Class::Int && value.bits <= 64,
        _ => false,
    }) {
        return false;
    }
    let order = if merges { Order::Walk } else { Order::Rounds };
    let Some(demand) = demanded_bits(function, float_slices, order) else {
        return false;
    };
    let mut replaced = false;
    if merges {
        for index in 0..function.values.len() {
            let value = &function.values[index];
            if let Op::Insert { lo: 0, v, .. } = value.op
                && value.class == Class::Int
                && value.bits <= 64
                && value.uses > 0
                && function.values[v as usize].bits < value.bits
                && demand[index] & !mask(function.values[v as usize].bits) == 0
            {
                function.values[index].op = Op::Ext { signed: false, v };
                replaced = true;
            }
        }
    }
    for (value, wanted) in function.values.iter_mut().zip(demand) {
        if matches!(value.op, Op::Unknown { .. })
            && value.class == Class::Int
            && wanted == 0
            && value.uses > 0
        {
            value.op = Op::constant(0);
            replaced = true;
        }
    }
    replaced
}

/// Entry values a walk back from the upper part an instruction keeps meets
/// behind joins and partial writes.
const MAX_KEPT_WALK: usize = 64;

/// An entry value of a vector register that an instruction reads only for
/// the upper part of its result.
enum Kept {
    /// Argument `argument` of a scalar floating-point operation.
    Argument { value: ValueId, argument: usize },
    /// The rest of the register a scalar is written into.
    Rest { value: ValueId, scalar: ValueId },
}

/// Take entry values out of the upper part of scalar floating-point results
/// where nothing reads that part; returns how many operations changed.
///
/// `cvtsi2sd xmm0, edi` writes the low 64 bits of XMM0 and keeps the others,
/// and `fadd d0, d1, d2` keeps the upper half of V0 under Arm's
/// IsMerging(FPCR). A function that begins with one so depends on the XMM0
/// or V0 it was entered with, although its caller passed nothing there: the
/// text named a register nothing declares, or the function got a parameter
/// it does not have. The operation takes 0 instead where every reader of the
/// result, through joins, copies, calls and returns, reads the low part
/// alone. A reader of the upper part, a store of the register or a reader
/// that is not known keeps the entry value.
///
/// Both conventions leave the bits of a register above a `float` or `double`
/// it passes undefined, so a call or a return reads as much of a register as
/// the last scalar write to it wrote ([`super::calls::float_lane`]), as the
/// text shows it.
pub(super) fn drop_kept_entry_values(function: &mut Function) -> u32 {
    let mut kept = Vec::new();
    for (id, value) in function.values.iter().enumerate() {
        let id = id as ValueId;
        match &value.op {
            Op::Insert { lo: 0, into, v }
                if value.bits == 128
                    && value.class == Class::Int
                    && matches!(function.value(*v).bits, 32 | 64)
                    && function.value(*v).class == Class::Int
                    && from_entry(function, *into) =>
            {
                kept.push(Kept::Rest {
                    value: id,
                    scalar: *v,
                });
            }
            Op::Intrinsic { name, args } if merged_result(function, *name, true).is_some() => {
                let Some(reads) = slice_reads(function, *name, 0, true) else {
                    continue;
                };
                for (argument, (&arg, &read)) in args.iter().zip(&reads).enumerate() {
                    if read == 0 && from_entry(function, arg) {
                        kept.push(Kept::Argument {
                            value: id,
                            argument,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    if kept.is_empty() {
        return 0;
    }
    let Some(demand) = demanded(
        function,
        Readers::Lanes,
        returned_bits(function),
        Order::Walk,
    ) else {
        return 0;
    };
    let mut result_demand = std::collections::HashMap::new();
    for (id, value) in function.values.iter().enumerate() {
        if let Op::Result { of, index } = value.op {
            *result_demand.entry((of, index)).or_insert(0u128) |= demand[id];
        }
    }
    let mut zero = None;
    let mut changed = 0;
    for kept in kept {
        match kept {
            Kept::Rest { value, scalar } => {
                let field = mask(function.value(scalar).bits);
                if demand[value as usize] & !field == 0 {
                    function.values[value as usize].op = Op::Ext {
                        signed: false,
                        v: scalar,
                    };
                    changed += 1;
                }
            }
            Kept::Argument { value, argument } => {
                let Op::Intrinsic { name, .. } = function.value(value).op else {
                    continue;
                };
                let wanted = merged_result(function, name, true)
                    .and_then(|index| result_demand.get(&(value, index)).copied())
                    .unwrap_or(0);
                let read = slice_reads(function, name, wanted, true)
                    .and_then(|reads| reads.get(argument).copied());
                if read != Some(0) {
                    continue;
                }
                let zero = *zero.get_or_insert_with(|| {
                    function.values.push(hir::Value {
                        op: Op::constant(0),
                        bits: 128,
                        class: Class::Int,
                        origin: EMPTY_ORIGIN,
                        basis: Basis::Derived,
                        uses: 0,
                        tainted: false,
                        rule: None,
                    });
                    (function.values.len() - 1) as ValueId
                });
                if let Op::Intrinsic { args, .. } = &mut function.values[value as usize].op {
                    args[argument] = zero;
                    changed += 1;
                }
            }
        }
    }
    if changed > 0 {
        function.recount();
    }
    changed
}

/// Whether `value`, a vector register, holds on some path what the function
/// was entered with, in whole or beside a scalar written into it.
fn from_entry(function: &Function, value: ValueId) -> bool {
    let mut seen: smallvec::SmallVec<[ValueId; 16]> = smallvec::smallvec![value];
    let mut next = 0;
    while let Some(&id) = seen.get(next) {
        next += 1;
        let value = function.value(id);
        if value.bits != 128 || value.class != Class::Int {
            continue;
        }
        let mut follow = |id: ValueId| {
            if seen.len() < MAX_KEPT_WALK && !seen.contains(&id) {
                seen.push(id);
            }
        };
        match &value.op {
            Op::LiveIn(_) => return true,
            Op::Phi { inputs, .. } => inputs.iter().for_each(|&(_, input)| follow(input)),
            Op::Insert { into, .. } => follow(*into),
            _ => {}
        }
    }
    false
}

/// A function that [`drop_kept_entry_values`] took a parameter from was
/// partial for it, and its text is whole without. That says nothing of its
/// result: where every return shows a value that the function reads itself (the
/// bound of a loop, the address a stack check loads its guard from), it can be
/// what was left in the register, and the function stays partial. A constant,
/// a value nothing else reads and the result of a call are as in any other.
pub(super) fn settle_used_result(function: &mut Function) {
    let mut returns = Vec::new();
    for block in &function.blocks {
        let Terminator::Return { values, .. } = &block.term else {
            continue;
        };
        match super::emit::returned_at(function, values) {
            Some((RetLoc::Integer(_), value)) if used_itself(function, value) => {
                returns.push(return_address(function, block));
            }
            Some(_) => return,
            None => {}
        }
    }
    let Some(&first) = returns.iter().min() else {
        return;
    };
    report_returns(function, IssueKind::UsedResultNotProven, &[first]);
}

/// The address of the last instruction of `block`: that of its return.
pub(super) fn return_address(function: &Function, block: &super::hir::Block) -> u64 {
    let last = (block.first_insn + block.insn_count).checked_sub(1);
    let last = last.and_then(|last| function.insns.get(last as usize));
    last.map_or(block.start, |insn| insn.address)
}

/// Makes `function` partial for what `kind` says of its returns at `addresses`.
pub(super) fn report_returns(function: &mut Function, kind: IssueKind, addresses: &[u64]) {
    for &address in addresses {
        super::m68k_results::add_issue(function, kind, address);
    }
    function
        .issues
        .sort_by_key(|issue| (issue.kind, issue.address));
    if function.status == Status::Complete {
        function.status = Status::Partial;
    }
}

/// Whether the value of a result register is, on every path that sets it, one
/// that an instruction of the function reads.
fn used_itself(function: &Function, value: ValueId) -> bool {
    let mut seen: smallvec::SmallVec<[ValueId; 16]> = smallvec::smallvec![value];
    let mut next = 0;
    let mut own = false;
    while let Some(&id) = seen.get(next) {
        next += 1;
        match &function.value(id).op {
            Op::Phi { inputs, .. } => {
                for &(_, input) in inputs {
                    if !seen.contains(&input) {
                        if seen.len() == MAX_KEPT_WALK {
                            return false;
                        }
                        seen.push(input);
                    }
                }
            }
            Op::CallResult { .. } | Op::Unknown { .. } => {}
            Op::Result { of, .. } if matches!(function.value(*of).op, Op::CallResult { .. }) => {}
            Op::Const(_) | Op::SlotAddr(_) => return false,
            _ if super::calls::read_by_an_instruction(function, id) => own = true,
            _ => return false,
        }
    }
    own
}

/// What [`demanded`] knows of the readers of a value.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Readers {
    /// An intrinsic, a call and an exit read their operands whole.
    Whole,
    /// A64 scalar floating-point operations read operand slices (bit 66).
    Slices,
    /// X86-64 ones do, too, and a call or an exit reads the scalar lane last
    /// written to a vector register ([`drop_kept_entry_values`]).
    Lanes,
}

/// Bits each value's readers can observe. A landing pad also needs these
/// masks for entry registers the unwinder restores only in part. No mask
/// is safe to use if propagation did not settle within the bound.
pub(super) fn demanded_bits(
    function: &Function,
    float_slices: bool,
    order: Order,
) -> Option<Vec<u128>> {
    demanded_beside(function, float_slices, returned_bits(function), order)
}

/// The bits of the integer return register that a return reads.
fn returned_bits(function: &Function) -> u128 {
    function
        .narrow_result
        .map_or(u128::MAX, |result| mask(result.bits))
}

/// How the demand is handed on until it settles. The answer is the same;
/// not whether there is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Order {
    /// In rounds over the whole function until one changes nothing, and no
    /// answer after [`MAX_ROUNDS`]: a loop that shifts a 64-bit value by one
    /// bit needs more. The outputs before profile bit 60 were made so.
    Rounds,
    /// In one walk from the end, and again from the values whose demand grew
    /// after the walk had passed them.
    Walk,
}

/// [`demanded_bits`] where a return reads the bits `result` of the integer
/// return register.
pub(super) fn demanded_beside(
    function: &Function,
    float_slices: bool,
    result: u128,
    order: Order,
) -> Option<Vec<u128>> {
    let readers = if float_slices {
        Readers::Slices
    } else {
        Readers::Whole
    };
    demanded(function, readers, result, order)
}

fn demanded(
    function: &Function,
    readers: Readers,
    result: u128,
    order: Order,
) -> Option<Vec<u128>> {
    let count = function.values.len();
    let mut table = Table {
        function,
        readers,
        result,
        demand: vec![0u128; count],
        results: std::collections::HashMap::new(),
        at: count,
        late: Vec::new(),
        changed: false,
    };
    // Exits observe their values whole, or the scalar a register holds, or a
    // result narrower than its register.
    for block in &function.blocks {
        match &block.term {
            Terminator::Return { values, target, .. } if result != u128::MAX => {
                for &(loc, value) in values {
                    let read = match loc {
                        RetLoc::Integer(_) => result,
                        _ => u128::MAX,
                    };
                    table.observe(value, read);
                }
                if let Some(target) = *target {
                    table.observe(target, u128::MAX);
                }
            }
            term => term.for_each_operand(|operand| table.observe(operand, u128::MAX)),
        }
    }
    // So do calls, once: what they read depends on nothing below.
    if readers == Readers::Lanes {
        for value in &function.values {
            if let Op::Call(_) = value.op {
                value
                    .op
                    .for_each_operand(|operand| table.observe(operand, u128::MAX));
            }
        }
    }
    if readers != Readers::Whole {
        for (id, value) in function.values.iter().enumerate() {
            if let Op::Result { of, index } = value.op {
                let list = table.results.entry(of).or_default();
                list.push((index, id as ValueId));
            }
        }
    }
    // Every value, placed or not, takes part: a value nothing reads can only
    // add demand.
    if order == Order::Rounds {
        for _ in 0..MAX_ROUNDS {
            table.changed = false;
            for index in (0..count).rev() {
                table.read(index);
            }
            if !table.changed {
                return Some(table.demand);
            }
        }
        return None;
    }
    // A reader mostly stands behind what it reads, so one walk from the end
    // settles nearly all of them.
    for index in (0..count).rev() {
        table.at = index;
        table.read(index);
    }
    // What a reader in front of it, or a loop, asked of a value the walk had
    // passed. The bits of a value only grow, so this ends.
    table.at = 0;
    while let Some(id) = table.late.pop() {
        table.read(id as usize);
    }
    Some(table.demand)
}

/// The demand on every value, while it is worked out.
struct Table<'a> {
    function: &'a Function,
    readers: Readers,
    /// The bits of the integer return register that a return reads.
    result: u128,
    demand: Vec<u128>,
    /// The results of each intrinsic, by index, for the merge source of an
    /// A64 floating-point operation.
    results: std::collections::HashMap<ValueId, Vec<(u8, ValueId)>>,
    /// The value the walk has come to: those from it on have been read.
    at: usize,
    /// Values whose demand grew after they were read.
    late: Vec<ValueId>,
    /// The demand on some value grew.
    changed: bool,
}

impl Table<'_> {
    fn constant(&self, id: ValueId) -> Option<u128> {
        match self.function.values[id as usize].op {
            Op::Const(value) => Some(value.get()),
            _ => None,
        }
    }

    fn bits(&self, id: ValueId) -> u16 {
        self.function.values[id as usize].bits
    }

    /// A reader of `id` demands the bits `wanted` of it.
    #[inline]
    fn add(&mut self, id: ValueId, wanted: u128) {
        let Some(slot) = self.demand.get_mut(id as usize) else {
            return;
        };
        let value = &self.function.values[id as usize];
        let before = *slot;
        *slot |= wanted & mask(value.bits);
        if *slot == before {
            return;
        }
        self.changed = true;
        if (id as usize) < self.at {
            return;
        }
        // Nothing stands behind most of what a loop brings back.
        if !matches!(value.op, Op::Const(_) | Op::LiveIn(_) | Op::Unknown { .. }) {
            self.late.push(id);
        }
    }

    /// A call or an exit reads the bits `read` of `id`, or of the scalar the
    /// register holds.
    fn observe(&mut self, id: ValueId, read: u128) {
        let mut wanted = read;
        if self.readers == Readers::Lanes
            && (id as usize) < self.demand.len()
            && let Some((_, lane)) = super::calls::float_lane(self.function, id)
        {
            wanted &= mask(lane.bits());
        }
        self.add(id, wanted);
    }

    /// Hand the demand on the value at `index` on to its operands.
    fn read(&mut self, index: usize) {
        let id = index as ValueId;
        let function = self.function;
        let value = &function.values[index];
        let wanted = self.demand[index];
        let lanes = self.readers == Readers::Lanes;
        match &value.op {
            Op::Phi { inputs, .. } => {
                for &(_, input) in inputs.iter() {
                    self.add(input, wanted);
                }
            }
            Op::Insert { lo, into, v } => {
                let field = mask(self.bits(*v)).checked_shl(u32::from(*lo)).unwrap_or(0);
                self.add(*into, wanted & !field);
                self.add(*v, (wanted & field) >> lo);
            }
            Op::Extract { lo, v } => {
                let part = (wanted & mask(value.bits))
                    .checked_shl(u32::from(*lo))
                    .unwrap_or(0);
                self.add(*v, part);
            }
            Op::Ext { signed, v } => {
                let width = self.bits(*v);
                let mut part = wanted & mask(width);
                if *signed && wanted & !mask(width) != 0 && width > 0 {
                    part |= 1u128 << (width - 1);
                }
                self.add(*v, part);
            }
            Op::Not(v) => self.add(*v, wanted),
            Op::Neg(v) => self.add(*v, low_fill(wanted)),
            Op::Select { c, t, f } => {
                self.add(*c, u128::MAX);
                self.add(*t, wanted);
                self.add(*f, wanted);
            }
            Op::Bin(op, a, b) => self.read_both(*op, *a, *b, wanted),
            // An A64 scalar floating-point operation reads a source
            // register only through its operand slice (D8 of V8).
            Op::Intrinsic { name, args } if self.readers != Readers::Whole => {
                let result = merged_result(function, *name, lanes)
                    .and_then(|index| {
                        self.results.get(&id).map(|list| {
                            list.iter()
                                .filter(|(at, _)| *at == index)
                                .fold(0, |wanted, (_, value)| {
                                    wanted | self.demand[*value as usize]
                                })
                        })
                    })
                    .unwrap_or(0);
                let reads = slice_reads(function, *name, result, lanes);
                for (index, &operand) in args.iter().enumerate() {
                    let wanted = reads
                        .as_ref()
                        .and_then(|reads| reads.get(index).copied())
                        .unwrap_or(u128::MAX);
                    self.add(operand, wanted);
                }
            }
            Op::Result { of, .. } => {
                self.add(*of, u128::MAX);
                // The operation asks what is demanded of its results.
                if self.readers != Readers::Whole && (*of as usize) >= self.at {
                    self.late.push(*of);
                }
            }
            Op::Call(_) if lanes => {}
            // A stack-cookie check hands the result on to the return, which
            // says what is read of it.
            Op::Call(site) if self.result != u128::MAX => {
                let kept = super::calls::kept_register(function, site);
                if let super::hir::Target::Indirect { value } = site.target {
                    self.add(value, u128::MAX);
                }
                for arg in &site.args {
                    let super::hir::ArgLoc::Register(var) = arg.loc;
                    let read = if kept == Some(var) {
                        self.result
                    } else {
                        u128::MAX
                    };
                    self.add(arg.value, read);
                }
                self.add(site.mem, u128::MAX);
            }
            // Everything else reads its operands whole.
            op => op.for_each_operand(|operand| self.add(operand, u128::MAX)),
        }
    }

    fn read_both(&mut self, op: BinaryOp, a: ValueId, b: ValueId, wanted: u128) {
        match op {
            BinaryOp::And => match (self.constant(a), self.constant(b)) {
                (_, Some(c)) => self.add(a, wanted & c),
                (Some(c), _) => self.add(b, wanted & c),
                _ => {
                    self.add(a, wanted);
                    self.add(b, wanted);
                }
            },
            BinaryOp::Or => match (self.constant(a), self.constant(b)) {
                (_, Some(c)) => self.add(a, wanted & !c),
                (Some(c), _) => self.add(b, wanted & !c),
                _ => {
                    self.add(a, wanted);
                    self.add(b, wanted);
                }
            },
            BinaryOp::Xor => {
                self.add(a, wanted);
                self.add(b, wanted);
            }
            BinaryOp::Add | BinaryOp::Subtract | BinaryOp::Multiply => {
                self.add(a, low_fill(wanted));
                self.add(b, low_fill(wanted));
            }
            BinaryOp::ShiftLeft | BinaryOp::ShiftRight => {
                let part = match self.constant(b) {
                    Some(k @ 0..128) if op == BinaryOp::ShiftLeft => wanted >> k,
                    Some(k @ 0..128) => wanted << k,
                    _ => u128::MAX,
                };
                self.add(a, part);
                self.add(b, u128::MAX);
            }
            _ => {
                self.add(a, u128::MAX);
                self.add(b, u128::MAX);
            }
        }
    }
}

/// The bits of each argument a scalar floating-point intrinsic reads, in
/// argument order, or `None` for any other intrinsic. `result` is the
/// demand on the destination register's new value; `x86` asks about x86-64
/// operations, too.
///
/// A register read as an operand (`Rn`, `Rm`, `Ra`, or a conversion's
/// source) is read in that slice. The register the result merges into
/// (`merge_from`) supplies only the result's bits above the operation's
/// width, and only when Arm's IsMerging(FPCR) holds; below them the result
/// is the operation's, and without merging the upper bits are zero. So it
/// is read in the upper bits `result` demands. The register an x86-64
/// operation writes supplies those bits always, and the low ones where it is
/// the left operand. Every other argument (FPCR, FPSR, MXCSR) is read whole.
fn slice_reads(function: &Function, name: u32, result: u128, x86: bool) -> Option<Vec<u128>> {
    let IntrinsicDef::Effect { effect, reads, .. } = function.intrinsics.get(name as usize)? else {
        return None;
    };
    let (operands, merge_from, width): (Vec<&Value>, Option<&RegisterSlice>, u16) =
        match effect.as_ref() {
            Effect::Aarch64Float {
                operands,
                merge_from,
                bits,
                ..
            } => (operands.iter().collect(), merge_from.as_ref(), *bits),
            Effect::Aarch64FloatFixed {
                source,
                merge_from,
                floating_bits,
                ..
            } => (vec![source.as_ref()], merge_from.as_ref(), *floating_bits),
            // An integer result keeps nothing, nor does a packed one.
            Effect::X86Float {
                op,
                bits,
                register,
                source,
                ..
            } if x86 => (
                vec![source],
                Some(register).filter(|_| !op.to_integer() && !op.is_packed()),
                *bits,
            ),
            _ => return None,
        };
    // `addsd xmm0, xmm1` reads the low part of XMM0, `cvtsi2sd xmm0, edi`
    // none of it.
    let left = match effect.as_ref() {
        Effect::X86Float { op, bits, .. } if !converts(*op) => mask(*bits),
        _ => 0,
    };
    let slices: Vec<&RegisterSlice> = operands
        .iter()
        .filter_map(|operand| match operand {
            Value::Read { location } => match location.as_ref() {
                Location::Register { slice } => Some(slice),
                _ => None,
            },
            _ => None,
        })
        .collect();
    let merged = result & !mask(width);
    Some(
        reads
            .iter()
            .map(|&var| {
                let Some(Variable::Register { root }) =
                    function.vars.get(usize::from(var)).map(|var| &var.variable)
                else {
                    return u128::MAX;
                };
                let merges = merge_from.is_some_and(|slice| slice.root == *root);
                let operand = slices.iter().filter(|slice| slice.root == *root).fold(
                    0u128,
                    |wanted, slice| {
                        wanted
                            | mask(u16::from(slice.bits))
                                .checked_shl(u32::from(slice.low_bit))
                                .unwrap_or(0)
                    },
                );
                if merges {
                    operand | left | merged
                } else if operand != 0 {
                    operand
                } else {
                    u128::MAX
                }
            })
            .collect(),
    )
}

/// Whether an x86-64 scalar operation computes its result from the source
/// alone, and takes only the upper part of it from the register it writes.
const fn converts(op: X86FloatOp) -> bool {
    matches!(
        op,
        X86FloatOp::FromSigned | X86FloatOp::Widen | X86FloatOp::Narrow | X86FloatOp::SquareRoot
    )
}

/// The written register that keeps the upper part of its old value, or of
/// the one `merge_from` names, in a scalar floating-point intrinsic: its
/// result index, or `None`. `x86` as in [`slice_reads`].
fn merged_result(function: &Function, name: u32, x86: bool) -> Option<u8> {
    let IntrinsicDef::Effect { effect, writes, .. } = function.intrinsics.get(name as usize)?
    else {
        return None;
    };
    let merge_from = match effect.as_ref() {
        Effect::Aarch64Float { merge_from, .. } | Effect::Aarch64FloatFixed { merge_from, .. } => {
            merge_from.as_ref()?
        }
        Effect::X86Float { op, register, .. }
            if x86 && !op.to_integer() && !op.is_packed() && !op.is_comparison() =>
        {
            register
        }
        _ => return None,
    };
    writes
        .iter()
        .position(|&var| {
            matches!(function.vars.get(usize::from(var)).map(|var| &var.variable),
                Some(Variable::Register { root }) if *root == merge_from.root)
        })
        .and_then(|index| u8::try_from(index).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::rules::tests::Sketch;
    use crate::ir::{Aarch64FloatOp, RegisterName};

    fn read(root: &str, bits: u8) -> Value {
        Value::Read {
            location: Box::new(Location::Register {
                slice: RegisterSlice {
                    root: RegisterName::from(root),
                    low_bit: 0,
                    bits,
                },
            }),
        }
    }

    fn whole(root: &str) -> RegisterSlice {
        RegisterSlice {
            root: RegisterName::from(root),
            low_bit: 0,
            bits: 128,
        }
    }

    /// V8 after a call: its low half kept, its upper half unknown, as SSA
    /// construction merges them (`Insert { lo: 0, into: unknown, v: low }`).
    fn after_call(sketch: &mut Sketch, root: &str) -> (VarIdOf, ValueId, ValueId) {
        let before = sketch.int(128);
        let Op::LiveIn(var) = sketch.function.value(before).op else {
            panic!("expected the incoming value");
        };
        sketch.function.vars[usize::from(var)].variable = Variable::Register { root: root.into() };
        let low = sketch.op(Op::Extract { lo: 0, v: before }, 64);
        let unknown = sketch.unknown(128);
        let Op::Unknown { cause, .. } = sketch.function.value(unknown).op else {
            panic!("expected the unknown value");
        };
        sketch.function.values[unknown as usize].op = Op::Unknown { var, cause };
        let merged = sketch.op(
            Op::Insert {
                lo: 0,
                into: unknown,
                v: low,
            },
            128,
        );
        (var, unknown, merged)
    }

    type VarIdOf = super::super::hir::VarId;

    /// `fcmp d8, d8` after a call reads only D8, so the upper half of V8
    /// the call left unknown reaches nothing, with bit 66; without it the
    /// comparison reads its argument whole and the unknown stays.
    #[test]
    fn a_float_comparison_demands_only_its_operand_slices() {
        let build = || {
            let mut sketch = Sketch::new();
            let fpcr = sketch.int(64);
            let Op::LiveIn(fpcr_var) = sketch.function.value(fpcr).op else {
                panic!("expected FPCR's incoming value");
            };
            let (v8, unknown, merged) = after_call(&mut sketch, "v8");
            let nzcv = sketch.var(Variable::Nzcv, 0, Class::Flags);
            sketch.function.intrinsics.push(IntrinsicDef::Effect {
                effect: Box::new(Effect::Aarch64Float {
                    op: Aarch64FloatOp::Compare,
                    bits: 64,
                    operands: vec![read("v8", 64), read("v8", 64)],
                    destination: None,
                    merge_from: None,
                }),
                reads: vec![fpcr_var, v8],
                writes: vec![nzcv],
                side_effect: false,
            });
            let compare = sketch.place(
                Op::Intrinsic {
                    name: 0,
                    args: Box::new([fpcr, merged]),
                },
                0,
                Class::Tuple,
            );
            let flags = sketch.place(
                Op::Result {
                    of: compare,
                    index: 0,
                },
                0,
                Class::Flags,
            );
            (sketch.returning(flags), unknown)
        };
        let (mut before, unknown) = build();
        assert!(!run(&mut before, false, false));
        assert!(matches!(before.value(unknown).op, Op::Unknown { .. }));
        let (mut after, unknown) = build();
        assert!(run(&mut after, true, false));
        assert_eq!(after.value(unknown).op, Op::constant(0));
    }

    /// `fmul d9, d0, d9` merges the upper half of V9 into its result only
    /// when IsMerging(FPCR) holds: the old V9 is read in D9 and in the upper
    /// bits the result's readers demand. Read as D9 only, the unknown upper
    /// half reaches nothing; returned whole, it stays.
    #[test]
    fn a_merge_source_is_read_in_the_upper_bits_its_result_supplies() {
        let build = |whole_result: bool| {
            let mut sketch = Sketch::new();
            let fpcr = sketch.int(64);
            let Op::LiveIn(fpcr_var) = sketch.function.value(fpcr).op else {
                panic!("expected FPCR's incoming value");
            };
            let v0 = sketch.int(128);
            let Op::LiveIn(v0_var) = sketch.function.value(v0).op else {
                panic!("expected V0's incoming value");
            };
            sketch.function.vars[usize::from(v0_var)].variable =
                Variable::Register { root: "v0".into() };
            let (v9, unknown, merged) = after_call(&mut sketch, "v9");
            sketch.function.intrinsics.push(IntrinsicDef::Effect {
                effect: Box::new(Effect::Aarch64Float {
                    op: Aarch64FloatOp::Multiply,
                    bits: 64,
                    operands: vec![read("v0", 64), read("v9", 64)],
                    destination: Some(whole("v9")),
                    merge_from: Some(whole("v9")),
                }),
                reads: vec![fpcr_var, v0_var, v9],
                writes: vec![v9],
                side_effect: false,
            });
            let product = sketch.place(
                Op::Intrinsic {
                    name: 0,
                    args: Box::new([fpcr, v0, merged]),
                },
                0,
                Class::Tuple,
            );
            let result = sketch.op(
                Op::Result {
                    of: product,
                    index: 0,
                },
                128,
            );
            let observed = if whole_result {
                result
            } else {
                sketch.op(Op::Extract { lo: 0, v: result }, 64)
            };
            (sketch.returning(observed), unknown)
        };
        let (mut low, unknown) = build(false);
        assert!(!run(&mut low.clone(), false, false));
        assert!(run(&mut low, true, false));
        assert_eq!(low.value(unknown).op, Op::constant(0));
        let (mut full, unknown) = build(true);
        assert!(!run(&mut full, true, false));
        assert!(matches!(full.value(unknown).op, Op::Unknown { .. }));
    }

    /// A join at the head of a loop stands in front of the value the loop
    /// brings back, so what is read of the join reaches that value only after
    /// the walk has passed it.
    #[test]
    fn a_loop_hands_the_demand_on_a_join_back_to_its_body() {
        let build = |whole: bool| {
            let mut sketch = Sketch::new();
            let (start, low, cond) = (sketch.int(64), sketch.int(8), sketch.int(1));
            let head = sketch.block();
            let join = |back| Op::Phi {
                var: 0,
                inputs: Box::new([(0, start), (head, back)]),
            };
            let join_id = sketch.op(join(start), 64);
            let unknown = sketch.unknown(64);
            let merged = sketch.op(
                Op::Insert {
                    lo: 0,
                    into: unknown,
                    v: low,
                },
                64,
            );
            sketch.function.values[join_id as usize].op = join(merged);
            let end = sketch.block();
            let read = if whole {
                join_id
            } else {
                sketch.op(Op::Extract { lo: 0, v: join_id }, 8)
            };
            sketch.terminate(0, Terminator::Jump(head));
            sketch.terminate(
                head,
                Terminator::Branch {
                    cond,
                    then_: head,
                    else_: end,
                },
            );
            sketch.returns(end, &[read]);
            (sketch.finish(), unknown, merged)
        };
        let (mut whole, unknown, merged) = build(true);
        assert!(!run(&mut whole, false, true));
        assert!(matches!(whole.value(unknown).op, Op::Unknown { .. }));
        assert!(matches!(whole.value(merged).op, Op::Insert { .. }));
        let (mut part, unknown, merged) = build(false);
        assert!(run(&mut part, false, true));
        assert_eq!(part.value(unknown).op, Op::constant(0));
        assert!(matches!(
            part.value(merged).op,
            Op::Ext { signed: false, .. }
        ));
    }

    /// `do { bits |= x & 1; x >>= 1; } while (..);` over 64 bits: each round
    /// brings one more bit of `x` back to the head of the loop. The rounds
    /// over the function gave up there, and plans made so keep what they had.
    #[test]
    fn a_loop_that_shifts_by_one_bit_settles_in_a_walk() {
        let mut sketch = Sketch::new();
        let (start, cond, one) = (sketch.int(64), sketch.int(1), sketch.k(1, 8));
        let head = sketch.block();
        let join = |back| Op::Phi {
            var: 0,
            inputs: Box::new([(0, start), (head, back)]),
        };
        let value = sketch.op(join(start), 64);
        let shifted = sketch.bin(BinaryOp::ShiftRight, value, one, 64);
        sketch.function.values[value as usize].op = join(shifted);
        let end = sketch.block();
        let bit = sketch.op(Op::Extract { lo: 0, v: value }, 1);
        sketch.terminate(0, Terminator::Jump(head));
        sketch.terminate(
            head,
            Terminator::Branch {
                cond,
                then_: head,
                else_: end,
            },
        );
        sketch.returns(end, &[bit]);
        let function = sketch.finish();
        assert!(demanded_bits(&function, false, Order::Rounds).is_none());
        let demand = demanded_bits(&function, false, Order::Walk).expect("a table");
        assert_eq!(demand[start as usize], u128::from(u64::MAX));
        assert_eq!(demand[bit as usize], 1);
    }
}
