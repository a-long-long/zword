//! Results of one or two bytes on x86 (semantic profile bit 60).
//!
//! A function that returns a `bool`, a `char` or a `short` sets AL or AX.
//! Both x86-64 conventions and the i386 ones leave the rest of the register
//! undefined, and compilers leave there what earlier code put in it:
//! `mov al, 1; ret` behind a call returns 1. Read as the whole register that
//! is `(v1 & 0xffffffffffffff00) | 1`, a value no source has.
//!
//! What stands above a written low part at a return decides. The result is
//! the low part where that is
//!
//! - RAX as the function received it, or a register no caller passes a value
//!   in: nothing set it, so no caller can use it;
//! - what a call left in RAX, a constant, or a value that the function also
//!   used for something else, bits above the low part included. The last
//!   instruction would have to write a field of a small structure for these
//!   to be part of the result, so the text says that it takes them for left
//!   over.
//!
//! It is not decided, and the text keeps the whole register, where the
//! function put the value there for the return alone or copied a parameter
//! there (`mov rax, rdi; mov al, 1`), unless it is part of an address the
//! function reads or writes: then it is no structure whose first byte
//! changes. Nor is it decided where another return gives a value of more
//! than 32 bits, a constant the low part does not hold, or a part of another
//! width, and where a second register belongs to the result. Where the upper
//! part is only taken for left over, a return that computes 32 bits
//! contradicts it as well: behind `call f; test eax, eax; jne`, EAX is 0, and
//! `mov al, 1` makes an `int` of it.

use super::emit;
use super::hir::{Function, NarrowResult, Op, RetLoc, Terminator, ValueId, VarId};
use super::rules::low_mask;
use crate::ir::BinaryOp;
use crate::ssa::Variable;
use smallvec::{SmallVec, smallvec};

/// Values looked at below the returns of one function.
const MAX_VALUES: usize = 256;

/// Values looked at to say that one has no bit above a part.
const MAX_FITTED: usize = 256;

/// Values looked at in the sum that is an address.
const MAX_TERMS: usize = 16;

/// Passes over those values before the answer is given up.
const MAX_PASSES: usize = 16;

/// A value, and whether only its low 32 bits belong to the result.
type Node = (ValueId, bool);

/// Registers a caller passes integers in, under either x86-64 convention.
const PASSED: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];

/// What a value holds above its low byte or word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Above {
    /// Nothing that says more than 32 bits belong to it, nor that fewer do.
    Open,
    /// Left over from earlier code, above this many bits.
    Left(NarrowResult),
    /// A part of the value.
    Kept,
}

/// What stood in a register whose low part an instruction then wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Under {
    Zero,
    Leftover { assumed: bool },
    Kept,
}

/// Decide [`Function::narrow_result`] of a simplified function.
pub fn settle(function: &mut Function) {
    function.narrow_result = None;
    let Some((result, constants)) = decide(function) else {
        return;
    };
    // `mov eax, 0xffffffff` returns the byte 0xff.
    for id in constants {
        let value = &mut function.values[id as usize];
        if let Op::Const(constant) = value.op
            && value.uses == 1
        {
            value.op = Op::constant(constant.get() & low_mask(result.bits));
        }
    }
    function.narrow_result = Some(result);
}

/// The result and the constants returned that say more than it holds.
fn decide(function: &Function) -> Option<(NarrowResult, Vec<ValueId>)> {
    let mut walk = Walk {
        function,
        register: 0,
        beside: None,
        address: None,
    };
    let mut roots: SmallVec<[Node; 8]> = SmallVec::new();
    for block in &function.blocks {
        let Terminator::Return { values, .. } = &block.term else {
            continue;
        };
        if values
            .iter()
            .any(|(loc, _)| matches!(loc, RetLoc::Second(_) | RetLoc::Left(_)))
        {
            return None;
        }
        let Some((loc, value)) = emit::returned_at(function, values) else {
            continue;
        };
        let RetLoc::Integer(var) = loc else {
            return None;
        };
        if !function.var_is(var, "rax") && !function.var_is(var, "eax") {
            return None;
        }
        walk.register = var;
        roots.push(walk.node(value, false));
    }
    let nodes = walk.reached(&roots)?;
    let states = walk.states(&nodes)?;
    let state = |node: &Node| {
        nodes
            .binary_search(node)
            .map_or(Above::Kept, |at| states[at])
    };
    let Above::Left(result) = roots
        .iter()
        .fold(Above::Open, |all, root| all.and(state(root)))
    else {
        return None;
    };
    let low = low_mask(result.bits);
    let mut wide = Vec::new();
    for (id, narrow) in walk.given(roots) {
        let Op::Const(constant) = function.value(id).op else {
            if result.assumed
                && state(&(id, narrow)) == Above::Open
                && !walk.agrees(id, result.bits)
            {
                return None;
            }
            continue;
        };
        let constant = constant.get() & low_mask(32.max(function.value(id).bits));
        if constant <= low {
            continue;
        }
        // The low part sign-extended to 32 or 64 bits.
        let sign = low ^ (low >> 1);
        if ![32, 64]
            .iter()
            .any(|&bits| constant & !low == low_mask(bits) & !low && constant & sign != 0)
        {
            return None;
        }
        wide.push(id);
    }
    Some((result, wide))
}

/// The part `result` behind an operation on it that also computes with what
/// stands above: the result has no more bits than the part, but it can have
/// fewer.
fn computed(result: NarrowResult) -> NarrowResult {
    NarrowResult {
        computed: true,
        ..result
    }
}

impl Above {
    /// What two values say together that are the result on different paths,
    /// or the operands of one operation.
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Open, one) | (one, Self::Open) => one,
            (Self::Left(one), Self::Left(other)) if one.bits == other.bits => {
                Self::Left(NarrowResult {
                    bits: one.bits,
                    assumed: one.assumed || other.assumed,
                    computed: one.computed && other.computed,
                })
            }
            _ => Self::Kept,
        }
    }
}

struct Walk<'a> {
    function: &'a Function,
    /// The integer return register.
    register: VarId,
    /// The bits of every value something else than a return reads, once
    /// asked for.
    beside: Option<Option<Vec<u128>>>,
    /// The parameter [`Self::in_address`] was asked about last, and its
    /// answer: every return of a function has the same one above its byte.
    address: Option<(ValueId, bool)>,
}

impl Walk<'_> {
    fn node(&self, id: ValueId, narrow: bool) -> Node {
        (id, narrow || self.function.value(id).bits <= 32)
    }

    /// The values that say what `node` holds, and whether each of them is the
    /// result itself on some path, not an operand of it.
    fn sources(&self, (id, narrow): Node) -> (SmallVec<[Node; 4]>, bool) {
        let bits = |id: ValueId| self.function.value(id).bits;
        match &self.function.value(id).op {
            Op::Phi { inputs, .. } => (
                inputs
                    .iter()
                    .map(|&(_, input)| self.node(input, narrow))
                    .collect(),
                true,
            ),
            &Op::Select { t, f, .. } => {
                (smallvec![self.node(t, narrow), self.node(f, narrow)], true)
            }
            // Above 32 bits stands zero or a copy of the sign.
            &Op::Ext { v, .. } if bits(v) == 32 => (smallvec![(v, true)], true),
            &Op::Extract { lo: 0, v } if bits(id) == 32 => (smallvec![(v, true)], true),
            &Op::Bin(
                BinaryOp::And
                | BinaryOp::Or
                | BinaryOp::Xor
                | BinaryOp::Add
                | BinaryOp::Subtract
                | BinaryOp::Multiply,
                a,
                b,
            ) => (smallvec![self.node(a, narrow), self.node(b, narrow)], false),
            _ => (SmallVec::new(), true),
        }
    }

    /// Every value that says what the `roots` hold, in the order of their
    /// numbers. `None` where no instruction wrote a low part, or where there
    /// are too many.
    fn reached(&self, roots: &[Node]) -> Option<Vec<Node>> {
        let mut nodes: Vec<Node> = Vec::new();
        let mut open: Vec<Node> = roots.to_vec();
        let mut written = false;
        while let Some(node) = open.pop() {
            let Err(at) = nodes.binary_search(&node) else {
                continue;
            };
            if nodes.len() == MAX_VALUES {
                return None;
            }
            nodes.insert(at, node);
            written |= matches!(self.function.value(node.0).op, Op::Insert { .. });
            open.extend(self.sources(node).0);
        }
        written.then_some(nodes)
    }

    /// What each of `nodes` holds. The answer for one does not depend on
    /// which return leads to it, nor on the order of the returns. `None`
    /// where the passes do not settle it.
    fn states(&mut self, nodes: &[Node]) -> Option<Vec<Above>> {
        // Of a value others say nothing is known at first.
        let mut states: Vec<Option<Above>> = nodes
            .iter()
            .map(|&node| self.sources(node).0.is_empty().then(|| self.own(node)))
            .collect();
        for _ in 0..MAX_PASSES {
            let mut changed = false;
            for (at, &node) in nodes.iter().enumerate() {
                let (sources, direct) = self.sources(node);
                if sources.is_empty() {
                    continue;
                }
                let mut held: Option<Above> = None;
                for source in &sources {
                    if let Some(state) = states[nodes.binary_search(source).ok()?] {
                        held = Some(held.map_or(state, |held| held.and(state)));
                    }
                }
                if !direct {
                    held = held.map(|held| self.operation(node, held));
                }
                changed |= states[at] != held;
                states[at] = held;
            }
            if !changed {
                return states.into_iter().collect();
            }
        }
        None
    }

    /// The values that are the result itself on some path, without those
    /// that only choose or widen one.
    fn given(&self, roots: SmallVec<[Node; 8]>) -> Vec<Node> {
        let mut seen: Vec<Node> = Vec::new();
        let mut found = Vec::new();
        let mut open = roots.into_vec();
        while let Some(node) = open.pop() {
            if seen.contains(&node) {
                continue;
            }
            seen.push(node);
            match self.sources(node) {
                (sources, true) if !sources.is_empty() => open.extend(sources),
                _ => found.push(node),
            }
        }
        found.sort_unstable();
        found
    }

    /// Whether the value `id` can be a result of `bits`: it has no bit above
    /// them, or is a value of that width, widened. What a call or an
    /// instruction left there whole says nothing, unless the function reads
    /// more of it than that: `if (f()) return` a value it tested as an `int`.
    fn agrees(&mut self, id: ValueId, bits: u16) -> bool {
        let function = self.function;
        match function.value(id).op {
            Op::Unknown { .. } => !self.read_above(id, bits),
            Op::Ext { v, .. } if function.value(v).bits <= bits => true,
            Op::Bin(op, a, b) if matches!(function.value(a).op, Op::Unknown { .. }) => {
                self.fits(id, bits) == Some(true)
                    || (self.leaves_above(op, b, bits) && !self.read_above(a, bits))
            }
            _ => self.fits(id, bits) == Some(true),
        }
    }

    /// Whether the operation `op` with `b` leaves what is above the low `bits`
    /// of an `int` as it is: `xor al, 1` behind a call.
    fn leaves_above(&self, op: BinaryOp, b: ValueId, bits: u16) -> bool {
        let Op::Const(constant) = self.function.value(b).op else {
            return false;
        };
        let above = low_mask(32) & !low_mask(bits);
        match op {
            BinaryOp::And => constant.get() & above == above,
            BinaryOp::Or | BinaryOp::Xor => constant.get() & above == 0,
            _ => false,
        }
    }

    /// Whether a value of more than 32 bits says that they belong to it.
    fn whole(&self, narrow: bool) -> Above {
        if narrow { Above::Open } else { Above::Kept }
    }

    /// Whether `id` has no bit above its low `bits`. `None` where that takes
    /// more than [`MAX_FITTED`] values to say.
    fn fits(&self, id: ValueId, bits: u16) -> Option<bool> {
        self.fits_within(id, bits, &mut Vec::new(), &mut 0)
    }

    /// The same below the values `open`, which are being asked about. One of
    /// them met again is a loop, `xor ebx, ebx; L: ...; sete bl; jmp L`: it
    /// has no such bit if none came in from outside, which the others say.
    fn fits_within(
        &self,
        id: ValueId,
        bits: u16,
        open: &mut Vec<ValueId>,
        looked_at: &mut usize,
    ) -> Option<bool> {
        let value = self.function.value(id);
        if value.bits <= bits || open.contains(&id) {
            return Some(true);
        }
        *looked_at += 1;
        if *looked_at > MAX_FITTED {
            return None;
        }
        open.push(id);
        let mut fits = |id| self.fits_within(id, bits, open, looked_at);
        let found = match &value.op {
            Op::Const(constant) => Some(constant.get() & low_mask(value.bits) <= low_mask(bits)),
            &Op::Ext { signed: false, v } | &Op::Extract { lo: 0, v } => fits(v),
            // `xor ecx, ecx; setae cl`.
            &Op::Insert { lo: 0, into, v }
            | &Op::Bin(BinaryOp::Or | BinaryOp::Xor, into, v)
            | &Op::Select { t: into, f: v, .. } => match fits(into) {
                Some(true) => fits(v),
                found => found,
            },
            &Op::Bin(BinaryOp::And, a, b) => match (fits(a), fits(b)) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (None, _) | (_, None) => None,
                _ => Some(false),
            },
            Op::Phi { inputs, .. } => {
                let mut all = Some(true);
                for &(_, input) in inputs.iter() {
                    all = fits(input);
                    if all != Some(true) {
                        break;
                    }
                }
                all
            }
            _ => Some(false),
        };
        open.pop();
        found
    }

    /// What a value holds, where no other says it.
    fn own(&mut self, (id, narrow): Node) -> Above {
        let function = self.function;
        match &function.value(id).op {
            // What a call or an instruction left there whole.
            Op::Const(_) | Op::Unknown { .. } => Above::Open,
            &Op::Insert { lo: 0, into, v } if matches!(function.value(v).bits, 8 | 16) => {
                let bits = function.value(v).bits;
                match self.under(into, bits, 0) {
                    Under::Zero => Above::Open,
                    Under::Leftover { .. } if self.goes_round(into, id) => Above::Kept,
                    Under::Leftover { assumed } => Above::Left(NarrowResult {
                        bits,
                        assumed,
                        computed: false,
                    }),
                    Under::Kept => Above::Kept,
                }
            }
            Op::Insert { .. } => Above::Kept,
            // A byte or a word, widened.
            Op::Ext { .. } => Above::Open,
            _ => self.whole(narrow),
        }
    }

    /// Whether `into` comes from `id` itself, by way of a loop, or that takes
    /// too long to say: what stands above the part then belongs to the same
    /// variable as the part, and is not left over from another one.
    fn goes_round(&self, into: ValueId, id: ValueId) -> bool {
        let mut seen: SmallVec<[ValueId; 16]> = smallvec![into];
        let mut next = 0;
        while let Some(&value) = seen.get(next) {
            next += 1;
            if value == id || next > MAX_FITTED {
                return true;
            }
            let mut add = |value: ValueId| {
                if !seen.contains(&value) {
                    seen.push(value);
                }
            };
            match &self.function.value(value).op {
                Op::Phi { inputs, .. } => inputs.iter().for_each(|&(_, input)| add(input)),
                &Op::Ext { v, .. } | &Op::Extract { v, .. } | &Op::Not(v) | &Op::Neg(v) => add(v),
                &Op::Insert { into: a, v: b, .. }
                | &Op::Bin(_, a, b)
                | &Op::Select { t: a, f: b, .. } => {
                    add(a);
                    add(b);
                }
                _ => {}
            }
        }
        false
    }

    /// What the operation `node` holds, whose operands together hold `held`.
    fn operation(&self, (id, narrow): Node, held: Above) -> Above {
        let function = self.function;
        let Op::Bin(op, a, b) = function.value(id).op else {
            return Above::Kept;
        };
        match held {
            Above::Left(result) if op == BinaryOp::And => {
                match (self.fits(a, result.bits), self.fits(b, result.bits)) {
                    (Some(true), _) | (_, Some(true)) => Above::Open,
                    (None, _) | (_, None) => Above::Kept,
                    _ => Above::Left(computed(result)),
                }
            }
            Above::Left(result) => Above::Left(computed(result)),
            // A bitwise operation on what a call left there.
            Above::Open
                if matches!(function.value(a).op, Op::Unknown { .. })
                    && matches!(function.value(b).op, Op::Const(_)) =>
            {
                Above::Open
            }
            _ => self.whole(narrow),
        }
    }

    /// What `id` holds above the `bits` that were written over it.
    fn under(&mut self, id: ValueId, bits: u16, depth: u8) -> Under {
        let function = self.function;
        match self.fits(id, bits) {
            Some(true) => return Under::Zero,
            Some(false) => {}
            None => return Under::Kept,
        }
        match &function.value(id).op {
            // What a call returned is still there, whatever else reads it.
            Op::Const(_) | Op::CallResult { .. } => Under::Leftover { assumed: true },
            Op::Result { of, .. } if matches!(function.value(*of).op, Op::CallResult { .. }) => {
                Under::Leftover { assumed: true }
            }
            Op::Unknown { var, .. } => Under::Leftover {
                assumed: *var == self.register,
            },
            Op::LiveIn(var) if !self.passed(*var) => Under::Leftover { assumed: false },
            // EAX is an argument under the rare i386 conventions that pass
            // some in registers.
            Op::LiveIn(var) if function.var_is(*var, "eax") => Under::Leftover { assumed: true },
            Op::Phi { inputs, .. } if depth < 8 => {
                let mut assumed = false;
                let mut left = false;
                for &(_, input) in inputs.iter() {
                    match self.under(input, bits, depth + 1) {
                        Under::Kept => return self.used(id, bits),
                        Under::Leftover { assumed: more } => {
                            left = true;
                            assumed |= more;
                        }
                        Under::Zero => {}
                    }
                }
                if left {
                    Under::Leftover { assumed }
                } else {
                    Under::Zero
                }
            }
            _ => self.used(id, bits),
        }
    }

    /// Whether the function reads `id` above its low `bits` for something
    /// else than a return. A parameter does not get into the return register
    /// by itself: an instruction copied it there, whatever else reads it. It
    /// may be a small structure, but not where it is a pointer.
    fn used(&mut self, id: ValueId, bits: u16) -> Under {
        let function = self.function;
        let mut source = id;
        while let Op::Ext { v, .. } | Op::Extract { lo: 0, v } = function.value(source).op {
            source = v;
        }
        if matches!(function.value(source).op, Op::LiveIn(_)) {
            return if source == id && self.in_address(id) {
                Under::Leftover { assumed: true }
            } else {
                Under::Kept
            };
        }
        if self.demanded().is_some() && self.read_above(id, bits) {
            Under::Leftover { assumed: true }
        } else {
            Under::Kept
        }
    }

    /// Whether an address the function reads or writes is the value `id` or a
    /// sum it is part of.
    fn in_address(&mut self, id: ValueId) -> bool {
        if let Some((_, answer)) = self.address.filter(|&(known, _)| known == id) {
            return answer;
        }
        let function = self.function;
        let mut open: SmallVec<[ValueId; 8]> = SmallVec::new();
        let answer = function.values.iter().any(|value| {
            let (Op::Load { addr, .. } | Op::Store { addr, .. }) = value.op else {
                return false;
            };
            open.clear();
            open.push(addr);
            let mut looked_at = 0;
            while let Some(part) = open.pop() {
                looked_at += 1;
                if part == id {
                    return true;
                }
                if let Op::Bin(BinaryOp::Add, a, b) = function.value(part).op
                    && looked_at < MAX_TERMS
                {
                    open.extend([a, b]);
                }
            }
            false
        });
        self.address = Some((id, answer));
        answer
    }

    /// The bits of every value something else than a return reads.
    fn demanded(&mut self) -> Option<&[u128]> {
        let function = self.function;
        self.beside
            .get_or_insert_with(|| {
                use super::condense_demand::{Order, demanded_beside};
                demanded_beside(function, false, 0, Order::Walk)
            })
            .as_deref()
    }

    /// Whether something else than a return reads `id` above its low `bits`,
    /// or that is not known.
    fn read_above(&mut self, id: ValueId, bits: u16) -> bool {
        self.demanded()
            .is_none_or(|read| read[id as usize] & !low_mask(bits) != 0)
    }

    /// Whether a caller may pass a value in the register.
    fn passed(&self, var: VarId) -> bool {
        match self
            .function
            .vars
            .get(usize::from(var))
            .map(|var| &var.variable)
        {
            Some(Variable::Register { root }) => {
                let name: &str = root;
                PASSED.contains(&name) || matches!(name, "eax" | "edx" | "ecx")
            }
            _ => true,
        }
    }
}
