//! Stores that cannot change what a load reads.
//!
//! A folded expression (`emit`) is printed where its reader is, so a load
//! inside it is read there, after every statement between its definition
//! and the reader. A plain store between the two is harmless when it writes
//! none of the bytes the load reads. That is decided here from the two
//! addresses alone, and only in two cases:
//!
//! - **One base.** Both addresses are the same value, an entry value of the
//!   same register, or no value at all (a constant address), each plus or
//!   minus a constant, and the byte ranges `[offset, offset + width)` do
//!   not overlap, counted round the address space at the address width.
//! - **The function's own frame.** One access is to the stack pointer's
//!   entry value minus a constant, entirely below it (the frame this
//!   function allocated, which no caller's object occupies), and below
//!   every frame address the function uses as a value (`lowest_escape`,
//!   the rule `condense::quiet_argument_stores` uses too, with the entry
//!   stack pointer itself counted at offset 0); the other is not computed
//!   from the stack pointer, other than as an escaped frame address plus
//!   an index (`stack_derived`): a realigned (`and rsp, -16`), variably
//!   lowered (`sub rsp, rax`) or merged stack pointer may reach any byte
//!   of the frame. No pointer the function was given or
//!   loads can then reach those bytes, and a constant address is in the
//!   image, not on the stack. This rests on the assumption the stack-save
//!   rules already count: nothing reaches a frame slot through a pointer
//!   the function did not make from the frame address. Under Microsoft
//!   x64 the home space, the 32 bytes the caller reserves above the return
//!   address for the callee (entry offsets 8 to 0x28), counts as the
//!   function's own too: the convention gives it to the callee, so no
//!   caller object lives there.
//!
//! Under semantic profile bit 90 (`PassSet::FRAME_INDEX_ALIASES`) a frame
//! address plus an index is no exception: `[rbp + rcx - 0x20]` is the frame
//! address `rbp` plus an index, then a negative constant, and reaches the
//! slots below `rbp`; an index may be negative (a pointer to the end of an
//! array, counted up to 0); and the sum may point anywhere once it is
//! stored, passed to a call or given to an effect. Such an address is then
//! computed from the stack pointer like any other (it may reach any byte of
//! the frame), and one that leaves the function's values leaves no part of
//! the frame private. Earlier profiles keep the rule above.
//!
//! Anything else may overlap: two different pointers can point to the same
//! bytes. A call, an opaque effect, an effect intrinsic and any memory
//! write other than a plain store are not judged here; the caller keeps
//! them as barriers. A load or store that is half of a read-modify-write
//! instruction (a `lock`ed access, a CAS, an exchange: a load and a store
//! of one address citing one instruction) is a barrier too: such an
//! instruction orders every access around it, and other threads may write
//! its word between two separate reads.
//!
//! From semantic profile bit 60 an instruction that orders the accesses
//! around it is a barrier by itself (`memory_order`), whether or not both
//! halves are left: `xchg [rcx], edx` whose old value nobody uses is a store
//! alone. The same holds for a fence, which is given here as `store`. Only a
//! load of a slot in the function's own frame that nobody else can reach
//! passes them.
//!
//! `eval::run_tree` evaluates a moved load where the text reads it and fails
//! the run when a store in between wrote any byte it reads.

use super::hir::{Function, Op, ValueId, VarId};
use super::id_hash::InputMap;
use crate::ir::{BinaryOp, CallConvention};
use crate::ssa::Variable;

/// Additions and subtractions of constants followed back from an address.
const MAX_CHAIN: usize = 16;

/// What an address is made of: a base plus a constant byte offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Base {
    /// A constant address.
    Absolute,
    Value(ValueId),
    /// The entry value of a register: every `LiveIn` of it is the same.
    Entry(VarId),
}

fn constant(function: &Function, id: ValueId) -> Option<i128> {
    let value = function.values.get(id as usize)?;
    match value.op {
        Op::Const(c) => match value.bits {
            64 => Some(i128::from(c.get() as u64 as i64)),
            32 => Some(i128::from(c.get() as u32 as i32)),
            _ => None,
        },
        _ => None,
    }
}

/// `addr` as a base and an offset.
fn split(function: &Function, mut addr: ValueId) -> Option<(Base, i128)> {
    let mut offset: i128 = 0;
    for _ in 0..MAX_CHAIN {
        let value = function.values.get(addr as usize)?;
        match value.op {
            Op::Const(_) => return Some((Base::Absolute, offset + constant(function, addr)?)),
            Op::LiveIn(var) => return Some((Base::Entry(var), offset)),
            Op::Bin(BinaryOp::Add, a, b) => match (constant(function, a), constant(function, b)) {
                (_, Some(c)) => {
                    offset += c;
                    addr = a;
                }
                (Some(c), None) => {
                    offset += c;
                    addr = b;
                }
                (None, None) => return Some((Base::Value(addr), offset)),
            },
            Op::Bin(BinaryOp::Subtract, a, b) => match constant(function, b) {
                Some(c) => {
                    offset -= c;
                    addr = a;
                }
                None => return Some((Base::Value(addr), offset)),
            },
            _ => return Some((Base::Value(addr), offset)),
        }
    }
    None
}

/// The address and width in bytes of a plain load or store.
fn access(function: &Function, id: ValueId) -> Option<(ValueId, i128)> {
    let value = function.values.get(id as usize)?;
    let (addr, bits) = match value.op {
        Op::Load { addr, .. } => (addr, value.bits),
        Op::Store { addr, v, .. } => (addr, function.values.get(v as usize)?.bits),
        _ => return None,
    };
    (bits > 0).then_some((addr, i128::from(bits.div_ceil(8))))
}

/// The stores that order the accesses around them, in rising order.
#[cold]
fn ordered_stores(function: &Function) -> Vec<ValueId> {
    let body = function.blocks.iter().flat_map(|block| &block.body);
    let mut ordered: Vec<ValueId> = body
        .copied()
        .filter(|&id| {
            matches!(function.value(id).op, Op::Store { .. }) && function.memory_order(id).is_some()
        })
        .collect();
    ordered.sort_unstable();
    ordered
}

/// What one function's loads and stores may overlap, decided once.
pub(crate) struct Aliasing {
    /// Loads and stores that are halves of a read-modify-write instruction.
    rmw: Vec<bool>,
    /// The stores that order the accesses around them, in rising order.
    ordered: Vec<ValueId>,
    /// The stack pointer, under the function's convention.
    sp: Option<VarId>,
    /// Lowest entry-relative frame offset whose address is used as a value.
    lowest_escape: i128,
    /// Microsoft x64: the 32 bytes above the return address are the home
    /// space the caller reserved for this function's own use.
    home: bool,
    /// How each value is computed from the stack pointer (`stack_derived`).
    derived: Vec<Derivation>,
    /// Semantic profile bit 90: an indexed frame address may reach any
    /// byte of the frame.
    indexes_reach_frame: bool,
}

/// How a value is computed from the entry stack pointer, followed through
/// everything but memory and calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Derivation {
    /// Not from the stack pointer.
    None,
    /// An entry-relative frame address plus a value that is not: an index
    /// into the object at that address, which `lowest_escape` counts as
    /// used at that offset and which reaches only upward from it. From
    /// semantic profile bit 90 it counts as `Stack`: a constant added
    /// after the index, or the index itself, may be negative.
    Indexed,
    /// Anything else computed from the stack pointer: realigned (`and`),
    /// lowered by a variable amount (`sub rsp, rax`), merged at a join.
    /// Such an address may reach any byte of the frame.
    Stack,
}

/// The `Derivation` of every value, to a fixed point over joins.
fn stack_derived(function: &Function, sp: VarId) -> Vec<Derivation> {
    let count = function.values.len();
    let mut state = vec![Derivation::None; count];
    let mut users: super::by_value::ByValue<ValueId> = Default::default();
    let mut work: Vec<ValueId> = Vec::new();
    for (id, value) in function.values.iter().enumerate() {
        let id = id as ValueId;
        match value.op {
            Op::LiveIn(var) if var == sp => {
                state[id as usize] = Derivation::Stack;
                work.push(id);
            }
            Op::SlotAddr(_) => {
                state[id as usize] = Derivation::Stack;
                work.push(id);
            }
            _ => {}
        }
        value.op.for_each_operand(|operand| users.push(operand, id));
    }
    users.settle();
    let entry_based =
        |id: ValueId| matches!(split(function, id), Some((Base::Entry(var), _)) if var == sp);
    while let Some(id) = work.pop() {
        for &user in users.of(id) {
            let value = function.value(user);
            let get = |operand: ValueId| {
                state
                    .get(operand as usize)
                    .copied()
                    .unwrap_or(Derivation::Stack)
            };
            let next = match value.op {
                // What memory or a callee returns is not computed here.
                Op::Load { .. }
                | Op::Store { .. }
                | Op::Call(_)
                | Op::CallResult { .. }
                | Op::OpaqueEffect { .. } => Derivation::None,
                Op::Bin(BinaryOp::Add, a, b)
                    if constant(function, a).is_some() || constant(function, b).is_some() =>
                {
                    get(a).max(get(b))
                }
                Op::Bin(BinaryOp::Subtract, a, b) if constant(function, b).is_some() => get(a),
                Op::Bin(BinaryOp::Add, a, b) => match (get(a), get(b)) {
                    (Derivation::None, Derivation::None) => Derivation::None,
                    (Derivation::None, other) | (other, Derivation::None)
                        if other == Derivation::Indexed
                            || entry_based(if get(a) == Derivation::None { b } else { a }) =>
                    {
                        Derivation::Indexed
                    }
                    _ => Derivation::Stack,
                },
                ref op => {
                    let mut any = Derivation::None;
                    op.for_each_operand(|operand| {
                        if get(operand) != Derivation::None {
                            any = Derivation::Stack;
                        }
                    });
                    any
                }
            };
            if next > state[user as usize] {
                state[user as usize] = next;
                work.push(user);
            }
        }
    }
    state
}

impl Aliasing {
    /// `indexes_reach_frame`: semantic profile bit 90
    /// (`PassSet::FRAME_INDEX_ALIASES`), under which a frame address plus
    /// an index may reach any byte of the frame.
    pub(crate) fn for_profile(
        function: &Function,
        convention: Option<CallConvention>,
        indexes_reach_frame: bool,
    ) -> Self {
        let mut rmw = vec![false; function.values.len()];
        // (address, instruction) -> (accesses, has a load, has a store).
        // Pairs the input chooses: the randomly keyed hasher (`id_hash`).
        // Most pairs have one or two accesses: held inline.
        let mut halves: InputMap<(ValueId, u32), (smallvec::SmallVec<[ValueId; 2]>, bool, bool)> =
            InputMap::default();
        for block in &function.blocks {
            for &id in &block.body {
                let value = function.value(id);
                let (addr, is_load) = match value.op {
                    Op::Load { addr, .. } => (addr, true),
                    Op::Store { addr, .. } => (addr, false),
                    _ => continue,
                };
                for &insn in function.origins.members(value.origin) {
                    let entry = halves.entry((addr, insn)).or_default();
                    entry.0.push(id);
                    if is_load {
                        entry.1 = true;
                    } else {
                        entry.2 = true;
                    }
                }
            }
        }
        let ordered = if function.memory_orders.is_empty() {
            Vec::new()
        } else {
            ordered_stores(function)
        };
        for (ids, loads, stores) in halves.into_values() {
            if loads && stores {
                for id in ids {
                    rmw[id as usize] = true;
                }
            }
        }
        let sp = convention
            .and_then(super::calls::stack_pointer)
            .and_then(|root| {
                function.vars.iter().position(
                    |var| matches!(&var.variable, Variable::Register { root: name } if name == root),
                )
            })
            .map(|sp| sp as VarId);
        let derived = sp.map_or_else(Vec::new, |sp| stack_derived(function, sp));
        let lowest_escape = sp.map_or(i128::MIN, |sp| {
            lowest_escape(function, sp, indexes_reach_frame.then_some(&derived[..]))
        });
        Self {
            rmw,
            ordered,
            sp,
            lowest_escape,
            home: convention == Some(CallConvention::MicrosoftX64),
            derived,
            indexes_reach_frame,
        }
    }

    /// Whether an address of `base` plus a constant may point into this
    /// function's frame by more than an index upward from an escaped
    /// frame address; from semantic profile bit 90, whether it is computed
    /// from the stack pointer at all.
    fn may_be_stack(&self, base: Base) -> bool {
        match base {
            Base::Absolute => false,
            Base::Entry(var) => Some(var) == self.sp,
            Base::Value(id) => self.derived.get(id as usize).is_none_or(|&state| {
                state == Derivation::Stack
                    || (self.indexes_reach_frame && state == Derivation::Indexed)
            }),
        }
    }

    fn is_rmw(&self, id: ValueId) -> bool {
        self.rmw.get(id as usize).copied().unwrap_or(true)
    }

    #[inline]
    fn orders(&self, store: ValueId) -> bool {
        !self.ordered.is_empty() && self.ordered.binary_search(&store).is_ok()
    }

    fn private_frame(&self, base: Base, at: i128, bytes: i128) -> bool {
        let own = at + bytes <= 0 || (self.home && at >= 8 && at + bytes <= 0x28);
        matches!(base, Base::Entry(var) if Some(var) == self.sp)
            && own
            && at + bytes <= self.lowest_escape
    }

    /// Whether a plain access is wholly inside this function's unescaped frame.
    pub(crate) fn private_stack_access(&self, function: &Function, id: ValueId) -> bool {
        if self.is_rmw(id) {
            return false;
        }
        let Some((address, bytes)) = access(function, id) else {
            return false;
        };
        split(function, address)
            .is_some_and(|(base, offset)| self.private_frame(base, offset, bytes))
    }

    /// Whether running the plain store `store` leaves the bytes the load
    /// `load` reads unchanged, whatever the addresses' values. For a store or
    /// a fence that orders the accesses around it: whether nobody else can
    /// see that the load runs after it instead of before.
    pub(crate) fn store_misses_load(
        &self,
        function: &Function,
        store: ValueId,
        load: ValueId,
    ) -> bool {
        if !matches!(function.value(store).op, Op::Store { .. }) {
            return function.fence(store).is_some() && self.private_stack_access(function, load);
        }
        if self.is_rmw(store)
            || self.is_rmw(load)
            || !matches!(function.value(load).op, Op::Load { .. })
            || (self.orders(store) && !self.private_stack_access(function, load))
        {
            return false;
        }
        let (Some((load_addr, load_bytes)), Some((store_addr, store_bytes))) =
            (access(function, load), access(function, store))
        else {
            return false;
        };
        let (Some((load_base, load_at)), Some((store_base, store_at))) =
            (split(function, load_addr), split(function, store_addr))
        else {
            return false;
        };
        let bits = function.value(load_addr).bits;
        if bits != function.value(store_addr).bits || !matches!(bits, 32 | 64) {
            return false;
        }
        let private = || self.private_frame(load_base, load_at, load_bytes);
        if function.store_may_start_transfer(store, load, &private) {
            return false;
        }
        if load_base == store_base {
            // Addresses wrap at their width: the store starts `gap` bytes
            // after the load, counted round the address space.
            let modulus = 1i128 << bits;
            let gap = (store_at - load_at).rem_euclid(modulus);
            return gap >= load_bytes
                && modulus - gap >= store_bytes
                && !function.may_mirror((load_addr, load_bytes), (store_addr, store_bytes), gap);
        }
        // Not the stack pointer plus a constant, nor anything else computed
        // from it that may reach below an escaped frame address.
        let unrelated = |base: Base| !self.may_be_stack(base);
        (self.private_frame(store_base, store_at, store_bytes) && unrelated(load_base))
            || (private() && unrelated(store_base))
    }
}

impl Aliasing {
    /// [`store_misses_load`](Self::store_misses_load), and under the
    /// readable-declarations layer also an access relative to the entry
    /// stack pointer against one at a constant address of 0x10000 or more:
    /// the stack and the image's own memory are separate mappings, however
    /// the frame's addresses escape.
    pub(crate) fn store_misses_load_declared(
        &self,
        function: &Function,
        store: ValueId,
        load: ValueId,
    ) -> bool {
        if self.store_misses_load(function, store, load) {
            return true;
        }
        if self.is_rmw(store)
            || self.is_rmw(load)
            || !matches!(function.value(load).op, Op::Load { .. })
            || !matches!(function.value(store).op, Op::Store { .. })
            || self.orders(store)
        {
            return false;
        }
        let (Some((load_addr, load_bytes)), Some((store_addr, _))) =
            (access(function, load), access(function, store))
        else {
            return false;
        };
        let (Some((load_base, load_at)), Some((store_base, store_at))) =
            (split(function, load_addr), split(function, store_addr))
        else {
            return false;
        };
        let private = || self.private_frame(load_base, load_at, load_bytes);
        if function.store_may_start_transfer(store, load, &private) {
            return false;
        }
        let stack = |base: Base, at: i128| {
            matches!(base, Base::Entry(var) if Some(var) == self.sp) && at.abs() < 1 << 24
        };
        let image = |base: Base, at: i128| matches!(base, Base::Absolute) && at >= 0x10000;
        (stack(store_base, store_at) && image(load_base, load_at))
            || (image(store_base, store_at) && stack(load_base, load_at))
    }
}

/// The lowest entry-relative offset of the frame whose address the
/// function uses as a value: stores, passes to a call, or computes with
/// anything but a constant. `i128::MAX` when there is none. The entry
/// stack pointer itself counts at offset 0: stored, passed in another
/// register or realigned, it reaches the home space above it.
///
/// `derived` (semantic profile bit 90, `stack_derived`): a value computed
/// from the stack pointer other than by constants (a frame address plus an
/// index, a realigned or merged stack pointer) that is stored, passed to a
/// call or read by an effect may point anywhere in the frame, so nothing
/// of the frame is below it: `i128::MIN`. While such a value stays among
/// the function's pure values, every address made from it is known to be
/// computed from the stack pointer (`Aliasing::may_be_stack`).
fn lowest_escape(function: &Function, sp: VarId, derived: Option<&[Derivation]>) -> i128 {
    let mut lowest = i128::MAX;
    let mut escape = |id: ValueId, leaves: bool| match split(function, id) {
        Some((Base::Entry(var), offset)) => {
            if var == sp {
                lowest = lowest.min(offset);
            }
        }
        Some((Base::Absolute, _)) => {}
        // A chain too long to follow may be a frame address too.
        Some((Base::Value(_), _)) | None => {
            if leaves
                && derived.is_some_and(|derived| {
                    derived
                        .get(id as usize)
                        .is_none_or(|&state| state != Derivation::None)
                })
            {
                lowest = i128::MIN;
            }
        }
    };
    for value in &function.values {
        match &value.op {
            Op::Load { .. } => {}
            Op::Store { v, .. } => escape(*v, true),
            Op::Call(site) => {
                for arg in &site.args {
                    let super::hir::ArgLoc::Register(var) = arg.loc;
                    if var != sp {
                        escape(arg.value, true);
                    }
                }
            }
            // The parts of a stack address are not uses of it.
            Op::Bin(BinaryOp::Add | BinaryOp::Subtract, a, b)
                if matches!(function.value(*b).op, Op::Const(_))
                    || matches!(function.value(*a).op, Op::Const(_)) => {}
            // An intrinsic may be an effect that stores its operand.
            op @ Op::Intrinsic { .. } => op.for_each_operand(|operand| escape(operand, true)),
            op => op.for_each_operand(|operand| escape(operand, false)),
        }
    }
    lowest
}

#[cfg(test)]
#[path = "condense_alias_tests.rs"]
mod tests;
