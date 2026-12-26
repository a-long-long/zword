//! The slot-types layer (`PassSet::SLOT_TYPES`, bit 111) and the
//! byte-access layer over it (`PassSet::BYTE_ACCESS`, bit 112).
//!
//! Code built without optimization keeps every variable in a frame slot:
//! a call's result is stored there and reloaded at each use, a parameter is
//! spilled there. The pass above types values, so it knew `getpwent()`
//! returns a `struct passwd *` and lost it at the store. Here a frame slot
//! joins the values stored to it with the values loaded from it, as a phi
//! does, and the parameter, the slot and every reload share one type.
//!
//! - **A frame slot** takes part when every access of its bytes is a load
//!   or store of one whole pointer-wide word at one offset. The assumption
//!   the text's header states holds here too: a callee given a frame
//!   address touches only the object there.
//! - **Joins.** A phi the text reads joins its inputs, and a choice between
//!   two values its arms. One that gives an extended byte or the result of
//!   a mask on some path joins nothing: a register held two things there.
//! - **Formats.** The argument of a `%s` conversion is a `char *` also where
//!   the linker keeps the format as the end of a longer string, and where
//!   the call's argument list is inferred.
//! - **One pointer type.** The documented facts of everything joined must
//!   name one pointer type. An integer parameter or result, a second
//!   pointer type, or integer arithmetic on one of the values (a product, a
//!   mask, a shift, a cut to fewer bits) leaves all of them as they were.
//!   `void *` says nothing about a pointee and types nothing by itself.
//! - **Byte steps.** A `char *` plus an integer is a `char *`: the type goes
//!   through `p + 1` and `p + n` in both directions, where one operand is
//!   known to be the integer. No other pointee's steps are read: the bytes
//!   added would have to be whole elements.
//! - **Byte access** (bit 112). Where nothing names a type, a pointer every
//!   access through which reads or writes one byte is `uint8_t *`: at a
//!   computed index, at a cursor that steps through memory, or at the
//!   pointer itself. An access of another width, or bytes only at constant
//!   offsets past the pointer, may be fields of a structure and give none.
//!
//! The text prints these values through casts where C needs them
//! (`Typing::cast_groups`, `Printer::library_pointer`), so no value changes.

use super::*;
use smallvec::SmallVec;

/// Byte steps of a pointer larger than this are no step inside an object:
/// the constant is an address and the other operand its index.
const MAX_STEP: i64 = 0x10000;
/// Steps followed from an address to the pointer it starts from.
const MAX_STEPS: usize = 4;

/// Values followed at most from a cursor to a parameter or a slot.
const MAX_SOURCES: usize = 64;

/// The loads and stores of one pointer-wide frame slot.
pub(super) struct FrameSlot {
    /// Bytes from the stack pointer at entry.
    pub(super) offset: i64,
    /// The values stored.
    stores: SmallVec<[ValueId; 4]>,
    loads: SmallVec<[ValueId; 4]>,
}

/// What the layers add to the pass's groups.
#[derive(Debug, Default)]
pub(super) struct Extension {
    /// The types groups without a fact of their own take.
    pub(super) facts: Vec<(ValueId, Fact)>,
    /// One value of each group printed through casts.
    pub(super) marked: Vec<ValueId>,
    /// The typed slots: the entry offset and a value of the slot's group.
    pub(super) slots: Vec<(i64, ValueId)>,
    /// Argument registers whose one spill is their slot's only store, with
    /// the slot's loads.
    pub(super) spills: Vec<(ValueId, Vec<ValueId>)>,
    /// The parameters' entry values in the groups that change.
    pub(super) entries: Vec<ValueId>,
}

/// What is known of the values of one union-find root.
#[derive(Debug, Clone, Default)]
struct Root {
    /// The pointer type its facts name, other than `void *`.
    pointer: Option<Fact>,
    /// Two pointer types, or a pointer and an integer.
    mixed: bool,
    /// `pointer` is what a callee's text or a format string says, which
    /// any documented type overrides.
    weak: bool,
    /// A documented integer.
    integer: bool,
    /// A callee's text or a format string takes it as an integer.
    weak_integer: bool,
}

/// What the operations say of a union-find root, one bit each.
type Marks = Vec<u8>;
/// A fact, an operation or an index makes it an integer.
const INTEGER: u8 = 1;
/// It is compared with a constant other than 0, or holds one: no evidence
/// against a documented pointer, but against an inferred one.
const NUMBER: u8 = 2;
/// A group of byte steps that may take a type.
const CANDIDATE: u8 = 4;
/// A group of byte steps the text declares: a slot's or a parameter's.
const DECLARED: u8 = 8;
/// A value read from a stack argument of 32-bit code. The argument-slots
/// layer types it with the slots and variables it is copied to
/// (`inferred_types::argument_slots`).
const ARGUMENT: u8 = 16;

impl Root {
    fn learn(&mut self, fact: &Fact, pointer: bool) {
        let weak = fact.source.is_weak();
        if !fact.ty.is_pointer() {
            // What a callee's text makes of it is no documented integer.
            self.integer |= !weak;
            self.weak_integer |= weak;
            self.mixed |= self.weak && self.weak_integer;
            return;
        }
        if !pointer {
            return;
        }
        match &self.pointer {
            Some(known) if known.ty.canon == fact.ty.canon => self.weak &= weak,
            // A documented type replaces an inferred one.
            Some(_) if self.weak && !weak => {
                self.pointer = Some(fact.clone());
                (self.weak, self.mixed) = (false, false);
            }
            Some(_) if weak && !self.weak => {}
            // A string one callee reads as bytes is a string.
            Some(known) if weak && known.ty.canon == "ptr(i8)" && fact.ty.canon == "ptr(u8)" => {}
            Some(known) if weak && known.ty.canon == "ptr(u8)" && fact.ty.canon == "ptr(i8)" => {
                self.pointer = Some(fact.clone());
            }
            Some(_) => self.mixed = true,
            None => {
                self.pointer = Some(fact.clone());
                self.weak = weak;
            }
        }
        self.mixed |= self.weak && self.weak_integer;
    }
}

/// The accesses through the pointers of one root and its byte steps.
#[derive(Debug, Clone, Copy, Default)]
struct Shape {
    /// The widths accessed, each a power of two of bits.
    widths: u16,
    /// An access at the pointer itself.
    start: bool,
    /// An access one byte past it.
    next: bool,
    /// An access at a computed index, or a value stepped in place.
    walks: bool,
    /// An access a structure has and a string does not: one wider than a
    /// byte four or more bytes past the pointer, or one at a scaled index.
    field: bool,
    /// A string constant is one of the values.
    string: bool,
    /// The address eight or more bytes past the pointer is given to
    /// something: that of a field.
    inner: bool,
}

impl Shape {
    /// Whether every access reads or writes one byte, at a computed place or
    /// at the pointer itself. The latter may be the first field of a
    /// structure, and is where another field's address is taken.
    fn bytes(&self) -> bool {
        self.widths == 8 && !self.field && (self.walks || (self.start && !self.inner))
    }
}

/// The groups the pass makes without the layers, with what the facts say
/// of each.
struct Former {
    parent: Vec<u32>,
    roots: BTreeMap<u32, Root>,
}

impl Former {
    fn new(parent: &[u32], seeds: &BTreeMap<ValueId, Vec<Fact>>) -> Self {
        let mut parent = parent.to_vec();
        let mut roots: BTreeMap<u32, Root> = BTreeMap::new();
        for (&id, list) in seeds {
            if (id as usize) < parent.len() {
                let root = roots.entry(find(&mut parent, id)).or_default();
                for fact in list {
                    root.learn(fact, pointer_fact(fact));
                }
            }
        }
        Self { parent, roots }
    }

    /// Whether the facts of the group of `id` name one pointer type.
    fn typed(&mut self, id: ValueId) -> bool {
        (id as usize) < self.parent.len()
            && self
                .roots
                .get(&find(&mut self.parent, id))
                .is_some_and(|root| root.pointer.is_some() && !root.mixed && !root.integer)
    }
}

/// `x` is `p` plus an integer.
#[derive(Debug, Clone, Copy)]
struct Step {
    x: ValueId,
    p: ValueId,
    by: By,
}

/// What a step adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum By {
    Constant(i64),
    Index,
    /// An index times a size: the elements are no bytes.
    Scaled,
}

impl Step {
    /// Whether a type goes through the step. A string eight or more bytes
    /// past a pointer is as likely a field of the structure there, and one
    /// at a scaled index a member of an array of structures.
    fn carries_type(&self) -> bool {
        match self.by {
            By::Constant(by) => by.unsigned_abs() < 8,
            By::Index => true,
            By::Scaled => false,
        }
    }
}

fn union(parent: &mut [u32], a: u32, b: u32) {
    let (a, b) = (find(parent, a), find(parent, b));
    if a != b {
        parent[a.max(b) as usize] = a.min(b);
    }
}

/// Whether `fact` names a pointee.
fn pointer_fact(fact: &Fact) -> bool {
    fact.ty.is_pointer() && fact.ty.canon != "ptr(void)"
}

/// Whether `canon` is a pointer to a one-byte integer.
fn byte_pointer(ty: &LibType) -> bool {
    matches!(ty.pointee(), Some(Pointee::Type(inner))
        if inner.bytes == 1 && matches!(inner.class, TyClass::Signed | TyClass::Unsigned))
}

impl Pass<'_> {
    fn pointer_bits(&self) -> u16 {
        u16::from(self.model.pointer_bytes()) * 8
    }

    /// The pointer-wide slots of the frame every access of which is whole.
    /// A slot only read is kept when `filled` says a callee given its
    /// address fills it.
    pub(super) fn frame_slots(&self, filled: &BTreeMap<Slot, Vec<Fact>>) -> Vec<FrameSlot> {
        let Some(sp) = self.slot_sp else {
            return Vec::new();
        };
        let function = self.function;
        let wide = self.pointer_bits();
        // (offset, end, the load or the value stored, stored).
        let mut accesses: Vec<(i64, i64, ValueId, bool, bool)> = Vec::new();
        for &id in &self.memory {
            let value = self.value(id);
            let (address, held, stored) = match value.op {
                Op::Load { addr, .. } => (addr, id, false),
                Op::Store { addr, v, .. } => (addr, v, true),
                // An effect the IR does not model may write any memory.
                Op::OpaqueEffect { memory: true, .. } => return Vec::new(),
                _ => continue,
            };
            let Some(offset) = calls::entry_stack_offset(function, address, sp) else {
                continue;
            };
            // A stack argument is declared as a parameter, not as a slot;
            // only Windows x64 code spills into its callers' frame.
            if offset >= 0 && self.convention != Some(CallConvention::MicrosoftX64) {
                continue;
            }
            let shown = self.value(held);
            let whole = shown.bits == wide && shown.class == super::super::hir::Class::Int;
            accesses.push((
                offset,
                offset.saturating_add(i64::from(shown.bits.div_ceil(8))),
                held,
                stored,
                whole,
            ));
        }
        accesses.sort_unstable();
        let mut slots = Vec::new();
        let mut at = 0;
        while at < accesses.len() {
            let start = accesses[at].0;
            let mut end = accesses[at].1;
            let mut next = at + 1;
            while next < accesses.len() && accesses[next].0 < end {
                end = end.max(accesses[next].1);
                next += 1;
            }
            let run = &accesses[at..next];
            at = next;
            if !run.iter().all(|access| access.0 == start && access.4) {
                continue;
            }
            let mut slot = FrameSlot {
                offset: start,
                stores: SmallVec::new(),
                loads: SmallVec::new(),
            };
            for &(_, _, held, stored, _) in run {
                if stored {
                    slot.stores.push(held);
                } else {
                    slot.loads.push(held);
                }
            }
            // The save of a register the caller expects back holds no
            // value of this function.
            let saved = slot
                .stores
                .iter()
                .any(|&v| matches!(self.value(v).op, Op::LiveIn(_)) && !self.argument_entry(v));
            if !saved
                && !slot.loads.is_empty()
                && (!slot.stores.is_empty() || filled.contains_key(&Slot::Stack(start)))
            {
                slots.push(slot);
            }
        }
        slots
    }

    /// The values a byte is read or written at where the byte-access layer
    /// may type the pointer: a parameter, a value two paths give or a
    /// reloaded slot, or a computed index from one, with no wider access
    /// at a constant offset from the same value and no integer arithmetic
    /// on it. Without any, a string constant stored to the frame is enough:
    /// the list is empty then. `None`: the layer has nothing to type.
    pub(super) fn byte_candidates(&self) -> Option<&[ValueId]> {
        self.byte_candidates
            .get_or_init(|| self.find_byte_candidates())
            .as_deref()
    }

    fn find_byte_candidates(&self) -> Option<Vec<ValueId>> {
        let mut places: Vec<ValueId> = Vec::new();
        for &id in &self.memory {
            match self.value(id).op {
                Op::Load { addr, .. } if self.value(id).bits == 8 => {
                    self.byte_places(addr, 0, &mut places);
                }
                Op::Store { addr, v, .. } if self.value(v).bits == 8 => {
                    self.byte_places(addr, 0, &mut places);
                }
                Op::Store { addr, v, .. } if self.string(v) && self.frame_address(addr) => {
                    return Some(Vec::new());
                }
                _ => {}
            }
        }
        if places.is_empty() {
            return None;
        }
        for &id in &self.live {
            let mut base = match self.value(id).op {
                Op::Load { addr, .. } if self.value(id).bits != 8 => addr,
                Op::Store { addr, v, .. } if self.value(v).bits != 8 => addr,
                // What only an integer is used for (`read_uses`).
                Op::Extract { v, .. } | Op::Ext { v, .. } | Op::Not(v) | Op::Neg(v) => {
                    places.retain(|&place| place != v);
                    continue;
                }
                Op::Insert { into: a, v: b, .. } => {
                    places.retain(|&place| place != a && place != b);
                    continue;
                }
                Op::Bin(op, a, b) if !matches!(op, BinaryOp::Add | BinaryOp::Subtract) => {
                    places.retain(|&place| place != a && place != b);
                    continue;
                }
                _ => continue,
            };
            for _ in 0..MAX_STEPS {
                let Op::Bin(BinaryOp::Add | BinaryOp::Subtract, a, b) = self.value(base).op else {
                    break;
                };
                if self.small_constant(b).is_none() {
                    break;
                }
                base = a;
            }
            places.retain(|&place| place != base);
        }
        (!places.is_empty()).then_some(places)
    }

    /// Whether `place` is a parameter or one of `reloads`, the loads of the
    /// frame's slots, or joins one on some path: what the byte-access layer
    /// types. A sum of two values neither of which is known to be an
    /// integer is no step of either (`resolve_steps`).
    fn declared_source(&self, place: ValueId, reloads: &[ValueId]) -> bool {
        let reload = |id: ValueId| reloads.binary_search(&id).is_ok();
        let mut seen: Vec<ValueId> = vec![place];
        let mut next = 0;
        while let Some(&id) = seen.get(next) {
            next += 1;
            let mut follow = |id: ValueId| {
                if !seen.contains(&id) {
                    seen.push(id);
                }
            };
            match &self.value(id).op {
                Op::LiveIn(_) if self.argument_entry(id) => return true,
                Op::Load { .. } if reload(id) => return true,
                Op::Phi { inputs, .. } => inputs.iter().for_each(|&(_, input)| follow(input)),
                Op::Select { t, f, .. } => {
                    follow(*t);
                    follow(*f);
                }
                Op::Bin(BinaryOp::Add | BinaryOp::Subtract, a, b) => {
                    for (side, other) in [(*a, *b), (*b, *a)] {
                        if reload(other) || !self.opaque(other) {
                            follow(side);
                        }
                    }
                }
                _ => {}
            }
            if seen.len() > MAX_SOURCES {
                return true;
            }
        }
        false
    }

    /// Whether only its uses could tell what `value` is: the result of a
    /// call or a load.
    fn opaque(&self, value: ValueId) -> bool {
        matches!(
            self.value(value).op,
            Op::Load { .. } | Op::CallResult { .. } | Op::Result { .. }
        )
    }

    /// Whether `value` is a constant the text prints as a string.
    fn string(&self, value: ValueId) -> bool {
        matches!(self.value(value).op, Op::Const(_))
            && self
                .table
                .constants
                .get(value)
                .is_some_and(|shown| shown.shape == super::super::literals::Shape::String)
    }

    /// The values `address` may step from, where the byte accesses there
    /// may type them.
    fn byte_places(&self, address: ValueId, depth: usize, places: &mut Vec<ValueId>) {
        let found = match self.value(address).op {
            // Bytes only at constant offsets past a pointer type nothing,
            // but one a loop steps is a cursor wherever it is read.
            Op::Phi { .. } => true,
            Op::LiveIn(_) => self.argument_entry(address),
            Op::Load { addr, .. } => self.frame_address(addr),
            Op::Bin(BinaryOp::Add | BinaryOp::Subtract, a, b) if depth < MAX_STEPS => {
                match (self.small_constant(a), self.small_constant(b)) {
                    (None, None) => {
                        for (side, index) in [(a, b), (b, a)] {
                            // Of two unknown values neither is the index.
                            let known = match self.value(index).op {
                                Op::Load { addr, .. } => self.frame_address(addr),
                                _ => !self.opaque(index) && !self.frame_address(index),
                            };
                            if known {
                                self.byte_places(side, depth + 1, places);
                            }
                        }
                    }
                    (Some(by), None) | (_, Some(by)) => {
                        let base = if self.small_constant(b).is_some() {
                            a
                        } else {
                            b
                        };
                        if by.unsigned_abs() < MAX_STEP as u64
                            && !matches!(self.value(base).op, Op::LiveIn(_))
                        {
                            self.byte_places(base, depth + 1, places);
                        }
                    }
                }
                false
            }
            _ => false,
        };
        if found && !places.contains(&address) {
            places.push(address);
        }
    }

    /// Whether `value` is the entry value of an argument register.
    fn argument_entry(&self, value: ValueId) -> bool {
        matches!(self.value(value).op, Op::LiveIn(var)
            if self
                .slot_arguments
                .get_or_init(|| self.named_vars(self.slot_registers))
                .contains(&var))
    }

    /// The entry values of the argument registers.
    fn parameters(&self) -> &[ValueId] {
        self.slot_parameters.get_or_init(|| {
            (0..self.function.values.len() as ValueId)
                .filter(|&id| self.argument_entry(id))
                .collect()
        })
    }

    /// Whether a value stored to a slot or joined to one can carry a type:
    /// no constant, no frame address, nothing unknown.
    fn carries(&self, value: ValueId) -> bool {
        !matches!(
            self.value(value).op,
            Op::Const(_) | Op::Unknown { .. } | Op::SlotAddr(_)
        ) && !self.frame_address(value)
            && !self.undefined_entry(value)
    }

    fn frame_address(&self, value: ValueId) -> bool {
        self.slot_sp
            .is_some_and(|sp| calls::entry_stack_offset(self.function, value, sp).is_some())
    }

    /// Whether the operation of `value` can only make an integer: any but
    /// an addition or subtraction of something that may be a pointer. A
    /// sign extension is such a subtraction (`(x ^ 0x80000000) - 0x80000000`).
    fn integer_result(&self, value: ValueId) -> bool {
        self.integer_within(value, MAX_STEPS)
    }

    fn integer_within(&self, value: ValueId, depth: usize) -> bool {
        match self.value(value).op {
            Op::Ext { .. } | Op::Extract { .. } | Op::Insert { .. } | Op::Neg(_) | Op::Not(_) => {
                true
            }
            Op::Bin(BinaryOp::Add | BinaryOp::Subtract, a, b) => {
                let side = |side: ValueId| {
                    matches!(self.value(side).op, Op::Const(_))
                        || (depth > 0 && self.integer_within(side, depth - 1))
                };
                side(a) && side(b)
            }
            Op::Bin(..) => !self.aligned(value),
            Op::Cmp { .. } | Op::FlagBit { .. } | Op::Cond { .. } | Op::FloatCmp { .. } => true,
            _ => false,
        }
    }

    /// Whether `value` is another value rounded down to a multiple of a
    /// power of two, as the address of an `alloca` block is: `x & -16`, or
    /// `x >> 4 << 4`. It is no evidence of an integer, only its operand is.
    fn aligned(&self, value: ValueId) -> bool {
        match self.value(value).op {
            Op::Bin(BinaryOp::And, a, b) => [a, b].into_iter().any(|mask| {
                self.small_constant(mask)
                    .is_some_and(|mask| mask < 0 && (mask.wrapping_neg() as u64).is_power_of_two())
            }),
            Op::Bin(BinaryOp::ShiftLeft | BinaryOp::X86ShiftLeft, inner, left) => {
                matches!(self.value(inner).op,
                    Op::Bin(BinaryOp::ShiftRight | BinaryOp::X86ShiftRight, _, right)
                        if self.small_constant(right).is_some()
                            && self.small_constant(right) == self.small_constant(left))
            }
            _ => false,
        }
    }

    fn small_constant(&self, value: ValueId) -> Option<i64> {
        let Op::Const(constant) = self.value(value).op else {
            return None;
        };
        Some(if self.pointer_bits() == 32 {
            i64::from(constant.get() as u32 as i32)
        } else {
            constant.get() as u64 as i64
        })
    }

    /// Joins the values of the phis the text shows. The pass above joins
    /// every phi, but one nothing shown reads says nothing: it merges what a
    /// register happened to hold where two paths met. Nor does one that
    /// gives an extended byte or the result of a mask on one of its paths,
    /// or takes such a phi: whatever it is, it is no one pointer. Those are
    /// returned beside the groups. A call with no prototype may be shown
    /// with what its argument registers happen to hold, so a phi only such
    /// a call reads counts where a fact names its type.
    fn shown_joins(&self, seeds: &BTreeMap<ValueId, Vec<Fact>>) -> (Vec<u32>, Vec<ValueId>) {
        let function = self.function;
        let mut parent: Vec<u32> = (0..function.values.len() as u32).collect();
        let phi = |id: ValueId| matches!(self.value(id).op, Op::Phi { .. });
        // A choice between two values (`s ? s : name`) is a join too, and
        // what the blocks hold of them the text shows.
        for &id in &self.live {
            if let Op::Select { t, f, .. } = self.value(id).op
                && ![t, f].into_iter().any(|arm| self.integer_result(arm))
            {
                for arm in [t, f] {
                    if self.carries(arm) {
                        union(&mut parent, id, arm);
                    }
                }
            }
        }
        if !function.blocks.iter().any(|block| !block.phis.is_empty()) {
            return (parent, Vec::new());
        }
        let mut shown = vec![false; function.values.len()];
        let mut work: Vec<ValueId> = Vec::new();
        let mut operands = Vec::new();
        let mut show = |id: ValueId, work: &mut Vec<ValueId>| {
            if phi(id) && !std::mem::replace(&mut shown[id as usize], true) {
                work.push(id);
            }
        };
        for (index, block) in function.blocks.iter().enumerate() {
            for &id in &block.body {
                match &self.value(id).op {
                    // A call lists what every register holds; it is shown
                    // with the arguments recovered.
                    Op::Call(_) => {
                        super::super::emit::printed_operands(
                            function,
                            self.table,
                            id,
                            &mut operands,
                        );
                        let known = self
                            .table
                            .of_value(id)
                            .is_some_and(|call| self.signature(call).is_some());
                        for &operand in &operands {
                            if known || seeds.contains_key(&operand) {
                                show(operand, &mut work);
                            }
                        }
                    }
                    op => op.for_each_operand(|operand| show(operand, &mut work)),
                }
            }
            super::super::emit::terminator_operands(
                function,
                self.table,
                index as u32,
                &mut operands,
            );
            let known = !matches!(block.term, Terminator::TailCall { .. })
                || self
                    .table
                    .of_block(index as u32)
                    .is_some_and(|call| self.signature(call).is_some());
            for &operand in &operands {
                if known || seeds.contains_key(&operand) {
                    show(operand, &mut work);
                }
            }
        }
        let mut phis: Vec<ValueId> = Vec::new();
        let mut number: IdSet<ValueId> = IdSet::default();
        while let Some(id) = work.pop() {
            let Op::Phi { inputs, .. } = &self.value(id).op else {
                continue;
            };
            phis.push(id);
            for &(_, input) in inputs.iter() {
                show(input, &mut work);
                if self.integer_result(input) {
                    number.insert(id);
                }
            }
        }
        // A phi was found from what reads it, so the inputs come last and
        // few rounds settle.
        let mut settled = number.is_empty();
        while !settled {
            settled = true;
            for &id in phis.iter().rev() {
                if let Op::Phi { inputs, .. } = &self.value(id).op
                    && !number.contains(&id)
                    && inputs.iter().any(|(_, input)| number.contains(input))
                {
                    number.insert(id);
                    settled = false;
                }
            }
        }
        for &id in &phis {
            let Op::Phi { inputs, .. } = &self.value(id).op else {
                continue;
            };
            if number.contains(&id) {
                continue;
            }
            for &(_, input) in inputs.iter() {
                if self.carries(input) {
                    union(&mut parent, id, input);
                }
            }
        }
        phis.retain(|id| number.contains(id));
        (parent, phis)
    }

    /// Joins the phis `numbers` in `parent` where the pass's own groups
    /// give them a documented pointer type: the text keeps it.
    fn keep_typed(&self, former: &mut Former, numbers: &[ValueId], parent: &mut [u32]) {
        for &id in numbers {
            if former.typed(id)
                && let Op::Phi { inputs, .. } = &self.value(id).op
            {
                for &(_, input) in inputs.iter() {
                    if self.carries(input) {
                        union(parent, id, input);
                    }
                }
            }
        }
    }

    /// Joins the frame slots into the pass's groups and finds the types
    /// that flow through them: the new groups and what types them, or
    /// `None` when nothing new is typed. `former` joins the pass's groups
    /// without the layer.
    pub(super) fn extend(
        &self,
        former: &[u32],
        spills: &[(ValueId, Vec<ValueId>)],
        seeds: &BTreeMap<ValueId, Vec<Fact>>,
        filled: &BTreeMap<Slot, Vec<Fact>>,
    ) -> Option<(Vec<u32>, Extension)> {
        let documented = seeds
            .values()
            .chain(filled.values())
            .flatten()
            .any(pointer_fact);
        let candidates = (self.byte_access).then(|| self.byte_candidates()).flatten();
        if !documented && candidates.is_none() {
            return None;
        }
        let slots = &self.frame_slots(filled)[..];
        let mut former = Former::new(former, seeds);
        let reads_bytes = candidates.is_some_and(|places| {
            let mut reloads: Vec<ValueId> = (slots.iter().map(|slot| &slot.loads[..]))
                .chain(spills.iter().map(|(_, loads)| &loads[..]))
                .flatten()
                .copied()
                .collect();
            reloads.sort_unstable();
            places.is_empty()
                || places
                    .iter()
                    .any(|&place| !former.typed(place) && self.declared_source(place, &reloads))
        });
        if !documented && !reads_bytes {
            return None;
        }
        // Profile bit 94: the comparisons that may carry a pointer type
        // from one side to the other.
        let compares = self.pointer_compares();
        let words = self.word_accesses();
        // What the layer types without bit 111. Where that is nothing, the
        // groups change only where a comparison or a pointer array types
        // something new.
        let reached = reads_bytes || self.reaches(slots, seeds, filled);
        if !reached && compares.is_empty() && words.is_none() {
            return None;
        }
        let wide = self.pointer_bits();
        let mut marks: Marks = vec![0; self.function.values.len()];
        let (mut parent, numbers) = self.shown_joins(seeds);
        for (entry, loads) in spills {
            for &load in loads {
                union(&mut parent, *entry, load);
            }
        }
        let mut joined = parent.clone();
        for slot in slots {
            let mut first = slot.loads[0];
            for &load in &slot.loads[1..] {
                union(&mut joined, first, load);
            }
            for &value in &slot.stores {
                if self.carries(value) {
                    union(&mut joined, first, value);
                    first = value;
                }
            }
        }
        // What the facts say of each root.
        let mut roots: BTreeMap<u32, Root> = BTreeMap::new();
        for (&id, list) in seeds.iter() {
            if id as usize >= joined.len() || self.value(id).bits != wide {
                continue;
            }
            let root = roots.entry(find(&mut joined, id)).or_default();
            for fact in list {
                root.learn(fact, pointer_fact(fact));
            }
        }
        // What a callee fills a slot with is what its loads read.
        for slot in slots {
            for fact in filled.get(&Slot::Stack(slot.offset)).into_iter().flatten() {
                if pointer_fact(fact) {
                    let root = find(&mut joined, slot.loads[0]);
                    roots.entry(root).or_default().learn(fact, true);
                }
            }
        }
        for (&root, known) in &roots {
            marks[root as usize] |= if known.integer { INTEGER } else { 0 };
        }
        let mut steps: Vec<Step> = Vec::new();
        let mut open: Vec<(ValueId, ValueId, ValueId)> = Vec::new();
        self.read_uses(slots, &mut joined, &mut marks, &mut steps, &mut open);
        self.resolve_steps(&mut joined, &roots, &mut marks, &mut steps, open);
        let flowing =
            reached && (reads_bytes || self.flows(slots, &mut joined, &mut former, &roots, &steps));
        if !flowing && !Self::compared_flows(&compares, &mut joined, &roots) && words.is_none() {
            return None;
        }
        // Groups joined through byte steps as well.
        let mut bytes = joined.clone();
        for step in steps.iter().filter(|step| step.carries_type()) {
            union(&mut bytes, step.x, step.p);
        }
        let shapes = self.shapes(slots, &steps, &mut joined, &mut bytes);
        let mut chosen = self.choose(&mut joined, &mut bytes, &roots, &mut marks, &shapes, slots);
        let former_choice: Vec<u32> = chosen.keys().copied().collect();
        Self::compare_types(&compares, &mut joined, &roots, &marks, &mut chosen);
        if let Some(words) = &words {
            self.pointer_depth(words, &mut joined, &roots, &marks, &mut chosen);
        }
        if !flowing {
            // Without bit 94 the layer typed nothing here: apply only what
            // the comparisons and the pointer arrays add.
            chosen.retain(|root, _| former_choice.binary_search(root).is_err());
            if chosen.is_empty() {
                return None;
            }
        }
        if chosen.is_empty() {
            return None;
        }
        if !numbers.is_empty() {
            self.keep_typed(&mut former, &numbers, &mut parent);
        }
        let extension = self.apply(
            slots,
            &mut parent,
            &mut joined,
            &mut former,
            &roots,
            &steps,
            chosen,
        )?;
        Some((parent, extension))
    }

    /// Profile bit 94: the pointer-wide comparisons of two values that
    /// may carry a type, neither a constant. C compares a pointer only with
    /// a pointer of its own type (or `void *`, or null); a pointer compared
    /// with an integer needs a conversion the source rarely writes. A
    /// signed comparison is no comparison of pointers.
    fn pointer_compares(&self) -> Vec<(ValueId, ValueId)> {
        if !self.pointer_evidence {
            return Vec::new();
        }
        let wide = self.pointer_bits();
        let mut compares = Vec::new();
        for &id in &self.live {
            if let Op::Cmp { pred, a, b } = self.value(id).op
                && matches!(
                    pred,
                    Pred::Eq | Pred::Ne | Pred::Ult | Pred::Ule | Pred::Ugt | Pred::Uge
                )
                && self.value(a).bits == wide
                && self.value(b).bits == wide
                && a != b
                && [a, b].into_iter().all(|side| {
                    self.small_constant(side).is_none()
                        && self.carries(side)
                        && !self.integer_result(side)
                })
            {
                compares.push((a, b));
            }
        }
        compares
    }

    /// Whether a comparison joins a value of a documented pointer type to
    /// one whose group no fact types.
    fn compared_flows(
        compares: &[(ValueId, ValueId)],
        joined: &mut [u32],
        roots: &BTreeMap<u32, Root>,
    ) -> bool {
        let typed = |root: u32| roots.get(&root).is_some_and(|root| root.pointer.is_some());
        compares.iter().any(|&(a, b)| {
            let (ra, rb) = (find(joined, a), find(joined, b));
            ra != rb && typed(ra) != typed(rb)
        })
    }

    /// Gives a group compared with a chosen pointer the same type, where
    /// nothing says it is an integer or another pointer: no fact of its
    /// own, no integer operation and no comparison with a number. A group
    /// compared with pointers of two types takes neither. The type crosses
    /// as many comparisons as it may, a few rounds at most.
    fn compare_types(
        compares: &[(ValueId, ValueId)],
        joined: &mut [u32],
        roots: &BTreeMap<u32, Root>,
        marks: &Marks,
        chosen: &mut BTreeMap<u32, Fact>,
    ) {
        if compares.is_empty() || chosen.is_empty() {
            return;
        }
        let open = |root: u32| {
            marks[root as usize] & (INTEGER | NUMBER | ARGUMENT) == 0
                && roots.get(&root).is_none_or(|known| {
                    known.pointer.is_none() && !known.integer && !known.weak_integer && !known.mixed
                })
        };
        let mut conflicted: BTreeSet<u32> = BTreeSet::new();
        for _ in 0..MAX_STEPS {
            // What each open group is compared with this round: one type,
            // or `None` for two.
            let mut proposed: BTreeMap<u32, Option<Fact>> = BTreeMap::new();
            for &(a, b) in compares {
                let (ra, rb) = (find(joined, a), find(joined, b));
                if ra == rb {
                    continue;
                }
                for (from, to) in [(ra, rb), (rb, ra)] {
                    if chosen.contains_key(&to) || conflicted.contains(&to) || !open(to) {
                        continue;
                    }
                    let Some(fact) = chosen.get(&from) else {
                        continue;
                    };
                    match proposed.get(&to) {
                        None => {
                            proposed.insert(to, Some(fact.clone()));
                        }
                        Some(Some(known)) if known.ty.canon == fact.ty.canon => {}
                        Some(_) => {
                            proposed.insert(to, None);
                        }
                    }
                }
            }
            let mut grew = false;
            for (to, fact) in proposed {
                let Some(fact) = fact else {
                    conflicted.insert(to);
                    continue;
                };
                chosen.insert(
                    to,
                    Fact {
                        source: ProtoSource::Use,
                        role: "it is compared with a pointer of this type".into(),
                        ..fact
                    },
                );
                grew = true;
            }
            if !grew {
                break;
            }
        }
    }

    /// Profile bit 94: the base of every memory access the text reads
    /// through a pointer-wide value, with the access's width in bits and the
    /// value loaded, where it is a pointer-wide load: the address itself,
    /// the address plus a constant multiple of the pointer's size, or plus
    /// an index times that size. An access at any other place gives its
    /// base `None`, which no element is read through. `None` when no
    /// pointer-wide value is loaded at all.
    fn word_accesses(&self) -> Option<Vec<(Option<ValueId>, u16, Option<ValueId>)>> {
        if !self.pointer_evidence {
            return None;
        }
        let wide = self.pointer_bits();
        let size = i64::from(wide / 8);
        let mut accesses = Vec::new();
        let mut loaded = false;
        for &id in &self.memory {
            let (address, width, value) = match self.value(id).op {
                Op::Load { addr, .. } => (addr, self.value(id).bits, Some(id)),
                Op::Store { addr, v, .. } => (addr, self.value(v).bits, None),
                _ => continue,
            };
            if self.frame_address(address) {
                continue;
            }
            let element = |by: ValueId| match self.value(by).op {
                Op::Const(_) => self
                    .small_constant(by)
                    .is_some_and(|by| by >= 0 && by < MAX_STEP && by % size == 0),
                Op::Bin(BinaryOp::Multiply, a, b) => [a, b]
                    .into_iter()
                    .any(|side| self.small_constant(side) == Some(size)),
                Op::Bin(BinaryOp::ShiftLeft | BinaryOp::X86ShiftLeft, _, by) => {
                    self.small_constant(by) == Some(i64::from(size.trailing_zeros()))
                }
                _ => false,
            };
            let base = match self.value(address).op {
                Op::Bin(BinaryOp::Add, a, b) if self.value(address).bits == wide => {
                    if element(b) && self.carries(a) && self.small_constant(a).is_none() {
                        Some(a)
                    } else if element(a) && self.carries(b) && self.small_constant(b).is_none() {
                        Some(b)
                    } else {
                        // Another place past either: neither is an array
                        // of pointers.
                        for side in [a, b] {
                            if self.carries(side) {
                                accesses.push((Some(side), 0, None));
                            }
                        }
                        None
                    }
                }
                Op::Bin(..) | Op::Const(_) => None,
                _ => self.carries(address).then_some(address),
            };
            let word = width == wide && self.value(id).class == super::super::hir::Class::Int
                || value.is_none();
            loaded |= base.is_some() && value.is_some() && width == wide;
            accesses.push((
                base,
                if word { width } else { 0 },
                value.filter(|_| width == wide),
            ));
        }
        loaded.then_some(accesses)
    }

    /// Gives `T **` to a group through which every access reads or writes
    /// one pointer-wide word at an element's place, where a value it loads
    /// is a chosen `T *` and no value it loads has another type: an array
    /// of pointers, as `char **argv` is. The group must be open as
    /// `compare_types` requires.
    fn pointer_depth(
        &self,
        words: &[(Option<ValueId>, u16, Option<ValueId>)],
        joined: &mut [u32],
        roots: &BTreeMap<u32, Root>,
        marks: &Marks,
        chosen: &mut BTreeMap<u32, Fact>,
    ) {
        let wide = self.pointer_bits();
        // The roots memory is accessed through: a word loaded through an
        // array of strings is no pointer to anything wider than a byte.
        let mut through: Vec<u32> = (words.iter())
            .filter_map(|&(base, _, _)| Some(find(joined, base?)))
            .collect();
        through.sort_unstable();
        through.dedup();
        // Per base root: every access a word, and the element types seen.
        let mut bases: BTreeMap<u32, (bool, Option<Fact>, bool)> = BTreeMap::new();
        for &(base, width, loaded) in words {
            let Some(base) = base else {
                continue;
            };
            let root = find(joined, base);
            let entry = bases.entry(root).or_insert((true, None, false));
            if width != wide {
                entry.0 = false;
                continue;
            }
            let Some(loaded) = loaded else {
                continue;
            };
            let element_root = find(joined, loaded);
            // A structure that links to another, as a list's next field
            // does, holds a pointer to more than one byte.
            if element_root == root
                || !chosen.contains_key(&element_root)
                    && through.binary_search(&element_root).is_ok()
            {
                entry.2 = true;
                continue;
            }
            match chosen.get(&element_root) {
                Some(fact) if fact.ty.is_pointer() && fact.ty.canon != "ptr(void)" => {
                    match &entry.1 {
                        None => entry.1 = Some(fact.clone()),
                        Some(known) if known.ty.canon == fact.ty.canon => {}
                        Some(_) => entry.2 = true,
                    }
                }
                Some(_) => entry.2 = true,
                // A word read as an integer is a field of a structure
                // beside the pointer, as a length or a count is.
                None => {
                    entry.2 |= marks[element_root as usize] & (INTEGER | NUMBER) != 0
                        || roots
                            .get(&element_root)
                            .is_some_and(|known| known.integer || known.weak_integer)
                }
            }
        }
        // The string-slot answer (semantic bit 113) declares a parameter
        // `char **` already and prints its loads as elements: keep it.
        let mut answered: Vec<u32> = Vec::new();
        if !bases.is_empty() {
            let slots = self.callees.string_slots(self.function.entry);
            for (index, name) in self.slot_registers.iter().enumerate().take(8) {
                if slots & (1 << index) == 0 {
                    continue;
                }
                for &id in self.parameters() {
                    if let Op::LiveIn(var) = self.value(id).op
                        && self.function.var_is(var, name)
                    {
                        answered.push(find(joined, id));
                    }
                }
            }
        }
        // An array is walked: a cursor the code steps by whole elements and
        // keeps (the sum joins the pointer it steps, through a phi or a
        // slot), or an index times the element's size. A constant offset
        // alone is as likely a field of a structure, `s->name` as `argv[1]`.
        let size = i64::from(wide / 8);
        let mut stepped: Vec<u32> = Vec::new();
        if !bases.is_empty() {
            for &id in &self.live {
                let Op::Bin(BinaryOp::Add, a, b) = self.value(id).op else {
                    continue;
                };
                if self.value(id).bits != wide {
                    continue;
                }
                for (base, by) in [(a, b), (b, a)] {
                    if !self.carries(base) || self.small_constant(base).is_some() {
                        continue;
                    }
                    let walks = match self.value(by).op {
                        Op::Const(_) => {
                            self.small_constant(by)
                                .is_some_and(|by| by > 0 && by < MAX_STEP && by % size == 0)
                                && find(joined, id) == find(joined, base)
                        }
                        Op::Bin(BinaryOp::Multiply, x, y) => {
                            [(x, y), (y, x)].into_iter().any(|(index, scale)| {
                                self.small_constant(scale) == Some(size)
                                    && self.small_constant(index).is_none()
                            })
                        }
                        Op::Bin(BinaryOp::ShiftLeft | BinaryOp::X86ShiftLeft, index, by) => {
                            self.small_constant(by) == Some(i64::from(size.trailing_zeros()))
                                && self.small_constant(index).is_none()
                        }
                        _ => false,
                    };
                    if walks {
                        stepped.push(find(joined, base));
                    }
                }
            }
            stepped.sort_unstable();
            stepped.dedup();
        }
        for (root, (words_only, element, mixed)) in bases {
            let Some(element) = element else {
                continue;
            };
            if answered.contains(&root) || stepped.binary_search(&root).is_err() {
                continue;
            }
            if !words_only
                || mixed
                || chosen.contains_key(&root)
                || marks[root as usize] & (INTEGER | NUMBER | ARGUMENT) != 0
                || roots.get(&root).is_some_and(|known| {
                    known.pointer.is_some() || known.integer || known.weak_integer || known.mixed
                })
            {
                continue;
            }
            let inner = &element.ty;
            let ty = Rc::new(LibType::pointer(
                &format!(
                    "{}*",
                    if inner.spelling.ends_with('*') {
                        inner.spelling.clone()
                    } else {
                        format!("{} ", inner.spelling)
                    }
                ),
                self.model.pointer_bytes(),
                Pointee::Type(inner.clone()),
                &inner.canon,
                &inner.c_type,
            ));
            chosen.insert(
                root,
                Fact {
                    ty,
                    source: ProtoSource::Use,
                    via: element.via.clone(),
                    role: "every access through it reads or writes one pointer of this type".into(),
                },
            );
        }
    }

    /// Whether a fact's type can reach anything but the values the pass
    /// types by itself, read from the fact's own value: a slot holds it, a
    /// join or a sum is it or reads it, or the text prints a use of the
    /// parameter it types only through a cast. Without a slot only a
    /// parameter is left to declare.
    fn reaches(
        &self,
        slots: &[FrameSlot],
        seeds: &BTreeMap<ValueId, Vec<Fact>>,
        filled: &BTreeMap<Slot, Vec<Fact>>,
    ) -> bool {
        let mut held: Vec<ValueId> = Vec::new();
        for slot in slots {
            if (filled.get(&Slot::Stack(slot.offset)))
                .is_some_and(|list| list.iter().any(pointer_fact))
            {
                return true;
            }
            held.extend(slot.loads.iter().chain(&slot.stores));
        }
        held.sort_unstable();
        let joins = |id: ValueId| matches!(self.value(id).op, Op::Phi { .. } | Op::Select { .. });
        seeds.iter().any(|(&id, list)| {
            list.iter()
                .find(|fact| pointer_fact(fact))
                .is_some_and(|fact| {
                    joins(id)
                        || matches!(self.value(id).op, Op::Bin(..))
                        || held.binary_search(&id).is_ok()
                        || (!slots.is_empty() || self.argument_entry(id))
                            && (self.users().of(id).iter())
                                .any(|&user| joins(user) || self.converts_use(id, user, fact))
                })
        })
    }

    /// Whether a documented type reaches anything the pass did not type: a
    /// slot, a step, or a parameter its own groups leave open.
    fn flows(
        &self,
        slots: &[FrameSlot],
        joined: &mut [u32],
        former: &mut Former,
        roots: &BTreeMap<u32, Root>,
        steps: &[Step],
    ) -> bool {
        let typed = |root: u32| roots.get(&root).is_some_and(|root| root.pointer.is_some());
        if slots.iter().any(|slot| typed(find(joined, slot.loads[0])))
            || steps.iter().any(|step| {
                typed(find(joined, step.x)) || self.typed_step(joined, roots, step).is_some()
            })
            || roots
                .iter()
                .any(|(&root, known)| known.pointer.is_some() && !former.typed(root))
        {
            return true;
        }
        self.parameters().iter().any(|&id| {
            roots
                .get(&find(joined, id))
                .and_then(|root| root.pointer.as_ref())
                .is_some_and(|fact| self.converts(slots, id, fact))
        })
    }

    /// The root of the documented pointer `step` steps from, where the sum
    /// is no address of a field the text names.
    fn typed_step(
        &self,
        joined: &mut [u32],
        roots: &BTreeMap<u32, Root>,
        step: &Step,
    ) -> Option<u32> {
        let root = find(joined, step.p);
        let fact = roots.get(&root)?.pointer.as_ref()?;
        self.converts_use(step.p, step.x, fact).then_some(root)
    }

    /// The operations that read pointer-wide values: which make an integer
    /// of them, and the additions that may step a pointer.
    fn read_uses(
        &self,
        slots: &[FrameSlot],
        joined: &mut [u32],
        marks: &mut Marks,
        steps: &mut Vec<Step>,
        open: &mut Vec<(ValueId, ValueId, ValueId)>,
    ) {
        let wide = self.pointer_bits();
        let mut integer = |joined: &mut [u32], id: ValueId| {
            if self.value(id).bits == wide && self.carries(id) {
                marks[find(joined, id) as usize] |= INTEGER;
            }
        };
        let mut numbers: Vec<ValueId> = Vec::new();
        for &id in &self.live {
            let value = self.value(id);
            if value.bits == wide && self.integer_result(id) {
                integer(joined, id);
            }
            match value.op {
                Op::Bin(BinaryOp::Add, a, b) if value.bits == wide => {
                    if self.frame_address(id) {
                        continue;
                    }
                    match (self.small_constant(a), self.small_constant(b)) {
                        (None, Some(by)) => self.constant_step(id, a, by, steps),
                        (Some(by), None) => self.constant_step(id, b, by, steps),
                        (None, None) => open.push((id, a, b)),
                        (Some(_), Some(_)) => {}
                    }
                }
                Op::Bin(BinaryOp::Subtract, a, b) if value.bits == wide => {
                    if self.frame_address(id) {
                        continue;
                    }
                    if let Some(by) = self.small_constant(b) {
                        self.constant_step(id, a, by.wrapping_neg(), steps);
                    }
                }
                Op::Bin(op, a, b) if !matches!(op, BinaryOp::Add | BinaryOp::Subtract) => {
                    integer(joined, a);
                    integer(joined, b);
                }
                Op::Not(v) | Op::Neg(v) | Op::Ext { v, .. } | Op::Extract { v, .. } => {
                    integer(joined, v);
                }
                Op::Insert { into, v, .. } => {
                    integer(joined, into);
                    integer(joined, v);
                }
                Op::Cmp { pred, a, b } if self.value(a).bits == wide => {
                    let signed = matches!(pred, Pred::Slt | Pred::Sle | Pred::Sgt | Pred::Sge);
                    for (side, other) in [(a, b), (b, a)] {
                        let number = self
                            .small_constant(other)
                            .is_some_and(|constant| !self.null_or_address(other, constant));
                        if number || signed {
                            numbers.push(side);
                        }
                    }
                }
                Op::Phi { ref inputs, .. } if value.bits == wide => {
                    if inputs.iter().any(|&(_, input)| {
                        self.small_constant(input)
                            .is_some_and(|constant| !self.null_or_address(input, constant))
                    }) {
                        numbers.push(id);
                    }
                }
                Op::Select { t, f, .. } if value.bits == wide => {
                    if [t, f].into_iter().any(|arm| {
                        self.small_constant(arm)
                            .is_some_and(|constant| !self.null_or_address(arm, constant))
                    }) {
                        numbers.push(id);
                    }
                }
                _ => {}
            }
        }
        if wide == 32 {
            for &id in &self.memory {
                if let Op::Load { addr, .. } = self.value(id).op
                    && (self.slot_sp)
                        .and_then(|sp| calls::entry_stack_offset(self.function, addr, sp))
                        .is_some_and(|offset| offset >= 0)
                {
                    marks[find(joined, id) as usize] |= ARGUMENT;
                }
            }
        }
        for slot in slots {
            let load = slot.loads[0];
            let root = find(joined, load);
            // A slot set to constants and stepped from itself counts.
            let mut constant = false;
            let mut other = false;
            for &stored in &slot.stores {
                if let Some(known) = self.small_constant(stored) {
                    constant |= !self.printed_address(stored);
                    if !self.null_or_address(stored, known) {
                        numbers.push(load);
                    }
                    continue;
                }
                let own = match self.value(stored).op {
                    Op::Bin(BinaryOp::Add | BinaryOp::Subtract, a, b) => {
                        [(a, b), (b, a)].into_iter().any(|(base, by)| {
                            self.small_constant(by).is_some() && find(joined, base) == root
                        })
                    }
                    _ => false,
                };
                other |= !own;
            }
            if constant && !other && slot.stores.len() > 1 {
                marks[root as usize] |= INTEGER;
            }
        }
        for id in numbers {
            if self.carries(id) {
                marks[find(joined, id) as usize] |= NUMBER;
            }
        }
    }

    /// 0, -1 (the failure value of some pointer results) or a constant the
    /// text prints as an address or a string.
    fn null_or_address(&self, id: ValueId, constant: i64) -> bool {
        matches!(constant, 0 | -1) || self.printed_address(id)
    }

    fn printed_address(&self, id: ValueId) -> bool {
        self.table.constants.get(id).is_some()
    }

    fn constant_step(&self, x: ValueId, p: ValueId, by: i64, steps: &mut Vec<Step>) {
        if by.unsigned_abs() < MAX_STEP as u64 && self.carries(p) {
            let by = By::Constant(by);
            steps.push(Step { x, p, by });
        }
    }

    /// Whether `index` is a product, or a sum with one.
    fn scaled(&self, index: ValueId, depth: usize) -> bool {
        match self.value(index).op {
            Op::Bin(BinaryOp::Multiply | BinaryOp::ShiftLeft | BinaryOp::X86ShiftLeft, ..) => true,
            Op::Bin(BinaryOp::Add, a, b) => {
                a == b || (depth > 0 && (self.scaled(a, depth - 1) || self.scaled(b, depth - 1)))
            }
            _ => false,
        }
    }

    /// Which operand of an addition of two unknown values is the pointer:
    /// the one that is not known to be an integer, or the one a fact types.
    fn resolve_steps(
        &self,
        joined: &mut [u32],
        roots: &BTreeMap<u32, Root>,
        marks: &mut Marks,
        steps: &mut Vec<Step>,
        mut open: Vec<(ValueId, ValueId, ValueId)>,
    ) {
        for _ in 0..3 {
            let before = open.len();
            open.retain(|&(x, a, b)| {
                let (ra, rb) = (find(joined, a), find(joined, b));
                let integer = |root: u32| marks[root as usize] & INTEGER != 0;
                let pointer = |root: u32| {
                    roots
                        .get(&root)
                        .is_some_and(|root| root.pointer.is_some() && !root.mixed)
                };
                let (ia, ib) = (integer(ra), integer(rb));
                let (pa, pb) = (pointer(ra), pointer(rb));
                let (p, index) = if (ib && !ia) || (pa && !pb && !ia) {
                    (a, b)
                } else if (ia && !ib) || (pb && !pa && !ib) {
                    (b, a)
                } else {
                    // Two integers make no pointer, two unknowns say
                    // nothing.
                    return !(ia && ib);
                };
                if self.carries(p) {
                    let by = if self.scaled(index, MAX_STEPS) {
                        By::Scaled
                    } else {
                        By::Index
                    };
                    steps.push(Step { x, p, by });
                }
                marks[find(joined, index) as usize] |= INTEGER;
                false
            });
            if open.len() == before {
                break;
            }
        }
    }

    /// The accesses through each group of byte steps.
    fn shapes(
        &self,
        slots: &[FrameSlot],
        steps: &[Step],
        joined: &mut [u32],
        bytes: &mut [u32],
    ) -> IdMap<u32, Shape> {
        // One more than the index of the step that makes each value, or 0.
        let mut step_of: Vec<u32> = vec![0; joined.len()];
        for (index, step) in steps.iter().enumerate() {
            step_of[step.x as usize] = index as u32 + 1;
        }
        let mut shapes: IdMap<u32, Shape> = IdMap::default();
        for &id in &self.memory {
            let (address, width) = match self.value(id).op {
                Op::Load { addr, .. } => (addr, self.value(id).bits),
                Op::Store { addr, v, .. } => (addr, self.value(v).bits),
                _ => continue,
            };
            if !self.carries(address) {
                continue;
            }
            // The place of the access relative to the pointer stepped.
            let mut at = Some(0i64);
            let mut base = address;
            let mut scaled = false;
            for _ in 0..MAX_STEPS {
                let Some(index) = step_of[base as usize].checked_sub(1) else {
                    break;
                };
                let step = &steps[index as usize];
                // A value stored back to what it stepped from is a cursor.
                if find(joined, step.x) == find(joined, step.p) {
                    break;
                }
                scaled |= step.by == By::Scaled;
                at = match (at, step.by) {
                    (Some(at), By::Constant(by)) => at.checked_add(by),
                    _ => None,
                };
                base = step.p;
            }
            let shape = shapes.entry(find(bytes, base)).or_default();
            shape.widths |= if width.is_power_of_two() { width } else { 1 };
            match at {
                None => shape.walks = true,
                Some(0) => shape.start = true,
                Some(1) => shape.next = true,
                Some(_) => {}
            }
            shape.field |= scaled || (width > 8 && at.is_some_and(|at| !(0..4).contains(&at)));
        }
        for step in steps {
            if find(joined, step.x) == find(joined, step.p) {
                let shape = shapes.entry(find(bytes, step.x)).or_default();
                shape.walks = true;
            }
        }
        for step in steps {
            if !step.carries_type()
                && matches!(step.by, By::Constant(_))
                && let Some(shape) = shapes.get_mut(&find(bytes, step.p))
                && shape.start
                && !shape.walks
                && !shape.inner
            {
                shape.inner = self.users().of(step.x).iter().any(|&user| {
                    !matches!(self.value(user).op, Op::Load { .. } | Op::Bin(..))
                        && !matches!(self.value(user).op, Op::Store { addr, v, .. } if addr == step.x && v != step.x)
                });
            }
        }
        for slot in slots {
            // A slot only strings are stored to is `const char *` without
            // the layer (`Decl::String`).
            if slot.stores.iter().any(|&v| self.string(v))
                && slot.stores.iter().any(|&v| self.carries(v))
            {
                shapes.entry(find(bytes, slot.loads[0])).or_default().string = true;
            }
        }
        shapes
    }

    /// The type each root takes: its own documented one, one a byte step
    /// brings, or `uint8_t *` from the accesses.
    fn choose(
        &self,
        joined: &mut [u32],
        bytes: &mut [u32],
        roots: &BTreeMap<u32, Root>,
        marks: &mut Marks,
        shapes: &IdMap<u32, Shape>,
        slots: &[FrameSlot],
    ) -> BTreeMap<u32, Fact> {
        let mut chosen: BTreeMap<u32, Fact> = BTreeMap::new();
        // The groups that may take a type: a fact names one, or the
        // accesses may.
        for (&root, known) in roots {
            if known.pointer.is_some() {
                marks[find(bytes, root) as usize] |= CANDIDATE;
            }
        }
        // The byte accesses type what the text declares: slots and
        // parameters.
        for slot in slots {
            marks[find(bytes, slot.loads[0]) as usize] |= DECLARED;
        }
        for &id in self.parameters() {
            marks[find(bytes, id) as usize] |= DECLARED;
        }
        if self.byte_access {
            for (&group, shape) in shapes {
                if marks[group as usize] & DECLARED != 0 && (shape.string || shape.bytes()) {
                    marks[group as usize] |= CANDIDATE;
                }
            }
        }
        // Each group of byte steps with its roots.
        let mut held: Vec<(u32, u32)> = Vec::new();
        for &id in &self.live {
            let group = find(bytes, id);
            if marks[group as usize] & CANDIDATE != 0
                && self.value(id).bits == self.pointer_bits()
                && self.carries(id)
            {
                held.push((group, find(joined, id)));
            }
        }
        for &id in self.parameters() {
            let group = find(bytes, id);
            if marks[group as usize] & CANDIDATE != 0 {
                held.push((group, find(joined, id)));
            }
        }
        held.sort_unstable();
        held.dedup();
        for held in held.chunk_by(|a, b| a.0 == b.0) {
            let group = held[0].0;
            let members: Vec<u32> = held.iter().map(|&(_, root)| root).collect();
            let shape = shapes.get(&group).copied().unwrap_or_default();
            let known = |root: &u32| roots.get(root);
            let clean = |root: &u32| {
                marks[*root as usize] & INTEGER == 0 && known(root).is_none_or(|root| !root.mixed)
            };
            let typed: Vec<(u32, &Fact)> = members
                .iter()
                .filter_map(|root| Some((*root, known(root)?.pointer.as_ref()?)))
                .collect();
            let all_clean = members.iter().all(clean);
            for &(root, fact) in &typed {
                if clean(&root) && !(byte_pointer(&fact.ty) && shape.field) {
                    chosen.insert(root, fact.clone());
                }
            }
            if let Some(&(_, first)) = typed.first() {
                // A byte pointer's steps are byte pointers of its type.
                let one = byte_pointer(&first.ty)
                    && typed
                        .iter()
                        .all(|(_, fact)| fact.ty.canon == first.ty.canon);
                if one && all_clean && !shape.field {
                    for root in &members {
                        chosen.entry(*root).or_insert_with(|| Fact {
                            role: format!("{}, through byte steps", first.role).into(),
                            ..first.clone()
                        });
                    }
                }
                continue;
            }
            if !self.byte_access
                || marks[group as usize] & DECLARED == 0
                || !all_clean
                || members
                    .iter()
                    .any(|root| marks[*root as usize] & (NUMBER | ARGUMENT) != 0)
            {
                continue;
            }
            let access = shape.bytes();
            let fact = if shape.string && (shape.widths == 0 || access) {
                Fact {
                    ty: self.character_pointer(),
                    source: ProtoSource::Use,
                    via: "".into(),
                    role: "a string is one of the values given".into(),
                }
            } else if access {
                Fact {
                    ty: self.octet_pointer(),
                    source: ProtoSource::Use,
                    via: "".into(),
                    role: if shape.walks || shape.next {
                        "every access through it reads or writes one byte"
                    } else {
                        "its only accesses read or write the byte it points at"
                    }
                    .into(),
                }
            } else {
                continue;
            };
            for root in &members {
                chosen.insert(*root, fact.clone());
            }
        }
        chosen
    }

    /// The values an operation that only an integer takes reads: a cut to
    /// fewer bits, an extension, or arithmetic other than an addition or a
    /// subtraction. Only a parameter, a load and a value a fact names
    /// count: a phi the text does not show may have joined any other.
    pub(super) fn read_as_integers(&self, seeds: &BTreeMap<ValueId, Vec<Fact>>) -> Vec<ValueId> {
        let mut reads = Vec::new();
        let mut read = |id: ValueId| {
            if matches!(self.value(id).op, Op::LiveIn(_) | Op::Load { .. })
                || seeds.contains_key(&id)
            {
                reads.push(id);
            }
        };
        for &id in &self.live {
            match self.value(id).op {
                Op::Extract { v, .. } | Op::Ext { v, .. } | Op::Not(v) | Op::Neg(v) => read(v),
                Op::Insert { into, v, .. } => {
                    read(into);
                    read(v);
                }
                Op::Bin(op, a, b) if !matches!(op, BinaryOp::Add | BinaryOp::Subtract) => {
                    read(a);
                    read(b);
                }
                _ => {}
            }
        }
        reads
    }

    /// Whether a store writes at one of `members`, or at one plus an
    /// integer.
    pub(super) fn writes_through(&self, members: &[ValueId]) -> bool {
        let member = |id: ValueId| members.binary_search(&id).is_ok();
        self.memory.iter().any(|&id| {
            let Op::Store { addr, .. } = self.value(id).op else {
                return false;
            };
            let mut address = addr;
            for _ in 0..MAX_STEPS {
                if member(address) {
                    return true;
                }
                match self.value(address).op {
                    Op::Bin(BinaryOp::Add, _, b) if member(b) => address = b,
                    Op::Bin(BinaryOp::Add | BinaryOp::Subtract, a, _) => address = a,
                    _ => return false,
                }
            }
            false
        })
    }

    fn character_pointer(&self) -> Rc<LibType> {
        Rc::new(LibType::pointer(
            "char *",
            self.model.pointer_bytes(),
            Pointee::Type(Rc::new(LibType::integer("char", 1, true))),
            "i8",
            "int8_t",
        ))
    }

    fn octet_pointer(&self) -> Rc<LibType> {
        Rc::new(LibType::pointer(
            "uint8_t *",
            self.model.pointer_bytes(),
            Pointee::Type(Rc::new(LibType::integer("uint8_t", 1, false))),
            "u8",
            "uint8_t",
        ))
    }

    /// Whether the text prints the use `user` of `value`, a pointer of the
    /// type `fact` names, only through a cast: arithmetic other than the
    /// address of a field.
    fn converts_use(&self, value: ValueId, user: ValueId, fact: &Fact) -> bool {
        let layout = match fact.ty.pointee() {
            Some(Pointee::Struct(layout)) => Some(*layout),
            _ => None,
        };
        match self.pointer_use(value, user, layout, &fact.ty, &IdSet::default()) {
            Ok(Some(_)) => false,
            Ok(None) => matches!(self.value(user).op, Op::Bin(..)),
            Err(_) => true,
        }
    }

    /// The same for any use of the parameter `id` or of a reload of it.
    fn converts(&self, slots: &[FrameSlot], id: ValueId, fact: &Fact) -> bool {
        let converts = |value: ValueId| {
            (self.users().of(value).iter()).any(|&user| self.converts_use(value, user, fact))
        };
        converts(id)
            || slots.iter().any(|slot| {
                slot.stores.contains(&id) && slot.loads.iter().any(|&load| converts(load))
            })
    }

    /// Joins the slots of the chosen roots and gives the roots that had no
    /// fact of their own the chosen one.
    #[allow(clippy::too_many_arguments)]
    fn apply(
        &self,
        slots: &[FrameSlot],
        parent: &mut [u32],
        joined: &mut [u32],
        former: &mut Former,
        roots: &BTreeMap<u32, Root>,
        steps: &[Step],
        chosen: BTreeMap<u32, Fact>,
    ) -> Option<Extension> {
        let mut extension = Extension::default();
        // The roots that change: a slot joins values that were apart, or a
        // type arrives where the pass's own groups have none.
        let mut changed: BTreeSet<u32> = BTreeSet::new();
        let typed = |root: u32| roots.get(&root).is_some_and(|root| root.pointer.is_some());
        for &root in chosen.keys() {
            if !former.typed(root) {
                changed.insert(root);
            }
        }
        // A step the text keeps in a variable would be an integer holding a
        // pointer where the values do not print through casts.
        let stepped: BTreeSet<u32> = steps
            .iter()
            .filter_map(|step| self.typed_step(joined, roots, step))
            .filter(|root| chosen.contains_key(root))
            .collect();
        changed.extend(stepped);
        for slot in slots {
            let root = find(joined, slot.loads[0]);
            if !chosen.contains_key(&root) {
                continue;
            }
            extension.slots.push((slot.offset, slot.loads[0]));
            // The spill of a parameter prints as the parameter; any other
            // slot had no type before.
            if !matches!(slot.stores.as_slice(), [only] if self.argument_entry(*only)) {
                changed.insert(root);
            }
            let mut entry = None;
            for &value in slot.loads.iter().chain(&slot.stores) {
                if !self.carries(value) {
                    continue;
                }
                if find(parent, value) != find(parent, slot.loads[0]) {
                    changed.insert(root);
                    union(parent, value, slot.loads[0]);
                }
                if self.argument_entry(value) {
                    entry = Some(value);
                }
            }
            if let (Some(entry), [only]) = (entry, slot.stores.as_slice())
                && entry == *only
            {
                extension.spills.push((entry, slot.loads.to_vec()));
            }
        }
        // A parameter whose documented pointer type the text could not
        // print before: its arithmetic prints through casts now.
        for &id in self.parameters() {
            let root = find(joined, id);
            let Some(fact) = chosen.get(&root) else {
                continue;
            };
            extension.entries.push(id);
            if changed.contains(&root) {
                continue;
            }
            if self.converts(slots, id, fact) {
                changed.insert(root);
            }
        }
        if changed.is_empty() {
            return None;
        }
        // A slot of a group that stays as it was is the spill of a typed
        // parameter, which the pass reads already.
        extension
            .slots
            .retain(|&(_, value)| changed.contains(&find(joined, value)));
        extension
            .entries
            .retain(|&value| changed.contains(&find(joined, value)));
        for (root, fact) in chosen {
            if changed.contains(&root) {
                extension.marked.push(root);
                if !typed(root) {
                    extension.facts.push((root, fact));
                }
            }
        }
        Some(extension)
    }
}
