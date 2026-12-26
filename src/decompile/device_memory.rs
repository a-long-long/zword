//! Memory whose accesses are events, on platforms that map devices into
//! the address space.
//!
//! A Game Boy Advance program reaches its hardware through plain loads and
//! stores: I/O registers, the save chip and the GPIO port on the cartridge.
//! Reading a counter twice gives two values, and each of two stores to one
//! address of a flash chip is a command. The decompiler's rules for other
//! programs repeat, move, merge or leave out an access when no store the
//! function shows can tell the difference; [`Function::device_memory`] says
//! that such a rule must first know what kind of memory the address is
//! ([`Function::place`]). An address nothing resolves may be a device.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    decompile::{
        hir::{Class, Function, IntrinsicDef, IntrinsicId, Op, ValueId},
        literals::LiteralSource,
    },
    ir::BinaryOp,
    ssa::Variable,
};

/// Values followed back from one address.
const MAX_VALUES: usize = 64;

/// What is at an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    /// The stack pointer at entry, plus anything.
    Stack,
    /// Memory nothing can write.
    Rom,
    /// Work RAM, palette, video and object memory.
    Ram,
    /// I/O registers, save memory, the cartridge's GPIO port and the
    /// interrupt flags the BIOS keeps.
    Device,
    Unknown,
}

/// The place of a constant Game Boy Advance address; an address below work
/// RAM is as likely an offset, a count or a null pointer.
fn region(address: u32) -> Place {
    match address >> 24 {
        // The last bytes, mirrored every 32 KiB, hold the BIOS's interrupt
        // flags and handler address: interrupts write them.
        3 if address & 0x7ff8 == 0x7ff8 => Place::Device,
        2 | 3 | 5 | 6 | 7 => Place::Ram,
        4 | 0xe | 0xf => Place::Device,
        _ if crate::gba::is_gpio(address.into(), 1) => Place::Device,
        8..=0xc => Place::Rom,
        // The second half of wait state 2 is where serial EEPROM answers.
        0xd => Place::Device,
        _ => Place::Unknown,
    }
}

impl Function {
    /// Whether the effect `name` may write memory.
    fn effect_writes_memory(&self, name: IntrinsicId) -> bool {
        match self.intrinsics.get(name as usize) {
            Some(IntrinsicDef::Effect { writes, .. }) => writes.iter().any(|&var| {
                self.vars
                    .get(usize::from(var))
                    .is_none_or(|var| var.class == Class::Mem)
            }),
            Some(IntrinsicDef::Value { .. } | IntrinsicDef::Fence { .. }) => false,
            None => true,
        }
    }

    /// What `address` points to, from how it is computed.
    pub(crate) fn place(&self, address: ValueId) -> Place {
        let mut left = MAX_VALUES;
        self.place_within(address, &mut left, 0)
    }

    fn place_within(&self, id: ValueId, left: &mut usize, depth: u32) -> Place {
        const MAX_DEPTH: u32 = 16;
        if *left == 0 || depth > MAX_DEPTH {
            return Place::Unknown;
        }
        *left -= 1;
        let Some(value) = self.values.get(id as usize) else {
            return Place::Unknown;
        };
        let constant = |id: ValueId| match self.values.get(id as usize).map(|value| &value.op) {
            Some(Op::Const(constant)) => Some(constant.get() as u32),
            _ => None,
        };
        match &value.op {
            Op::Const(constant) => region(constant.get() as u32),
            Op::LiveIn(var) => match self.vars.get(usize::from(*var)).map(|var| &var.variable) {
                Some(Variable::Register { root }) if root == "arm_r13" => Place::Stack,
                _ => Place::Unknown,
            },
            Op::SlotAddr(_) => Place::Stack,
            // A small constant is an offset from what the rest points to;
            // a large one the object that the rest is an index into.
            Op::Bin(BinaryOp::Add | BinaryOp::Or, a, b) => {
                let place = |id: ValueId, left: &mut usize| match constant(id).map(region) {
                    Some(place) => place,
                    None => self.place_within(id, left, depth + 1),
                };
                match (place(*a, left), place(*b, left)) {
                    (Place::Unknown, known) | (known, Place::Unknown) => known,
                    _ => Place::Unknown,
                }
            }
            Op::Bin(BinaryOp::Subtract, a, b) if constant(*b).is_some() => {
                self.place_within(*a, left, depth + 1)
            }
            Op::Phi { inputs, .. } => {
                self.joined(inputs.iter().map(|&(_, input)| input), id, left, depth)
            }
            Op::Select { t, f, .. } => self.joined([*t, *f].into_iter(), id, left, depth),
            _ => Place::Unknown,
        }
    }

    /// The place of a value that is one of `inputs`: a device when any may
    /// be, else what all agree on.
    fn joined(
        &self,
        inputs: impl Iterator<Item = ValueId>,
        join: ValueId,
        left: &mut usize,
        depth: u32,
    ) -> Place {
        let mut all = None;
        for input in inputs {
            // `p = p + 4` in a loop points where `p` did.
            let mut from = input;
            while let Op::Bin(BinaryOp::Add | BinaryOp::Subtract, a, b) = self.value(from).op
                && matches!(self.value(b).op, Op::Const(_))
                && *left > 0
            {
                *left -= 1;
                from = a;
            }
            if from == join {
                continue;
            }
            match (all, self.place_within(input, left, depth + 1)) {
                (_, Place::Device) => return Place::Device,
                (None, place) => all = Some(place),
                (Some(seen), place) if seen != place => all = Some(Place::Unknown),
                _ => {}
            }
        }
        all.unwrap_or(Place::Unknown)
    }

    /// Whether `id` is a load that reaches a device. Always false where the
    /// platform maps none.
    #[inline]
    pub(crate) fn device_load(&self, id: ValueId) -> bool {
        self.device_memory && self.load_place(id) == Some(Place::Device)
    }

    /// Whether `id` is a load that may reach a device.
    #[inline]
    pub(crate) fn maybe_device_load(&self, id: ValueId) -> bool {
        self.device_memory && matches!(self.load_place(id), Some(Place::Device | Place::Unknown))
    }

    /// Mark in `marked` the loads that may reach a device, and push each to
    /// `pending` once. A later pass must keep them, like the values
    /// [`Self::is_root`] names, even when nothing reads them. They are
    /// marked together because `is_root` is asked for every value of every
    /// image, and only Game Boy Advance code has such loads.
    #[cold]
    #[inline(never)]
    pub(crate) fn mark_device_roots(&self, marked: &mut [bool], pending: &mut Vec<ValueId>) {
        for &id in self.blocks.iter().flat_map(|block| &block.body) {
            if self.maybe_device_load(id)
                && let Some(seen) = marked.get_mut(id as usize)
                && !std::mem::replace(seen, true)
            {
                pending.push(id);
            }
        }
    }

    #[inline(never)]
    fn load_place(&self, id: ValueId) -> Option<Place> {
        match self.value(id).op {
            Op::Load { addr, .. } => Some(self.place(addr)),
            _ => None,
        }
    }

    /// Whether leaving out, moving or repeating an access to `address` may
    /// be observed outside the function's own loads and stores: anything
    /// but the stack where devices are mapped.
    #[inline]
    pub(crate) fn observed_store(&self, address: ValueId) -> bool {
        self.device_memory && self.place(address) != Place::Stack
    }

    /// Whether the plain store `store` may change what the plain load
    /// `load` reads although their addresses differ: a store to a device
    /// may start a transfer that writes memory, a buffer on the stack too
    /// once its address was used as a value. `private` says that the load
    /// reads a part of the frame no such address reaches. The caller has
    /// proven that the addresses do not overlap.
    #[inline]
    pub(crate) fn store_may_start_transfer(
        &self,
        store: ValueId,
        load: ValueId,
        private: &dyn Fn() -> bool,
    ) -> bool {
        self.device_memory && self.starts_transfer(store, load, private)
    }

    #[inline(never)]
    fn starts_transfer(&self, store: ValueId, load: ValueId, private: &dyn Fn() -> bool) -> bool {
        let (Op::Store { addr, .. }, Op::Load { addr: read, .. }) =
            (&self.value(store).op, &self.value(load).op)
        else {
            return true;
        };
        matches!(self.place(*addr), Place::Device | Place::Unknown)
            && match self.place(*read) {
                Place::Rom => false,
                Place::Stack => !private(),
                _ => true,
            }
    }

    /// Whether two accesses at a constant distance from each other may meet
    /// all the same, since RAM repeats. The store at `store` starts `gap`
    /// bytes after the load at `load`, counted round the address space.
    #[inline]
    pub(crate) fn may_mirror(
        &self,
        (load, load_bytes): (ValueId, i128),
        (store, store_bytes): (ValueId, i128),
        gap: i128,
    ) -> bool {
        self.device_memory && {
            let (gap, copy) = match (&self.value(load).op, &self.value(store).op) {
                (Op::Const(load), Op::Const(store)) => {
                    let (load, store) = (load.get() as u32, store.get() as u32);
                    let Some(copy) = ram_copy(load).filter(|_| load >> 24 == store >> 24) else {
                        return false;
                    };
                    let first = |address: u32| i128::from(first_copy(address.into()));
                    (first(store) - first(load), copy)
                }
                // Which memory it is may not show: the shortest there is.
                _ if self.place(load) == Place::Stack => return false,
                _ => (gap, PALETTE_BYTES),
            };
            let copy = i128::from(copy);
            let gap = gap.rem_euclid(copy);
            gap < load_bytes || copy - gap < store_bytes
        }
    }
}

const PALETTE_BYTES: u32 = 0x400;

/// Bytes after which the RAM at `address` repeats, through its 16 MiB.
fn ram_copy(address: u32) -> Option<u32> {
    match address >> 24 {
        2 => Some(256 << 10),
        3 => Some(32 << 10),
        6 => Some(128 << 10),
        // The palette and object memory.
        5 | 7 => Some(PALETTE_BYTES),
        _ => None,
    }
}

/// The first address at which the byte of RAM at `address` is seen; any
/// other address as it is.
fn first_copy(address: u64) -> u64 {
    let Some(copy) = u32::try_from(address).ok().and_then(ram_copy) else {
        return address;
    };
    let offset = address & u64::from(copy - 1);
    // Video memory is 96 KiB: its last 32 KiB are there twice.
    let twice = address >> 24 == 6 && offset >= 0x1_8000;
    (address & 0xff00_0000) + offset - if twice { 0x8000 } else { 0 }
}

/// The word of each literal pool slot in `slots` that no store of
/// `function` can change, with the word `source` holds for it.
///
/// The ROM cannot be written. A copy in work RAM can: the function may
/// store to a slot, through an address it computes from the PC, through one
/// of another copy of the same memory or through one nothing resolves. So a
/// slot there counts only when every store of the function goes to a known
/// address elsewhere or to the stack, and no other effect writes memory. The
/// addresses the stores use may come from such slots themselves: all are
/// taken as constant first, and a slot a store reaches is given up until the
/// rest agree.
///
/// What a call, an interrupt or a DMA transfer writes is not seen.
pub(crate) fn stable_pool(
    function: &Function,
    slots: &BTreeSet<u64>,
    source: &dyn LiteralSource,
) -> BTreeMap<u64, u32> {
    /// Slots given up one after another before all are.
    const ROUNDS: usize = 8;
    let mut fixed = BTreeMap::new();
    let mut copied = BTreeMap::new();
    for &slot in slots {
        if let Some(word) = source.read_only_value(slot, 32) {
            fixed.insert(slot, word as u32);
        } else if let Some(word) = source.literal_pool_word(slot) {
            copied.insert(slot, word);
        }
    }
    if copied.is_empty() {
        return fixed;
    }
    let mut stores = Vec::new();
    for value in &function.values {
        match &value.op {
            Op::Store { addr, v, .. } => {
                stores.push((*addr, u64::from(function.value(*v).bits.div_ceil(8))));
            }
            Op::OpaqueEffect { memory: true, .. } => return fixed,
            Op::Intrinsic { name, .. } if function.effect_writes_memory(*name) => return fixed,
            _ => {}
        }
    }
    // The view maps the code at the first copy of the memory or at another.
    let mut seen = copied
        .keys()
        .map(|&slot| (first_copy(slot), slot))
        .collect::<BTreeSet<_>>();
    for _ in 0..ROUNDS {
        let word = |slot: u64| fixed.get(&slot).or_else(|| copied.get(&slot)).copied();
        let mut reached = Vec::new();
        for &(address, bytes) in &stores {
            match known_address(function, address, &word, 0) {
                Some(at) => {
                    let at = first_copy(at.into());
                    let near = (at.saturating_sub(3), 0)..(at + bytes, 0);
                    reached.extend(seen.range(near).copied());
                }
                None if function.place(address) == Place::Stack => {}
                None => return fixed,
            }
        }
        if reached.is_empty() {
            fixed.append(&mut copied);
            return fixed;
        }
        for slot in reached {
            seen.remove(&slot);
            copied.remove(&slot.1);
        }
    }
    fixed
}

/// The constant `id` is when the literal pool holds `word`.
fn known_address(
    function: &Function,
    id: ValueId,
    word: &dyn Fn(u64) -> Option<u32>,
    depth: u32,
) -> Option<u32> {
    const MAX_DEPTH: u32 = 8;
    if depth > MAX_DEPTH {
        return None;
    }
    let known = |id: ValueId| known_address(function, id, word, depth + 1);
    let value = function.value(id);
    if value.bits != 32 {
        return None;
    }
    match value.op {
        Op::Const(constant) => Some(constant.get() as u32),
        Op::Load { addr, .. } => word(known(addr)?.into()),
        Op::Bin(op, a, b) => {
            let (a, b) = (known(a)?, known(b)?);
            match op {
                BinaryOp::Add => Some(a.wrapping_add(b)),
                BinaryOp::Subtract => Some(a.wrapping_sub(b)),
                BinaryOp::Or => Some(a | b),
                BinaryOp::ShiftLeft => a.checked_shl(b),
                _ => None,
            }
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "device_memory_tests.rs"]
mod tests;
