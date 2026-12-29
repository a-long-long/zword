//! Words of the stack that a register is put away in.
//!
//! A function that needs a register its caller must find preserved stores it on
//! the stack and loads it again at its end. That asks nothing of the caller
//! ([`entry_registers`]). In most functions the word lies a known distance from
//! the stack pointer at the entry. In others the distance is not known:
//!
//! - The function aligns its frame first: `and esp, -8; push ebx; push esi`.
//! - It takes a size away that it computes: `sub esp, eax; push ebx`. So does
//!   `__SEH_prolog4`, which makes the frame of its caller.
//!
//! The address is made of the stack pointer all the same ([`is_on_the_stack`]),
//! and the register is no input. It stays one where the word is used for
//! anything else than to bring the register back ([`Stack`]):
//!
//! - an instruction loads the word and goes on with the value,
//! - the address of the word is stored below it, which is how 32-bit x86 code
//!   passes an argument, or outside of the stack, or a call gets it in a
//!   register,
//! - the word is a stack argument that the function called reads, or
//! - a `ret` takes the word for its return address: `push ecx; ret` jumps to
//!   what ECX holds.
//!
//! Two addresses are compared only where they lie constants away from the same
//! value. A load from another one is not known to find the word, and is no
//! evidence that the register is read.
//!
//! Under the 0.2.5 outputs alone (`PassSet::OUTPUTS_025_LATER`).
//!
//! [`entry_registers`]: super::entry_registers

use std::cell::{Cell, RefCell};

use super::hir::{ArgLoc, CallSite, Function, Op, RetLoc, Terminator, ValueId, VarId};
use crate::ir::{BinaryOp, CallConvention};

/// Values one question about an address follows.
const MAX_FOLLOWED: usize = 128;

/// Whether `address` is made of the stack pointer `sp`: it lies a distance
/// from what `sp` held at some place, which need not be a constant, rounded
/// down to a power of two or not.
pub(super) fn is_on_the_stack(function: &Function, address: ValueId, sp: VarId) -> bool {
    let mut left = MAX_FOLLOWED;
    is_made_of(function, address, sp, &mut left, &mut Vec::new())
}

/// `joins` are those on the way to `value`, which a loop leads back to.
fn is_made_of(
    function: &Function,
    mut value: ValueId,
    sp: VarId,
    left: &mut usize,
    joins: &mut Vec<ValueId>,
) -> bool {
    while *left != 0 {
        *left -= 1;
        value = match &function.value(value).op {
            Op::LiveIn(var) | Op::Unknown { var, .. } | Op::Phi { var, .. } if *var == sp => {
                return true;
            }
            Op::CallResult { loc, .. } => return loc.var() == sp,
            Op::Bin(BinaryOp::Subtract, from, _) => *from,
            Op::Bin(BinaryOp::And, from, mask) if rounds_down(function, *mask) => *from,
            Op::Bin(BinaryOp::Add, from, by) if is_constant(function, *by) => *from,
            Op::Bin(BinaryOp::Add, by, from) if is_constant(function, *by) => *from,
            Op::Bin(BinaryOp::Add, one, other) => {
                let known = joins.len();
                if is_made_of(function, *one, sp, left, joins) {
                    return true;
                }
                joins.truncate(known);
                *other
            }
            Op::Phi { inputs, .. } => {
                if joins.contains(&value) {
                    return true;
                }
                joins.push(value);
                return inputs
                    .iter()
                    .all(|&(_, input)| is_made_of(function, input, sp, left, joins));
            }
            _ => return false,
        };
    }
    false
}

fn is_constant(function: &Function, id: ValueId) -> bool {
    matches!(function.value(id).op, Op::Const(_))
}

/// Whether `value & mask` is `value` rounded down to a power of two.
fn rounds_down(function: &Function, mask: ValueId) -> bool {
    let bits = u32::from(function.value(mask).bits);
    let constant = |id: ValueId| match &function.value(id).op {
        Op::Const(constant) => Some(constant.get()),
        _ => None,
    };
    // As simplification has not seen it yet: `~7`, or `7 ^ 0xffffffff` for the
    // `bic` of ARM.
    let cleared = match function.value(mask).op {
        Op::Not(cleared) => constant(cleared),
        Op::Bin(BinaryOp::Xor, a, b) => (constant(a).zip(constant(b))).map(|(a, b)| !(a ^ b)),
        _ => constant(mask).map(|mask| !mask),
    };
    let Some(width) = 1u128.checked_shl(bits).map(|end| end - 1) else {
        return false;
    };
    cleared.is_some_and(|cleared| {
        let cleared = cleared & width;
        cleared != width && cleared & (cleared + 1) == 0
    })
}

/// A word of the stack: its bytes lie from `start` to `end` above `base`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Word {
    base: ValueId,
    start: i64,
    end: i64,
}

/// The addresses of one function, for questions about words of its stack.
pub(super) struct Stack<'a> {
    function: &'a Function,
    pub(super) sp: VarId,
    /// The value that each one lies a constant above, and how far.
    places: Vec<(ValueId, i64)>,
    /// What [`Self::finds`] said last of a memory value, with the store it was
    /// asked for. Many loads can stand behind the same stores, so each is
    /// passed only once for one store.
    found: RefCell<Vec<Option<(ValueId, bool)>>>,
    /// The last answer of [`Self::is_filled_again`], with the store.
    filled_again: Cell<Option<(ValueId, bool)>>,
}

#[cfg(test)]
thread_local! {
    /// The steps of [`Stack::finds`], and the bodies [`Stack::is_filled_again`]
    /// read.
    pub(super) static PUT_AWAY_WORK: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}

impl<'a> Stack<'a> {
    /// `function` as it was built: a value stands behind those it is made of.
    pub(super) fn of(function: &'a Function, sp: VarId) -> Self {
        let mut places: Vec<(ValueId, i64)> = Vec::with_capacity(function.values.len());
        for (id, value) in function.values.iter().enumerate() {
            let constant = |id: ValueId| match (&function.value(id).op, value.bits) {
                (Op::Const(constant), 64) => Some(constant.get() as u64 as i64),
                (Op::Const(constant), 32) => Some(i64::from(constant.get() as u32 as i32)),
                _ => None,
            };
            let from = match value.op {
                Op::Bin(BinaryOp::Add, a, b) => constant(b)
                    .map(|by| (a, by))
                    .or_else(|| constant(a).map(|by| (b, by))),
                Op::Bin(BinaryOp::Subtract, a, b) => {
                    constant(b).and_then(|by| Some((a, by.checked_neg()?)))
                }
                _ => None,
            };
            let place = from.and_then(|(from, by)| {
                let &(base, above) = places.get(from as usize)?;
                Some((base, above.checked_add(by)?))
            });
            places.push(place.unwrap_or((id as ValueId, 0)));
        }
        Self {
            function,
            sp,
            places,
            found: RefCell::default(),
            filled_again: Cell::new(None),
        }
    }

    /// Whether `address` is made of the stack pointer.
    pub(super) fn has(&self, address: ValueId) -> bool {
        is_on_the_stack(self.function, self.places[address as usize].0, self.sp)
    }

    fn word(&self, address: ValueId, bits: u16) -> Option<Word> {
        let (base, start) = self.places[address as usize];
        let end = start.checked_add(i64::from(bits.div_ceil(8)))?;
        Some(Word { base, start, end })
    }

    /// The word that `store` fills.
    fn filled(&self, store: ValueId) -> Option<Word> {
        match self.function.value(store).op {
            Op::Store { addr, v, .. } => self.word(addr, self.function.value(v).bits),
            _ => None,
        }
    }

    fn overlaps(&self, word: Word, address: ValueId, bits: u16) -> bool {
        self.word(address, bits).is_some_and(|other| {
            other.base == word.base && other.start < word.end && word.start < other.end
        })
    }

    /// Whether another store fills a part of the word of `store`.
    fn is_filled_again(&self, store: ValueId, word: Word) -> bool {
        if let Some((of, again)) = self.filled_again.get()
            && of == store
        {
            return again;
        }
        #[cfg(test)]
        PUT_AWAY_WORK.with(|work| work.set((work.get().0, work.get().1 + 1)));
        let again = self.operations().any(|id| {
            id != store
                && matches!(self.function.value(id).op, Op::Store { addr, v, .. }
                    if self.overlaps(word, addr, self.function.value(v).bits))
        });
        self.filled_again.set(Some((store, again)));
        again
    }

    /// Whether the word of `store` holds in the memory `memory` what this
    /// store put there. Behind a join it does if nothing else fills it. `word`
    /// is the word of `store`.
    fn finds(&self, memory: ValueId, store: ValueId, word: Word) -> bool {
        let mut known = self.found.borrow_mut();
        if known.is_empty() {
            known.resize(self.function.values.len(), None);
        }
        let mut at = memory;
        let found = loop {
            if let Some((of, found)) = known[at as usize]
                && of == store
            {
                break found;
            }
            #[cfg(test)]
            PUT_AWAY_WORK.with(|work| work.set((work.get().0 + 1, work.get().1)));
            at = match &self.function.value(at).op {
                Op::Store { .. } if at == store => break true,
                Op::Store { addr, v, mem_in } => {
                    if self.overlaps(word, *addr, self.function.value(*v).bits) {
                        break false;
                    }
                    *mem_in
                }
                Op::Call(site) => site.mem,
                _ => break !self.is_filled_again(store, word),
            }
        };
        // All that the walk passed has the same answer.
        let end = at;
        at = memory;
        loop {
            known[at as usize] = Some((store, found));
            if at == end {
                return found;
            }
            at = match &self.function.value(at).op {
                Op::Store { mem_in, .. } => *mem_in,
                Op::Call(site) => site.mem,
                _ => return found,
            };
        }
    }

    fn operations(&self) -> impl Iterator<Item = ValueId> + '_ {
        let blocks = self.function.blocks.iter();
        blocks.flat_map(|block| block.body.iter().copied())
    }

    /// The loads that find what `store` put on the stack.
    pub(super) fn loads(&self, store: ValueId) -> Vec<ValueId> {
        let Some(word) = self.filled(store) else {
            return Vec::new();
        };
        self.operations()
            .filter(|&id| {
                let value = self.function.value(id);
                matches!(value.op, Op::Load { addr, mem }
                    if self.overlaps(word, addr, value.bits) && self.finds(mem, store, word))
            })
            .collect()
    }

    /// Whether the word that `store` fills is an argument of a call or the
    /// return address of a `ret`, or its address goes elsewhere. `register` is
    /// what is put away: a frame pointer points at the word it was saved in, so
    /// its value says nothing of it.
    pub(super) fn is_passed(&self, store: ValueId, register: VarId) -> bool {
        let Some(word) = self.filled(store) else {
            return true;
        };
        let frame = ["rbp", "ebp", "x29", "arm_r7", "arm_r11"]
            .iter()
            .any(|name| self.function.var_is(register, name));
        let names = |value: ValueId| {
            let (base, at) = self.places[value as usize];
            !frame && base == word.base && (word.start..word.end).contains(&at)
        };
        let gets = |site: &CallSite| {
            site.args
                .iter()
                .any(|arg| arg.loc != ArgLoc::Register(self.sp) && names(arg.value))
                || self.is_argument(site, store, word)
        };
        self.operations()
            .any(|id| match &self.function.value(id).op {
                // `mov [ebp - 0x18], esp` keeps the stack pointer for a handler.
                Op::Store { addr, v, .. } if names(*v) => {
                    let (base, at) = self.places[*addr as usize];
                    if base == word.base {
                        at < word.start
                    } else {
                        !self.has(*addr)
                    }
                }
                Op::Call(site) => gets(site),
                _ => false,
            })
            || self.function.blocks.iter().any(|block| match &block.term {
                Terminator::TailCall { site, .. } => gets(site),
                Terminator::Return { values, target, .. } => {
                    target.is_none() && self.is_return_address(values, store, word)
                }
                _ => false,
            })
    }

    /// Whether a `ret` that finds the state `values` takes what `store` put
    /// into `word` for its return address. This is for x86 code: where a
    /// return goes through a register, a load has filled that one.
    fn is_return_address(&self, values: &[(RetLoc, ValueId)], store: ValueId, word: Word) -> bool {
        let memory = values.iter().find_map(|&(loc, value)| match loc {
            RetLoc::Memory(_) => Some(value),
            _ => None,
        });
        values
            .iter()
            .find(|(loc, _)| loc.var() == self.sp)
            .is_some_and(|&(_, top)| self.overlaps(word, top, self.function.value(top).bits))
            && memory.is_none_or(|memory| self.finds(memory, store, word))
    }

    /// Whether 32-bit x86 code calls, or jumps to, something of which this lift
    /// does not say which words of the stack it reads: a word that no call is
    /// seen to read ([`Self::is_argument`]) can then be an argument all the
    /// same.
    pub(super) fn has_silent_calls(&self) -> bool {
        let silent = |site: &CallSite| match site.convention {
            Some(CallConvention::I386(call)) => call.reads.is_none() && call.stack_words.is_none(),
            _ => true,
        };
        self.function.var_is(self.sp, "esp")
            && (self
                .operations()
                .any(|id| matches!(&self.function.value(id).op, Op::Call(site) if silent(site)))
                || self.function.blocks.iter().any(|block| {
                    matches!(&block.term, Terminator::TailCall { site, .. } if silent(site))
                }))
    }

    /// Whether the call `site` reads `word` as a stack argument, with what
    /// `store` put there. Only 32-bit x86 calls say which words they read.
    fn is_argument(&self, site: &CallSite, store: ValueId, word: Word) -> bool {
        let Some(CallConvention::I386(call)) = site.convention else {
            return false;
        };
        let mut args = site.args.iter();
        let Some(top) = args.find(|arg| arg.loc == ArgLoc::Register(self.sp)) else {
            return false;
        };
        let (base, top) = self.places[top.value as usize];
        let above = word.start - top;
        if base != word.base || above < 0 || above % 4 != 0 {
            return false;
        }
        let place = above / 4;
        let reads = match (call.reads, call.stack_words) {
            (Some(reads), _) => place < 32 && reads & (1 << place) != 0,
            (None, Some(words)) => place < i64::from(words),
            (None, None) => false,
        };
        reads && self.finds(site.mem, store, word)
    }
}
