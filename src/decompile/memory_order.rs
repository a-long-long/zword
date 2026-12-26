//! Instructions that order the memory accesses around them.
//!
//! The text of a function may read memory later than the instruction did: a
//! load is printed where its value is used, after the plain stores between
//! the two that cannot write its bytes (`condense_alias`). For one thread
//! that is the same value. Other threads and devices see the order of the
//! accesses, and some instructions exist only to fix it: a `lock`ed
//! instruction, `xchg` with memory, `mfence`. No access may be printed on the
//! other side of one.
//!
//! [`Cpu::point`] is the one place that says which instruction is such a
//! point. The SSA construction asks it once for each instruction of such a
//! processor and records the answer in the function: an access that orders
//! the others by its instruction (`Function::memory_orders`), and a fence,
//! which has no value and changes nothing, as a value of its own
//! (`IntrinsicDef::Fence`), so that it keeps its place and is printed. The
//! passes that move a load, chain
//! stores or leave a store out ask the function (`Function::memory_order`,
//! `Function::holds_reads`) and know no instruction.
//!
//! An access to a slot of the function's own frame whose address never left
//! the function is seen by nobody else, so it is still free to move.
//!
//! The rules are those of the processor and no stricter:
//!
//! - **x86.** A `lock`ed instruction and `xchg` with memory order every access
//!   around them (Intel SDM volume 3, 9.2.3.9), and so does `mfence`.
//!   `lfence` orders the loads. `sfence` orders the stores alone, and stores
//!   never move in the text: a load may pass it.

use serde::{Deserialize, Serialize};

use crate::ir::{Effect, InstructionIr, Location};

/// How the memory access of one instruction orders the others.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MemoryOrder {
    /// No access moves over it, in either direction.
    Full,
}

/// An instruction that only orders the accesses around it.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Fence {
    X86Mfence,
    X86Lfence,
    X86Sfence,
}

impl Fence {
    /// The name the text calls it by.
    pub const fn intrinsic(self) -> &'static str {
        match self {
            Self::X86Mfence => "__mfence",
            Self::X86Lfence => "__lfence",
            Self::X86Sfence => "__sfence",
        }
    }

    /// Whether a load before it must be printed before it.
    pub const fn holds_reads(self) -> bool {
        !matches!(self, Self::X86Sfence)
    }
}

/// What one instruction is among the memory accesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Point {
    Access(MemoryOrder),
    Fence(Fence),
}

/// The processors whose ordering instructions are told apart here. ARM32,
/// and `dmb`, `dsb` and `isb` of AArch64, are system instructions of the IR,
/// which the text prints and no access passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cpu {
    X86,
}

impl Cpu {
    pub(crate) fn of(architecture: &str) -> Option<Self> {
        super::x87::is_x86(architecture).then_some(Self::X86)
    }

    /// What `instruction` is among the memory accesses, or `None` for one
    /// that orders nothing.
    pub(crate) fn point(self, instruction: &InstructionIr) -> Option<Point> {
        match self {
            Self::X86 => x86(instruction),
        }
    }
}

/// Asked for every instruction: the first effect rules almost all of them out.
#[inline]
fn x86(instruction: &InstructionIr) -> Option<Point> {
    match instruction.effects.as_slice() {
        [Effect::X86Lock, ..] => Some(Point::Access(MemoryOrder::Full)),
        [Effect::Nop] => x86_fence(instruction.bytes.as_str()).map(Point::Fence),
        // XCHG with memory is locked with or without the prefix. Its write to
        // memory is the first effect, before the one to the register.
        [
            Effect::Write {
                destination: Location::Memory { .. },
                ..
            },
            ..,
        ] if is_x86_exchange(instruction.bytes.digits()) => Some(Point::Access(MemoryOrder::Full)),
        _ => None,
    }
}

/// LFENCE, MFENCE and SFENCE: `0F AE` with a register form of /5, /6 or /7.
/// The processor ignores a REX prefix in front of it (in 32-bit code such a
/// byte is an instruction of its own and never here); 66, F2 and F3 would
/// name another instruction (TPAUSE, INCSSP).
fn x86_fence(bytes: &str) -> Option<Fence> {
    let rex = bytes.strip_prefix('4').and_then(|rest| rest.get(1..));
    let form = rex.unwrap_or(bytes).strip_prefix("0fae")?;
    let form = u8::from_str_radix(form, 16).ok()?;
    match form {
        0xe8..=0xef => Some(Fence::X86Lfence),
        0xf0..=0xf7 => Some(Fence::X86Mfence),
        0xf8..=0xff => Some(Fence::X86Sfence),
        _ => None,
    }
}

/// XCHG of a register with memory: opcode 86 or 87 behind the legacy
/// prefixes and REX. The form with two registers writes no memory.
fn is_x86_exchange(digits: &[u8]) -> bool {
    for byte in digits.chunks_exact(2) {
        match byte {
            b"86" | b"87" => return true,
            b"26" | b"2e" | b"36" | b"3e" | b"64" | b"65" | b"66" | b"67" | b"f2" | b"f3" => {}
            [b'4', _] => {}
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
#[path = "memory_order_tests.rs"]
mod tests;
