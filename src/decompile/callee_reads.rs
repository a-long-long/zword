//! Which argument registers a function of the image reads before it writes
//! them: what call recovery may show at a call whose caller hands the
//! callee registers it never set itself (a wrapper that forwards its own
//! arguments, a tail jump).
//!
//! The answer is read from the callee's own instructions. The function at
//! the address is traversed and lifted as any other, and its pruned SSA
//! built without simplification. An argument register counts as read when
//! its entry value is an operand of something the body computes, stores,
//! compares or jumps through; a join of it counts when the join does. A
//! register the body only hands on to another function of the image (as
//! the same argument register of a call under the same convention, or
//! still in place at a direct tail jump) counts when that function reads
//! it, followed a bounded number of steps. Nothing else counts: a register
//! merely observed at a return, a register handed to an import, or a
//! register the body never mentions.
//!
//! All of it is a lower bound. A traversal or a build stopped by a limit
//! reports what it saw; a callee that cannot be analysed has no answer. A
//! register reported read is read on some path of the callee's own code,
//! so an argument shown from it is never one the callee ignores. Partial
//! register writes (`Insert`) carry the old value only when something
//! reads the merged value.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::mem::Discriminant;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use crate::analysis::Limits;
use crate::image::{Image, OwnedSnapshot};
use crate::ir::{BinaryOp, CallConvention, Effect, X86SystemOp};
use crate::ssa::Variable;

use super::a64_first_look;
use super::calls::{CalleeSource, UsedReads, argument_registers};
use super::hir::{
    ArgLoc, CondCode, Function, IntrinsicDef, IssueKind, Op, Target, Terminator, Value, ValueId,
    VarId,
};
use super::id_hash::{keep, make_room};
use super::library_types::{BodyReturn, BodySignature};
use super::lifted_callees::LiftedCallees;
use super::pair_results::{A64Callers, A64Taken, ResultsRead, SecondResult};
use super::profile::ProfileId;
use super::result_address_stores;
use super::result_addresses::{self, Answer, ResultAddress};
use super::return_uses::{CallerIndex, UnreadResult};
use super::second_registers::{self, AfterCall, ArmEntry, Own, OwnCode, SecondRegister};
use super::shown_arguments::{self, Shown};
use super::ssa_build::{self, BuildOptions};
use super::tailcall;
use super::void_callees::{self, Left, LeftBody, OwnLeft, Place};

/// Bounds of one callee's traversal: wrappers and argument checks are
/// short, and a lower bound is all that is promised.
const LIMITS: Limits = Limits {
    max_instructions: 512,
    max_blocks: 64,
};
/// Construction work for one callee.
const WORK_BUDGET: u64 = 500_000;
/// Functions a chain of forwarding wrappers is followed through.
pub const MAX_DEPTH: usize = 3;
/// Function bodies one answer looks at, the queried one included: each
/// body may forward to many functions, so the depth alone does not bound
/// the work of one query.
pub const MAX_BODIES: usize = 64;
/// Answers of each kind one process keeps per image ([`keep`]).
const MAX_CACHED: usize = 1 << 18;
/// Exported addresses one image's tables are read for
/// (`StoredReads::exported_entry`).
const MAX_EXPORTS: usize = 1 << 20;

/// What one function's body does with its argument registers, as masks
/// over [`argument_registers`] of the convention (bit `i` for the `i`th
/// register).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BodyReads {
    /// Registers whose entry value the body itself reads. A store of a push
    /// counts, and so does an instruction that names a part of a register,
    /// whatever it does with it.
    pub direct: u32,
    /// The same for a caller under semantic profile bit 60, which is
    /// answered from here ([`taken_reads`]). It has no register that the body
    /// only pushes to make room on the stack (`made_room`), names in an
    /// instruction that gives the same whatever the register held
    /// ([`gives_the_same`]), or writes under both of two opposite conditions
    /// ([`written_either_way`]). Such an instruction does not make a System V
    /// function variadic either (`xor eax, eax`), so it can have registers
    /// that `direct` has not: those the body stores.
    pub taken: u32,
    /// Registers handed unchanged to another function of the image, by its
    /// address: the same register of a direct call under the convention,
    /// or the register still in place at a direct jump out of the body.
    pub forwarded: Vec<(u64, u32)>,
    /// The answer is exact, not only a lower bound: the traversal and the
    /// lift of the body were complete, no instruction is opaque, and no
    /// argument register's entry value reaches anything the reads do not
    /// follow (an indirect call, a call under another convention, another
    /// register of a call, or an exit the graph does not recover). Set by
    /// [`analyze`] only.
    pub exact: bool,
    /// What the body may read, as an upper bound (`may_read`), where
    /// `direct` and `forwarded` are a lower one. Set by [`analyze`] only.
    pub may: super::may_read::MayRead,
    /// The incoming stack parameter slots the body reads and never stores
    /// to, bit `i` for slot `i` (`stack_arguments::body_slots`), and those
    /// a direct tail jump made at the entry stack pointer hands on, by its
    /// destination. Only the call-boundaries layer reads them.
    pub stack: u32,
    pub stack_forwarded: Vec<(u64, u32)>,
    /// Slots covered only by the interior of a wide store. Bit 75
    /// excludes them from both the direct and forwarded masks.
    pub stack_store_interiors: u32,
    /// The maximum byte extent observed per incoming slot. Exactness
    /// depends on traversal and forwarding, decided when queried.
    pub stack_widths: super::stack_arguments::StackWidths,
    /// Under System V AMD64, the XMM argument registers (bit `i` for XMM
    /// `i`) whose entry value the body itself reads, a register only a
    /// scalar conversion's lane-preserving destination reads aside
    /// (`summary::only_lane_preserved`). Only the floats-and-saves layer
    /// reads them.
    pub floats: u8,
    /// The reads of the same body lifted under the Thumb coprocessor layer
    /// (semantic profile bit 85), when they differ: the lift before the
    /// layer reads a Thumb word of the coprocessor space as a
    /// shifted-register operation, so the fields above may name a register
    /// read or write the word does not make. They stay as they are for the
    /// callers of earlier profiles; a caller under the layer is answered
    /// from here ([`thumb_coprocessor_reads`]). Set by [`analyze`] only.
    pub thumb_coprocessors: Option<Box<BodyReads>>,
    /// The registers of `direct` that `taken` has not and that a pop of such a
    /// push has back in place at a direct jump out of the body, by the
    /// destination (ARM32's `pop {r3, lr}; b g`): [`Self::forwarded`] for a
    /// caller answered from `taken`.
    pub room_forwarded: Vec<(u64, u32)>,
    /// What a call hands on that has the other variant of AAPCS32 than the
    /// question: [`Self::forwarded`] for a caller answered from `taken`. The
    /// lift gives the base variant to every call of a callee, a hard-float
    /// caller asks under its own, and both pass integers in the same registers.
    pub core_forwarded: Vec<(u64, u32)>,
    /// Registers that a 32-bit ARM body only saves in a push that shows no
    /// parameter (`saves_alone`), so that no answer without them is exact.
    /// `taken` has them, unless they are in `open`. A function that hands such a
    /// register on as it came may not have the argument: `error(L, "text")`
    /// leaves R2 and R3 alone. Empty for a caller that is not answered from
    /// `taken`.
    pub saved: u32,
    /// Those of `saved` of which only this is not known: whether a call takes
    /// the word from the stack ([`RoomPushes::open`]). The text of a caller
    /// shows them with a mark (`calls::arm::mark_unused`).
    pub open: u32,
    /// The registers of which the body hands the entry value to a call in another argument register, or in the
    /// same one after it was moved back there, and those it moves to a register
    /// that calls preserve before the first one. That is no read in `taken`,
    /// which does not follow it, and code behind a jump through a table may be
    /// missing here, but no compiler moves what is no parameter.
    pub moved: u32,
    /// The registers that reach a call or jump through a pointer as received,
    /// each below one that the body wrote. Compilers take the next free
    /// register, so these may be arguments of that call. In ARM32 code they
    /// take R3 first for the address, whatever the arguments are: that is no
    /// such write, and where R3 is there as received, it is one of them.
    pub through: u32,
    /// What the body does with the registers that pass no argument
    /// (`entry_registers`). Only a caller under the same bit asks.
    pub inputs: super::entry_registers::EntryReads,
    /// What the body leaves in those registers for its caller
    /// (`left_registers`), under the same bit. `None` where it leaves nothing.
    pub left: Option<Box<super::left_registers::BodyLeft>>,
    /// The reads of an ARM32 body as the lift of today shows them, where the
    /// older one of the fields above leaves an instruction open. A caller
    /// under the same bit is answered from here. Set by [`analyze`] only.
    pub today: Option<Box<BodyReads>>,
    /// The body keeps the registers of a variable argument list
    /// ([`keeps_variable_arguments`]): its callers may pass more than it shows.
    pub variadic: bool,
    /// For each block that ends in a jump through a pointer, by the address at
    /// which it starts: the registers that reach it as received, and those whose
    /// entry value reaches it in the register of another argument. The look at a
    /// body follows a jump to a PLT stub into it.
    pub into_jumps: Vec<(u64, u32, u32)>,
    /// The registers of `taken` that nothing reads but as the rest of a register
    /// whose low part was written (`mov cx, [rdi]; mov [rsp], cx`), and ECX where
    /// CPUID does not look at it ([`idle_subleaf`]).
    pub rest: u32,
    /// The lift does not know an instruction of the body: behind it nothing is
    /// known of any register. Set by [`analyze`] only.
    pub opaque: bool,
}

impl BodyReads {
    /// Adds the reads that another lift of the same body shows. Each of them
    /// shows the least that the body reads.
    fn join(&mut self, other: Self) {
        let whole = self.direct & !self.rest | other.direct & !other.rest;
        self.direct |= other.direct;
        self.rest = self.direct & !whole;
        self.moved |= other.moved;
        self.variadic |= other.variadic;
        for handed in other.forwarded {
            if !self.forwarded.contains(&handed) {
                self.forwarded.push(handed);
            }
        }
        for jump in other.into_jumps {
            if !self.into_jumps.contains(&jump) {
                self.into_jumps.push(jump);
            }
        }
    }

    /// Keep the pre-bit-75 masks intact in the shared cache. A caller
    /// excludes the interior slots only when its own profile asks.
    pub(crate) fn stack_masks(
        &self,
        cover_stores: bool,
    ) -> (u32, impl Iterator<Item = (u64, u32)> + '_) {
        let incoming = if cover_stores {
            !self.stack_store_interiors
        } else {
            u32::MAX
        };
        (
            self.stack & incoming,
            self.stack_forwarded
                .iter()
                .map(move |&(destination, handed)| (destination, handed & incoming)),
        )
    }

    /// The registers the body reads, with each forwarded register counted
    /// when `reads` says its destination reads it.
    pub fn resolve(&self, mut reads: impl FnMut(u64) -> Option<u32>) -> u32 {
        let mut mask = self.direct;
        for &(destination, handed) in &self.forwarded {
            if handed & !mask == 0 {
                continue;
            }
            if let Some(read) = reads(destination) {
                mask |= handed & read;
            }
        }
        mask
    }
}

/// The argument registers of `convention` that a built (unsimplified)
/// function reads, and those it hands on. See the module documentation.
///
/// `tail_jumps` are the addresses of the jumps the graph names as jumps to
/// another function's start (`GraphSideInfo::tail_jumps`): only through
/// those is a register handed on. Any other exit of the blocks (an edge a
/// traversal limit cut) leads into the same function.
pub fn body_reads(
    function: &Function,
    convention: CallConvention,
    tail_jumps: &[u64],
) -> BodyReads {
    body_reads_beside(function, convention, tail_jumps, &RoomPushes::default())
}

/// [`body_reads`] of the function built from `ir`, with what only the
/// instructions show: the pushes that make room on the stack, and the
/// registers beside the arguments. `current` is the lift of
/// [`arm32_current_ir`], and `complete` says whether the graph was.
fn lifted_body_reads(
    ir: &crate::ir::FunctionIr,
    current: Option<&crate::ir::FunctionIr>,
    function: &Function,
    convention: CallConvention,
    tail_jumps: &[u64],
    complete: bool,
) -> BodyReads {
    let (pushes, handed_on) = match convention {
        CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp => {
            arm32_pushes(current.unwrap_or(ir), function, tail_jumps)
        }
        _ => {
            let unread = super::made_room::unread_pushes(ir, function, convention);
            let pushes = RoomPushes {
                unread,
                ..RoomPushes::default()
            };
            (pushes, Vec::new())
        }
    };
    let mut reads = body_reads_beside(function, convention, tail_jumps, &pushes);
    reads.moved |= moved_aside(current.unwrap_or(ir), convention);
    if let CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp = convention {
        reads.through |= super::made_room::arm32::body::received_at_jumps(current.unwrap_or(ir));
    }
    super::entry_registers::leave_vector_count(&mut reads.inputs, ir, convention);
    let read = reads.inputs.read;
    let (left, handed) =
        super::left_registers::body(ir, function, convention, tail_jumps, read, complete);
    reads.left = left;
    reads.inputs.read |= handed;
    // R3 is the only one a pop may give back.
    let last = reads.direct & !reads.taken & (1 << argument_registers(convention).len() >> 1);
    if last != 0 {
        let jumps = handed_on.into_iter();
        reads.room_forwarded = jumps.map(|destination| (destination, last)).collect();
    }
    reads
}

/// Stores that push an argument register to make room on the stack.
#[derive(Default)]
struct RoomPushes {
    /// Nothing reads the word.
    unread: Vec<ValueId>,
    /// The function does not read it, and may pass it to a call on the stack.
    open: Vec<ValueId>,
    /// The function reads it, so the push is a store like any other.
    read: Vec<ValueId>,
}

/// The stores of `function` that push an argument register of 32-bit ARM code
/// only to make room, and the functions that direct jumps out hand R3 to as a
/// pop gave it back. `ir` is a lift of the same instructions, the one that
/// leaves the fewest open: nothing is said of a body with an open one.
fn arm32_pushes(
    ir: &crate::ir::FunctionIr,
    function: &Function,
    tail_jumps: &[u64],
) -> (RoomPushes, Vec<u64>) {
    let Some(found) = super::made_room::arm32::body::unread(ir, tail_jumps) else {
        return Default::default();
    };
    let stores = |pushes: &[(u64, &'static str)]| {
        let push = |&id: &ValueId| {
            let value = function.value(id);
            let Op::Store { v, .. } = value.op else {
                return false;
            };
            let made = function.origins.members(value.origin).first();
            let made = made.and_then(|&made| function.insns.get(made as usize));
            let mut pushes = pushes.iter();
            made.is_some_and(|insn| {
                pushes.any(|&(at, root)| at == insn.address && function.is_entry_value(v, root))
            })
        };
        let values = function.blocks.iter().flat_map(|block| &block.body);
        values.copied().filter(push).collect()
    };
    let pushes = RoomPushes {
        unread: stores(&found.pushes),
        open: stores(&found.open),
        read: stores(&found.read),
    };
    (pushes, found.handed_on)
}

/// Whether the registers that the body reads count as used ([`used_of`]).
fn pairs_registers(convention: CallConvention) -> bool {
    matches!(
        convention,
        CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp | CallConvention::Ppc32Sysv
    )
}

/// The argument registers that the first block of `ir` moves as received to a
/// register that calls preserve, up to its first call.
fn moved_aside(ir: &crate::ir::FunctionIr, convention: CallConvention) -> u32 {
    use crate::ir::{Effect, Location, Value as Source};
    let registers = argument_registers(convention);
    let argument = |root: &str| registers.iter().position(|known| *known == root);
    let (mut moved, mut written) = (0u32, 0u32);
    let block = ir.blocks.iter().find(|block| block.start == ir.entry);
    for instruction in block.iter().flat_map(|block| &block.instructions) {
        let mut writes = 0;
        for effect in &instruction.effects {
            if matches!(effect, Effect::Call { .. } | Effect::AbiCall { .. }) {
                return moved;
            }
            let Effect::Write {
                destination: Location::Register { slice: to },
                value,
                ..
            } = effect
            else {
                continue;
            };
            if let Source::Read { location } = value
                && let Location::Register { slice: from } = &**location
                && (from.low_bit, from.bits) == (0, to.bits)
                && from.bits >= 32
                && convention.preserves_register(&to.root)
                && let Some(index) = argument(&from.root)
            {
                moved |= 1 << index & !written;
            }
            writes |= argument(&to.root).map_or(0, |index| 1 << index);
        }
        written |= writes;
    }
    moved
}

/// The stores of `stored` that keep an argument register of 32-bit ARM code
/// and do not show that the function has the argument:
///
/// - `push {r3, lr}`, the push of the return address: a compiler adds registers
///   to it to make room, and keeps a parameter with an instruction of its own.
/// - `push {r1, r2, r3}`, right below the arguments on the stack: a function
///   with variable arguments keeps every register they may be in. The lowest
///   is not among them, it has the last parameter with a name.
fn saves_alone(
    function: &Function,
    convention: CallConvention,
    stored: &[(ValueId, ValueId)],
) -> Vec<ValueId> {
    if !matches!(
        convention,
        CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp
    ) {
        return Vec::new();
    }
    let sp = function
        .vars
        .iter()
        .position(|var| matches!(&var.variable, Variable::Register { root } if root == "arm_r13"));
    let Some(sp) = sp else {
        return Vec::new();
    };
    let registers = argument_registers(convention);
    let mut found = Vec::new();
    for (root, below) in registers.iter().rev().zip(1i64..) {
        let save = stored.iter().find(|&&(value, id)| {
            let Op::Store { addr, .. } = function.value(id).op else {
                return false;
            };
            function.is_entry_value(value, root)
                && super::stack_arguments::deep_stack_offset(
                    function,
                    addr,
                    sp as super::hir::VarId,
                ) == Some(-4 * below)
        });
        let Some(&(_, id)) = save else {
            break;
        };
        found.push(id);
    }
    found.pop();
    let instruction = |id: ValueId| {
        let made = function.origins.members(function.value(id).origin).first();
        made.and_then(|&made| function.insns.get(made as usize))
            .map(|insn| insn.address)
    };
    // More than one, where the look at the body goes on into a function that it
    // jumps to.
    let pushes: Vec<u64> = stored
        .iter()
        .filter(|&&(value, _)| function.is_entry_value(value, "arm_r14"))
        .filter_map(|&(_, id)| instruction(id))
        .collect();
    found.extend(
        stored
            .iter()
            .filter(|&&(value, id)| {
                registers
                    .iter()
                    .any(|root| function.is_entry_value(value, root))
                    && instruction(id).is_some_and(|by| pushes.contains(&by))
            })
            .map(|&(_, id)| id),
    );
    found
}

/// [`body_reads`], where the stores [`RoomPushes::unread`] are no reads in
/// [`BodyReads::taken`], and neither are the open ones of a push of the return
/// address.
fn body_reads_beside(
    function: &Function,
    convention: CallConvention,
    tail_jumps: &[u64],
    RoomPushes { unread, open, read }: &RoomPushes,
) -> BodyReads {
    // Microsoft x64 has a rule of its own for the instructions that give the
    // same whatever a register held, which looks at more
    // (`zeroed_pe_arguments`).
    let constants = convention != CallConvention::MicrosoftX64;
    let registers = argument_registers(convention);
    let var_of = |root: &str| {
        function.vars.iter().position(
            |var| matches!(&var.variable, Variable::Register { root: name } if name == root),
        )
    };
    // Bit of each variable that is an argument register.
    let mut bit_of: HashMap<usize, u32> = HashMap::new();
    // Argument registers the body never names: they reach every exit as
    // they came.
    let mut unnamed = 0u32;
    for (index, root) in registers.iter().enumerate().take(32) {
        match var_of(root) {
            Some(var) => {
                bit_of.insert(var, 1 << index);
            }
            None => unnamed |= 1 << index,
        }
    }
    let mut result = BodyReads::default();
    let count = function.values.len();
    let mut used = vec![false; count];
    let mut work: Vec<ValueId> = Vec::new();
    let mark = |id: ValueId, used: &mut Vec<bool>, work: &mut Vec<ValueId>| {
        if let Some(slot) = used.get_mut(id as usize)
            && !std::mem::replace(slot, true)
        {
            work.push(id);
        }
    };
    // The entry value of an argument register, when `id` is one.
    let entry_bit = |id: ValueId| -> u32 {
        match function.values.get(id as usize).map(|value| &value.op) {
            Some(Op::LiveIn(var)) => bit_of.get(&usize::from(*var)).copied().unwrap_or(0),
            _ => 0,
        }
    };
    let mut forwarded: Vec<(u64, u32)> = Vec::new();
    let mut core_forwarded: Vec<(u64, u32)> = Vec::new();
    let forward = |destination: u64, bit: u32, forwarded: &mut Vec<(u64, u32)>| {
        if bit == 0 {
            return;
        }
        match forwarded
            .iter_mut()
            .find(|(known, _)| *known == destination)
        {
            Some((_, mask)) => *mask |= bit,
            None => forwarded.push((destination, bit)),
        }
    };
    // The argument a call or jump hands on in register `var`, when it is
    // that register's own entry value.
    let handed_bit = |var: usize, value: ValueId| -> u32 {
        let bit = bit_of.get(&var).copied().unwrap_or(0);
        if bit != 0 && entry_bit(value) == bit {
            bit
        } else {
            0
        }
    };
    // The first call of each block that makes one, by its target.
    let sysv = convention == CallConvention::SysvAmd64;
    // What reaches a call or jump through a pointer: [`BodyReads::through`].
    let arm32 = matches!(
        convention,
        CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp
    );
    let through = |values: &mut dyn Iterator<Item = (usize, ValueId)>, to: ValueId, others: u32| {
        let (mut same, mut written) = (others, 0u32);
        for (var, value) in values {
            let bit = bit_of.get(&var).copied().unwrap_or(0);
            if handed_bit(var, value) != 0 {
                same |= bit;
            } else if !(arm32 && value == to) {
                written |= bit;
            }
        }
        match written.checked_ilog2() {
            _ if arm32 && same & (1 << 3) != 0 => same,
            Some(last) => same & ((1 << last) - 1),
            None => 0,
        }
    };
    let mut calls: Vec<(usize, Option<u64>)> = Vec::new();
    let mut operands: Vec<ValueId> = Vec::new();
    // Values the body only stores, decided below, with the store.
    let mut stored: Vec<(ValueId, ValueId)> = Vec::new();
    // What only [`BodyReads::direct`] counts: the parts of values, each with
    // the value, and the operands of `or r, -1` and `and r, 0`.
    let mut parts: Vec<(ValueId, ValueId)> = Vec::new();
    let mut named: Vec<ValueId> = Vec::new();
    // What CPUID takes without looking at it.
    let mut idle: Vec<ValueId> = Vec::new();
    let either = match convention {
        CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp => written_either_way(function),
        _ => Vec::new(),
    };
    for (index, block) in function.blocks.iter().enumerate() {
        for &id in &block.body {
            let Some(value) = function.values.get(id as usize) else {
                continue;
            };
            operands.clear();
            match &value.op {
                Op::Call(site) => {
                    if sysv && calls.last().is_none_or(|&(block, _)| block != index) {
                        calls.push((
                            index,
                            match site.target {
                                Target::Direct { address } => Some(address),
                                _ => None,
                            },
                        ));
                    }
                    if let Target::Indirect { value } = site.target {
                        operands.push(value);
                        let mut args = site.args.iter().map(|arg| {
                            let ArgLoc::Register(var) = arg.loc;
                            (usize::from(var), arg.value)
                        });
                        result.through |= through(&mut args, value, 0);
                    }
                    for arg in &site.args {
                        let ArgLoc::Register(var) = arg.loc;
                        if arg.written || handed_bit(usize::from(var), arg.value) == 0 {
                            result.moved |= entry_bit(arg.value);
                        }
                    }
                    if let (Target::Direct { address }, Some(known)) =
                        (site.target, site.convention)
                        && super::may_read::same_core_registers(known, convention)
                    {
                        let forwarded = if known == convention {
                            &mut forwarded
                        } else {
                            &mut core_forwarded
                        };
                        for arg in &site.args {
                            let ArgLoc::Register(var) = arg.loc;
                            forward(address, handed_bit(usize::from(var), arg.value), forwarded);
                        }
                    }
                }
                // The first of the two writes is read by the second one only
                // for what it wrote itself.
                Op::Select { c, t, f } if either.iter().any(|pair| pair.contains(&id)) => {
                    operands.extend([*c, *t]);
                    if either.iter().any(|&[first, _]| first == id) {
                        named.push(*f);
                    }
                }
                // The old value of a partial write is read only when the
                // merged value is.
                Op::Insert { v, .. } => operands.push(*v),
                // A join is read only when something reads it.
                Op::Phi { .. } => {}
                // So is a part.
                Op::Extract { v, .. } if constants => parts.push((id, *v)),
                // `xor r, r` and `sub r, r` zero a register whatever it
                // held: the idiom reads nothing.
                op @ (Op::Bin(does, a, b) | Op::Flags { op: does, a, b, .. })
                    if gives_the_same(function, *does, *a, *b) =>
                {
                    if let Op::Flags { prev, .. } = op {
                        operands.extend(*prev);
                    }
                    if !matches!(does, BinaryOp::Xor | BinaryOp::Subtract) {
                        let counted = if constants { &mut named } else { &mut operands };
                        counted.extend([*a, *b]);
                    }
                }
                Op::Store { mem_in, addr, v } => {
                    operands.push(*mem_in);
                    operands.push(*addr);
                    stored.push((*v, id));
                }
                op => {
                    let unused = idle_subleaf(function, op);
                    idle.extend(unused);
                    op.for_each_operand(|operand| {
                        if Some(operand) != unused {
                            operands.push(operand);
                        }
                    });
                }
            }
            for &operand in &operands {
                mark(operand, &mut used, &mut work);
            }
        }
        operands.clear();
        match &block.term {
            Terminator::Branch { cond, .. } => operands.push(*cond),
            Terminator::Switch { sel, .. } => operands.push(*sel),
            Terminator::IndirectJump {
                target,
                targets,
                values,
            } => {
                operands.push(*target);
                if targets.is_empty() {
                    let others = !super::calls::unnamed_may_change(function, index);
                    let mut values = values
                        .iter()
                        .map(|&(loc, value)| (usize::from(loc.var()), value));
                    let others = if others { unnamed } else { 0 };
                    if let Some(insn) = function.insns.get(block.first_insn as usize) {
                        let (mut handed, mut moved) = (others, 0);
                        for (var, value) in values.clone() {
                            match handed_bit(var, value) {
                                0 if bit_of.contains_key(&var) => moved |= entry_bit(value),
                                bit => handed |= bit,
                            }
                        }
                        result.into_jumps.push((insn.address, handed, moved));
                    }
                    result.through |= through(&mut values, *target, others);
                }
            }
            Terminator::Unrecovered {
                target: Some(destination),
                targets,
                values,
            } if targets.is_empty()
                && block
                    .insn_count
                    .checked_sub(1)
                    .and_then(|last| function.insns.get((block.first_insn + last) as usize))
                    .is_some_and(|insn| tail_jumps.contains(&insn.address)) =>
            {
                // A register the body never names still holds its entry
                // value at the jump unless a call or an unmodeled
                // instruction on the way may have changed it.
                if !super::calls::unnamed_may_change(function, index) {
                    forward(*destination, unnamed, &mut forwarded);
                }
                for &(loc, value) in values {
                    let var = usize::from(loc.var());
                    let bit = handed_bit(var, value);
                    if bit == 0 && bit_of.contains_key(&var) {
                        result.moved |= entry_bit(value);
                    }
                    forward(*destination, bit, &mut forwarded);
                }
            }
            // A return's observed state and the return address are not
            // reads of an argument.
            _ => {}
        }
        for &operand in &operands {
            mark(operand, &mut used, &mut work);
        }
    }
    // A System V function that reads AL at entry is variadic: AL holds the
    // number of vector registers its caller used, and the prologue stores
    // every argument register into its register save area for `va_arg`,
    // whether or not the call passed one. Those stores are no evidence of
    // a parameter; every other use still is. Elsewhere a store of a
    // register (MSVC's home-space spill of a parameter) is a read.
    let rax = if sysv { var_of("rax") } else { None };
    let al = rax.and_then(|rax| {
        let received =
            |value: &Value| matches!(value.op, Op::LiveIn(var) if usize::from(var) == rax);
        let id = function.values.iter().position(received)?;
        Some(id as ValueId)
    });
    let follow = |used: &mut Vec<bool>, work: &mut Vec<ValueId>| {
        while let Some(id) = work.pop() {
            match &function.value(id).op {
                Op::Phi { inputs, .. } => {
                    for &(_, input) in inputs.iter() {
                        mark(input, used, work);
                    }
                }
                Op::Insert { into, .. } => mark(*into, used, work),
                Op::Extract { v, .. } => mark(*v, used, work),
                Op::Select { f, .. } if either.iter().any(|&[first, _]| first == id) => {
                    mark(*f, used, work);
                }
                _ => {}
            }
        }
    };
    let entries = |used: &[bool]| {
        used.iter()
            .enumerate()
            .filter(|&(_, used)| *used)
            .fold(0, |mask, (id, _)| mask | entry_bit(id as ValueId))
    };
    // `taken` first, since `direct` reads what it reads and more. Where only
    // `direct` takes the body for variadic (`xor eax, eax`), it starts again
    // from here.
    let variadic = al.is_some_and(|al| {
        used[al as usize]
            || parts
                .iter()
                .any(|&(part, of)| of == al && used[part as usize])
    });
    let named_al = al
        .is_some_and(|al| variadic || named.contains(&al) || parts.iter().any(|&(_, of)| of == al));
    let before = (variadic != named_al).then(|| (used.clone(), work.clone()));
    let mut saves = saves_alone(function, convention, &stored);
    saves.retain(|id| !unread.contains(id) && !read.contains(id));
    if !variadic {
        for &(value, id) in &stored {
            if !unread.contains(&id) && !saves.contains(&id) {
                mark(value, &mut used, &mut work);
            }
        }
    }
    let inserts = |value: &Value| matches!(value.op, Op::Insert { .. });
    let start = (sysv && (!idle.is_empty() || function.values.iter().any(inserts)))
        .then(|| (used.clone(), work.clone()));
    for &value in &idle {
        mark(value, &mut used, &mut work);
    }
    follow(&mut used, &mut work);
    let named_reads = entries(&used);
    if let Some((mut used, mut work)) = start {
        follow_parts(function, &mut used, &mut work);
        result.rest = named_reads & !entries(&used);
    }
    let mut with_saves = |of_open: bool| {
        for &(value, id) in &stored {
            if saves.contains(&id) && open.contains(&id) == of_open {
                mark(value, &mut used, &mut work);
            }
        }
        follow(&mut used, &mut work);
        entries(&used)
    };
    result.taken = with_saves(false);
    let with_open = with_saves(true);
    result.saved = with_open & !named_reads;
    result.open = with_open & !result.taken;
    if let Some(before) = before {
        (used, work) = before;
    }
    let parts = parts.iter().map(|&(_, of)| of);
    for value in named.into_iter().chain(parts).chain(idle) {
        mark(value, &mut used, &mut work);
    }
    if !named_al {
        for &(value, _) in &stored {
            mark(value, &mut used, &mut work);
        }
    }
    follow(&mut used, &mut work);
    result.direct = entries(&used);
    if sysv {
        // The XMM argument registers by variable, then one pass over the
        // entry values the body uses.
        let vector: Vec<(usize, usize, &str)> = super::calls::SYSV_VECTOR_ARGUMENTS
            .iter()
            .enumerate()
            .filter_map(|(index, root)| Some((var_of(root)?, index, *root)))
            .collect();
        if !vector.is_empty() {
            for (id, value) in function.values.iter().enumerate() {
                let Op::LiveIn(var) = value.op else {
                    continue;
                };
                if !used[id] {
                    continue;
                }
                if let Some(&(_, index, root)) = vector
                    .iter()
                    .find(|&&(known, ..)| known == usize::from(var))
                    && result.floats & (1 << index) == 0
                    && !super::summary::only_lane_preserved(function, id as ValueId, root, false)
                {
                    result.floats |= 1 << index;
                }
            }
        }
    }
    result.inputs = super::entry_registers::body(function, convention, &stored, tail_jumps);
    result.variadic = variadic || keeps_variable_arguments(function, convention, &stored);
    forwarded.sort_unstable();
    result.forwarded = forwarded;
    core_forwarded.sort_unstable();
    result.core_forwarded = core_forwarded;
    (
        result.stack,
        result.stack_forwarded,
        result.stack_store_interiors,
    ) = super::stack_arguments::body_slots(
        function,
        convention,
        tail_jumps,
        &mut result.stack_widths,
    );
    result
}

/// Whether the function keeps the argument registers behind its named parameters
/// for `va_arg`: `stp x2, x3, [sp, #16]; stp x4, x5, [sp, #32]; ...`, up to the
/// last one, in their order without a gap, and loads none of them from its place
/// alone, as it would a parameter that it put away. (System V code that gets
/// floating-point arguments as well also asks AL how many.) A compiler that knows
/// which of them `va_arg` takes keeps only those; such a function looks like
/// one that puts parameters away, and reads what it keeps.
fn keeps_variable_arguments(
    function: &Function,
    convention: CallConvention,
    stored: &[(ValueId, ValueId)],
) -> bool {
    if !matches!(
        convention,
        CallConvention::SysvAmd64 | CallConvention::Aapcs64
    ) {
        return false;
    }
    let sp = (0..function.vars.len())
        .filter_map(|index| VarId::try_from(index).ok())
        .find(|&var| {
            super::calls::stack_pointer(convention).is_some_and(|root| function.var_is(var, root))
        });
    let Some(sp) = sp else {
        return false;
    };
    let place = |address| super::stack_arguments::deep_stack_offset(function, address, sp);
    let kept = |root: &str| {
        let store = stored
            .iter()
            .find(|&&(value, _)| function.is_entry_value(value, root))?;
        match function.value(store.1).op {
            Op::Store { addr, .. } => place(addr),
            _ => None,
        }
    };
    let (mut first, mut registers) = (None::<i64>, 0);
    for root in argument_registers(convention).iter().rev() {
        let Some(slot) = kept(root).filter(|&slot| first.is_none_or(|first| slot == first - 8))
        else {
            break;
        };
        (first, registers) = (Some(slot), registers + 1);
    }
    let Some(first) = first.filter(|_| registers > 1) else {
        return false;
    };
    let area = first..first + 8 * registers;
    !function.values.iter().any(|value| {
        matches!(value.op, Op::Load { addr, .. }
            if place(addr).is_some_and(|slot| area.contains(&slot)))
    })
}

/// ECX of a CPUID whose leaf in EAX is one without a second index: the code sets
/// EAX alone, and what ECX holds is left from before.
fn idle_subleaf(function: &Function, op: &Op) -> Option<ValueId> {
    let Op::Intrinsic { name, args } = op else {
        return None;
    };
    let IntrinsicDef::Effect { effect, reads, .. } = function.intrinsics.get(*name as usize)?
    else {
        return None;
    };
    let cpuid = Effect::X86System {
        op: X86SystemOp::Cpuid,
    };
    if **effect != cpuid {
        return None;
    }
    let value = |root: &str| {
        let at = reads.iter().position(|&var| function.var_is(var, root))?;
        args.get(at).copied()
    };
    let mut leaf = value("rax")?;
    for _ in 0..4 {
        leaf = match function.value(leaf).op {
            Op::Ext { signed: false, v } | Op::Extract { lo: 0, v } => v,
            _ => break,
        };
    }
    let known = match function.value(leaf).op {
        Op::Const(leaf) => leaf.get(),
        Op::Bin(BinaryOp::Xor, a, b) if same_bits(function, a, b) => 0,
        _ => return None,
    };
    let alone = [0, 1, 0x8000_0000, 0x8000_0001].contains(&known);
    alone.then(|| value("rcx")).flatten()
}

/// Marks in `used` what the values of `work` are joined or cut from. The part of
/// a register that an instruction wrote stands for itself: the rest, from before
/// the write, is not read with it.
fn follow_parts(function: &Function, used: &mut [bool], work: &mut Vec<ValueId>) {
    let mark = |id: ValueId, used: &mut [bool], work: &mut Vec<ValueId>| {
        if let Some(slot) = used.get_mut(id as usize)
            && !std::mem::replace(slot, true)
        {
            work.push(id);
        }
    };
    while let Some(id) = work.pop() {
        let value = function.value(id);
        match &value.op {
            Op::Phi { inputs, .. } => {
                for &(_, input) in inputs.iter() {
                    mark(input, used, work);
                }
            }
            Op::Insert { into, .. } => mark(*into, used, work),
            Op::Extract { lo, v } => {
                let (low, high) = (u16::from(*lo), u16::from(*lo) + value.bits);
                let mut of = *v;
                for _ in 0..8 {
                    let Op::Insert { lo, into, v } = function.value(of).op else {
                        break;
                    };
                    let (from, to) = (u16::from(lo), u16::from(lo) + function.value(v).bits);
                    of = if from <= low && high <= to {
                        v
                    } else if high <= from || to <= low {
                        into
                    } else {
                        break;
                    };
                }
                mark(of, used, work);
            }
            _ => {}
        }
    }
}

/// The writes of a register under two opposite conditions in ARM32 code
/// (`movhi r3, #1; movls r3, #0`), the first and the second of each two. One of
/// them runs, so what the register held before them is not read. The text shows
/// one choice (`rules::select_opposite_condition`).
fn written_either_way(function: &Function) -> Vec<[ValueId; 2]> {
    let condition = |id: ValueId| match function.value(id).op {
        Op::Cond {
            cc: CondCode::Arm32(code),
            flags,
        } => Some((code, flags)),
        _ => None,
    };
    let values = function.blocks.iter().flat_map(|block| &block.body);
    values
        .filter_map(|&second| {
            let Op::Select { c, f: first, .. } = function.value(second).op else {
                return None;
            };
            let Op::Select { c: before, .. } = function.value(first).op else {
                return None;
            };
            let ((code, flags), (other, same)) = (condition(c)?, condition(before)?);
            // 14 and 15 both always hold.
            (code < 14 && code ^ other == 1 && flags == same).then_some([first, second])
        })
        .collect()
}

/// Whether the entry value of an argument register of `convention` may
/// reach something [`body_reads`] does not follow (see [`escapes`]).
pub fn reads_may_escape(
    function: &Function,
    convention: CallConvention,
    tail_jumps: &[u64],
) -> bool {
    let mut bit_of: HashMap<usize, u32> = HashMap::new();
    let mut unnamed = 0u32;
    for (index, root) in argument_registers(convention).iter().enumerate().take(32) {
        match function.vars.iter().position(
            |var| matches!(&var.variable, Variable::Register { root: name } if name == root),
        ) {
            Some(var) => {
                bit_of.insert(var, 1 << index);
            }
            None => unnamed |= 1 << index,
        }
    }
    escapes(function, convention, &bit_of, unnamed, tail_jumps)
}

/// Whether the entry value of an argument register may reach something
/// [`body_reads`] does not follow, or an instruction the build left
/// opaque: then an empty answer is no proof that the body reads nothing.
fn escapes(
    function: &Function,
    convention: CallConvention,
    bit_of: &HashMap<usize, u32>,
    unnamed: u32,
    tail_jumps: &[u64],
) -> bool {
    let entry_argument = |id: ValueId| {
        matches!(function.values.get(id as usize).map(|value| &value.op),
            Some(Op::LiveIn(var)) if bit_of.contains_key(&usize::from(*var)))
    };
    for block in &function.blocks {
        for &id in &block.body {
            match function.values.get(id as usize).map(|value| &value.op) {
                Some(Op::OpaqueEffect { .. }) => return true,
                Some(Op::Call(site)) => {
                    let followed = matches!(site.target, Target::Direct { .. })
                        && site.convention == Some(convention);
                    for arg in &site.args {
                        let ArgLoc::Register(var) = arg.loc;
                        // A followed call hands a register on only as itself.
                        let own = bit_of.get(&usize::from(var)).is_some_and(|&bit| {
                            matches!(function.value(arg.value).op,
                                Op::LiveIn(entry) if bit_of.get(&usize::from(entry)) == Some(&bit))
                        });
                        if entry_argument(arg.value) && !(followed && own) {
                            return true;
                        }
                    }
                }
                _ => {}
            }
        }
        let values = match &block.term {
            Terminator::Unrecovered { values, .. } => {
                let tail = block
                    .insn_count
                    .checked_sub(1)
                    .and_then(|last| function.insns.get((block.first_insn + last) as usize))
                    .is_some_and(|insn| tail_jumps.contains(&insn.address));
                if !tail && unnamed != 0 {
                    return true;
                }
                values.as_slice()
            }
            Terminator::IndirectJump { values, .. } => {
                if unnamed != 0 {
                    return true;
                }
                values.as_slice()
            }
            _ => continue,
        };
        if values.iter().any(|&(_, value)| entry_argument(value)) {
            return true;
        }
    }
    false
}

/// Whether two values are the same bits of one value: the same value, or
/// the same low-aligned slice of it (`xor ecx, ecx` reads ECX twice).
pub(super) fn same_bits(function: &Function, a: ValueId, b: ValueId) -> bool {
    let slice = |mut id: ValueId| {
        let mut lo = 0u32;
        for _ in 0..8 {
            match function.values.get(id as usize).map(|value| &value.op) {
                Some(Op::Extract { lo: low, v }) => {
                    lo += u32::from(*low);
                    id = *v;
                }
                _ => break,
            }
        }
        (id, lo)
    };
    let bits = |id: ValueId| function.values.get(id as usize).map(|value| value.bits);
    a == b || (bits(a) == bits(b) && slice(a) == slice(b))
}

/// Whether an operation gives the same whatever a register that it names held:
/// `xor r, r`, `sub r, r` with the first step of `sbb r, r`, `or r, -1` and
/// `and r, 0`.
pub(super) fn gives_the_same(function: &Function, op: BinaryOp, a: ValueId, b: ValueId) -> bool {
    let has = |wanted: u128| {
        [a, b].into_iter().any(|id| {
            let value = function.value(id);
            let mask = u128::MAX >> (128 - u32::from(value.bits.clamp(1, 128)));
            matches!(&value.op, Op::Const(constant) if constant.get() & mask == wanted & mask)
        })
    };
    match op {
        BinaryOp::Xor | BinaryOp::Subtract => same_bits(function, a, b),
        BinaryOp::Or => has(u128::MAX),
        BinaryOp::And => has(0),
        _ => false,
    }
}

/// The analyzer a callee's graph is read with. Callee answers are recorded
/// in the artifacts of every sweep profile: a PE ARM64 image keeps the
/// graphs of the analyzer before sweep v121 (no literal loads), except an
/// ARM64X image, whose x64 ranges need the code map. PE i386 keeps v120's
/// callee stack evidence, including for signature reads before the layer
/// that follows the plan's analyzer. Other images keep the analyzer of
/// sweeps v112 to v123, which reads PE x64 unwind
/// records only from read-only data (`PrePeUnwindInCode` is `Current`
/// without reading them from code). A linked ARM32 ELF is read as one-function
/// commands read it (`Current`, which takes the Thumb-only core the file
/// declares as mode evidence): only AAPCS32 callers, from IR schema 61 (row
/// 85 and sweep v134), ask for an ARM32 callee's answers.
pub(crate) fn pinned_analysis_profile(image: &Image) -> crate::analysis::AnalysisProfile {
    if image.info.format == "pe"
        && image.info.architecture == "aarch64"
        && image.pe_hybrid().is_none()
    {
        crate::analysis::AnalysisProfile::PreXbeKernelImports
    } else if image.info.format == "pe" && image.info.architecture == "i386" {
        crate::analysis::AnalysisProfile::I386Abi
    } else if image.info.format == "elf" && image.info.architecture == "arm" {
        // `Current` as it was before the APCS analyzer: the answers of the
        // plans made before it stay as they were recorded.
        crate::analysis::AnalysisProfile::PreArm32ApcsFrames
    } else {
        crate::analysis::AnalysisProfile::PrePeUnwindInCode
    }
}

std::thread_local! {
    /// The analysis profile of the sweep plan whose candidate this thread
    /// is decompiling ([`plan_analysis`]); `None` outside a sweep.
    static PLAN_ANALYSIS: std::cell::Cell<Option<crate::analysis::AnalysisProfile>> =
        const { std::cell::Cell::new(None) };
    /// Whether that plan was made with the outputs of 0.2.5 (semantic bit
    /// 60, [`PlanAnalysis::made_with_outputs_025`]).
    static PLAN_OUTPUTS_025: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The same of the outputs of 0.2.6 (semantic bit 89).
    static PLAN_OUTPUTS_026: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The same of the outputs of 0.2.7 (semantic bit 88).
    static PLAN_OUTPUTS_027: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// While the returned guard lives, the callee-types layer's reads under the
/// current-signature-reads layer on this thread analyze callees under
/// `analysis`, the analysis profile of the sweep plan being run, instead of
/// `Current` ([`signature_analysis_profile`]). A plan's graphs keep the
/// analyzer it was made with, so its reads must too: `Current` moves with
/// later releases, and a plan prepared by one build and resumed by another
/// would otherwise record other callee answers. The guard restores the
/// previous value when dropped.
pub(crate) fn plan_analysis(analysis: crate::analysis::AnalysisProfile) -> PlanAnalysis {
    PlanAnalysis {
        analysis: PLAN_ANALYSIS.with(|plan| plan.replace(Some(analysis))),
        outputs_025: PLAN_OUTPUTS_025.with(|made| made.replace(false)),
        outputs_026: PLAN_OUTPUTS_026.with(|made| made.replace(false)),
        outputs_027: PLAN_OUTPUTS_027.with(|made| made.replace(false)),
    }
}

/// The guard of [`plan_analysis`].
pub(crate) struct PlanAnalysis {
    analysis: Option<crate::analysis::AnalysisProfile>,
    outputs_025: bool,
    outputs_026: bool,
    outputs_027: bool,
}

impl PlanAnalysis {
    /// Say whether the plan's key carries semantic bit 60. Without this it
    /// is a plan of an earlier release.
    pub(crate) fn made_with_outputs_025(self, made: bool) -> Self {
        PLAN_OUTPUTS_025.with(|outputs| outputs.set(made));
        self
    }

    /// The same of semantic bit 89. Without this and the next it is a plan of
    /// 0.2.5 or earlier, or one of 0.2.6 for code whose graphs that release did
    /// not change.
    pub(crate) fn made_with_outputs_026(self, made: bool) -> Self {
        PLAN_OUTPUTS_026.with(|outputs| outputs.set(made));
        self
    }

    /// The same of semantic bit 88. Without this it is a plan of 0.2.6 or
    /// earlier, or one of code whose texts 0.2.7 does not change.
    pub(crate) fn made_with_outputs_027(self, made: bool) -> Self {
        PLAN_OUTPUTS_027.with(|outputs| outputs.set(made));
        self
    }
}

/// Whether this thread runs a one-function command or a plan with semantic bit
/// 88, and not a plan of an earlier release.
pub(crate) fn plan_has_outputs_027() -> bool {
    PLAN_ANALYSIS.with(std::cell::Cell::get).is_none()
        || PLAN_OUTPUTS_027.with(std::cell::Cell::get)
}

impl Drop for PlanAnalysis {
    fn drop(&mut self) {
        PLAN_ANALYSIS.with(|plan| plan.set(self.analysis));
        PLAN_OUTPUTS_025.with(|made| made.set(self.outputs_025));
        PLAN_OUTPUTS_026.with(|made| made.set(self.outputs_026));
        PLAN_OUTPUTS_027.with(|made| made.set(self.outputs_027));
    }
}

thread_local! {
    /// Whether the function this thread is decompiling has the Thumb
    /// coprocessor layer ([`thumb_coprocessor_reads`]).
    static THUMB_COPROCESSORS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static PE_ZEROED_ARGUMENTS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Whether the function this thread is decompiling is answered with
    /// [`BodyReads::taken`] ([`taken_reads`]).
    static TAKEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Whether it is told what the function behind a stub reads
    /// ([`reads_behind_stubs`]).
    static BEHIND_STUBS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// While the returned guard lives, a callee body's reads on this thread are
/// [`BodyReads::taken`] when `enabled`, the function being decompiled having
/// the 0.2.5 outputs. The shared cache keeps both masks, so the callers of
/// earlier profiles are answered as before.
pub(crate) fn taken_reads(enabled: bool) -> TakenReads {
    TakenReads(TAKEN.with(|layer| layer.replace(enabled)))
}

/// Whether the function this thread decompiles has the 0.2.5 outputs
/// ([`taken_reads`]).
pub(crate) fn takes_reads() -> bool {
    TAKEN.with(std::cell::Cell::get)
}

/// While the returned guard lives, the PLT stub of a function of the file
/// itself is asked on this thread like the function when `enabled`, the
/// function being decompiled having the 0.2.7 outputs: which arguments it
/// reads, and which a function reads that hands them on to the stub. The stub
/// itself reads none, and that says nothing. An ELF library calls most of its
/// own functions through one.
pub(crate) fn reads_behind_stubs(enabled: bool) -> ReadsBehindStubs {
    ReadsBehindStubs(BEHIND_STUBS.with(|layer| layer.replace(enabled)))
}

/// Whether a guard of [`reads_behind_stubs`] is in force on this thread, for a
/// call under `convention`.
pub(crate) fn looks_behind_stubs(convention: CallConvention) -> bool {
    matches!(
        convention,
        CallConvention::SysvAmd64 | CallConvention::Aapcs64
    ) && BEHIND_STUBS.with(std::cell::Cell::get)
}

/// The guard of [`reads_behind_stubs`].
pub(crate) struct ReadsBehindStubs(bool);

impl Drop for ReadsBehindStubs {
    fn drop(&mut self) {
        BEHIND_STUBS.with(|layer| layer.set(self.0));
    }
}

/// The guard of [`taken_reads`].
pub(crate) struct TakenReads(bool);

impl Drop for TakenReads {
    fn drop(&mut self) {
        TAKEN.with(|layer| layer.set(self.0));
    }
}

/// `reads` with [`BodyReads::taken`], what a pop gives back for a jump, what a
/// call of the other variant of AAPCS32 hands on, the registers of which the
/// body leaves a value for its caller, and the words that 32-bit ARM code reads
/// on the stack, for a caller that has the layer.
fn with_taken(mut reads: BodyReads) -> BodyReads {
    if TAKEN.with(std::cell::Cell::get) {
        if let Some(today) = reads.today.take() {
            reads.taken = today.taken;
            reads.forwarded = today.forwarded;
            reads.room_forwarded = today.room_forwarded;
            reads.core_forwarded = today.core_forwarded;
            reads.saved = today.saved;
            reads.open = today.open;
            reads.moved = today.moved;
            reads.through = today.through;
            reads.stack = today.stack;
            reads.stack_forwarded = today.stack_forwarded;
            reads.stack_store_interiors = today.stack_store_interiors;
        }
        reads.direct = reads.taken | reads.open;
        reads.forwarded.append(&mut reads.room_forwarded);
        reads.forwarded.append(&mut reads.core_forwarded);
        if let Some(left) = &reads.left {
            reads.direct |= left.arguments;
            reads.saved &= !left.arguments;
            reads.open &= !left.arguments;
        }
    } else {
        reads.saved = 0;
        reads.open = 0;
    }
    reads
}

/// The registers that the body reads, without those it only saves. That is
/// known for 32-bit ARM alone, and 32-bit PowerPC has a rule of its own
/// (`calls::Seen::uses`). Elsewhere it says nothing.
fn used_of(reads: &BodyReads, convention: CallConvention) -> u32 {
    if pairs_registers(convention) {
        reads.direct & !reads.saved
    } else {
        0
    }
}

/// Scope the closed reads of nested signature queries to their own
/// profile. An old plan may share a worker and a reader with a new one.
pub(crate) fn pe_zeroed_arguments(enabled: bool) -> PeZeroedArguments {
    PeZeroedArguments(PE_ZEROED_ARGUMENTS.with(|layer| layer.replace(enabled)))
}

pub(crate) struct PeZeroedArguments(bool);

impl Drop for PeZeroedArguments {
    fn drop(&mut self) {
        PE_ZEROED_ARGUMENTS.with(|layer| layer.set(self.0));
    }
}

/// While the returned guard lives, a callee body's reads on this thread
/// are those of its lift under the Thumb coprocessor layer (semantic
/// profile bit 85) when `enabled`, the profile of the function being
/// decompiled having the layer: [`BodyReads::thumb_coprocessors`] in place
/// of the reads of the earlier lift, and no closed body where the two
/// differ. The shared cache keeps both, so the callers of earlier profiles
/// are answered as before. The guard restores the previous value when
/// dropped.
pub(crate) fn thumb_coprocessor_reads(enabled: bool) -> ThumbCoprocessorReads {
    ThumbCoprocessorReads(THUMB_COPROCESSORS.with(|layer| layer.replace(enabled)))
}

/// The guard of [`thumb_coprocessor_reads`].
pub(crate) struct ThumbCoprocessorReads(bool);

impl Drop for ThumbCoprocessorReads {
    fn drop(&mut self) {
        THUMB_COPROCESSORS.with(|layer| layer.set(self.0));
    }
}

/// `reads` as the caller this thread decompiles sees them
/// ([`thumb_coprocessor_reads`], [`taken_reads`]).
fn for_caller(reads: Option<BodyReads>) -> Option<BodyReads> {
    let reads = match reads {
        Some(BodyReads {
            thumb_coprocessors: Some(layered),
            ..
        }) if THUMB_COPROCESSORS.with(std::cell::Cell::get) => Some(*layered),
        reads => reads,
    };
    reads.map(with_taken)
}

/// The analysis profile a read under `profile` uses in place of `Current`:
/// that of the sweep plan this thread runs, for a profile with the
/// current-signature-reads layer; `None` (one-function commands, and every
/// profile before the layer) otherwise.
fn plan_read_analysis(
    profile: &super::profile::SemanticProfile,
) -> Option<crate::analysis::AnalysisProfile> {
    if profile.has_current_signature_reads() {
        PLAN_ANALYSIS.with(std::cell::Cell::get)
    } else {
        None
    }
}

/// The partition of [`StoredReads::signatures`] the reads under `profile`
/// are kept in: answers read under different analyzers are kept apart.
/// A plan that analyzes under `Current` shares one-function commands'.
fn signature_partition(profile: ProfileId) -> SignaturePartition {
    // Only a plan that analyzes under another analyzer than `Current` keeps
    // a partition of its own: no profile is looked up otherwise.
    PLAN_ANALYSIS
        .with(std::cell::Cell::get)
        .filter(|analysis| !matches!(analysis, crate::analysis::AnalysisProfile::Current))?;
    super::profile::profile(profile).and_then(partition_of)
}

/// [`signature_partition`] of a profile at hand.
fn partition_of(profile: &super::profile::SemanticProfile) -> SignaturePartition {
    plan_read_analysis(profile)
        .filter(|analysis| !matches!(analysis, crate::analysis::AnalysisProfile::Current))
        .map(|analysis| std::mem::discriminant(&analysis))
}

/// The analyzer a callee is read with for a question that came with semantic
/// bit 60 (`PassSet::OUTPUTS_025_LATER`): that of the sweep plan this thread
/// runs ([`plan_analysis`]), and `Current` outside a sweep. No plan from
/// before the bit asks such a question, so none needs the pinned analyzer.
/// A plan made with 0.2.5 keeps its own when `Current` moves on.
fn question_analysis_profile() -> crate::analysis::AnalysisProfile {
    PLAN_ANALYSIS
        .with(std::cell::Cell::get)
        .unwrap_or(crate::analysis::AnalysisProfile::Current)
}

/// Whether the function this thread decompiles is analyzed by `Current`
/// itself or by that of 0.2.5 or 0.2.6: one of a one-function command, or of a
/// plan made with it. What 0.2.6 and 0.2.7 change is not asked for here: which
/// calls do not return by the code of the function they enter, and what else the
/// graphs of Mach-O code say.
pub(crate) fn analyzes_as_current() -> bool {
    use crate::analysis::AnalysisProfile;
    PLAN_ANALYSIS
        .with(std::cell::Cell::get)
        .is_none_or(|analysis| {
            matches!(
                analysis,
                AnalysisProfile::Current
                    | AnalysisProfile::PreOutputs026
                    | AnalysisProfile::PreOutputs027
            )
        })
}

/// The analyzer the callee-types layer reads a callee's graph with when the
/// caller asks under `profile` (its own profile without that layer): under
/// the current-signature-reads layer the analysis profile of the sweep plan
/// being run ([`plan_analysis`]), so that a swept callee's own graph is the
/// one a read makes and a plan's answers do not move with later builds, and
/// `Current` for one-function commands; before the layer, the pinned
/// analyzer ([`pinned_analysis_profile`]). The other callee answers
/// (argument reads, closed bodies) keep the pinned analyzer.
pub(crate) fn signature_analysis_profile(
    image: &Image,
    profile: &super::profile::SemanticProfile,
) -> crate::analysis::AnalysisProfile {
    if profile.has_current_signature_reads() {
        plan_read_analysis(profile).unwrap_or(crate::analysis::AnalysisProfile::Current)
    } else {
        pinned_analysis_profile(image)
    }
}

/// The analyzer the bodies of callees are read with for their vector
/// argument registers: that of the sweep plan this thread runs, `Current`
/// for a one-function command.
fn vector_analysis_profile() -> crate::analysis::AnalysisProfile {
    PLAN_ANALYSIS
        .with(std::cell::Cell::get)
        .unwrap_or(crate::analysis::AnalysisProfile::Current)
}

/// The analyzer the code at a landing pad is read with: the `Current` of the
/// release that made the plan, and `Current` for a one-function command. It
/// is not the plan's own analyzer: 0.2.4 read the pads this way in each of
/// its plans, those with an earlier analyzer included (v74, Orbis), so that
/// a sweep shows the same code at a pad as one function alone. A plan
/// without semantic bit 60 is of 0.2.4 or earlier: its pads are read with
/// the `Current` of 0.2.4, `PreOutputs025`. One without bits 88 and 89 is of
/// 0.2.5, or of code whose graphs no later release changes: `PreOutputs026`. One
/// with bit 89 alone is of 0.2.6: `PreOutputs027`.
///
/// A later release that changes `Current` has to add a step here for the
/// plans of 0.2.7: the analyzer of a v74 plan does not say which `Current`
/// its pads were read with.
fn landing_pad_analysis_profile() -> crate::analysis::AnalysisProfile {
    use crate::analysis::AnalysisProfile;
    let made = |outputs: &'static std::thread::LocalKey<std::cell::Cell<bool>>| {
        outputs.with(std::cell::Cell::get)
    };
    if plan_has_outputs_027() {
        AnalysisProfile::Current
    } else if made(&PLAN_OUTPUTS_026) {
        AnalysisProfile::PreOutputs027
    } else if made(&PLAN_OUTPUTS_025) {
        AnalysisProfile::PreOutputs026
    } else {
        AnalysisProfile::PreOutputs025
    }
}

/// Bounds of the graph of a callee whose own signature the callee-types
/// layer reads: larger than a wrapper's, so most callees are read whole;
/// a callee past them has no signature.
pub(crate) const SIGNATURE_LIMITS: Limits = Limits {
    max_instructions: 4096,
    max_blocks: 512,
};

/// The signature the text of the function at `entry` gives itself when it
/// is decompiled on its own under `profile` (the callee-types layer, see
/// `library_types::BodySignature`), from the graph the analyzer of
/// [`signature_analysis_profile`] makes. Only a whole graph whose text is
/// complete answers (or, from row 83, partial only because a floating-point
/// value is not shown; see [`signature_of_output`]): a text with a part
/// left out may type what it shows otherwise than the whole function
/// would. `None` when there is no answer or it says nothing.
pub fn body_signature(
    image: &Image,
    entry: u64,
    profile: &'static super::profile::SemanticProfile,
    callees: &dyn super::calls::CalleeSource,
) -> Option<BodySignature> {
    body_signature_unless(image, entry, profile, callees, &mut |_| false)
}

/// [`body_signature`], without an answer where `known` has it already (see
/// `pipeline::read_signature_unless`).
fn body_signature_unless(
    image: &Image,
    entry: u64,
    profile: &'static super::profile::SemanticProfile,
    callees: &dyn super::calls::CalleeSource,
    known: &mut dyn FnMut(&'static super::profile::SemanticProfile) -> bool,
) -> Option<BodySignature> {
    let graph = crate::analysis::analyze_function_with_profile(
        image,
        entry,
        SIGNATURE_LIMITS,
        signature_analysis_profile(image, profile),
        None,
    )
    .ok()?;
    if graph.status != crate::analysis::AnalysisStatus::Complete {
        return None;
    }
    super::pipeline::read_signature_unless(graph, profile, callees, known)
}

/// What the complete text `output` of the function at `entry` (or, from row
/// 83, one partial only for a floating-point value not shown) says of its
/// own signature (see [`body_signature`]).
pub(crate) fn signature_of_output(
    output: &super::pipeline::Output,
    entry: u64,
    format: &str,
    architecture: &str,
) -> Option<BodySignature> {
    // The unwind-parts layer says what the text does not show of the
    // paths an exception takes and of the frame a part runs in; the
    // parameters and the result the body's text gives are those it gave
    // before the layer, so the signature is read from the text as the layer
    // found it (the status and the unknowns it had then), as the signature
    // fork, which answers before the layer, reads it.
    let before;
    let decompilation = match output.before_unwind_parts {
        Some((status, unknowns, omitted_unknowns)) => {
            let text = &output.decompilation;
            before = crate::decompile::Decompilation {
                schema_version: text.schema_version,
                ir_schema_version: text.ir_schema_version,
                ssa_schema_version: text.ssa_schema_version,
                entry: text.entry,
                status,
                boundary_confidence: text.boundary_confidence,
                coverage: text.coverage.clone(),
                lines: Vec::new(),
                unknowns: text.unknowns[..unknowns.min(text.unknowns.len())].to_vec(),
                omitted_unknowns,
                confidence: text.confidence.clone(),
                library_types: text.library_types.clone(),
            };
            &before
        }
        None => &output.decompilation,
    };
    signature_of_text(
        decompilation,
        output.profile,
        output.emitted.as_deref(),
        output.ssa.hir(),
        entry,
        format,
        architecture,
    )
}

/// [`signature_of_output`], from the parts of an output it reads: the
/// text's decompilation, the profile it was made under, what the emitter
/// made beside it and the simplified function.
pub(crate) fn signature_of_text(
    decompilation: &crate::decompile::Decompilation,
    profile: &super::profile::SemanticProfile,
    emitted: Option<&super::pipeline::Emitted>,
    function: Option<&Function>,
    entry: u64,
    format: &str,
    architecture: &str,
) -> Option<BodySignature> {
    // From row 83 a text that is partial only because a floating-point
    // value is not shown (`xmm_results`) still answers for its integer
    // parameters: that reason names an XMM0/V0 value the text leaves out at
    // a call or a return, and says nothing of what the body does with its
    // integer argument registers. Its result is not answered when the value
    // left out may be the result. An argument a format string takes and the
    // text does not show is left out in the same way.
    //
    // Under the pair-results layer a text partial only because a value the
    // function wrote is left in the second integer return register
    // (`pair_results`) answers the same way: that reason names what a
    // return leaves in RDX or X1, nothing of the parameters, and its result
    // is not answered, since it may be half of a pair.
    let float_reason = |unknown: &crate::decompile::Unknown, kind| {
        unknown.reason == super::listing::issue_reason(kind)
    };
    let float_result_reason = |unknown: &crate::decompile::Unknown| {
        float_reason(unknown, IssueKind::FloatReturnNotRendered)
            || float_reason(unknown, IssueKind::UsedResultNotProven)
            || float_reason(unknown, IssueKind::SecondFloatResultNotProven)
            || float_reason(unknown, IssueKind::SecondFloatResultInD1)
            || super::left_floats::REGISTERS
                .iter()
                .any(|&register| float_reason(unknown, IssueKind::FloatLeft(register)))
    };
    let row_83 =
        super::profile::base_profile_id(profile.id) >= super::profile::SYSTEM_FLOAT_VALUES_PROFILE;
    let pairs = profile.has_pair_results();
    let second_reason = |unknown: &crate::decompile::Unknown| {
        pairs
            && super::pair_results::SECOND_RESULTS
                .iter()
                .any(|&kind| float_reason(unknown, kind))
    };
    // What a call gets in X8 and does not show (`result_addresses`) says
    // nothing of the parameters either, nor of the result.
    let addresses = profile.has_outputs_025_later();
    let address_reason = |unknown: &crate::decompile::Unknown| {
        addresses && result_addresses::is_reason(&unknown.reason)
    };
    let unknowns = &decompilation.unknowns;
    let float_only = decompilation.status == crate::decompile::DecompilationStatus::Partial
        && decompilation.omitted_unknowns == 0
        && (row_83
            || unknowns
                .iter()
                .any(|unknown| second_reason(unknown) || address_reason(unknown)))
        && unknowns.iter().all(|unknown| {
            (row_83
                && (float_result_reason(unknown)
                    || float_reason(unknown, IssueKind::FloatCallArgumentNotRendered)
                    || float_reason(unknown, IssueKind::CallArgumentNotRendered)
                    || float_reason(unknown, IssueKind::RegisterPairNotRendered)
                    || float_reason(unknown, IssueKind::StackArgumentNotRendered)))
                || second_reason(unknown)
                || address_reason(unknown)
        });
    if decompilation.status != crate::decompile::DecompilationStatus::Complete && !float_only {
        return None;
    }
    let float_result = float_only
        && unknowns
            .iter()
            .any(|unknown| float_result_reason(unknown) || second_reason(unknown));
    let emitted = emitted?;
    let typing = emitted.types.as_ref()?;
    let function = function?;
    let convention = super::calls::convention_for_image(format, architecture)?;
    let (params, typed) = typing.body_types(function, convention);
    let void = matches!(emitted.summary.returns, super::summary::Returns::Nothing)
        || decompilation
            .library_types
            .as_ref()
            .and_then(|types| types.returns.as_ref())
            .is_some_and(|returns| returns.ty == "void");
    let typed = typed.filter(|_| !float_result);
    let void = void && !float_result;
    signature_of_types(&emitted.summary, params, typed, void, profile, entry)
}

/// The signature of a body whose whole text prints: its typed parameters,
/// its typed result and whether it declares `void`. A text can be `void` and
/// its returns hold a typed value, where no caller reads what the last call
/// left there. Such a function returns nothing (0.2.5 outputs); earlier
/// profiles say nothing of its result.
fn signature_of_types(
    summary: &super::summary::FunctionSummary,
    params: Vec<Option<super::library_types::SharedType>>,
    typed: Option<super::library_types::SharedType>,
    void: bool,
    profile: &super::profile::SemanticProfile,
    entry: u64,
) -> Option<BodySignature> {
    let returns = match typed {
        Some(_) if void && profile.has_outputs_025_later() => BodyReturn::Void,
        Some(ty) if !void => BodyReturn::Typed(ty),
        None if void => BodyReturn::Void,
        _ => BodyReturn::Unknown,
    };
    let name = summary
        .name
        .clone()
        .unwrap_or_else(|| format!("sub_{entry:x}"));
    let signature = BodySignature {
        name,
        params,
        returns,
    };
    (!signature.is_empty()).then_some(signature)
}

/// Values and blocks of the largest function whose text is known to print
/// within the emitter's limits.
const WHOLE_VALUES: usize = 4096;
const WHOLE_BLOCKS: usize = 512;

/// The slot-types layer: the answer of [`signature_of_text`] without the
/// text, where nothing that makes a text partial is in the function. Every
/// such cause is one of these (`emit_text::emit_with`): an issue of the
/// function, a block that ends in a computed jump or leaves the recovered
/// code, an unknown value something printed reads, and a limit, which a
/// function this small does not reach. The outer `None`: the text decides.
pub(super) fn signature_without_text(
    function: &Function,
    table: &super::calls::CallTable,
    summary: &super::summary::FunctionSummary,
    typing: &super::library_types::Typing,
    convention: CallConvention,
    void: bool,
    profile: &super::profile::SemanticProfile,
) -> Option<Option<BodySignature>> {
    let plain_issues = function
        .issues
        .iter()
        .all(|issue| issue.kind == IssueKind::InferredCallAbi);
    if !plain_issues
        || function.omitted_issues > 0
        || function.values.len() > WHOLE_VALUES
        || function.blocks.len() > WHOLE_BLOCKS
    {
        return None;
    }
    let unknown = |id: &ValueId| matches!(function.value(*id).op, Op::Unknown { .. });
    let mut operands = Vec::new();
    for (index, block) in function.blocks.iter().enumerate() {
        if !matches!(
            block.term,
            Terminator::Jump(_)
                | Terminator::Branch { .. }
                | Terminator::Return { .. }
                | Terminator::TailCall { .. }
                | Terminator::NoReturn
        ) {
            return None;
        }
        for &id in &block.phis {
            if let Op::Phi { inputs, .. } = &function.value(id).op
                && inputs.iter().any(|(_, input)| unknown(input))
            {
                return None;
            }
        }
        for &id in &block.body {
            super::emit::printed_operands(function, table, id, &mut operands);
            if operands.iter().any(unknown) {
                return None;
            }
        }
        super::emit::terminator_operands(function, table, index as u32, &mut operands);
        if operands.iter().any(unknown) {
            return None;
        }
    }
    let (params, typed) = typing.body_types(function, convention);
    Some(signature_of_types(
        summary,
        params,
        typed,
        void,
        profile,
        function.entry,
    ))
}

/// The argument reads of the function at `entry` of `image`, under
/// `convention`, without following what it forwards. `None` when the
/// function cannot be traversed, lifted or built.
pub fn analyze(image: &Image, entry: u64, convention: CallConvention) -> Option<BodyReads> {
    let profile = super::profile::profile(super::profile::NATIVE_HIR_PROFILE)?;
    let profile_of = pinned_analysis_profile(image);
    let code = crate::analysis::analyze_callee_code(image, entry, LIMITS, profile_of);
    let code = code.ok()?;
    let graph = code.to_lift();
    let complete = graph.status == crate::analysis::AnalysisStatus::Complete;
    let ir = crate::ir::lift_function_for_schema_x1(
        graph,
        profile.ir_schema,
        image.uses_arm64e_x1_decoder(),
    );
    let layered = thumb_coprocessor_ir(graph, profile.ir_schema);
    let current = arm32_current_ir(graph, &ir, convention);
    let tail_jumps = super::pipeline::GraphSideInfo::tail_jumps_of(graph);
    drop(code);
    let options = BuildOptions {
        work_budget: WORK_BUDGET,
        call_results: true,
        ..BuildOptions::default()
    };
    let current = current.as_ref();
    let side = current.and_then(|ir| side_reads(ir, complete, convention, &tail_jumps, &options));
    let read = |ir: &crate::ir::FunctionIr| {
        plain_reads(
            ir,
            current,
            complete,
            convention,
            &tail_jumps,
            &options,
            None,
        )
    };
    let mut reads = with_side(read(&ir)?, side.as_ref());
    reads.thumb_coprocessors = layered
        .map(|ir| with_side(read(&ir).unwrap_or_default(), side.as_ref()))
        .filter(|layered| *layered != reads)
        .map(Box::new);
    Some(reads)
}

/// The lift of a Thumb graph that holds a word of the coprocessor space
/// under the Thumb coprocessor layer, for [`BodyReads::thumb_coprocessors`];
/// `None` for every other graph, whose lift the layer does not change.
fn thumb_coprocessor_ir(
    graph: &crate::analysis::FunctionGraph,
    schema: u32,
) -> Option<crate::ir::FunctionIr> {
    crate::ir::has_thumb_coprocessor_words(graph)
        .then(|| crate::ir::lift_function_for_schema_thumb_coprocessors(graph, schema))
}

/// An ARM32 body as the current schema lifts it, where the lift of the reads
/// leaves an instruction open. That schema is an old one, which does not know
/// `eor` in A32 code, for one. The registers that pass no argument are asked
/// about by callers with the 0.2.5 outputs only, so they can be answered from
/// this lift ([`side_reads`]), and every other answer stays as it was.
fn arm32_current_ir(
    graph: &crate::analysis::FunctionGraph,
    ir: &crate::ir::FunctionIr,
    convention: CallConvention,
) -> Option<crate::ir::FunctionIr> {
    let open = matches!(
        convention,
        CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp
    ) && ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .any(|instruction| instruction.status != crate::ir::LiftStatus::Exact);
    open.then(|| {
        let profile = super::profile::for_graph(super::profile::current(), graph);
        crate::ir::lift_function_for_profile(graph, profile)
    })
}

/// The answers about a body that only callers with the 0.2.5 outputs ask for,
/// of one lift: the fields of the same names in [`BodyReads`].
#[derive(Debug, Clone)]
struct SideReads {
    inputs: super::entry_registers::EntryReads,
    left: Option<Box<super::left_registers::BodyLeft>>,
    may: super::may_read::MayRead,
    /// Which argument registers an ARM32 body reads.
    arguments: Option<Box<BodyReads>>,
    /// Whether the body was followed to its end and this lift models all of it.
    closed: bool,
}

/// Those of the lift `ir`.
fn side_reads(
    ir: &crate::ir::FunctionIr,
    complete: bool,
    convention: CallConvention,
    tail_jumps: &[u64],
    options: &BuildOptions,
) -> Option<SideReads> {
    let build = ssa_build::build(ir, options).ok()?;
    let reads = lifted_body_reads(ir, None, &build.function, convention, tail_jumps, complete);
    let arm32 = matches!(
        convention,
        CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp
    );
    let modeled = !arm32 || !unmodeled(ir);
    let arguments = arm32.then(|| Box::new(reads.clone()));
    // Behind an operation that is not modeled the stack pointer of ARM32 code
    // is not known, and a save on the stack looks like a read (`it eq` in
    // front of the `push` of a function that saves late).
    let mut inputs = reads.inputs;
    if !modeled {
        inputs.read &= !super::left_registers::preserved(convention);
    }
    Some(SideReads {
        arguments,
        closed: complete && modeled,
        inputs,
        left: reads.left,
        may: may_read_whole(ir, complete, &build.function, convention, tail_jumps),
    })
}

/// What the body of `function` may read, where all of it was followed and
/// modeled; everything elsewhere.
fn may_read_whole(
    ir: &crate::ir::FunctionIr,
    complete: bool,
    function: &Function,
    convention: CallConvention,
    tail_jumps: &[u64],
) -> super::may_read::MayRead {
    if !complete || unmodeled(ir) {
        return super::may_read::MayRead::default();
    }
    super::may_read::may_read(function, convention, tail_jumps)
}

/// `reads` with `side` in place of what its own lift showed, if there is one.
fn with_side(mut reads: BodyReads, side: Option<&SideReads>) -> BodyReads {
    if let Some(side) = side {
        reads.inputs.clone_from(&side.inputs);
        reads.left.clone_from(&side.left);
        reads.may.clone_from(&side.may);
        reads.today.clone_from(&side.arguments);
    }
    reads
}

/// Registers whose only uses are the low 32 bits read twice for a
/// self-zeroing XOR or SUB, including its corresponding flag computation.
/// The ordinary summary skips the binary operation but counts each
/// extract as a read. Construction counts all operands and terminators,
/// including duplicate operands. Require every use of the incoming value
/// to be one of these extracts and every use of an extract to be one of
/// these pairs. A store, another slice, a join or a forwarded register
/// therefore keeps the original answer.
fn zeroed_pe_arguments(function: &Function, reads: &BodyReads) -> u32 {
    use crate::ir::FlagRule;

    #[derive(Default, Copy, Clone)]
    struct Uses {
        incoming: u64,
        extracts: u64,
        low: u64,
        paired: u64,
        zeroed: bool,
    }
    let mut uses = [Uses::default(); 4];
    let index = |id| {
        let Op::LiveIn(var) = function.value(id).op else {
            return None;
        };
        let Variable::Register { root } = &function.vars[usize::from(var)].variable else {
            return None;
        };
        argument_registers(CallConvention::MicrosoftX64)
            .iter()
            .position(|reg| *reg == root)
    };
    let low = |id| match function.value(id).op {
        Op::Extract { lo: 0, v } if function.value(id).bits == 32 => Some(v),
        _ => None,
    };
    for (id, value) in function.values.iter().enumerate() {
        let (a, b, zeroed) = match value.op {
            Op::LiveIn(_) => {
                if let Some(i) = index(id as ValueId) {
                    uses[i].incoming += u64::from(value.uses);
                }
                continue;
            }
            Op::Extract { lo: 0, v } if value.bits == 32 => {
                if let Some(i) = index(v) {
                    uses[i].extracts += 1;
                    // An unused extraction might be a standalone read.
                    uses[i].low += u64::from(value.uses.max(1));
                }
                continue;
            }
            Op::Bin(BinaryOp::Xor | BinaryOp::Subtract, a, b) => (a, b, true),
            Op::Flags {
                rule: FlagRule::X86Logic,
                op: BinaryOp::Xor,
                a,
                b,
                prev: None,
            }
            | Op::Flags {
                rule: FlagRule::X86Subtract,
                op: BinaryOp::Subtract,
                a,
                b,
                prev: None,
            } => (a, b, false),
            _ => continue,
        };
        if let Some(input) = low(a)
            && low(b) == Some(input)
            && let Some(i) = index(input)
        {
            uses[i].paired += 2;
            uses[i].zeroed |= zeroed;
        }
    }
    let mut mask = 0;
    for (i, counts) in uses.iter().enumerate() {
        // Removing a high position can hide lower positions too. A
        // whole-register return alias, for example, is absent from
        // body_reads but is still counted by the SSA return terminator.
        if counts.incoming != 0 && reads.direct & (1 << i) == 0 {
            return 0;
        }
        if counts.zeroed && counts.incoming == counts.extracts && counts.low == counts.paired {
            mask |= 1 << i;
        }
    }
    mask
}

/// Shortening a forwarded call could also hide a lower argument of a
/// wrapper. Follow just one direct Microsoft x64 call, with no alternate
/// exits or unknown uses. Each register the wrapper does not already
/// count must be unused or passed exactly once, unchanged as itself.
fn transparent_pe_wrapper(function: &Function, reads: &BodyReads) -> bool {
    let [(destination, _)] = reads.forwarded.as_slice() else {
        return false;
    };
    let mut calls = function.values.iter().filter_map(|value| match &value.op {
        Op::Call(site) => Some(site),
        _ => None,
    });
    let Some(site) = calls.next() else {
        return false;
    };
    if calls.next().is_some()
        || site.convention != Some(CallConvention::MicrosoftX64)
        || site.target
            != (Target::Direct {
                address: *destination,
            })
    {
        return false;
    }
    let registers = argument_registers(CallConvention::MicrosoftX64);
    for (id, value) in function.values.iter().enumerate() {
        let Op::LiveIn(var) = value.op else { continue };
        if value.uses == 0 {
            continue;
        }
        let Some(i) = registers.iter().position(|root| function.var_is(var, root)) else {
            continue;
        };
        if reads.direct & (1 << i) == 0
            && (value.uses != 1
                || !site
                    .args
                    .iter()
                    .any(|arg| arg.loc == ArgLoc::Register(var) && arg.value == id as ValueId))
        {
            return false;
        }
    }
    true
}

/// An integer mask cannot establish the last position when floating
/// registers or incoming stack slots participate. The stack summary is
/// a lower bound. Keep the old count for accesses in a stack-using
/// function even beyond its tracked range or through an unresolved alias.
fn pe_register_arguments_only(function: &Function, reads: &BodyReads) -> bool {
    if reads.stack != 0
        || !reads.stack_forwarded.is_empty()
        || reads.stack_widths.bytes.iter().any(|&width| width != 0)
    {
        return false;
    }
    let mut stack = false;
    for var in &function.vars {
        if let Variable::Register { root } = &var.variable {
            if ssa_build::MICROSOFT_X64_FLOAT_ARGUMENTS.contains(&root.as_str()) {
                return false;
            }
            stack |= root == "rsp";
        }
    }
    !stack
        || !function.values.iter().any(|value| {
            matches!(
                value.op,
                Op::Load { .. } | Op::Store { .. } | Op::Intrinsic { .. }
            )
        })
}

#[derive(Default)]
struct PeProof {
    zeroed: u32,
    transparent: bool,
}

/// The reads of one lift of a body and their exactness ([`analyze`]);
/// `None` when the function cannot be built.
fn plain_reads(
    ir: &crate::ir::FunctionIr,
    current: Option<&crate::ir::FunctionIr>,
    complete: bool,
    convention: CallConvention,
    tail_jumps: &[u64],
    options: &BuildOptions,
    proof: Option<&mut PeProof>,
) -> Option<BodyReads> {
    let lifted = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .all(|instruction| instruction.status == crate::ir::LiftStatus::Exact);
    let build = ssa_build::build(ir, options).ok()?;
    let function = &build.function;
    let mut reads = lifted_body_reads(ir, current, function, convention, tail_jumps, complete);
    reads.exact = complete && lifted && !reads_may_escape(&build.function, convention, tail_jumps);
    reads.may = may_read_whole(ir, complete, &build.function, convention, tail_jumps);
    reads.opaque = unmodeled(ir);
    if let Some(proof) = proof
        && convention == CallConvention::MicrosoftX64
        && pe_register_arguments_only(&build.function, &reads)
        && build.function.unknown_count() == 0
        && build.function.blocks.iter().all(|block| {
            matches!(
                block.term,
                Terminator::Jump(_) | Terminator::Branch { .. } | Terminator::Return { .. }
            )
        })
    {
        if reads.exact
            && reads.direct != 0
            && reads.forwarded.is_empty()
            && build.function.issues.is_empty()
        {
            proof.zeroed = zeroed_pe_arguments(&build.function, &reads);
        } else if !reads.forwarded.is_empty()
            && build.function.issues.iter().all(|issue| {
                matches!(
                    issue.kind,
                    IssueKind::SourcePartial | IssueKind::InferredCallAbi
                )
            })
            && ir
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .all(|insn| {
                    insn.status == crate::ir::LiftStatus::Exact
                        || matches!(
                            insn.effects.as_slice(),
                            [Effect::AbiCall {
                                convention: CallConvention::MicrosoftX64,
                                target: crate::ir::ControlTarget::Direct { .. },
                                go_evidence: None,
                                ..
                            }]
                        )
                })
        {
            proof.transparent = transparent_pe_wrapper(&build.function, &reads);
        }
    }
    Some(reads)
}

/// The argument reads of the function at `entry`, as [`analyze`] finds
/// them, when its body is closed: its traversal visited every reachable
/// edge within the bounds (`AnalysisStatus::Complete`) and every one of its
/// instructions is modeled, the x87 register-clearing runs (`x87`)
/// included. `None` otherwise: an unmodeled instruction may read any
/// argument register, and a traversal cut short may miss a read. Asked
/// only by the valid-C layer (`closed_argument_reads`).
pub fn analyze_closed(image: &Image, entry: u64, convention: CallConvention) -> Option<ClosedBody> {
    analyze_pair(image, entry, convention, false)
        .1
        .map(CachedBody::original)
}

/// A closed body ([`analyze_closed`]): the reads of a body of the image's
/// own code, or an import thunk, whose reads are its import's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosedBody {
    Body(BodyReads),
    Thunk,
}

/// The PE proof distinguishes a wrapper from a terminal answer. The
/// public, unlayered summary is identical for both kinds of body.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CachedBody {
    Body(BodyReads),
    Wrapper(BodyReads),
    Thunk,
}

impl CachedBody {
    fn original(self) -> ClosedBody {
        match self {
            Self::Body(reads) | Self::Wrapper(reads) => ClosedBody::Body(reads),
            Self::Thunk => ClosedBody::Thunk,
        }
    }
}

/// A closed answer as [`StoredReads`] keeps it.
enum KeptClosed {
    /// The body is not closed.
    Open,
    /// It is what [`analyze`] gives, as for most functions.
    Plain,
    Other(Box<CachedBody>),
}

impl KeptClosed {
    fn of(closed: Option<&CachedBody>, plain: Option<&BodyReads>) -> Self {
        match closed {
            None => Self::Open,
            Some(CachedBody::Body(reads)) if Some(reads) == plain => Self::Plain,
            Some(other) => Self::Other(Box::new(other.clone())),
        }
    }
}

/// [`analyze`] and [`analyze_closed`] of one function from one traversal
/// and lift: the closed answer is the plain one when nothing needed
/// modeling, and is built again only over a modeled x87 clearing run.
fn analyze_pair(
    image: &Image,
    entry: u64,
    convention: CallConvention,
    pe_zeroed: bool,
) -> (Option<BodyReads>, Option<CachedBody>) {
    let Some(profile) = super::profile::profile(super::profile::NATIVE_HIR_PROFILE) else {
        return (None, None);
    };
    let profile_of = pinned_analysis_profile(image);
    let code = crate::analysis::analyze_callee_code(image, entry, LIMITS, profile_of);
    let Ok(mut code) = code else {
        return (None, None);
    };
    let complete = code.to_lift().status == crate::analysis::AnalysisStatus::Complete;
    // An import thunk reads what its import reads, which is not this
    // image's code (its traversal stops at its jump): the walk asks the
    // import's prototype (`resolve_closed`).
    let thunk = !complete && is_import_thunk(&mut code);
    let graph = code.to_lift();
    let ir = crate::ir::lift_function_for_schema_x1(
        graph,
        profile.ir_schema,
        image.uses_arm64e_x1_decoder(),
    );
    let layered = thumb_coprocessor_ir(graph, profile.ir_schema);
    let current = arm32_current_ir(graph, &ir, convention);
    let tail_jumps = super::pipeline::GraphSideInfo::tail_jumps_of(graph);
    let x86 = super::x87::is_x86(&graph.architecture);
    drop(code);
    let options = BuildOptions {
        work_budget: WORK_BUDGET,
        call_results: true,
        ..BuildOptions::default()
    };
    let read = |ir: &crate::ir::FunctionIr| {
        ssa_build::build(ir, &options).ok().map(|build| {
            lifted_body_reads(ir, None, &build.function, convention, &tail_jumps, complete)
        })
    };
    let current = current.as_ref();
    let side = current.and_then(|ir| side_reads(ir, complete, convention, &tail_jumps, &options));
    // The plain answer is the one `analyze` gives, its exactness included:
    // `StoredReads::closed_body` keeps it for `StoredReads::body`, so an
    // AAPCS32 caller's question (`argument_reads`) gets the same answer
    // whichever question about the callee came first.
    let mut proof = PeProof::default();
    let plain = plain_reads(
        &ir,
        current,
        complete,
        convention,
        &tail_jumps,
        &options,
        (complete
            && pe_zeroed
            && image.info.format == "pe"
            && image.info.architecture == "x86_64"
            && matches!(image.pe_hybrid_status(), Ok(None)))
        .then_some(&mut proof),
    )
    .map(|reads| {
        let mut reads = with_side(reads, side.as_ref());
        reads.thumb_coprocessors = layered
            .map(|ir| {
                let layered = plain_reads(
                    &ir,
                    current,
                    complete,
                    convention,
                    &tail_jumps,
                    &options,
                    None,
                );
                with_side(layered.unwrap_or_default(), side.as_ref())
            })
            .filter(|layered| *layered != reads)
            .map(Box::new);
        reads
    });
    if thunk {
        return (plain, Some(CachedBody::Thunk));
    }
    if !complete {
        return (plain, None);
    }
    if !unmodeled(&ir) {
        // Keep the lower bound and all older profiles unchanged.
        let closed = plain.clone().map(|mut reads| {
            reads.direct &= !proof.zeroed;
            reads.taken &= !proof.zeroed;
            if proof.transparent {
                CachedBody::Wrapper(reads)
            } else {
                CachedBody::Body(reads)
            }
        });
        return (plain, closed);
    }
    if !x86 {
        return (plain, None);
    }
    let mut modeled = ir;
    if super::x87::model_clearing(&mut modeled) == 0 || unmodeled(&modeled) {
        return (plain, None);
    }
    let closed = read(&modeled).map(CachedBody::Body);
    (plain, closed)
}

/// What the body at `entry` does with the X8 it is called with
/// (`result_addresses`), as `ask` reads it off the lifted body and whether
/// its graph is complete.
fn result_address_code<T>(
    image: &Image,
    entry: u64,
    limits: Limits,
    analysis: crate::analysis::AnalysisProfile,
    lifted: &LiftedCallees,
    ask: impl FnOnce(&crate::ir::FunctionIr, bool) -> result_addresses::OwnCode<T>,
) -> result_addresses::OwnCode<T> {
    let Some(read) = lifted.read(image, entry, None, limits, analysis) else {
        return result_addresses::OwnCode::Unsettled(Vec::new());
    };
    let mut ir = Cow::Borrowed(&read.ir);
    leave_at_own_stubs(image, &mut ir);
    ask(&ir, read.whole())
}

#[cfg(test)]
std::thread_local! {
    /// The bodies [`side_body`] read on this thread.
    pub(super) static SIDE_BODIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Whether `StoredReads::side_answer_of_bodies` goes by the bodies alone.
    pub(super) static SIDE_BODIES_ALONE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// What the body at `entry` does with the registers beside its arguments, as
/// `analysis` and the lift of today show it.
fn side_body(
    image: &Image,
    entry: u64,
    convention: CallConvention,
    analysis: crate::analysis::AnalysisProfile,
    lifted: &LiftedCallees,
) -> Option<SideReads> {
    #[cfg(test)]
    SIDE_BODIES.with(|count| count.set(count.get() + 1));
    let read = lifted.read(image, entry, None, LIMITS, analysis)?;
    side_reads(
        &read.ir,
        read.whole(),
        convention,
        &super::pipeline::GraphSideInfo::tail_jumps_of(read.graph()),
        &super::pipeline::build_options(read.profile),
    )
}

/// Ends a body where it jumps to the PLT stub of a function of the same file.
/// The analysis follows that jump into the stub, which goes on through a
/// register; the question is one for the function the stub stands for.
fn leave_at_own_stubs(image: &Image, ir: &mut Cow<'_, crate::ir::FunctionIr>) {
    let is_stub = |start: u64| {
        crate::analysis::plt_own_definition(image, start)
            .is_some_and(|definition| !definition.ifunc)
    };
    let starts = ir.blocks.iter().map(|block| block.start);
    let stubs: Vec<u64> = starts
        .filter(|&start| start != ir.entry && is_stub(start))
        .collect();
    if stubs.is_empty() {
        return;
    }
    let ir = ir.to_mut();
    ir.blocks.retain(|block| !stubs.contains(&block.start));
    for block in &mut ir.blocks {
        block.successors.retain(|next| !stubs.contains(next));
    }
}

/// The code of `image`, for a look at callees under one analyzer.
struct CalleeWords<'a> {
    reads: &'a StoredReads,
    image: &'a Image,
    analysis: crate::analysis::AnalysisProfile,
}

impl CalleeWords<'_> {
    fn answers(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<(u64, crate::analysis::AnalysisProfile), bool>> {
        let held = self.reads.never_kept.lock();
        held.unwrap_or_else(|error| error.into_inner())
    }
}

impl super::never_kept::Code for CalleeWords<'_> {
    fn read<'b>(&self, address: u64, buffer: &'b mut [u8]) -> Option<&'b [u8]> {
        self.image.read_code_into(address, buffer).ok()
    }

    fn entered(&self, target: u64) -> u64 {
        match crate::analysis::plt_own_definition(self.image, target) {
            Some(definition) if !definition.ifunc => definition.address,
            _ => target,
        }
    }

    fn known(&self, entry: u64) -> Option<bool> {
        self.answers().get(&(entry, self.analysis)).copied()
    }

    fn remember(&self, entry: u64, never: bool) {
        // An answer that a failed read cut short is `false`, which says nothing.
        keep(
            &mut self.answers(),
            MAX_CACHED,
            (entry, self.analysis),
            never,
        );
    }
}

/// Reads the words of the AArch64 code of `image`.
fn a64_word(image: &Image) -> impl Fn(u64) -> Option<u32> + '_ {
    |address| {
        let mut bytes = [0; 4];
        let read = image.read_code_into(address, &mut bytes).ok()?;
        Some(u32::from_le_bytes(read.try_into().ok()?))
    }
}

/// What the body at `entry`, code in `mode`, does with the second integer
/// result register (`second_registers`). An import thunk leaves the image.
/// The analysis refuses an entry whose symbols name another mode. `is_start`
/// says whether the file names or calls a function there.
fn second_register_code(
    image: &Image,
    (entry, mode): ArmEntry,
    analysis: crate::analysis::AnalysisProfile,
    is_start: impl Fn(ArmEntry) -> bool,
) -> Own {
    if is_arm32_plt_entry(image, entry) {
        return OwnCode::GivenUp.into();
    }
    // The way on from a stub the linker put between a branch and its target.
    // It is not known where the file names another mode there, or where the
    // loader changes the stub.
    let stub = |address: u64| {
        let mut buffer = [0; 20];
        let code = image.read_code_into(address, &mut buffer).ok()?;
        let stub = crate::arm32::veneer(mode, code, address)?;
        let named = crate::analysis::observed_arm_mode_with(image, address, true);
        let known = image.arm32_location(address) != Some(crate::arm32::ArmLocation::Data)
            && named.is_none_or(|named| named == mode)
            && image.arm32_code_is_final(address, address + stub.length);
        Some(if known {
            OwnCode::Hands(vec![stub.target])
        } else {
            OwnCode::Unsettled
        })
    };
    if let Some(code) = stub(entry) {
        return code.into();
    }
    let graph =
        crate::analysis::analyze_function_with_profile(image, entry, LIMITS, analysis, Some(mode));
    let Ok(graph) = graph else {
        return OwnCode::Unsettled.into();
    };
    let complete = graph.status == crate::analysis::AnalysisStatus::Complete;
    let mut code = crate::analysis::CalleeCode::from(graph);
    let thunk = !complete && is_import_thunk(&mut code);
    let graph = code.to_lift();
    // A tail call of an import, or a thunk the linker puts before a PLT entry
    // of the other instruction set, goes on into the entry here: no table
    // says that a function ends before it. One way into an import is enough,
    // whatever the rest of the body does: a compiler counts every call the
    // body can make, so no caller relies on R1 behind such a function.
    let leaves = || {
        let mut blocks = graph.blocks.iter();
        blocks.any(|block| is_arm32_plt_entry(image, block.start))
    };
    if thunk || !complete && leaves() {
        return OwnCode::GivenUp.into();
    }
    // A `b` to a function in the other instruction set goes to a stub, and no
    // table says that the function ends before it. A target that nothing
    // names or calls may be a part of a function, or no code at all.
    let whole = complete
        || open_only_at(graph, |address| match stub(address) {
            Some(OwnCode::Hands(next)) => next.into_iter().all(&is_start),
            _ => false,
        });
    let profile = super::profile::for_graph(super::profile::current(), graph);
    let ir = crate::ir::lift_function_for_profile(graph, profile);
    let own = |register| second_registers::own_code(&ir, register, whole, mode, stub);
    Own {
        code: own(second_registers::REGISTER),
        first: own(second_registers::FIRST),
        passes_to: second_registers::passes_to(&ir, whole, mode, stub),
        on_first: second_registers::on_first(&ir, mode, stub),
    }
}

/// Whether the jumps that end the blocks a linker's stub begins, by `is_stub`,
/// are all that keeps a graph from being complete. Every reason for a partial
/// graph is a warning.
fn open_only_at(graph: &crate::analysis::FunctionGraph, is_stub: impl Fn(u64) -> bool) -> bool {
    let jump = |warning: &String| {
        let address = warning.strip_prefix("unresolved indirect branch at 0x")?;
        u64::from_str_radix(address, 16).ok()
    };
    let Some(jumps) = graph.warnings.iter().map(jump).collect::<Option<Vec<_>>>() else {
        return false;
    };
    let explained = |address: u64| {
        let ends = |block: &&crate::analysis::Block| {
            let last = block.instructions.last();
            last.is_some_and(|last| last.address == address)
        };
        let block = graph.blocks.iter().find(ends);
        block.is_some_and(|block| is_stub(block.start))
    };
    !jumps.is_empty() && jumps.into_iter().all(explained)
}

/// Whether the code at `entry` is a PLT entry as the ARM linkers write it,
/// with or without the change from Thumb in front. Its graph is partial,
/// because the jump goes through the import's slot.
pub(super) fn is_arm32_plt_entry(image: &Image, entry: u64) -> bool {
    let mut buffer = [0; 20];
    image
        .read_code_into(entry, &mut buffer)
        .is_ok_and(is_arm32_plt_code)
}

fn is_arm32_plt_code(bytes: &[u8]) -> bool {
    let mut words: Vec<u32> = bytes
        .chunks_exact(4)
        .map(|word| u32::from_le_bytes(word.try_into().expect("four bytes")))
        .collect();
    // `bx pc`, then `b .-2` or `nop`, which never runs.
    if matches!(words.first(), Some(0xe7fd_4778 | 0x46c0_4778)) {
        words.remove(0);
    }
    match words.as_slice() {
        // `ldr ip, [pc, #4]; add ip, ip, pc; ldr pc, [ip]` (LLD, far slots).
        [0xe59f_c004, 0xe08c_c00f, 0xe59c_f000, ..] => true,
        // `add ip, pc, #a; add ip, ip, #b; ldr pc, [ip, #c]!`, or with
        // another `add` (GNU ld, far slots).
        [first, rest @ ..] if first & 0xffff_f000 == 0xe28f_c000 => {
            let adds = rest
                .iter()
                .take_while(|word| *word & 0xffff_f000 == 0xe28c_c000)
                .count();
            (1..=2).contains(&adds)
                && rest
                    .get(adds)
                    .is_some_and(|word| word & 0xffff_f000 == 0xe5bc_f000)
        }
        _ => false,
    }
}

/// Whether the lift has an instruction it does not model.
fn unmodeled(ir: &crate::ir::FunctionIr) -> bool {
    ir.blocks.iter().any(|block| {
        block.instructions.iter().any(|insn| {
            insn.effects.iter().any(|effect| {
                matches!(effect, Effect::Opaque { .. } | Effect::BoundedOpaque { .. })
            })
        })
    })
}

/// Whether a graph is an import thunk: one block of at most a branch
/// target marker and padding before a jump through a memory slot (a PLT
/// entry, a PE import thunk).
fn is_import_thunk(code: &mut crate::analysis::CalleeCode) -> bool {
    let Some(block) = code.only_block() else {
        return false;
    };
    let Some((jump, before)) = block.instructions.split_last() else {
        return false;
    };
    let text = jump.text.strip_prefix("bnd ").unwrap_or(&jump.text);
    text.starts_with("jmp ")
        && text.contains('[')
        && before
            .iter()
            .all(|insn| matches!(insn.text.as_str(), "endbr64" | "endbr32" | "nop"))
}

/// The argument registers the functions of one stored binary read, opened
/// lazily from the store and remembered for the process.
pub struct StoredReads {
    root: PathBuf,
    binary_id: String,
    snapshot: Option<OwnedSnapshot>,
    image: OnceLock<Option<Box<Image>>>,
    bodies: Mutex<HashMap<(u64, Discriminant<CallConvention>), Option<BodyReads>>>,
    /// Callee signatures (the callee-types layer), by entry and profile,
    /// apart for each analyzer they were read under
    /// ([`signature_partition`]).
    signatures: Mutex<Partitions>,
    /// The image's caller index (the return-types layer), built on first
    /// use; `Some(None)` when the image has none.
    callers: Mutex<Option<Option<Arc<CallerIndex>>>>,
    /// Unread-result answers (the return-types layer), by entry.
    unread: Mutex<HashMap<u64, Option<Arc<UnreadResult>>>>,
    /// The image's AArch64 call index (the pair-results layer), built on
    /// first use; `Some(None)` when the image has none.
    a64_callers: Mutex<Option<Option<Arc<A64Callers>>>>,
    /// The code addresses the AArch64 Mach-O image hands out other than by
    /// a direct call (`pair_results::A64Taken`), built on first use;
    /// `Some(None)` when the image has none.
    a64_taken: Mutex<Option<Option<Arc<A64Taken>>>>,
    /// Second-result answers (the pair-results layer), by entry.
    second: Mutex<HashMap<u64, Option<Arc<SecondResult>>>>,
    /// What bodies read of their vector argument registers
    /// (`arm_vectors::of_callee`), by entry and the analyzer they were read
    /// with ([`vector_analysis_profile`]); an image has one convention for
    /// them, and Go's beside it.
    vectors: Mutex<VectorBodies>,
    /// [`Self::vector_argument_reads`] of the functions asked about, which a
    /// function asks at every call: by the same key, and whether imports
    /// have declarations.
    vector_answers: Mutex<HashMap<(VectorKey, bool), super::arm_vectors::Reads>>,
    /// Which functions pass floating-point values.
    float_callees: Mutex<HashMap<VectorKey, bool>>,
    /// What the instructions of functions say of that (`float_look`).
    /// Go's convention has its own.
    looks: [Mutex<super::float_look::Looks>; 2],
    /// Whether the instructions of a function read one of the arguments in a
    /// mask (`first_reads`).
    first_reads: Mutex<super::id_hash::InputMap<(u64, Discriminant<CallConvention>, u8), bool>>,
    /// Closed bodies (the valid-C layer, `analyze_closed`), by entry and
    /// convention and the PE x64 zeroing rule used by the querying plan.
    closed: Mutex<HashMap<(u64, Discriminant<CallConvention>, bool), KeptClosed>>,
    /// What each body does with the second integer result register
    /// (`second_registers`), by entry and analyzer
    /// ([`question_analysis_profile`]).
    second_registers: Mutex<HashMap<SecondRegisterKey, Own>>,
    /// What a function leaves there with all it runs, as every call of it asks,
    /// by the convention as well.
    second_answers: Mutex<HashMap<SecondAnswerKey, SecondRegister>>,
    /// The same answers where a caller may hand the result on (the
    /// source-structure layer), by entry.
    unread_handed_on: Mutex<HashMap<u64, Option<Arc<UnreadResult>>>>,
    /// What each AArch64 body does by itself with the X8 it is called with
    /// (`result_addresses`), by entry and analyzer
    /// ([`question_analysis_profile`]).
    x8_code: Mutex<HashMap<X8CodeKey, result_addresses::OwnCode>>,
    /// Whether each such body stores through the address it gets in a
    /// register, by the register's number as well.
    x8_stores: Mutex<HashMap<X8StoresKey, result_addresses::OwnCode<(u64, u8)>>>,
    /// The answers those bodies give together, each for the function it was
    /// asked about alone: where a chain of bodies ends at a bound depends on
    /// the one it starts from.
    x8_answers: Mutex<HashMap<(u64, crate::analysis::AnalysisProfile), Answer>>,
    /// What a body does with the registers beside its arguments, where the
    /// bodies above say that it does something ([`side_body`]).
    side_bodies: Mutex<HashMap<SideKey, Option<SideReads>>>,
    /// The bodies of [`Self::body_today`].
    today_bodies: Mutex<HashMap<SideKey, Option<BodyReads>>>,
    /// What bodies show of their arguments for certain, and the answers of
    /// [`Self::list_reads`], by the function and the analyzer.
    shown_arguments: Mutex<HashMap<ShownKey, Option<Shown>>>,
    list_answers: Mutex<HashMap<ShownKey, Option<u32>>>,
    /// The answers of `a64_first_look::may_read`, by the function.
    first_looks: Mutex<HashMap<u64, u8>>,
    /// The answers those bodies give together ([`StoredReads::side_registers`]).
    side_answers: Mutex<HashMap<SideKey, Option<super::entry_registers::SideRegisters>>>,
    /// The answers of [`Self::stack_arguments_end`].
    stack_ends: Mutex<HashMap<SideKey, Option<u8>>>,
    /// The functions of an AArch64 image whose X0 a caller may read, built on
    /// first use; `None` inside when that cannot be told.
    a64_results: Mutex<Option<Option<Arc<ResultsRead>>>>,
    /// What functions leave in the floating-point result registers, by their
    /// own code (`return_uses::float_results`).
    handed_on_floats: super::return_uses::float_results::Known,
    /// The functions these questions read last, as they are lifted.
    lifted: LiftedCallees,
    /// The direct branches of an image on a CPU without a caller index.
    branches: OnceLock<Option<super::return_uses::float_results::Branches>>,
    /// The direct calls of a 32-bit image, for what a caller does with the
    /// second half of a result.
    direct_calls: OnceLock<Option<super::return_uses::second_half::DirectCalls>>,
    /// Whether the image holds no code of the Go compiler
    /// (`Image::holds_no_go`).
    no_go: OnceLock<bool>,
    /// The answers of [`Self::left_by`] and of the bodies it reads.
    left_answers: Mutex<HashMap<LeftKey, Left>>,
    /// Whether a function is known not to leave the register of its result as it
    /// is ([`Self::never_keeps_result`]).
    never_kept: Mutex<HashMap<(u64, crate::analysis::AnalysisProfile), bool>>,
    /// Whether a function leaves a register as it is ([`Self::keeps_registers`]).
    register_answers: Mutex<HashMap<(u64, &'static str, crate::analysis::AnalysisProfile), bool>>,
    left_bodies: Mutex<HashMap<LeftKey, LeftBody>>,
    /// The profiles signatures were asked under, in the order first asked.
    asked: Mutex<Vec<ProfileId>>,
    /// The image's ARM32 direct-call index (the called-starts layer),
    /// built on first use; `Some(None)` when the image has none.
    arm32_calls: Mutex<Option<Option<Arc<super::arm32_calls::Arm32Calls>>>>,
    /// What the direct callers of the image's Thumb functions put in their
    /// argument registers (the caller-widths layer), built on first use.
    arm32_caller_widths: Mutex<Option<Option<Arc<super::arm32_caller_widths::CallerWidths>>>>,
    /// Starts inferred by the ARM32 ELF discovery from direct tail jumps,
    /// sorted by address. The query is used only by the tail-entry layer.
    arm32_tail_entries: Mutex<Option<Vec<(u64, crate::arm32::ArmMode)>>>,
    /// The image's unwind rows (the unwind-parts layer), read on first
    /// use; `Some(None)` when the image has none this layer reads.
    unwind: Mutex<Option<Option<Arc<super::unwind_parts::UnwindIndex>>>>,
    /// The addresses the image exports (the call-boundaries layer,
    /// `Image::exported_entries`), read on first use; `Some(None)` when
    /// the tables could not be read whole.
    exports: Mutex<Option<Option<Arc<Vec<u64>>>>>,
}

/// The key of [`StoredReads::left_answers`] and [`StoredReads::left_bodies`]:
/// the entry, the analyzer, and whether the functions that the headers of a
/// runtime declare without a result count as such.
type LeftKey = (u64, crate::analysis::AnalysisProfile, bool);

/// The key of [`StoredReads::x8_code`].
type X8CodeKey = (u64, crate::analysis::AnalysisProfile, bool);

/// The key of [`StoredReads::x8_stores`].
type X8StoresKey = (u64, crate::analysis::AnalysisProfile, u8);

/// The key of [`StoredReads::second_registers`].
type SecondRegisterKey = (ArmEntry, crate::analysis::AnalysisProfile);

/// The key of [`StoredReads::second_answers`].
type SecondAnswerKey = (SecondRegisterKey, Discriminant<CallConvention>);

/// The key of [`StoredReads::shown_arguments`] and [`StoredReads::list_answers`].
type ShownKey = (u64, crate::analysis::AnalysisProfile);

/// The key of [`StoredReads::side_bodies`], [`StoredReads::side_answers`] and
/// [`StoredReads::stack_ends`].
type SideKey = (
    u64,
    Discriminant<CallConvention>,
    crate::analysis::AnalysisProfile,
);

/// Profiles whose answers a reader keeps as bits (see [`Signatures`]).
const PROFILE_BITS: usize = 64;

/// The callee signatures one reader holds, by entry and profile. A function
/// whose own sweep run answers the read publishes its answer under every
/// profile a caller asks it under (`pipeline::SignatureFork`), and those
/// are mostly one answer: each function keeps each answer once, with the
/// set of profiles it answers for, as bits over the reader's asked
/// profiles (`StoredReads::asked`, which only grows). A profile past the
/// first [`PROFILE_BITS`] asked keeps its answers by id.
/// A partition of [`StoredReads::signatures`] ([`signature_partition`]).
type SignaturePartition = Option<Discriminant<crate::analysis::AnalysisProfile>>;
/// An entry, whether it is read under Go's convention, and the analyzer.
type VectorKey = (u64, bool, SignaturePartition);
type VectorBodies = HashMap<VectorKey, Option<Arc<super::arm_vectors::Flow>>>;

/// The partitions of [`StoredReads::signatures`]: nearly always one (a
/// sweep's plan analyzer, or `Current`), so a list, not a map.
#[derive(Default)]
struct Partitions {
    held: Vec<(SignaturePartition, Signatures)>,
    /// The number of answers past which [`StoredReads::forget_signatures`]
    /// looks through them again.
    looked_through_at: usize,
}

impl Partitions {
    fn get(&self, partition: SignaturePartition) -> Option<&Signatures> {
        self.held
            .iter()
            .find(|(held, _)| *held == partition)
            .map(|(_, signatures)| signatures)
    }

    fn entry(&mut self, partition: SignaturePartition) -> &mut Signatures {
        let at = match self.held.iter().position(|(held, _)| *held == partition) {
            Some(at) => at,
            None => {
                self.held.push((partition, Signatures::default()));
                self.held.len() - 1
            }
        };
        &mut self.held[at].1
    }

    /// Drop some when they hold [`MAX_CACHED`] answers, as [`keep`] does.
    fn make_room(&mut self) {
        if self.len() >= MAX_CACHED {
            for (_, signatures) in &mut self.held {
                make_room(&mut signatures.by_entry);
                make_room(&mut signatures.by_id);
            }
        }
    }

    /// Functions and profiles past the bits with answers, in all of them.
    fn len(&self) -> usize {
        self.held
            .iter()
            .map(|(_, signatures)| signatures.len())
            .sum()
    }
}

#[derive(Default)]
struct Signatures {
    by_entry: HashMap<u64, smallvec::SmallVec<[(u64, Option<Arc<BodySignature>>); 1]>>,
    by_id: HashMap<(u64, ProfileId), Option<Arc<BodySignature>>>,
}

impl Signatures {
    /// The answer for the function at `entry` under the profile with the
    /// id `profile`, whose bit is `bit` (none past [`PROFILE_BITS`]).
    fn get(
        &self,
        entry: u64,
        profile: ProfileId,
        bit: Option<u64>,
    ) -> Option<&Option<Arc<BodySignature>>> {
        match bit {
            Some(bit) => self
                .by_entry
                .get(&entry)?
                .iter()
                .find(|(profiles, _)| profiles & bit != 0)
                .map(|(_, answer)| answer),
            None => self.by_id.get(&(entry, profile)),
        }
    }

    /// Functions and profiles past the bits with answers.
    fn len(&self) -> usize {
        self.by_entry.len() + self.by_id.len()
    }

    /// Keep `answer` for the function at `entry` under each of `profiles`
    /// (id and bit) that has no answer yet.
    fn insert(
        &mut self,
        entry: u64,
        profiles: &[(ProfileId, Option<u64>)],
        answer: &Option<Arc<BodySignature>>,
    ) {
        let mut bits = 0u64;
        for &(profile, bit) in profiles {
            match bit {
                Some(bit) => bits |= bit,
                None => {
                    self.by_id
                        .entry((entry, profile))
                        .or_insert_with(|| answer.clone());
                }
            }
        }
        if bits == 0 {
            return;
        }
        let answers = self.by_entry.entry(entry).or_default();
        for (profiles, _) in answers.iter() {
            bits &= !*profiles;
        }
        if bits == 0 {
            return;
        }
        let same = |held: &Option<Arc<BodySignature>>| match (held, answer) {
            (Some(held), Some(answer)) => Arc::ptr_eq(held, answer),
            (None, None) => true,
            _ => false,
        };
        match answers.iter_mut().find(|(_, held)| same(held)) {
            Some((profiles, _)) => *profiles |= bits,
            None => answers.push((bits, answer.clone())),
        }
    }
}

impl fmt::Debug for StoredReads {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredReads")
            .field("binary_id", &self.binary_id)
            .finish_non_exhaustive()
    }
}

impl StoredReads {
    pub fn new(root: PathBuf, binary_id: String) -> Self {
        Self {
            root,
            binary_id,
            snapshot: None,
            image: OnceLock::new(),
            bodies: Mutex::new(HashMap::new()),
            signatures: Mutex::new(Partitions::default()),
            callers: Mutex::new(None),
            unread: Mutex::new(HashMap::new()),
            a64_callers: Mutex::new(None),
            a64_taken: Mutex::new(None),
            second: Mutex::new(HashMap::new()),
            vectors: Mutex::new(HashMap::new()),
            vector_answers: Mutex::new(HashMap::new()),
            float_callees: Mutex::default(),
            looks: Default::default(),
            first_reads: Default::default(),
            closed: Mutex::new(HashMap::new()),
            second_registers: Mutex::new(HashMap::new()),
            second_answers: Mutex::new(HashMap::new()),
            unread_handed_on: Mutex::new(HashMap::new()),
            x8_code: Mutex::new(HashMap::new()),
            x8_stores: Mutex::new(HashMap::new()),
            x8_answers: Mutex::new(HashMap::new()),
            side_bodies: Mutex::new(HashMap::new()),
            today_bodies: Mutex::new(HashMap::new()),
            shown_arguments: Mutex::new(HashMap::new()),
            list_answers: Mutex::new(HashMap::new()),
            first_looks: Mutex::new(HashMap::new()),
            side_answers: Mutex::new(HashMap::new()),
            stack_ends: Default::default(),
            a64_results: Mutex::new(None),
            handed_on_floats: Default::default(),
            lifted: Default::default(),
            branches: OnceLock::new(),
            direct_calls: OnceLock::new(),
            no_go: OnceLock::new(),
            left_answers: Mutex::new(HashMap::new()),
            never_kept: Mutex::new(HashMap::new()),
            register_answers: Mutex::new(HashMap::new()),
            left_bodies: Mutex::new(HashMap::new()),
            asked: Mutex::new(Vec::new()),
            arm32_calls: Mutex::new(None),
            arm32_caller_widths: Mutex::new(None),
            arm32_tail_entries: Mutex::new(None),
            unwind: Mutex::new(None),
            exports: Mutex::new(None),
        }
    }

    /// Set the input before publishing this private reader to sweep workers.
    pub(super) fn use_owned_snapshot(&mut self, snapshot: OwnedSnapshot) {
        self.snapshot = Some(snapshot);
    }

    pub(super) fn image(&self) -> Option<&Image> {
        self.image
            .get_or_init(|| {
                if let Some(snapshot) = &self.snapshot {
                    return snapshot.open().ok().map(Box::new);
                }
                match crate::lookup::open_image_in_store(&self.root, &self.binary_id) {
                    Ok(crate::lookup::OpenedImage::Image(image)) => Some(image),
                    _ => None,
                }
            })
            .as_deref()
    }

    fn body(&self, entry: u64, convention: CallConvention) -> Option<BodyReads> {
        for_caller(self.cached_body(entry, convention))
    }

    /// The reads of the body at `entry` as [`analyze`] gives them, read
    /// once per process: both lifts of a Thumb body that holds a word of
    /// the coprocessor space ([`BodyReads::thumb_coprocessors`]).
    fn cached_body(&self, entry: u64, convention: CallConvention) -> Option<BodyReads> {
        let key = (entry, std::mem::discriminant(&convention));
        if let Some(known) = self
            .bodies
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&key)
        {
            return known.clone();
        }
        let image = self.image()?;
        // The same graph and lift give the closed answer, which the callers
        // that pass nothing ask for. Under Microsoft x64 they ask for it with
        // the zeroing rule, and i386 code can take a second lift.
        if convention == CallConvention::SysvAmd64 {
            return self.keep_bodies(image, entry, convention, false).0;
        }
        let found = analyze(image, entry, convention);
        if image.capture_failure().is_some() {
            // `found` may be "no answer" only because a read of the verified
            // capture failed. It is not remembered, and the sweep records
            // nothing computed after that read.
            return found;
        }
        let mut bodies = self
            .bodies
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        keep(&mut bodies, MAX_CACHED, key, found.clone());
        found
    }

    /// [`analyze_pair`], and keeps both answers.
    fn keep_bodies(
        &self,
        image: &Image,
        entry: u64,
        convention: CallConvention,
        pe_zeroed: bool,
    ) -> (Option<BodyReads>, Option<CachedBody>) {
        let (plain, closed) = analyze_pair(image, entry, convention, pe_zeroed);
        if image.capture_failure().is_some() {
            // As for `body`: an answer a failed read cut short is not kept.
            return (plain, closed);
        }
        let which = std::mem::discriminant(&convention);
        let kept = KeptClosed::of(closed.as_ref(), plain.as_ref());
        {
            let mut known = self
                .closed
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            keep(&mut known, MAX_CACHED, (entry, which, pe_zeroed), kept);
        }
        {
            let mut bodies = self
                .bodies
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            keep(&mut bodies, MAX_CACHED, (entry, which), plain.clone());
        }
        (plain, closed)
    }

    /// The signature the text of the function at `entry` gives itself under
    /// `profile` (see [`body_signature`]), read once per process. `callees`
    /// are the names this reader belongs to.
    pub fn body_signature(
        &self,
        entry: u64,
        profile: &'static super::profile::SemanticProfile,
        callees: &dyn super::calls::CalleeSource,
    ) -> Option<Arc<BodySignature>> {
        let bit = self.profile_bit(profile.id);
        let partition = partition_of(profile);
        if let Some(known) = self
            .signatures
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(partition)
            .and_then(|signatures| signatures.get(entry, profile.id, bit))
        {
            return known.clone();
        }
        self.note_profile(profile.id);
        let image = self.image()?;
        // Not held while the callee is decompiled: that may ask this
        // reader again.
        // The sweep's own run of the callee, or a read for another caller, may
        // have answered under the profile that the callee's graph selects.
        let mut selected = None;
        let mut known = None;
        let analysis = signature_analysis_profile(image, profile);
        let found = body_signature_unless(image, entry, profile, callees, &mut |chosen| {
            if partition_of(chosen) != partition
                || signature_analysis_profile(image, chosen) != analysis
            {
                return false;
            }
            selected = Some(chosen.id);
            let bit = self.profile_bit(chosen.id);
            let signatures = (self.signatures.lock()).unwrap_or_else(|error| error.into_inner());
            known = (signatures.get(partition))
                .and_then(|signatures| signatures.get(entry, chosen.id, bit).cloned());
            known.is_some()
        });
        let found = known.unwrap_or_else(|| found.map(Arc::new));
        if image.capture_failure().is_some() || super::cancel::requested() {
            // An answer cut short by a failed read of the verified capture
            // or by cancellation is not remembered; the output it went
            // into is not kept either.
            return found;
        }
        let profiles: smallvec::SmallVec<[_; 2]> = std::iter::once(profile.id)
            .chain(selected)
            .map(|id| (id, self.profile_bit(id)))
            .collect();
        let mut signatures = self
            .signatures
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        signatures.make_room();
        signatures.entry(partition).insert(entry, &profiles, &found);
        found
    }

    /// The bit of `profile` among the profiles signatures were asked under
    /// (see [`Signatures`]): none when it was not asked, or was asked after
    /// the first [`PROFILE_BITS`].
    fn profile_bit(&self, profile: ProfileId) -> Option<u64> {
        self.asked
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .position(|&asked| asked == profile)
            .filter(|&position| position < PROFILE_BITS)
            .map(|position| 1 << position)
    }

    /// Note `profile` as one signatures are or may be asked under: a
    /// sweep notes the one each candidate's own run would ask under.
    pub fn note_profile(&self, profile: ProfileId) {
        let mut asked = self.asked.lock().unwrap_or_else(|error| error.into_inner());
        if !asked.contains(&profile) {
            asked.push(profile);
        }
    }

    /// The profiles signatures were asked under so far, or may be (see
    /// [`StoredReads::note_profile`]): callers decompiled under different
    /// profiles ask under different ones.
    pub fn asked_profiles(&self) -> Vec<ProfileId> {
        self.asked
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    /// Forget the signatures of the functions for which `settled` holds,
    /// under every profile, once the reader holds more than `kept`
    /// functions and profiles: answers no caller still to be analyzed asks
    /// for. A later read of one works it out again, to the same answer.
    /// Functions no caller is known for never settle. They are looked
    /// through again only once a quarter as many answers have come to those
    /// that stayed, so that all the passes of a sweep together take time in
    /// proportion to its answers.
    pub(crate) fn forget_signatures(&self, kept: usize, mut settled: impl FnMut(u64) -> bool) {
        let mut partitions = self
            .signatures
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if partitions.len() <= kept.max(partitions.looked_through_at) {
            return;
        }
        for (_, signatures) in &mut partitions.held {
            signatures.by_entry.retain(|&entry, _| !settled(entry));
            signatures.by_id.retain(|&(entry, _), _| !settled(entry));
        }
        // `Partitions::make_room` keeps them below `MAX_CACHED`: a number they
        // never reach would end the passes.
        let stayed = partitions.len();
        partitions.looked_through_at = (stayed + stayed / 4).min(MAX_CACHED / 8 * 7);
    }

    /// Whether the signature of the function at `entry` under the profile
    /// `profile` is already known to this reader.
    pub fn knows_signature(&self, entry: u64, profile: ProfileId) -> bool {
        let bit = self.profile_bit(profile);
        self.signatures
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(signature_partition(profile))
            .and_then(|signatures| signatures.get(entry, profile, bit))
            .is_some()
    }

    /// Remember `signature` as the answer of [`StoredReads::body_signature`]
    /// for the function at `entry` under each of the profiles `profiles`:
    /// what the sweep's own decompilation of that function found it to be,
    /// from the same graph and the same recovered function a read would make
    /// (see `pipeline::SignatureFork`). The answer a read already holds is
    /// kept; both are the same answer. The answer is kept once for all of
    /// them (see [`Signatures`]).
    pub fn publish_signature(
        &self,
        entry: u64,
        profiles: &[ProfileId],
        signature: Option<Arc<BodySignature>>,
    ) {
        let mut partitions: Vec<(SignaturePartition, Vec<(ProfileId, Option<u64>)>)> = Vec::new();
        for &profile in profiles {
            let partition = signature_partition(profile);
            let keyed = (profile, self.profile_bit(profile));
            match partitions.iter_mut().find(|(held, _)| *held == partition) {
                Some((_, profiles)) => profiles.push(keyed),
                None => partitions.push((partition, vec![keyed])),
            }
        }
        let mut signatures = self
            .signatures
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        signatures.make_room();
        for (partition, profiles) in partitions {
            signatures
                .entry(partition)
                .insert(entry, &profiles, &signature);
        }
    }

    /// Whether some direct call or jump of the image may reach `entry`, as
    /// the image's caller index (the return-types layer) reads its bytes;
    /// `None` when the image has no index.
    pub fn may_be_called(&self, entry: u64) -> Option<bool> {
        Some(self.caller_index()?.is_direct_target(entry))
    }

    /// Whether a direct call of the ARM32 image enters `address` in `mode`
    /// (the called-starts layer, see `arm32_calls`), from the image's
    /// direct-call index, built once; `false` when the image has none.
    pub fn called_start(&self, address: u64, mode: crate::arm32::ArmMode) -> bool {
        self.image()
            .is_some_and(|image| image.info.architecture == "arm")
            && self
                .arm_calls(&[])
                .is_some_and(|index| index.called(address, mode))
    }

    /// The direct-call index of the ARM32 or AArch64 image, when it has one.
    /// `starts` are the functions the image lists, if it does; every call for
    /// one image gives the same.
    pub(super) fn arm_calls(&self, starts: &[u64]) -> Option<Arc<super::arm32_calls::Arm32Calls>> {
        use super::arm32_calls::Arm32Calls;
        let mut calls = self
            .arm32_calls
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(known) = &*calls {
            return known.clone();
        }
        let image = self.image()?;
        let a64 = crate::aarch64::is_aarch64(&image.info.architecture);
        let built = if a64 {
            if starts.is_empty() {
                Arm32Calls::of_aarch64(image)
            } else if starts.len() <= Arm32Calls::MAX_ARGUMENT_STARTS {
                Some(Arm32Calls::of_aarch64_starts(starts))
            } else {
                None
            }
        } else {
            Arm32Calls::build(image)
        }
        .map(Arc::new);
        if image.capture_failure().is_some() || a64 && super::cancel::requested() {
            // Never publish a cancelled scan or a failed capture read.
            return None;
        }
        *calls = Some(built.clone());
        built
    }

    /// A reader of `image` alone (tests).
    #[cfg(test)]
    pub(crate) fn of_image(image: Image) -> Self {
        let reads = Self::new(PathBuf::new(), String::new());
        assert!(reads.image.set(Some(Box::new(image))).is_ok());
        reads
    }

    /// The caller-widths index of an ARM32 ELF executable, built once.
    pub(super) fn arm32_caller_widths(
        &self,
    ) -> Option<Arc<super::arm32_caller_widths::CallerWidths>> {
        let calls = self.arm_calls(&[])?;
        let mut widths = self
            .arm32_caller_widths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(known) = &*widths {
            return known.clone();
        }
        let image = self.image()?;
        let built = super::arm32_caller_widths::CallerWidths::build(image, &calls).map(Arc::new);
        if image.capture_failure().is_some() || super::cancel::requested() {
            // Never publish a cancelled scan or a failed capture read.
            return None;
        }
        *widths = Some(built.clone());
        built
    }

    pub fn discovered_arm32_tail_entry(&self, address: u64, mode: crate::arm32::ArmMode) -> bool {
        if super::cancel::requested() {
            return false;
        }
        let mut entries = self
            .arm32_tail_entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if entries.is_none() {
            *entries = self.read_arm32_tail_entries();
        }
        entries.as_ref().is_some_and(|entries| {
            entries
                .binary_search_by_key(&address, |&(address, _)| address)
                .is_ok_and(|slot| entries[slot].1 == mode)
        })
    }

    fn read_arm32_tail_entries(&self) -> Option<Vec<(u64, crate::arm32::ArmMode)>> {
        use crate::discovery::{CandidateEvidence, DiscoveryPolicy, discover_with_policy};
        use crate::function_index::{self, DISCOVERY_LIMITS, Stored, evidence};

        let image = self.image()?;
        if image.info.format != "elf" || image.info.architecture != "arm" {
            return Some(Vec::new());
        }
        if image.capture_failure().is_some() {
            return None;
        }
        let mut entries = if let Ok(Stored::Ready(index)) =
            function_index::load(&self.root, &self.binary_id)
            && index.is_arm32_tail_evidence_index()
        {
            (0..index.len())
                .filter_map(|ordinal| {
                    let function = index.function(ordinal);
                    function
                        .has_evidence(evidence::TAIL_JUMP)
                        .then_some((function.address, function.arm_mode()?))
                })
                .collect()
        } else {
            // Recompute the same v134 ARM evidence. User-defined entries
            // and new discovery options do not enter this policy.
            let result = discover_with_policy(image, DISCOVERY_LIMITS, DiscoveryPolicy::CURRENT);
            let mut entries: Vec<_> = result
                .candidates
                .into_iter()
                .filter_map(|function| {
                    function
                        .evidence
                        .iter()
                        .any(|evidence| matches!(evidence, CandidateEvidence::TailJump { .. }))
                        .then_some((function.address, function.arm_mode?))
                })
                .collect();
            entries.sort_unstable_by_key(|&(address, _)| address);
            entries
        };
        if let Some(reset) = crate::discovery::arm32_direct_reset_target(image) {
            // Discovery names the reset path separately so it can be inspected.
            // The reset vector's jump does not pass it an AAPCS32 frame.
            entries.retain(|&(address, _)| address != reset);
        }
        (image.capture_failure().is_none() && !super::cancel::requested()).then_some(entries)
    }

    /// The image's unwind rows (the unwind-parts layer, see
    /// `unwind_parts`), read once; `None` when the image has none.
    fn unwind_index(&self) -> Option<(&Image, Arc<super::unwind_parts::UnwindIndex>)> {
        let image = self.image()?;
        let mut index = self
            .unwind
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let index = match &*index {
            Some(known) => known.clone(),
            None => {
                let built = super::unwind_parts::UnwindIndex::build(image).map(Arc::new);
                if super::cancel::requested() || image.capture_failure().is_some() {
                    // Rows cut short by cancellation or a failed read of the verified
                    // capture are not kept.
                    return None;
                }
                *index = Some(built.clone());
                built
            }
        }?;
        Some((image, index))
    }

    /// What the unwind tables say about the function start `entry` (the
    /// unwind-parts layer), see `CalleeSource::unwind_entry`.
    pub fn unwind_entry(&self, entry: u64) -> Option<Arc<super::unwind_parts::UnwindEntry>> {
        self.unwind_entry_for(entry, true)
    }

    pub(crate) fn unwind_entry_for(
        &self,
        entry: u64,
        x64_evidence: bool,
    ) -> Option<Arc<super::unwind_parts::UnwindEntry>> {
        self.unwind_entry_with(entry, x64_evidence, false)
    }

    /// See `CalleeSource::unwind_entry_with`.
    pub(crate) fn unwind_entry_with(
        &self,
        entry: u64,
        x64_evidence: bool,
        branch_owner: bool,
    ) -> Option<Arc<super::unwind_parts::UnwindEntry>> {
        let (image, index) = self.unwind_index()?;
        let found = index
            .entry_with(image, entry, x64_evidence, branch_owner)
            .map(Arc::new);
        (image.capture_failure().is_none())
            .then_some(found)
            .flatten()
    }

    /// See `CalleeSource::unwind_entry_later`.
    pub(crate) fn unwind_entry_later(
        &self,
        entry: u64,
    ) -> Option<Arc<super::unwind_parts::UnwindEntry>> {
        let (image, index) = self.unwind_index()?;
        let found = index.later(image, entry).map(Arc::new);
        (image.capture_failure().is_none())
            .then_some(found)
            .flatten()
    }

    /// The XMM registers the unwind codes of the PE32+ function at `entry`
    /// save (the floats-and-saves layer), see
    /// `CalleeSource::saved_vector_registers`.
    pub fn saved_vector_registers(&self, entry: u64) -> Option<u16> {
        let (image, index) = self.unwind_index()?;
        let found = index.saved_vector_registers(image, entry);
        (image.capture_failure().is_none())
            .then_some(found)
            .flatten()
    }

    /// The XMM argument registers the function at `entry` reads (the
    /// floats-and-saves layer), see `CalleeSource::float_argument_reads`.
    /// A PLT stub of one of the image's own exports is read as the image's
    /// definition of the symbol.
    pub fn float_argument_reads(&self, entry: u64, convention: CallConvention) -> Option<u8> {
        if convention != CallConvention::SysvAmd64 {
            return None;
        }
        let image = self.image()?;
        let entry = crate::analysis::plt_export_definition(image, entry).unwrap_or(entry);
        if !image.is_executable_address(entry) {
            return None;
        }
        let reads = self.body(entry, convention)?;
        (image.capture_failure().is_none()).then_some(reads.floats)
    }

    fn vector_key(entry: u64, convention: CallConvention) -> VectorKey {
        let analysis = vector_analysis_profile();
        let partition = (!matches!(analysis, crate::analysis::AnalysisProfile::Current))
            .then(|| std::mem::discriminant(&analysis));
        let go = convention == CallConvention::GoInternalArm64;
        (entry, go, partition)
    }

    fn vector_body(
        &self,
        entry: u64,
        convention: CallConvention,
    ) -> Option<Arc<super::arm_vectors::Flow>> {
        let lock = || {
            self.vectors
                .lock()
                .unwrap_or_else(|error| error.into_inner())
        };
        let key = Self::vector_key(entry, convention);
        if let Some(known) = lock().get(&key) {
            return known.clone();
        }
        let analysis = vector_analysis_profile();
        let image = self.image()?;
        let found =
            super::arm_vectors::of_callee(image, entry, convention, LIMITS, analysis, &self.lifted)
                .map(Arc::new);
        if image.capture_failure().is_some() {
            return found;
        }
        let mut known = lock();
        keep(&mut known, MAX_CACHED, key, found.clone());
        found
    }

    /// [`Self::vector_body`] of the definition that a call of `address` reaches.
    fn vector_body_behind(
        &self,
        image: &Image,
        address: u64,
        convention: CallConvention,
    ) -> Option<Arc<super::arm_vectors::Flow>> {
        let start = crate::analysis::plt_export_definition(image, address).unwrap_or(address);
        image
            .is_executable_address(start)
            .then(|| self.vector_body(start, convention))
            .flatten()
    }

    /// The vector argument registers the function at `entry` reads, see
    /// `CalleeSource::vector_argument_reads`. `import` answers for the
    /// functions other images define, by the address of their stub, and
    /// always the same; a stub of one of the image's own exports is read as
    /// that definition.
    pub fn vector_argument_reads(
        &self,
        entry: u64,
        convention: CallConvention,
        import: &mut dyn FnMut(u64) -> Option<super::arm_vectors::Reads>,
    ) -> Option<super::arm_vectors::Reads> {
        self.vector_answer(entry, convention, Some(import))
    }

    /// [`Self::vector_argument_reads`], `None` where no import has a
    /// declaration.
    fn vector_answer(
        &self,
        entry: u64,
        convention: CallConvention,
        import: Option<&mut dyn FnMut(u64) -> Option<super::arm_vectors::Reads>>,
    ) -> Option<super::arm_vectors::Reads> {
        super::arm_vectors::registers(convention)?;
        let lock = || {
            self.vector_answers
                .lock()
                .unwrap_or_else(|error| error.into_inner())
        };
        let key = (Self::vector_key(entry, convention), import.is_some());
        if let Some(&known) = lock().get(&key) {
            return Some(known);
        }
        let mut undeclared = |_: u64| None;
        let import: &mut dyn FnMut(u64) -> Option<super::arm_vectors::Reads> = match import {
            Some(import) => import,
            None => &mut undeclared,
        };
        let image = self.image()?;
        let vfp = convention == CallConvention::Aapcs32Vfp;
        let mut kept = false;
        let mut body = |address| {
            let flow = self.vector_body_behind(image, address, convention);
            if address == entry {
                kept = flow.as_ref().is_some_and(|flow| flow.keeps_first());
            }
            flow
        };
        let mut reads = super::arm_vectors::resolve(entry, vfp, &mut body, import);
        reads.result = super::arm_vectors::float_result(entry, vfp, &mut body, import);
        reads.kept = kept;
        if convention == CallConvention::Aapcs64 && reads.result.floating() {
            let start = crate::analysis::plt_export_definition(image, entry).unwrap_or(entry);
            reads.integer = super::pair_results::x0_behind(&a64_word(image), start);
        }
        if image.capture_failure().is_some() {
            return None;
        }
        let mut known = lock();
        keep(&mut known, MAX_CACHED, key, reads);
        Some(reads)
    }

    fn float_callees(&self) -> std::sync::MutexGuard<'_, HashMap<VectorKey, bool>> {
        self.float_callees
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    /// Whether the function at `entry` may leave a value in the first vector
    /// register, see `float_look::may_leave`: a yes where that is not known.
    pub(super) fn may_leave_float(
        &self,
        entry: u64,
        last: &mut dyn FnMut(u64) -> super::float_look::Last,
    ) -> bool {
        let Some(image) = self.image() else {
            return true;
        };
        let Some(code) = super::float_look::Code::of_image(image) else {
            return true;
        };
        super::float_look::may_leave(&self.looks[0], image, entry, code, last)
    }

    /// `find` of what a call of `at` reaches, see `float_look::code_at`.
    pub(super) fn code_at(
        &self,
        image: &Image,
        at: u64,
        find: impl FnOnce() -> Option<u64>,
    ) -> Option<u64> {
        super::float_look::code_at(&self.looks[0], image, at, find)
    }

    /// Whether the function at `entry` may use a vector register as its caller
    /// left it, see `float_look::may_take`: a yes where that is not known.
    pub(super) fn may_take_float(
        &self,
        entry: u64,
        within: (u8, bool),
        first: &mut dyn FnMut(u64) -> super::float_look::Last,
    ) -> bool {
        let Some(image) = self.image() else {
            return true;
        };
        let Some(code) = super::float_look::Code::of_image(image) else {
            return true;
        };
        super::float_look::may_take(&self.looks[0], image, entry, code, within, first)
    }

    /// Whether the function at `entry` takes or returns a floating-point
    /// value, see `CalleeSource::passes_floats`; `import` as in
    /// [`Self::vector_argument_reads`].
    pub fn passes_floats(
        &self,
        entry: u64,
        convention: CallConvention,
        import: &mut dyn FnMut(u64) -> Option<super::arm_vectors::Reads>,
    ) -> bool {
        let Some(code) = super::float_look::Code::of(convention) else {
            return false;
        };
        let key = Self::vector_key(entry, convention);
        if let Some(&known) = self.float_callees().get(&key) {
            return known;
        }
        let Some(image) = self.image() else {
            return false;
        };
        let looks = &self.looks[usize::from(code == super::float_look::Code::GoA64)];
        let import = std::cell::RefCell::new(import);
        // The instructions of most functions show that they do not.
        let may_pass = |at| {
            let mut known = |at, whole| {
                let import: &mut dyn FnMut(u64) -> _ = &mut **import.borrow_mut();
                let reads = match whole {
                    true => self.vector_argument_reads(at, convention, import)?,
                    false => import(at)?,
                };
                // ARM32 code is looked at for all registers together.
                let read = match code {
                    super::float_look::Code::Arm32 if reads.read != 0 => u16::MAX,
                    _ => reads.read,
                };
                Some((read, reads.result.floating()))
            };
            let analysis = vector_analysis_profile();
            super::float_look::may_pass(looks, image, at, code, analysis, &mut known)
        };
        // The bounds of this walk hold for the functions that may pass one, so
        // it comes further than `vector_answer`. That one's answer is not taken
        // here where it is known already: which of the two was asked first
        // must not matter.
        let passes = || {
            // Of one it calls only a number that is taken or returned counts.
            let mut body = |address| match address != entry && !may_pass(address) {
                true => Some(Arc::default()),
                false => self.vector_body_behind(image, address, convention),
            };
            let mut import = |address| (**import.borrow_mut())(address);
            let vfp = convention == CallConvention::Aapcs32Vfp;
            let reads = super::arm_vectors::resolve(entry, vfp, &mut body, &mut import);
            reads.read != 0
                || super::arm_vectors::float_result(entry, vfp, &mut body, &mut import).floating()
        };
        let found = may_pass(entry) && passes();
        if image.capture_failure().is_none() && !super::float_look::cancelled() {
            let mut known = self.float_callees();
            keep(&mut known, MAX_CACHED, key, found);
        }
        found
    }

    /// The code at the landing pad `pad` decoded as a routine of its own
    /// (the unwind-parts layer), see `CalleeSource::landing_pad_graph`:
    /// the graph analysis from `pad`, under the bounds of
    /// `unwind_parts::PAD_LIMITS` and the analyzer of
    /// [`landing_pad_analysis_profile`]. Not kept.
    pub fn landing_pad_graph(&self, pad: u64) -> Option<Arc<crate::analysis::FunctionGraph>> {
        let image = self.image()?;
        let graph = crate::analysis::analyze_function_with_profile(
            image,
            pad,
            super::unwind_parts::PAD_LIMITS,
            landing_pad_analysis_profile(),
            None,
        )
        .ok()?;
        image.capture_failure().is_none().then(|| Arc::new(graph))
    }

    /// The unwind row that covers `address` and is no part of another
    /// function (the unwind-parts layer), see `CalleeSource::unwind_owner`.
    pub fn unwind_owner(&self, address: u64) -> Option<super::unwind_parts::OwnerRow> {
        let (image, index) = self.unwind_index()?;
        let found = index.owner(image, address);
        (image.capture_failure().is_none())
            .then_some(found)
            .flatten()
    }

    /// Whether a table the loader reads exports the function at `entry` to
    /// other modules (the call-boundaries layer), see
    /// `CalleeSource::exported_entry`. An image whose export tables could
    /// not be read whole within the bound exports every function.
    pub fn exported_entry(&self, entry: u64) -> bool {
        let Some(image) = self.image() else {
            return false;
        };
        let exports = {
            let mut exports = self
                .exports
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            match &*exports {
                Some(known) => known.clone(),
                None => {
                    let read = image.exported_entries(MAX_EXPORTS).map(Arc::new);
                    if image.capture_failure().is_some() {
                        // Tables cut short by a failed read of the verified
                        // capture are not kept.
                        return true;
                    }
                    *exports = Some(read.clone());
                    read
                }
            }
        };
        exports.is_none_or(|exports| exports.binary_search(&entry).is_ok())
    }

    /// The argument registers and incoming stack slots the function at
    /// `entry` reads (the call-boundaries layer), see
    /// `CalleeSource::stack_argument_reads`. A PLT stub of one of the
    /// image's own exports, at `entry` or where a body's tail jump goes, is
    /// read as the image's definition of the symbol.
    pub fn stack_argument_reads(
        &self,
        entry: u64,
        convention: CallConvention,
    ) -> Option<super::stack_arguments::StackReads> {
        self.stack_argument_reads_for(entry, convention, false)
    }

    pub(crate) fn stack_argument_reads_for(
        &self,
        entry: u64,
        convention: CallConvention,
        cover_stores: bool,
    ) -> Option<super::stack_arguments::StackReads> {
        if !super::stack_arguments::reads_stack_slots(convention) {
            return None;
        }
        let image = self.image()?;
        // A PLT stub, or the import slot a body jumps through, of a symbol
        // the image defines: that definition.
        let definition = |address: u64| {
            crate::analysis::plt_export_definition(image, address)
                .or_else(|| {
                    image
                        .elf_slot_definitions()
                        .get(&address)
                        .map(|definition| definition.address)
                })
                .unwrap_or(address)
        };
        let entry = definition(entry);
        let slots = super::stack_arguments::resolve_slots(entry, |address| {
            let address = definition(address);
            if !image.is_executable_address(address) {
                return None;
            }
            let reads = self.body(address, convention)?;
            let (direct, handed) = reads.stack_masks(cover_stores);
            Some((
                direct,
                handed
                    .map(|(destination, mask)| (definition(destination), mask))
                    .collect(),
            ))
        })?;
        let registers = self.argument_reads(entry, convention).unwrap_or(0);
        (image.capture_failure().is_none())
            .then_some(super::stack_arguments::StackReads { registers, slots })
    }

    /// Reuse the cached direct body. A jump handing its stack on may hide
    /// a wider load, as may an incomplete body.
    pub(crate) fn stack_argument_widths(
        &self,
        entry: u64,
        convention: CallConvention,
    ) -> Option<super::stack_arguments::StackWidths> {
        let image = self.image()?;
        let entry = crate::analysis::plt_export_definition(image, entry).unwrap_or(entry);
        if !image.is_executable_address(entry) {
            return None;
        }
        let reads = self.body(entry, convention)?;
        let mut widths = reads.stack_widths;
        widths.exact &= reads.exact && reads.stack_forwarded.is_empty();
        (widths.bytes.iter().any(|&width| width != 0) && image.capture_failure().is_none())
            .then_some(widths)
    }

    /// `CalleeSource::stack_arguments_end`. Few calls ask, so the callee is read
    /// with more room than for the other questions.
    pub(crate) fn stack_arguments_end(&self, entry: u64, convention: CallConvention) -> Option<u8> {
        let image = self.image()?;
        let analysis = question_analysis_profile();
        let definition = |at: u64| crate::analysis::plt_export_definition(image, at).unwrap_or(at);
        let entry = definition(entry);
        let key = (entry, std::mem::discriminant(&convention), analysis);
        self.keep(&self.stack_ends, key, || {
            super::stack_arguments::resolve_end(entry, |at| {
                if !image.is_executable_address(at) {
                    return None;
                }
                let limits = SIGNATURE_LIMITS;
                let read = self.lifted.read(image, at, None, limits, analysis)?;
                let graph = read.graph();
                // A call or jump through a pointer is in the function as such.
                if super::pipeline::has_unaccounted_gaps(graph) || unmodeled(&read.ir) {
                    return None;
                }
                let options = super::pipeline::build_options(read.profile);
                let function = ssa_build::build(&read.ir, &options).ok()?.function;
                let tail_jumps = super::pipeline::GraphSideInfo::tail_jumps_of(graph);
                let (end, jumps) =
                    super::stack_arguments::end_of_reads(&function, convention, &tail_jumps)?;
                Some((end, jumps.into_iter().map(definition).collect()))
            })
        })
    }

    /// Whether every caller in the image ignores the result of the function
    /// at `entry` (the return-types layer, see `return_uses`), read once per
    /// process from the image's caller index, itself built once.
    pub fn unread_result(&self, entry: u64) -> Option<Arc<UnreadResult>> {
        if let Some(known) = self
            .unread
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&entry)
        {
            return known.clone();
        }
        let index = self.caller_index()?;
        let found = index.unread_result_without_float_calls(entry).map(Arc::new);
        if self.capture_failed() {
            // The index read its code from the capture, and a read failed:
            // the answer is not remembered (see `Image::capture_failure`).
            return found;
        }
        let mut unread = self
            .unread
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        keep(&mut unread, MAX_CACHED, entry, found.clone());
        found
    }

    /// As `unread_result` with the calls a floating-point result register
    /// reaches (`ReachedCalls::float`, `float_read`, `float_callees`), which
    /// a profile from semantic bit 91 on asks for a function that leaves a
    /// floating-point value at a return. Not remembered: few functions do,
    /// and each is asked once.
    pub fn unread_result_with_float_calls(&self, entry: u64) -> Option<Arc<UnreadResult>> {
        self.caller_index()?.unread_result(entry).map(Arc::new)
    }

    /// As `unread_result_handed_on` with those calls.
    pub fn unread_result_handed_on_with_float_calls(
        &self,
        entry: u64,
    ) -> Option<Arc<UnreadResult>> {
        self.caller_index()?
            .unread_result_handed_on(entry)
            .map(Arc::new)
    }

    /// What the callers in the image do with the second integer return
    /// register after a call of the function at `entry` (the pair-results
    /// layer, see `pair_results`): from the x86-64 caller index, or the
    /// AArch64 call index, each built once; read once per process.
    pub fn second_result(&self, entry: u64) -> Option<Arc<SecondResult>> {
        if let Some(known) = self
            .second
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&entry)
        {
            return known.clone();
        }
        let image = self.image()?;
        let found = match image.info.architecture.as_str() {
            // With the calls RDX reaches, which only a profile from
            // semantic bit 92 on is shown
            // (`pair_results::visible_second_result`).
            "x86_64" => self.caller_index()?.second_result_with_calls(entry),
            "aarch64" => self
                .a64_callers()?
                .second_result(entry)
                .filter(|answer| match answer {
                    // Every caller overwrites X1 only if every caller is a
                    // direct call the index saw.
                    SecondResult::Overwritten { .. } => !self.handed_out(image, entry),
                    _ => true,
                }),
            // Only a profile with semantic bit 60 asks for 32-bit code
            // (`PairConvention::of`).
            _ => {
                let build = || super::return_uses::second_half::DirectCalls::build(image);
                self.direct_calls
                    .get_or_init(build)
                    .as_ref()?
                    .second_result(image, question_analysis_profile(), entry)
            }
        }
        .map(Arc::new);
        if self.capture_failed() {
            // The index read its code from the capture, and a read failed:
            // the answer is not remembered (see `Image::capture_failure`).
            return found;
        }
        let mut second = self
            .second
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        keep(&mut second, MAX_CACHED, entry, found.clone());
        found
    }

    /// What the code after a direct call of the AArch64 function at `entry`
    /// does first with X0 (the shared-results layer, see `pair_results`).
    pub fn result_read(&self, entry: u64) -> Option<super::pair_results::ResultRead> {
        let mut read = self.a64_callers()?.result_read(entry)?;
        let image = self.image()?;
        read.kept = !super::pair_results::sets_x0(&a64_word(image), entry);
        Some(read)
    }

    /// As `unread_result`, where a caller that hands the result on to
    /// callers that ignore it does not read it (the source-structure layer,
    /// `CallerIndex::unread_result_handed_on`), read once per process.
    pub fn unread_result_handed_on(&self, entry: u64) -> Option<Arc<UnreadResult>> {
        if let Some(known) = self
            .unread_handed_on
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&entry)
        {
            return known.clone();
        }
        let index = self.caller_index()?;
        let found = index
            .unread_result_handed_on_without_float_calls(entry)
            .map(Arc::new);
        if self.capture_failed() {
            // The index read its code from the capture, and a read failed:
            // the answer is not remembered (see `Image::capture_failure`).
            return found;
        }
        let mut unread = self
            .unread_handed_on
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        keep(&mut unread, MAX_CACHED, entry, found.clone());
        found
    }

    /// Whether the AArch64 Mach-O image may hand out `entry` other than by
    /// a direct call: an address its data or loader metadata forms
    /// (`A64Taken`, or no answer), or an external symbol of its symbol
    /// table.
    fn handed_out(&self, image: &Image, entry: u64) -> bool {
        let taken = {
            let mut taken = self
                .a64_taken
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if taken.is_none() {
                let built = A64Taken::build(image).map(Arc::new);
                if image.capture_failure().is_some() {
                    return true;
                }
                *taken = Some(built);
            }
            taken.clone().flatten()
        };
        if taken.is_none_or(|taken| taken.contains(entry)) {
            return true;
        }
        match image.macho_entry_metadata(entry) {
            Ok(Some(metadata)) => {
                metadata.symbols.truncated
                    || metadata
                        .symbols
                        .entries
                        .get(&entry)
                        .is_some_and(|symbol| symbol.dynamic)
            }
            _ => true,
        }
    }

    fn a64_callers(&self) -> Option<Arc<A64Callers>> {
        let mut callers = self
            .a64_callers
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(known) = &*callers {
            return known.clone();
        }
        let image = self.image()?;
        let built = A64Callers::build(image).map(Arc::new);
        if image.capture_failure().is_some() || super::cancel::requested() {
            // An index cut short by a failed read of the verified capture,
            // or by the end of a run, is not kept, and the sweep keeps
            // nothing computed after it.
            return None;
        }
        *callers = Some(built.clone());
        built
    }

    /// What the AArch64 function at `entry` does with the X8 it is called with
    /// (`result_addresses`); with `own`, whether a caller may read its X0 as
    /// well. `name` gives the name of the function at an address, and
    /// `declared` says that the one there is declared with a result that
    /// needs no X8, which settles what its code leaves open. Each body is read
    /// once per question, process and analyzer. Nothing is said of a function
    /// that the Go runtime tables list: X8 is an argument register there.
    pub(crate) fn result_address(
        &self,
        entry: u64,
        own: bool,
        declared: impl Fn(u64) -> bool,
        name: impl Fn(u64) -> Option<String>,
    ) -> Option<Answer> {
        let image = self.image()?;
        let go = |go: &crate::image::GoImageFunctions| {
            let functions = &go.table.entries;
            let found = functions.binary_search_by_key(&entry, |function| function.address);
            found.is_ok()
        };
        if !crate::aarch64::is_aarch64(&image.info.architecture)
            || image.go_call_index().is_some_and(go)
        {
            return None;
        }
        let key = (entry, question_analysis_profile());
        let mut answer = self.keep(&self.x8_answers, key, || {
            // A PLT stub stands for the definition of its symbol in the same
            // file, but for an IFUNC: that code only chooses a function.
            let by_stub = std::cell::Cell::new(false);
            let body = |address| match crate::analysis::plt_own_definition(image, address) {
                Some(definition) if !definition.ifunc => {
                    by_stub.set(true);
                    definition.address
                }
                _ => address,
            };
            let word = |address| {
                let mut word = [0; 4];
                let read = image.read_code_into(address, &mut word).ok()?.len();
                (read == word.len()).then_some(word)
            };
            let mut address = ResultAddress::Unread;
            if !result_address_stores::leaves_unread(body(entry), word) {
                let read = |declared: &dyn Fn(u64) -> bool| {
                    result_addresses::resolve(entry, |address| {
                        if declared(address) {
                            return result_addresses::OwnCode::Hands(Vec::new());
                        }
                        self.x8_body(image, body(address), false)
                    })
                };
                address = read(&|_| false);
                if address == ResultAddress::Unsettled {
                    address = read(&declared);
                }
            }
            let named = |address, is: fn(&str) -> bool| name(address).is_some_and(|name| is(&name));
            let fragment = || {
                named(entry, result_addresses::is_outlined)
                    || result_address_stores::is_fragment(body(entry), word)
            };
            if address == ResultAddress::Read && !fragment() {
                let stores = result_addresses::resolve((entry, 8), |(address, register)| {
                    if register == 0 && named(address, result_addresses::fills_memory) {
                        return result_addresses::OwnCode::Yes;
                    }
                    self.x8_body_stores(image, body(address), register)
                });
                if stores == ResultAddress::Read {
                    address = ResultAddress::Stores;
                }
            }
            Answer {
                address,
                by_stub: by_stub.get(),
                result_read: false,
                swift: false,
            }
        });
        if own && answer.address == ResultAddress::Stores {
            // Where that cannot be told, a caller may.
            let read = self.a64_results(image);
            answer.result_read = read.is_none_or(|read| read.contains(entry));
        }
        Some(answer)
    }

    /// What the function at `entry` leaves in the integer result register
    /// (`void_callees::resolve`). `declared` says that
    /// a callee is declared without a result, by the names of a runtime too
    /// where `runtime` is set, `named` that a function of the
    /// image has the name of one that is, and `stores` that a function writes
    /// its result through X8 and no caller reads another one. The last two say
    /// nothing of a function that makes a value for its returns. Each body
    /// is read once per process and analyzer. Nothing is said of a function
    /// that the Go runtime tables list: Go has a convention of its own.
    pub(crate) fn left_by(
        &self,
        (entry, runtime): (u64, bool),
        declared: impl Fn(Place) -> bool,
        named: impl Fn(u64) -> bool,
        stores: impl Fn(u64) -> bool,
        shows: impl Fn(u64) -> bool,
    ) -> Left {
        let Some(image) = self.image() else {
            return Left::Unknown;
        };
        let (format, architecture) = (&image.info.format, &image.info.architecture);
        // Whether an ARM32 image passes floating-point values in registers does
        // not matter here: an integer result is in R0 either way.
        let arm32 = (architecture == "arm").then_some(CallConvention::Aapcs32);
        let known = super::calls::convention_for_image(format, architecture);
        let Some(convention) = known.or(arm32) else {
            return Left::Unknown;
        };
        let a64 = crate::aarch64::is_aarch64(architecture);
        let x86_64 = architecture == "x86_64";
        let go = |address: &u64| {
            image.go_call_index().is_some_and(|index| {
                let functions = &index.table.entries;
                let found = functions.binary_search_by_key(address, |function| function.address);
                found.is_ok()
            })
        };
        let word = |address| {
            let mut word = [0; 4];
            let read = image.read_code_into(address, &mut word).ok()?.len();
            (read == word.len()).then_some(word)
        };
        // A jump to one of these leaves the body.
        let known = |start| declared(Place::Address(start)) || named(start);
        let key = (entry, question_analysis_profile(), runtime);
        let argument = void_callees::passes_argument(convention);
        self.keep(&self.left_answers, key, || {
            let shows = |place| matches!(place, Place::Address(address) if shows(address));
            void_callees::resolve(Place::Address(entry), argument, shows, |place, kept| {
                // A declaration of the function asked about is no evidence
                // from its code.
                if place != Place::Address(entry) && declared(place) {
                    return OwnLeft::NOTHING;
                }
                let Place::Address(address) = place else {
                    return OwnLeft::Unknown;
                };
                // A PLT stub stands for the definition of its symbol in the
                // same file.
                let address = match crate::analysis::plt_own_definition(image, address) {
                    Some(definition) if !definition.ifunc => definition.address,
                    _ => address,
                };
                if go(&address) {
                    return OwnLeft::Unknown;
                }
                if a64 && !named(address) && void_callees::leaves_value(address, word) {
                    return OwnLeft::Value;
                }
                if x86_64 && !named(address) && {
                    let code = CalleeWords {
                        reads: self,
                        image,
                        analysis: key.1,
                    };
                    super::never_kept::leaves_value(&code, address, known)
                } {
                    return OwnLeft::Value;
                }
                let read = || self.left_body(image, (address, runtime), convention, known, kept);
                let body = if kept.is_empty() {
                    self.keep(&self.left_bodies, (address, key.1, runtime), read)
                } else {
                    read()
                };
                let (own, keeps) = match &body.left {
                    OwnLeft::Unwritten { calls, received } => {
                        (*received && argument, *received && calls.is_empty())
                    }
                    OwnLeft::Value | OwnLeft::Unknown => (true, false),
                };
                // What a function of that name does not touch is still there
                // behind a call of it.
                let says_nothing = || named(address) && !keeps || a64 && stores(address);
                if !body.makes && own && says_nothing() {
                    return OwnLeft::NOTHING;
                }
                // The argument in the first register is one half of a result.
                let unwritten = matches!(body.left, OwnLeft::Unwritten { .. });
                if body.makes_second && unwritten && !named(address) {
                    return OwnLeft::Unknown;
                }
                body.left
            })
        })
    }

    /// Whether a short look at the function at `entry` rules out that
    /// [`Self::left_by`] is [`Left::Kept`] (`never_kept`). `false` says nothing.
    pub(crate) fn never_keeps_result(&self, entry: u64) -> bool {
        let Some(image) = self.image() else {
            return false;
        };
        let architecture = &image.info.architecture;
        let a64 = crate::aarch64::is_aarch64(architecture);
        if !a64 && architecture != "x86_64" {
            return false;
        }
        let code = CalleeWords {
            reads: self,
            image,
            analysis: question_analysis_profile(),
        };
        let entry = super::never_kept::Code::entered(&code, entry);
        super::never_kept::never_keeps(&code, a64, entry)
    }

    /// Which of the registers `asked` the function at `entry` leaves as they are
    /// (`CalleeSource::keeps_registers`), by the walk of [`Self::left_by`]: a
    /// body that is not read completely, a function that is not in the image,
    /// and more bodies than the walk takes say of none that it is kept.
    pub(crate) fn keeps_registers(&self, entry: u64, asked: u32) -> u32 {
        let Some(image) = self.image() else {
            return 0;
        };
        let (format, architecture) = (&image.info.format, &image.info.architecture);
        let candidates = crate::callee_effects::candidates(architecture, format);
        let Some(convention) = super::calls::convention_for_image(format, architecture) else {
            return 0;
        };
        let go = image.go_call_index();
        let go = |address: &u64| {
            go.is_some_and(|index| {
                let functions = &index.table.entries;
                let found = functions.binary_search_by_key(address, |function| function.address);
                found.is_ok()
            })
        };
        let analysis = question_analysis_profile();
        let keeps = |register: &'static str| {
            let body = |place, kept: &BTreeSet<Place>| {
                let Place::Address(address) = place else {
                    return OwnLeft::Unknown;
                };
                let address = match crate::analysis::plt_own_definition(image, address) {
                    Some(definition) if !definition.ifunc => definition.address,
                    _ => address,
                };
                if go(&address) {
                    return OwnLeft::Unknown;
                }
                let read = self.lifted.read(image, address, None, LIMITS, analysis);
                let Some(read) = read else {
                    return OwnLeft::Unknown;
                };
                let mut ir = Cow::Borrowed(&read.ir);
                leave_at_own_stubs(image, &mut ir);
                void_callees::left_in(&ir, read.whole(), register, kept)
            };
            let left = void_callees::resolve(Place::Address(entry), false, |_| false, body);
            left == Left::Kept
        };
        let mut kept = 0;
        for (at, &register) in candidates.iter().enumerate() {
            if asked & 1 << at != 0 && !convention.preserves_register(register) {
                let key = (entry, register, analysis);
                kept |= u32::from(self.keep(&self.register_answers, key, || keeps(register))) << at;
            }
        }
        kept
    }

    /// What one body leaves in the result registers of `convention`. A jump to
    /// a function that `leaves` names goes out of the body, and the functions
    /// `kept` names keep the register. With `runtime`, which the outputs of
    /// 0.2.7 set, every tail jump does.
    fn left_body(
        &self,
        image: &Image,
        (entry, runtime): (u64, bool),
        convention: CallConvention,
        leaves: impl Fn(u64) -> bool,
        kept: &BTreeSet<Place>,
    ) -> LeftBody {
        let analysis = question_analysis_profile();
        let Some(read) = self.lifted.read(image, entry, None, LIMITS, analysis) else {
            return LeftBody {
                left: OwnLeft::Unknown,
                makes: true,
                makes_second: true,
            };
        };
        let mut ir = Cow::Borrowed(&read.ir);
        leave_at_own_stubs(image, &mut ir);
        void_callees::leave_at(&mut ir, leaves);
        if runtime {
            let jumps = super::pipeline::GraphSideInfo::tail_jumps_of(read.graph());
            void_callees::leave_by(&mut ir, &jumps);
        }
        let left = void_callees::own_left(&ir, read.whole(), convention, kept);
        LeftBody {
            makes: void_callees::makes_result(&ir, convention),
            makes_second: matches!(left, OwnLeft::Unwritten { .. })
                && void_callees::makes_second(&ir, convention),
            left,
        }
    }

    /// What one body does with X8: whether it reads what it receives there,
    /// or, for `writes`, whether it writes it.
    fn x8_body(&self, image: &Image, entry: u64, writes: bool) -> result_addresses::OwnCode {
        let analysis = question_analysis_profile();
        self.keep(&self.x8_code, (entry, analysis, writes), || {
            let lifted = &self.lifted;
            result_address_code(image, entry, LIMITS, analysis, lifted, |ir, whole| {
                if writes {
                    return result_addresses::own_writes(ir, whole);
                }
                result_addresses::own_code(ir, whole, |callee| self.keeps_x8(image, callee))
            })
        })
    }

    /// Whether one body stores through the address it gets in the register of
    /// this number.
    fn x8_body_stores(
        &self,
        image: &Image,
        entry: u64,
        register: u8,
    ) -> result_addresses::OwnCode<(u64, u8)> {
        let analysis = question_analysis_profile();
        self.keep(&self.x8_stores, (entry, analysis, register), || {
            let ask = |limits| {
                result_address_code(image, entry, limits, analysis, &self.lifted, |ir, _| {
                    let keeps = |callee| self.keeps_x8(image, callee);
                    result_address_stores::own_stores(ir, register, keeps)
                })
            };
            match ask(LIMITS) {
                // A long function can keep the address on its stack and store
                // through it at the end.
                result_addresses::OwnCode::Unsettled(_) => ask(SIGNATURE_LIMITS),
                known => known,
            }
        })
    }

    /// Whether the function at `entry` is known completely and writes X8
    /// nowhere.
    fn keeps_x8(&self, image: &Image, entry: u64) -> bool {
        let writes = |address| self.x8_body(image, address, true);
        result_addresses::resolve(entry, writes) == ResultAddress::Unread
    }

    fn a64_results(&self, image: &Image) -> Option<Arc<ResultsRead>> {
        let mut results = self
            .a64_results
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(known) = &*results {
            return known.clone();
        }
        let built = ResultsRead::build(image).map(Arc::new);
        // As for `a64_callers`.
        if image.capture_failure().is_some() || super::cancel::requested() {
            return None;
        }
        *results = Some(built.clone());
        built
    }

    /// The registers the function at `entry` reads although `convention`
    /// passes nothing in them (`entry_registers`), and those it leaves changed
    /// for its caller (`left_registers`), those of the functions it jumps to
    /// included. A PLT stub of one of the image's own exports is read
    /// as the image's definition of the symbol. Nothing is said of a function
    /// that the Go runtime tables list: Go has its own conventions.
    pub(crate) fn side_registers(
        &self,
        entry: u64,
        convention: CallConvention,
    ) -> Option<super::entry_registers::SideRegisters> {
        let convention = super::entry_registers::any_kind(convention);
        if super::entry_registers::registers(convention).is_empty() {
            return None;
        }
        // Every caller asks, and each answer follows up to 64 bodies.
        let analysis = question_analysis_profile();
        let key = (entry, std::mem::discriminant(&convention), analysis);
        self.keep(&self.side_answers, key, || {
            self.side_answer(entry, convention, analysis)
        })
    }

    /// [`Self::side_registers`], worked out. The instructions of nearly every
    /// function say at once that there is nothing to tell (`side_look`).
    fn side_answer(
        &self,
        entry: u64,
        convention: CallConvention,
        analysis: crate::analysis::AnalysisProfile,
    ) -> Option<super::entry_registers::SideRegisters> {
        let image = self.image()?;
        let known = crate::analysis::plt_export_definition(image, entry);
        if super::side_look::nothing(image, known.unwrap_or(entry), convention) {
            return None;
        }
        self.side_answer_of_bodies(image, entry, convention, analysis)
    }

    /// The same, from the bodies.
    pub(super) fn side_answer_of_bodies(
        &self,
        image: &Image,
        entry: u64,
        convention: CallConvention,
        analysis: crate::analysis::AnalysisProfile,
    ) -> Option<super::entry_registers::SideRegisters> {
        let go = |go: &crate::image::GoImageFunctions| {
            let functions = &go.table.entries;
            let found = functions.binary_search_by_key(&entry, |function| function.address);
            found.is_ok()
        };
        if image.go_call_index().is_some_and(go) {
            return None;
        }
        let answer = |body: &dyn Fn(u64) -> Option<SideReads>| {
            let body = |address: u64| {
                let known = crate::analysis::plt_export_definition(image, address);
                body(known.unwrap_or(address))
            };
            super::entry_registers::SideRegisters {
                left: super::left_registers::resolve(convention, entry, |address| {
                    let left = body(address)?.left;
                    Some(left.map_or_else(super::left_registers::BodyLeft::nothing, |left| *left))
                }),
                ..super::entry_registers::resolve(entry, |address| {
                    let SideReads {
                        inputs: mut reads,
                        left,
                        ..
                    } = body(address)?;
                    // Behind its prologue a function reads what it has put
                    // into the registers the prologue saves.
                    if let Some(left) = left {
                        let asked = reads.read & super::left_registers::preserved(convention);
                        reads.read &= !left.saved_for(asked, |callee| {
                            let left = body(callee).and_then(|side| side.left);
                            left.map_or(0, |left| left.saves)
                        });
                    }
                    Some(reads)
                })
            }
        };
        let nothing = super::entry_registers::SideRegisters::default();
        let known_entry = crate::analysis::plt_export_definition(image, entry).unwrap_or(entry);
        // The bodies are at hand for the arguments, and nearly all of them say
        // nothing here. Their analyzer goes on behind some calls that never
        // return, into the function that follows, which saves and gives back
        // registers in a frame of its own. So what they do say is asked again
        // of the bodies as the function asking has its own. What they leave
        // open is asked as well: their lift is an old one, which does not know
        // what a function that 32-bit x86 code calls reads of the stack. Where
        // the instructions show that something is read, they need not be read.
        #[cfg(test)]
        let shown = !SIDE_BODIES_ALONE.with(std::cell::Cell::get);
        #[cfg(not(test))]
        let shown = true;
        let shown = shown && super::side_look::reads(image, known_entry, convention);
        let first = || {
            answer(&|address| {
                let reads = self.body(address, convention)?;
                let mut inputs = reads.inputs;
                inputs.read |= inputs.open;
                Some(SideReads {
                    arguments: None,
                    closed: false,
                    inputs,
                    left: reads.left,
                    may: reads.may,
                })
            })
        };
        if !shown && first() == nothing {
            return None;
        }
        let found = answer(&|address| self.side_body(image, address, convention, analysis));
        (found != nothing && image.capture_failure().is_none()).then_some(found)
    }

    /// [`side_body`], read once per process and analyzer.
    fn side_body(
        &self,
        image: &Image,
        address: u64,
        convention: CallConvention,
        analysis: crate::analysis::AnalysisProfile,
    ) -> Option<SideReads> {
        let key = (address, std::mem::discriminant(&convention), analysis);
        self.keep(&self.side_bodies, key, || {
            side_body(image, address, convention, analysis, &self.lifted)
        })
    }

    /// What `known` holds for `key`, or what `make` answers. As for `body`,
    /// what a failed read or cancellation cut short is not kept.
    fn keep<K: Eq + std::hash::Hash, V: Clone>(
        &self,
        known: &Mutex<HashMap<K, V>>,
        key: K,
        make: impl FnOnce() -> V,
    ) -> V {
        let held = || known.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(answer) = held().get(&key) {
            return answer.clone();
        }
        let answer = make();
        if !self.capture_failed() && !super::cancel::requested() {
            let mut held = held();
            keep(&mut held, MAX_CACHED, key, answer.clone());
        }
        answer
    }

    /// What the code of the function at `entry` leaves in the second integer
    /// result register of `convention`; see `second_registers::resolve`. Each
    /// body is read once per process and analyzer, and each question answered
    /// once.
    pub(crate) fn second_register(
        &self,
        entry: ArmEntry,
        convention: CallConvention,
    ) -> Option<SecondRegister> {
        if !super::second_registers::asked(convention) {
            return None;
        }
        let image = self.image()?;
        let analysis = question_analysis_profile();
        let own = |start: ArmEntry| {
            let key = (start, analysis);
            if let Some(known) = self
                .second_registers
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .get(&key)
            {
                return known.clone();
            }
            let found = second_register_code(image, start, analysis, |(address, mode)| {
                image.arm32_symbol_mode(address) == Some(mode) || self.called_start(address, mode)
            });
            // As for `body`: what a failed read cut short is not kept.
            if image.capture_failure().is_none() {
                let mut known = self
                    .second_registers
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                keep(&mut known, MAX_CACHED, key, found.clone());
            }
            found
        };
        let key = ((entry, analysis), std::mem::discriminant(&convention));
        Some(self.keep(&self.second_answers, key, || SecondRegister {
            after: second_registers::resolve(entry, |start| own(start).code),
            unread: second_registers::resolve_unread(entry, |start| own(start).passes_to),
            first_read: second_registers::resolve_first(entry, |start| own(start).on_first),
            first_after: match convention {
                CallConvention::Aapcs32Vfp => {
                    second_registers::resolve(entry, |start| own(start).first)
                }
                _ => AfterCall::Unsettled,
            },
        }))
    }

    /// Whether a read of the image's verified capture failed.
    fn capture_failed(&self) -> bool {
        self.image()
            .is_some_and(|image| image.capture_failure().is_some())
    }

    /// Whether the function at `entry` leaves by the jump at `address`, through
    /// a pointer.
    pub(super) fn leaves_by_pointer(&self, entry: u64, address: u64) -> bool {
        let analysis = question_analysis_profile();
        self.image().is_some_and(|image| {
            super::return_uses::float_results::leaves_by(
                image,
                analysis,
                &self.lifted,
                entry,
                address,
            )
        })
    }

    /// The function of an ARM32 image at `address`, with the instruction set
    /// its metadata names (`float_results::place`).
    pub(super) fn arm32_place(&self, address: u64) -> Option<u64> {
        let mode = crate::analysis::observed_arm_mode_with(self.image()?, address, true)?;
        Some(super::return_uses::float_results::place((address, mode)))
    }

    /// The floating-point result a function hands on from what it ends in or
    /// calls last, on a CPU whose code the caller index does not read. Go code
    /// has a convention of its own.
    pub(super) fn float_result_handed_on(
        &self,
        entry: u64,
        links: &super::return_uses::float_results::Links<'_>,
    ) -> Option<super::return_uses::float_results::FloatResult> {
        let image = self.image()?;
        if !*self.no_go.get_or_init(|| image.holds_no_go()) {
            return None;
        }
        super::return_uses::float_results::handed_on(
            image,
            question_analysis_profile(),
            &self.handed_on_floats,
            &self.lifted,
            &|| {
                let build = || super::return_uses::float_results::Branches::build(image);
                self.branches.get_or_init(build).as_ref()
            },
            entry,
            links,
        )
    }

    /// The image's caller index (the return-types layer), built once.
    pub(crate) fn caller_index(&self) -> Option<Arc<CallerIndex>> {
        let mut callers = self
            .callers
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(known) = &*callers {
            return known.clone();
        }
        let image = self.image()?;
        let built = CallerIndex::build(image).map(Arc::new);
        if image.capture_failure().is_some() {
            // An index cut short by a failed read of the verified capture
            // is not kept, and the sweep keeps nothing computed after it.
            return None;
        }
        *callers = Some(built.clone());
        built
    }

    /// The argument registers of `convention` that the function at `entry`
    /// reads, as a mask over [`argument_registers`]; see
    /// [`resolve_reads`]. Under AAPCS32 (IR schema 61) an empty answer is
    /// given only when it is exact ([`BodyReads::exact`], nothing handed
    /// on): the caller then passes no argument at all.
    pub fn argument_reads(&self, entry: u64, convention: CallConvention) -> Option<u32> {
        let mask = resolve_reads(entry, |address| self.body_or_behind(address, convention))?;
        if mask == 0 && convention == CallConvention::Aapcs32 {
            return (resolve_exact_reads(entry, |address| self.body(address, convention))
                == Some(0))
            .then_some(0);
        }
        Some(mask)
    }

    /// [`Self::body`], or for a stub that of the function behind it
    /// ([`Self::behind_stub`]). Such a function reads what it moves to another
    /// place, too: no compiler moves what is no parameter. What a jump to another
    /// stub hands on is counted with the rest.
    fn body_or_behind(&self, address: u64, convention: CallConvention) -> Option<BodyReads> {
        let behind = self.behind_stub(address, convention);
        let stub = behind.is_some();
        let mut body = match behind {
            Some((_, body)) => body,
            None => self.body(address, convention)?,
        };
        for (to, handed, moved) in std::mem::take(&mut body.into_jumps) {
            if to != address && self.behind_stub(to, convention).is_some() {
                body.forwarded.push((to, handed));
                body.moved |= moved;
            }
        }
        if stub {
            body.direct = body.direct & !body.rest | body.moved;
        }
        Some(body)
    }

    /// The arguments of the function at `entry` that ARM64 code shows for certain
    /// (`CalleeSource::list_reads`): those of its own body, and those that it hands
    /// on as they came to a function that shows them. The code is only read whole
    /// where a look at its beginning leaves one of `wanted` open.
    pub(crate) fn list_reads(
        &self,
        entry: u64,
        convention: CallConvention,
        wanted: u32,
        names: &dyn CalleeSource,
    ) -> Option<u32> {
        if convention != CallConvention::Aapcs64 {
            return None;
        }
        let image = self.image()?;
        let may = u32::from(self.keep(&self.first_looks, entry, || {
            a64_first_look::may_read(image, entry)
        }));
        if may & wanted == 0 {
            return None;
        }
        let read = self.keep(
            &self.list_answers,
            (entry, question_analysis_profile()),
            || {
                resolve_reads(entry, |address| {
                    let shown = self.shown_by_body(address, convention, names)?;
                    Some(BodyReads {
                        direct: shown.read,
                        forwarded: shown.handed,
                        ..BodyReads::default()
                    })
                })
            },
        )?;
        Some(read & may)
    }

    /// What one body shows, or the one behind a PLT stub ([`Self::behind_stub`]).
    /// The body ends where the text of the function does ([`own_body`]).
    fn shown_by_body(
        &self,
        address: u64,
        convention: CallConvention,
        names: &dyn CalleeSource,
    ) -> Option<Shown> {
        let image = self.image()?;
        let address = match crate::analysis::plt_own_definition(image, address) {
            Some(definition) if definition.ifunc || definition.weak => return None,
            Some(definition) => definition.address,
            None => address,
        };
        let analysis = question_analysis_profile();
        self.keep(&self.shown_arguments, (address, analysis), || {
            let read = self.lifted.read(image, address, None, LIMITS, analysis)?;
            let options = super::pipeline::build_options(read.profile);
            let (ir, build, jumps) = own_body(&read, &options, names)?;
            let function = &build.function;
            let reads = lifted_body_reads(&ir, None, function, convention, &jumps, read.whole());
            Some(shown_arguments::of_body(
                function, convention, &jumps, &reads,
            ))
        })
    }

    /// The function of the file whose PLT stub is at `address`, and what its body
    /// reads, where the function being decompiled takes that
    /// ([`reads_behind_stubs`]). Another file can replace the function when the
    /// program is loaded, and the answer is for the one that is there. None for
    /// - a weak definition, which is there to be replaced,
    /// - an IFUNC, whose code only chooses a function,
    /// - a function with a variable argument list ([`BodyReads::variadic`]), which
    ///   does not show all that it is given.
    fn behind_stub(&self, address: u64, convention: CallConvention) -> Option<(u64, BodyReads)> {
        if !looks_behind_stubs(convention) {
            return None;
        }
        let definition = crate::analysis::plt_own_definition(self.image()?, address)?;
        if definition.ifunc || definition.weak {
            return None;
        }
        let mut body = self.body(definition.address, convention)?;
        if body.opaque
            && let Some(today) = self.body_today(definition.address, convention)
        {
            body.join(today);
        }
        (!body.variadic).then_some((definition.address, body))
    }

    /// What a body reads in the lift of today, where it has an instruction that
    /// the older one of [`Self::body`] does not know: `mbedtls_aesce_crypt_ecb`
    /// stores its result through X3 behind `aese v0.16b, v1.16b`.
    fn body_today(&self, entry: u64, convention: CallConvention) -> Option<BodyReads> {
        let analysis = question_analysis_profile();
        let key = (entry, std::mem::discriminant(&convention), analysis);
        let reads = self.keep(&self.today_bodies, key, || {
            let read = self
                .lifted
                .read(self.image()?, entry, None, LIMITS, analysis)?;
            let options = super::pipeline::build_options(read.profile);
            let build = ssa_build::build(&read.ir, &options).ok()?;
            let tail_jumps = super::pipeline::GraphSideInfo::tail_jumps_of(read.graph());
            Some(lifted_body_reads(
                &read.ir,
                None,
                &build.function,
                convention,
                &tail_jumps,
                read.whole(),
            ))
        });
        reads.map(with_taken)
    }

    /// Whether the function at `entry` reads the argument register at `place`
    /// or one behind it: what its instructions say for certain, or
    /// [`Self::argument_reads`].
    pub(super) fn reads_argument_from(
        &self,
        entry: u64,
        convention: CallConvention,
        place: usize,
    ) -> bool {
        let known = || {
            self.first_reads
                .lock()
                .unwrap_or_else(|error| error.into_inner())
        };
        let wanted = u8::MAX.checked_shl(place as u32).unwrap_or(0);
        let behind = self.behind_stub(entry, convention);
        let code = behind.map_or(entry, |(code, _)| code);
        let key = (code, std::mem::discriminant(&convention), wanted);
        let first = known().get(&key).copied();
        let first = first.unwrap_or_else(|| {
            let first = self
                .image()
                .is_some_and(|image| super::first_reads::reads(image, code, convention, wanted));
            let mut known = known();
            keep(&mut known, MAX_CACHED, key, first);
            first
        });
        first
            || self
                .argument_reads(entry, convention)
                .is_some_and(|mask| mask >> place != 0)
    }

    /// [`Self::argument_reads`], where a body that hands a register on to the
    /// PLT stub of one of the image's own exports hands it to the image's
    /// definition of the symbol. For questions that came with semantic bit 60.
    fn argument_reads_through_stubs(&self, entry: u64, convention: CallConvention) -> Option<u32> {
        let image = self.image()?;
        let reads = resolve_reads(entry, |address| {
            let definition = crate::analysis::plt_export_definition(image, address);
            self.body(definition.unwrap_or(address), convention)
        })?;
        image.capture_failure().is_none().then_some(reads)
    }

    /// See `CalleeSource::used_reads`. The bodies are followed as
    /// [`Self::argument_reads_through_stubs`] follows them. An ARM32 function
    /// pushes R3 to make room, too, and the older look at a body cannot always
    /// tell, as it goes on into the function that the body jumps to. Where that
    /// decides, the body is read as it is known today.
    pub(crate) fn used_reads(&self, entry: u64, convention: CallConvention) -> Option<UsedReads> {
        fn visit(
            entry: u64,
            convention: CallConvention,
            chain: &mut Vec<u64>,
            budget: &mut usize,
            body: &dyn Fn(u64) -> Option<BodyReads>,
        ) -> Option<UsedReads> {
            *budget = budget.checked_sub(1)?;
            let reads = body(entry)?;
            // What a function hands on to one that only saves it may be none.
            let (saved, open) = if chain.is_empty() {
                (reads.open, reads.open)
            } else {
                (reads.saved, 0)
            };
            let mut found = UsedReads {
                registers: reads.direct & !saved,
                used: used_of(&reads, convention),
                moved: reads.moved,
                through: reads.through,
                open,
            };
            if chain.len() >= MAX_DEPTH {
                return Some(found);
            }
            chain.push(entry);
            for &(destination, handed) in &reads.forwarded {
                let known = found.registers & (found.used | found.moved);
                if handed & !known == 0 || chain.contains(&destination) {
                    continue;
                }
                if let Some(read) = visit(destination, convention, chain, budget, body) {
                    found.registers |= handed & read.registers;
                    found.used |= handed & read.used;
                    found.moved |= handed & read.moved;
                    found.through |= handed & read.through;
                }
            }
            found.open &= !found.registers;
            chain.pop();
            Some(found)
        }
        let image = self.image()?;
        let arm32 = matches!(
            convention,
            CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp
        );
        let last = 1u32 << (argument_registers(convention).len().max(1) - 1);
        let body = |address| {
            let code = crate::analysis::plt_export_definition(image, address).unwrap_or(address);
            let reads = self.body(code, convention)?;
            let today = || {
                let side = self.side_body(image, code, convention, question_analysis_profile())?;
                let reads = side.arguments.filter(|_| side.closed)?;
                Some(with_taken(*reads))
            };
            if arm32 && used_of(&reads, convention) & !reads.moved & last != 0 {
                return Some(today().unwrap_or(reads));
            }
            Some(reads)
        };
        let mut budget = MAX_BODIES;
        let found = visit(entry, convention, &mut Vec::new(), &mut budget, &body)?;
        let known = found != UsedReads::default() && image.capture_failure().is_none();
        known.then_some(found)
    }

    /// The argument registers of `convention` that the function at `entry`
    /// may read (`may_read::resolve`): a register the mask leaves out is
    /// read neither by its body nor by one the register is handed on to.
    /// [`Self::argument_reads`] (at least these) and
    /// [`Self::closed_argument_reads`] (nothing more behind a limit, or
    /// through a pointer) do not say that. `None` where any may be read.
    ///
    /// A PLT stub of one of the image's own exports is read as the image's
    /// definition of the symbol. `import_reads` gives the argument registers
    /// an import reads, by its stub.
    ///
    /// ARM code is asked again as the lift of today shows it, where the older
    /// one of [`Self::body`] leaves something open: that one does not know
    /// `vadd.f64`, for one, and the function might read any register there.
    pub fn argument_reads_at_most(
        &self,
        entry: u64,
        convention: CallConvention,
        mut import_reads: impl FnMut(u64) -> Option<u32>,
    ) -> Option<u32> {
        let image = self.image()?;
        let arm = matches!(
            convention,
            CallConvention::Aapcs64 | CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp
        );
        let own = |address| {
            let may = self.body(address, convention)?.may;
            if !arm || may.own != u32::MAX {
                return Some(may);
            }
            let analysis = question_analysis_profile();
            let today = self.side_body(image, address, convention, analysis);
            Some(today.map_or(may, |today| today.may))
        };
        let body = |address| {
            if let Some(definition) = crate::analysis::plt_export_definition(image, address) {
                return own(definition);
            }
            if crate::analysis::import_stub_slot(image, address).is_some() {
                return Some(super::may_read::MayRead {
                    own: import_reads(address)?,
                    ..super::may_read::MayRead::default()
                });
            }
            own(address)
        };
        super::may_read::resolve(entry, body, |address| {
            self.vector_answer(address, convention, None)
                .is_some_and(|reads| reads.result.floating())
        })
    }

    fn closed_body(
        &self,
        entry: u64,
        convention: CallConvention,
        pe_zeroed: bool,
    ) -> Option<CachedBody> {
        // A body the Thumb coprocessor layer reads differently is not
        // closed for a caller under the layer: the earlier lift modeled a
        // word of the coprocessor space as an operation it is not.
        if THUMB_COPROCESSORS.with(std::cell::Cell::get)
            && self
                .cached_body(entry, convention)
                .is_some_and(|reads| reads.thumb_coprocessors.is_some())
        {
            return None;
        }
        let key = (entry, std::mem::discriminant(&convention), pe_zeroed);
        let plain = match self
            .closed
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&key)
        {
            Some(KeptClosed::Open) => return None,
            Some(KeptClosed::Other(known)) => return Some((**known).clone()),
            Some(KeptClosed::Plain) => true,
            None => false,
        };
        if plain {
            return self.cached_body(entry, convention).map(CachedBody::Body);
        }
        self.keep_bodies(self.image()?, entry, convention, pe_zeroed)
            .1
    }

    /// The argument registers of `convention` that the function at `entry`
    /// reads, when its body and every body it forwards a register to are
    /// closed ([`analyze_closed`], [`resolve_closed`]); the valid-C layer.
    /// `import_reads` gives the argument registers an import thunk's import
    /// reads (from its prototype).
    pub fn closed_argument_reads(
        &self,
        entry: u64,
        convention: CallConvention,
        import_reads: impl FnMut(u64) -> Option<u32>,
    ) -> Option<u32> {
        let mut eligible = convention == CallConvention::MicrosoftX64
            && PE_ZEROED_ARGUMENTS.with(std::cell::Cell::get);
        resolve_closed(
            entry,
            |address| {
                let body = self.closed_body(address, convention, eligible)?;
                // A wrapper has one destination. At the first other body,
                // every remaining path uses the original summaries.
                eligible &= matches!(body, CachedBody::Wrapper(_));
                Some(match body.original() {
                    ClosedBody::Body(reads) => ClosedBody::Body(with_taken(reads)),
                    ClosedBody::Thunk => ClosedBody::Thunk,
                })
            },
            import_reads,
        )
    }

    /// [`Self::closed_argument_reads`] of ARM32 code as the lift of today shows
    /// it. The older one knows neither `ldr r2, [r0, r1, lsl #2]` nor `stm`,
    /// for two, and a body with such an instruction is open there.
    /// `import_reads` gives the argument registers an import reads, by its
    /// stub. For questions that came with semantic bit 60.
    fn arm32_argument_reads(
        &self,
        entry: u64,
        convention: CallConvention,
        import_reads: impl FnMut(u64) -> Option<u32>,
    ) -> Option<u32> {
        if !matches!(
            convention,
            CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp
        ) {
            return None;
        }
        let image = self.image()?;
        let analysis = question_analysis_profile();
        let body = |address| {
            let definition = crate::analysis::plt_export_definition(image, address);
            if definition.is_none() && crate::analysis::import_stub_slot(image, address).is_some() {
                return Some(ClosedBody::Thunk);
            }
            let code = definition.unwrap_or(address);
            let reads = self.side_body(image, code, convention, analysis)?;
            let reads = reads.arguments.filter(|_| reads.closed)?;
            let reads = with_taken(*reads);
            // A register that a push alone saves may be an argument or none.
            (address != entry || reads.saved == 0).then_some(ClosedBody::Body(reads))
        };
        let reads = resolve_closed(entry, body, import_reads)?;
        image.capture_failure().is_none().then_some(reads)
    }

    /// See `CalleeSource::guarded_reads`. Of a function that reads nothing
    /// known, as the stub of an import, there is no answer.
    pub(crate) fn guarded_reads(
        &self,
        entry: u64,
        convention: CallConvention,
        import_reads: impl FnMut(u64) -> Option<u32>,
    ) -> Option<(u32, bool)> {
        if let Some(mask) = self.arm32_argument_reads(entry, convention, import_reads) {
            return Some((mask, true));
        }
        let mask = self.argument_reads_through_stubs(entry, convention)?;
        (mask != 0).then_some((mask, false))
    }

    /// [`Self::closed_argument_reads`] for a text that is finished: what the
    /// code reads as far as it is known today. An error when the binary
    /// could not be read, which says nothing about the code.
    pub(crate) fn known_argument_reads(
        &self,
        entry: u64,
        convention: CallConvention,
    ) -> Result<Option<u32>, ()> {
        // Every layer that takes a register out of the lists of the calls.
        let _layers = (thumb_coprocessor_reads(true), pe_zeroed_arguments(true));
        let reads = self.closed_argument_reads(entry, convention, |_| None);
        match self.image() {
            Some(image) if image.capture_failure().is_none() => Ok(reads),
            _ => Err(()),
        }
    }

    /// The function of the binary itself that the PLT entry at `stub` stands
    /// for, for a text that is finished. An error as in
    /// [`Self::known_argument_reads`].
    pub(crate) fn known_export_definition(&self, stub: u64) -> Result<Option<u64>, ()> {
        let image = self.image().ok_or(())?;
        let found = crate::analysis::plt_export_definition(image, stub);
        match image.capture_failure() {
            None => Ok(found),
            Some(_) => Err(()),
        }
    }
}

/// The argument registers the function at `entry` reads, as
/// [`resolve_reads`] follows them, when every body the walk looks at has
/// an answer: a forwarded register whose destination has none leaves the
/// whole answer `None`. A register handed to an import thunk is read when
/// the import's prototype has a parameter in it (`import_reads`, `None`
/// without a prototype, which leaves the answer `None`); a thunk at `entry`
/// itself has no answer, its count being its prototype's. As for
/// [`resolve_reads`], a function already on the chain (recursion), one past
/// the depth ([`MAX_DEPTH`]) and one past the body budget ([`MAX_BODIES`])
/// read nothing more, and a register handed through a pointer is not read.
pub fn resolve_closed(
    entry: u64,
    mut body: impl FnMut(u64) -> Option<ClosedBody>,
    mut import_reads: impl FnMut(u64) -> Option<u32>,
) -> Option<u32> {
    fn visit(
        reads: BodyReads,
        chain: &mut Vec<u64>,
        budget: &mut usize,
        body: &mut dyn FnMut(u64) -> Option<ClosedBody>,
        import_reads: &mut dyn FnMut(u64) -> Option<u32>,
    ) -> Option<u32> {
        let mut mask = reads.direct;
        if chain.len() > MAX_DEPTH {
            return Some(mask);
        }
        for &(destination, handed) in &reads.forwarded {
            if handed & !mask == 0 || chain.contains(&destination) {
                continue;
            }
            let Some(left) = budget.checked_sub(1) else {
                break;
            };
            *budget = left;
            let read = match body(destination)? {
                ClosedBody::Thunk => import_reads(destination)?,
                // Whether it is an argument is not known.
                ClosedBody::Body(inner) if handed & !mask & inner.saved != 0 => return None,
                ClosedBody::Body(inner) => {
                    chain.push(destination);
                    let read = visit(inner, chain, budget, body, import_reads);
                    chain.pop();
                    read?
                }
            };
            mask |= handed & read;
        }
        Some(mask)
    }
    let ClosedBody::Body(reads) = body(entry)? else {
        return None;
    };
    let mut budget = MAX_BODIES - 1;
    visit(
        reads,
        &mut vec![entry],
        &mut budget,
        &mut body,
        &mut import_reads,
    )
}

/// The body of a function as its own text has it, and its tail calls: a jump to a
/// function that `names` has ends the body (`tailcall`), unless `calls::prepare`
/// finds no tail call there. Then the code behind it is part of the body, as in
/// `pipeline::native`. A tail call under Go's convention is not among them, for it
/// hands on other registers. `None` where the body cannot be built.
fn own_body<'a>(
    read: &'a super::lifted_callees::Lifted,
    options: &BuildOptions,
    names: &dyn CalleeSource,
) -> Option<(Cow<'a, crate::ir::FunctionIr>, ssa_build::Build, Vec<u64>)> {
    let (graph, profile) = (read.graph(), read.profile);
    let known = super::pipeline::GraphSideInfo::tail_jumps_of(graph);
    // The starts whose jump is no tail call. Each round adds one at least.
    let mut kept = Vec::new();
    loop {
        let starts = tailcall::tail_starts(&read.ir, names, &kept, None);
        let mut ir = Cow::Borrowed(&read.ir);
        if !starts.is_empty() {
            tailcall::leave_out(ir.to_mut(), &starts);
        }
        let build = ssa_build::build(&ir, options).ok()?;
        if starts.is_empty() {
            return Some((ir, build, known));
        }
        let side = super::pipeline::GraphSideInfo {
            format: graph.format.clone(),
            architecture: graph.architecture.clone(),
            tail_jumps: known.clone(),
            tail_targets: starts,
            ..Default::default()
        };
        let mut prepared = build.function.clone();
        super::calls::prepare_with(
            &mut prepared,
            Some(&side),
            read.ir.schema_version,
            profile.has_repeated_tail_jumps(),
            profile.has_mixed_tail_jumps(),
            profile.has_arm32_apcs_frames(),
            profile.has_outputs_025_later(),
        );
        let refused = super::calls::refused_tail_targets(&prepared, Some(&side));
        if refused.is_empty() {
            let out = build.function.blocks.iter().filter_map(|block| {
                let Terminator::Unrecovered {
                    target: Some(destination),
                    ..
                } = block.term
                else {
                    return None;
                };
                let known = side.tail_targets.binary_search(&destination).is_ok()
                    && names.start(destination) == Some(super::calls::Start::Function);
                let last = (block.first_insn + block.insn_count).checked_sub(1)?;
                known.then(|| build.function.insns.get(last as usize))?
            });
            let jumps = out.map(|jump| jump.address).chain(known).collect();
            return Some((ir, build, jumps));
        }
        kept.extend(refused);
        kept.sort_unstable();
        kept.dedup();
    }
}

/// The argument registers the function at `entry` reads, following what
/// each body forwards through at most [`MAX_DEPTH`] functions and
/// [`MAX_BODIES`] bodies in all. A function already on the chain
/// (recursion), one past the depth and one past the body budget read
/// nothing more. `None` when the function at `entry` itself has no answer.
pub fn resolve_reads(entry: u64, mut body: impl FnMut(u64) -> Option<BodyReads>) -> Option<u32> {
    let mut budget = MAX_BODIES;
    let mut limited = |address: u64| {
        budget = budget.checked_sub(1)?;
        body(address)
    };
    fn visit(
        entry: u64,
        chain: &mut Vec<u64>,
        body: &mut dyn FnMut(u64) -> Option<BodyReads>,
    ) -> Option<u32> {
        let mut reads = body(entry)?;
        if !chain.is_empty() {
            reads.direct &= !reads.saved;
        }
        if chain.len() >= MAX_DEPTH {
            return Some(reads.direct);
        }
        chain.push(entry);
        let mask = reads.resolve(|destination| {
            if chain.contains(&destination) {
                None
            } else {
                visit(destination, chain, body)
            }
        });
        chain.pop();
        Some(mask)
    }
    visit(entry, &mut Vec::new(), &mut limited)
}

/// As [`resolve_reads`], but only from exact answers
/// ([`BodyReads::exact`]): `None` unless the body at `entry` and every
/// body a handed register reaches is exact, within the same bounds. A
/// register handed back to a function already on the chain (recursion)
/// is not read by that path.
pub fn resolve_exact_reads(
    entry: u64,
    mut body: impl FnMut(u64) -> Option<BodyReads>,
) -> Option<u32> {
    let mut budget = MAX_BODIES;
    fn visit(
        entry: u64,
        chain: &mut Vec<u64>,
        budget: &mut usize,
        body: &mut dyn FnMut(u64) -> Option<BodyReads>,
    ) -> Option<u32> {
        *budget = budget.checked_sub(1)?;
        let reads = body(entry).filter(|reads| reads.exact)?;
        let mut mask = reads.direct;
        if reads
            .forwarded
            .iter()
            .all(|&(_, handed)| handed & !mask == 0)
        {
            return Some(mask);
        }
        if chain.len() >= MAX_DEPTH {
            return None;
        }
        chain.push(entry);
        for &(destination, handed) in &reads.forwarded {
            if handed & !mask == 0 || chain.contains(&destination) {
                continue;
            }
            let Some(read) = visit(destination, chain, budget, body) else {
                chain.pop();
                return None;
            };
            mask |= handed & read;
        }
        chain.pop();
        Some(mask)
    }
    visit(entry, &mut Vec::new(), &mut budget, &mut body)
}

#[cfg(test)]
#[path = "callee_reads_tests.rs"]
mod tests;
