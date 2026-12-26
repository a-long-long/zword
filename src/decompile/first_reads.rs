//! The argument registers that the instructions of an x86-64 function read for
//! certain.
//!
//! What a caller left in the last argument registers is an argument where the
//! callee reads it (`calls::settled_arguments`). `callee_reads` says that of
//! every callee, from an analysis of its whole body; most read their arguments
//! right away, and then a few instructions say it. A register that is missing
//! here says nothing.
//!
//! A read is an address of memory, a value that goes to memory other than the
//! stack, a comparison, or a computation. A copy to another register is none,
//! but what is read of the copy is read of the argument. So is what a function
//! reads that is called while the register still holds what the caller left in
//! it. One that is handed on in another register is not followed, as
//! `callee_reads::resolve_reads` does not.
//!
//! A System V function that reads RAX as its caller left it has a variable
//! argument list, and puts all argument registers away. A value that goes to
//! memory says nothing there.

use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory,
    Mnemonic, OpAccess, OpKind, Register,
};
use smallvec::SmallVec;

use super::callee_reads::MAX_DEPTH;
use super::id_hash::InputMap;
use crate::image::Image;
use crate::ir::CallConvention;

/// Instructions looked at in one function.
const MAX_INSTRUCTIONS: usize = 400;
/// Functions looked at for one answer.
const MAX_FUNCTIONS: usize = 12;
/// Bytes read at once.
const BYTES: usize = 256;

/// The registers of `calls::argument_registers`, in its order.
fn registers(convention: CallConvention) -> &'static [Register] {
    use Register::*;
    match convention {
        CallConvention::SysvAmd64 => &[RDI, RSI, RDX, RCX, R8, R9],
        CallConvention::MicrosoftX64 => &[RCX, RDX, R8, R9],
        _ => &[],
    }
}

/// The registers a call leaves as they were, by number.
fn preserved(convention: CallConvention) -> &'static [Register] {
    use Register::*;
    match convention {
        CallConvention::MicrosoftX64 => &[RBX, RBP, RSI, RDI, R12, R13, R14, R15],
        _ => &[RBX, RBP, R12, R13, R14, R15],
    }
}

/// The arguments each general register may hold, as their bits, and [`COUNT`].
type Held = [u8; 16];
/// What the caller left in RAX: how many vector registers it passes to a
/// variable argument list.
const COUNT: u8 = 1 << 7;

/// The registers of one place in the code.
#[derive(Clone, Copy)]
struct State {
    held: Held,
    /// The arguments whose own registers were not written on any path.
    own: u8,
}

/// A function that is given arguments in their own registers: by the call or
/// jump at an address, which one, and the arguments.
type Handed = SmallVec<[(u64, u64, u8); 8]>;

/// Whether the function at `entry`, or one that it hands them on to, reads one
/// of the argument registers in the mask `wanted` as its caller left them.
pub(super) fn reads(image: &Image, entry: u64, convention: CallConvention, wanted: u8) -> bool {
    if registers(convention).is_empty() {
        return false;
    }
    // The functions, and how many calls away each is.
    let mut asked: SmallVec<[(u64, u8, usize); 8]> = smallvec::smallvec![(entry, wanted, 0)];
    let mut next = 0;
    let mut handed = Handed::new();
    while let Some(&(entry, wanted, calls)) = asked.get(next).filter(|_| next < MAX_FUNCTIONS) {
        next += 1;
        handed.clear();
        if within(image, entry, convention, wanted, &mut handed) {
            return true;
        }
        if calls == MAX_DEPTH {
            continue;
        }
        for &(_, to, wanted) in handed.iter().filter(|(.., wanted)| *wanted != 0) {
            let known = asked
                .iter()
                .any(|&(known, for_these, _)| known == to && wanted & !for_these == 0);
            if !known {
                asked.push((to, wanted, calls + 1));
            }
        }
    }
    false
}

/// Whether the function at `entry` reads one of `wanted` itself.
fn within(
    image: &Image,
    entry: u64,
    convention: CallConvention,
    wanted: u8,
    handed: &mut Handed,
) -> bool {
    let mut cut = Some(false);
    if follow(image, entry, convention, wanted, handed, &mut cut) {
        return true;
    }
    // A way that was not followed to a call may have written the register the
    // call hands on.
    if cut == Some(true) && handed.iter().any(|&(.., given)| given != 0) {
        handed.clear();
        return follow(image, entry, convention, wanted, handed, &mut None);
    }
    false
}

/// Notes that the function goes on at `to` from `at` with the arguments `own`.
/// With another way to the same place one may be gone.
fn hand_on(handed: &mut Handed, at: u64, to: u64, own: u8) {
    match handed.iter_mut().find(|(from, ..)| *from == at) {
        Some((_, _, given)) => *given &= own,
        None => handed.push((at, to, own)),
    }
}

/// What stands between two functions.
pub(super) fn is_filler(instruction: &Instruction) -> bool {
    matches!(instruction.mnemonic(), Mnemonic::Nop | Mnemonic::Int3)
        || instruction.op_count() == 2
            && instruction.mnemonic() == Mnemonic::Xchg
            && instruction.op0_register() == instruction.op1_register()
}

/// [`within`]. A way ends where nothing more can be read on it, and `cut` then
/// says that one did; with `None` each is followed to its end.
fn follow(
    image: &Image,
    entry: u64,
    convention: CallConvention,
    wanted: u8,
    handed: &mut Handed,
    cut: &mut Option<bool>,
) -> bool {
    let arguments = registers(convention);
    let wanted = wanted & !(u8::MAX << arguments.len());
    let mut held: Held = [0; 16];
    for (place, register) in arguments.iter().enumerate() {
        held[register.number()] = 1 << place & wanted;
    }
    if convention == CallConvention::SysvAmd64 {
        held[Register::RAX.number()] = COUNT;
    }
    // One of them goes to memory; and the function reads the count, or may on
    // a path that was not followed to where it is gone.
    let (mut stored, mut variadic) = (false, false);
    // Code that is not known to be the function's own is asked as another one.
    let extents = image.function_extents();
    let end = extents.get(&entry).copied().flatten();
    let is_other = |to: u64| match end {
        Some(end) => !(entry..end).contains(&to),
        None => to != entry && extents.contains_key(&to),
    };
    let start = State { held, own: wanted };
    let mut states: InputMap<u64, State> = InputMap::default();
    let mut waiting: SmallVec<[(u64, State); 8]> = smallvec::smallvec![(entry, start)];
    let mut factory = InstructionInfoFactory::new();
    let mut instruction = Instruction::default();
    let mut buffer = [0; BYTES];
    let mut seen = 0;
    while let Some((start, state)) = waiting.pop() {
        let known = states.entry(start).or_insert(State {
            held: [0; 16],
            own: u8::MAX,
        });
        let mut new = known.own & !state.own != 0;
        known.own &= state.own;
        for (known, here) in known.held.iter_mut().zip(&state.held) {
            new |= *here & !*known != 0;
            *known |= *here;
        }
        // Nothing more than before.
        if !new {
            continue;
        }
        let State { mut held, mut own } = *known;
        let mut address = start;
        // Nothing but padding since a call.
        let mut behind_call = false;
        'run: loop {
            let Ok(bytes) = image.read_code_into(address, &mut buffer) else {
                break;
            };
            let mut decoder = Decoder::with_ip(64, bytes, address, DecoderOptions::NONE);
            let first = address;
            loop {
                // The last bytes may be a part of an instruction.
                if decoder.position() + 15 > bytes.len() && address != first {
                    continue 'run;
                }
                if seen == MAX_INSTRUCTIONS {
                    handed.clear();
                    return false;
                }
                if !decoder.can_decode() {
                    break 'run;
                }
                seen += 1;
                decoder.decode_out(&mut instruction);
                if instruction.is_invalid() {
                    break 'run;
                }
                if address != start && states.contains_key(&address) {
                    waiting.push((address, State { held, own }));
                    break 'run;
                }
                // Where the code ends in a call, that does not return. Else the
                // function goes on in the next one.
                if address != start && is_other(address) {
                    if !behind_call {
                        hand_on(handed, address, address, own);
                    }
                    break 'run;
                }
                behind_call &= is_filler(&instruction);
                let at = address;
                address = instruction.next_ip();
                let (read, put) = uses(&instruction, &held);
                if read & !COUNT != 0 {
                    return true;
                }
                variadic = variadic || counts(&instruction, &mut factory, &held);
                stored |= put & !COUNT != 0;
                match instruction.flow_control() {
                    FlowControl::Next => {
                        pass(&instruction, &mut factory, &mut held);
                        for (place, register) in arguments.iter().enumerate() {
                            if held[register.number()] & 1 << place == 0 {
                                own &= !(1 << place);
                            }
                        }
                    }
                    flow @ (FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch) => {
                        let to = instruction.near_branch_target();
                        if is_other(to) {
                            hand_on(handed, at, to, own);
                        } else {
                            waiting.push((to, State { held, own }));
                        }
                        if flow == FlowControl::UnconditionalBranch {
                            break 'run;
                        }
                    }
                    FlowControl::Call | FlowControl::IndirectCall => {
                        if instruction.op0_kind() == OpKind::NearBranch64 {
                            hand_on(handed, at, instruction.near_branch_target(), own);
                        }
                        own = 0;
                        behind_call = true;
                        let kept = preserved(convention);
                        for (number, held) in held.iter_mut().enumerate() {
                            if !kept.iter().any(|register| register.number() == number) {
                                *held = 0;
                            }
                        }
                    }
                    _ => break 'run,
                }
                let of_interest = if stored { COUNT } else { !COUNT };
                if let Some(cut) = cut
                    && held.iter().all(|held| held & of_interest == 0)
                {
                    variadic |= held.iter().any(|held| held & COUNT != 0);
                    *cut = true;
                    break 'run;
                }
            }
        }
    }
    stored && !variadic
}

/// Whether `instruction` reads the count, and does not only copy it or put it
/// away.
fn counts(instruction: &Instruction, factory: &mut InstructionInfoFactory, held: &Held) -> bool {
    if held.iter().all(|held| held & COUNT == 0)
        || instruction.mnemonic() == Mnemonic::Push
        || copies(instruction)
    {
        return false;
    }
    let stores = instruction.mnemonic() == Mnemonic::Mov
        && instruction.op0_kind() == OpKind::Memory
        && instruction.op1_kind() == OpKind::Register;
    if stores {
        return (holds(held, instruction.memory_base()) | holds(held, instruction.memory_index()))
            & COUNT
            != 0;
    }
    let used = factory.info(instruction).used_registers();
    used.iter().any(|used| {
        !matches!(used.access(), OpAccess::Write | OpAccess::CondWrite)
            && holds(held, used.register()) & COUNT != 0
    })
}

/// Whether it copies a register as a whole, or its lower half.
fn copies(instruction: &Instruction) -> bool {
    instruction.mnemonic() == Mnemonic::Mov
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Register
        && instruction.op0_register().size() >= 4
}

/// What the registers hold behind `instruction`.
fn pass(instruction: &Instruction, factory: &mut InstructionInfoFactory, held: &mut Held) {
    let copied = copies(instruction).then(|| holds(held, instruction.op1_register()));
    for used in factory.info(instruction).used_registers() {
        let whole = used.register().full_register();
        if whole.is_gpr64() && !matches!(used.access(), OpAccess::Read | OpAccess::CondRead) {
            held[whole.number()] = 0;
        }
    }
    if let Some(copied) = copied {
        held[instruction.op0_register().full_register().number()] = copied;
    }
}

fn holds(held: &Held, register: Register) -> u8 {
    let whole = register.full_register();
    if whole.is_gpr64() {
        held[whole.number()]
    } else {
        0
    }
}

/// What `instruction` reads for certain of the arguments, and those whose
/// value it puts into memory other than the stack.
fn uses(instruction: &Instruction, held: &Held) -> (u8, u8) {
    use Mnemonic::*;
    let mnemonic = instruction.mnemonic();
    let of_operand = |at: u32| match instruction.op_kind(at) {
        OpKind::Register => holds(held, instruction.op_register(at)),
        _ => 0,
    };
    // `xor r, r` and `sub r, r` set a constant, as `and r, 0` and `or r, -1`
    // do, and a constant says nothing of what was there.
    let idiom = instruction.op0_kind() == OpKind::Register
        && match mnemonic {
            Xor | Sub | Sbb => {
                instruction.op1_kind() == OpKind::Register
                    && instruction.op0_register() == instruction.op1_register()
            }
            And | Or => instruction.op1_kind() != OpKind::Register,
            _ => false,
        };
    let conditional =
        instruction.condition_code() != ConditionCode::None && instruction.op_count() == 2;
    let mut found = 0;
    match mnemonic {
        _ if idiom => {}
        Cmp | Test | Add | Sub | Adc | Sbb | And | Or | Xor => {
            found |= of_operand(0) | of_operand(1);
        }
        Imul if instruction.op_count() == 2 => found |= of_operand(0) | of_operand(1),
        Imul | Movsxd | Movsx | Movzx => found |= of_operand(1),
        Inc | Dec | Neg | Not | Shl | Shr | Sar => found |= of_operand(0),
        _ if conditional => found |= of_operand(1),
        _ => {}
    }
    let in_memory = instruction.op_kinds().any(|kind| kind == OpKind::Memory);
    if !in_memory || mnemonic == Nop {
        return (found, 0);
    }
    let base = instruction.memory_base();
    if mnemonic == Lea {
        // `lea rax, [rdi]` is a copy.
        let computes = instruction.memory_index() != Register::None
            || instruction.memory_displacement64() != 0;
        if computes {
            found |= holds(held, base) | holds(held, instruction.memory_index());
        }
        return (found, 0);
    }
    found |= holds(held, base) | holds(held, instruction.memory_index());
    let on_the_stack = matches!(base, Register::RSP | Register::RBP);
    let stores = mnemonic == Mov && instruction.op0_kind() == OpKind::Memory && !on_the_stack;
    (found, if stores { of_operand(1) } else { 0 })
}

#[cfg(test)]
#[path = "first_reads_tests.rs"]
mod tests;
