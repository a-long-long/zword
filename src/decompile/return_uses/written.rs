//! What the body of a function says about its result: an instruction that
//! only makes a value in RAX or XMM0, and nothing but a return reads it.
//!
//! What a function leaves in RAX is often no result: the source of its last
//! store, what its last callee returned. The callers decide there. But a
//! compiler writes no register for nothing. `seto al; ret` in a function
//! whose every caller drops the answer still computes an answer, and a text
//! without it lost what the code does.
//!
//! Read against the debug information of 24 builds of Lua, zlib, bzip2 and
//! GSL for x86-64 ELF (GCC and Clang, `-O0` to `-Os`): none of the 3,427
//! functions declared `void` has such an instruction, and 6,327 of the 7,659
//! that return an integer or a pointer do.

use std::collections::HashSet;

use iced_x86::{FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind};
use iced_x86::{Register, RflagsBits};

use super::{Clear, RAX, XMM0, clear_of, is_block_load, near_target, result_bit, step};
use crate::ir::{FunctionIr, InstructionIr, IrBlock};

/// Instructions looked at behind the writes of one function, on all paths
/// together: an answer is not given beyond them.
const MAX_STEPS: usize = 4096;

/// Whether an instruction of the x86-64 function `ir` makes a value for a
/// return and for nothing else: it writes no register but RAX or XMM0 and no
/// memory; a return is reached with the value; and no instruction reads the
/// value, or a flag the instruction set, on any path. The end of the
/// recorded code, a jump out of it and an indirect jump may read it. So may a
/// call that is reached with it in XMM0, or with a small constant in RAX: AL
/// counts the vector registers of a variadic call.
///
/// A compiler leaves a copy of a register behind where it moved a variable
/// that lives on: such a copy counts only where every path from it returns.
/// The clears a compiler puts before a return to leave nothing in the
/// registers ([`clears_registers`]) make no value.
///
/// Such an instruction is found from the returns backwards: before a call,
/// an indirect jump, or an instruction that reads or replaces the register,
/// none can reach the return. Most functions end that search after a few
/// instructions; the others of the function are not decoded.
pub(super) fn makes_a_result(ir: &FunctionIr) -> bool {
    makes(ir, RAX | XMM0, None)
}

/// [`makes_a_result`] for the registers of `wanted` alone. With `returns`, only a
/// value that reaches a return at one of these addresses counts, and a copy also
/// where a loop comes back to it and makes it anew: `last = p; p = p->next`.
pub(super) fn makes(ir: &FunctionIr, wanted: u8, returns: Option<&[u64]>) -> bool {
    let code = Code::new(ir);
    let mut factory = InstructionInfoFactory::new();
    let mut steps = 0;
    let mut sought = vec![0; code.blocks.len()];
    let mut work: Vec<(usize, u8)> = Vec::new();
    for (index, block) in code.blocks.iter().enumerate() {
        if block.successors.is_empty()
            && let Some(last) = block.instructions.last().and_then(decoded)
            && last.flow_control() == FlowControl::Return
            && returns.is_none_or(|returns| returns.contains(&last.ip()))
        {
            work.push((index, wanted));
        }
    }
    let mut before: Option<Vec<(u64, usize)>> = None;
    while let Some((index, live)) = work.pop() {
        let mut live = live & !sought[index];
        sought[index] |= live;
        for insn in code.blocks[index].instructions.iter().rev() {
            if live == 0 {
                break;
            }
            let Some(instruction) = decoded(insn) else {
                return false;
            };
            match instruction.flow_control() {
                FlowControl::Return => continue,
                FlowControl::Next
                | FlowControl::UnconditionalBranch
                | FlowControl::ConditionalBranch => {}
                _ => {
                    live = 0;
                    break;
                }
            }
            if touched(&instruction) & live == 0 {
                continue;
            }
            if let Some(result) = value_made(&mut factory, &instruction)
                && result & live != 0
                && !clears_registers(&code, &instruction)
                && !(result == XMM0 && is_block_load(&instruction))
                && only_returned(
                    &mut factory,
                    &code,
                    &instruction,
                    result,
                    returns.is_some(),
                    &mut steps,
                )
            {
                return true;
            }
            for register in [RAX, XMM0] {
                if live & register != 0
                    && step(&mut factory, &instruction, register, &mut false) != Some(register)
                {
                    live &= !register;
                }
            }
        }
        if live == 0 {
            continue;
        }
        let edges = before.get_or_insert_with(|| {
            let blocks = code.blocks.iter().enumerate();
            let mut edges: Vec<(u64, usize)> = blocks
                .flat_map(|(from, block)| block.successors.iter().map(move |&to| (to, from)))
                .collect();
            edges.sort_unstable();
            edges
        });
        let start = code.blocks[index].start;
        let first = edges.partition_point(|&(to, _)| to < start);
        for &(_, from) in edges[first..].iter().take_while(|&&(to, _)| to == start) {
            work.push((from, live));
        }
    }
    false
}

/// [`makes_a_result`] without its search: every instruction of the function
/// is tried.
#[cfg(test)]
pub(super) fn makes_a_result_tried(ir: &FunctionIr) -> bool {
    let code = Code::new(ir);
    let mut factory = InstructionInfoFactory::new();
    let mut instructions = code.blocks.iter().flat_map(|block| &block.instructions);
    instructions.any(|insn| {
        let instruction = decoded(insn).unwrap();
        value_made(&mut factory, &instruction).is_some_and(|result| {
            !clears_registers(&code, &instruction)
                && !(result == XMM0 && is_block_load(&instruction))
                && only_returned(&mut factory, &code, &instruction, result, false, &mut 0)
        })
    })
}

/// The code of a function, decoded where a walk reaches it.
struct Code<'a> {
    /// The blocks that hold instructions, by address.
    blocks: Vec<&'a IrBlock>,
}

impl<'a> Code<'a> {
    fn new(ir: &'a FunctionIr) -> Self {
        let mut blocks: Vec<&IrBlock> = ir
            .blocks
            .iter()
            .filter(|block| !block.instructions.is_empty())
            .collect();
        blocks.sort_by_key(|block| block.start);
        Self { blocks }
    }

    /// The instruction at `address`.
    fn at(&self, address: u64) -> Option<Instruction> {
        let behind = self.blocks.partition_point(|block| block.start <= address);
        self.blocks[..behind].iter().rev().find_map(|block| {
            let at = block
                .instructions
                .binary_search_by_key(&address, |insn| insn.address)
                .ok()?;
            decoded(&block.instructions[at])
        })
    }

    /// The last instruction in front of `address`.
    fn in_front_of(&self, address: u64) -> Option<Instruction> {
        let behind = self.blocks.partition_point(|block| block.start < address);
        let block = self.blocks[..behind].last()?;
        let at = block
            .instructions
            .partition_point(|insn| insn.address < address);
        decoded(&block.instructions[at.checked_sub(1)?])
    }
}

fn decoded(insn: &InstructionIr) -> Option<Instruction> {
    let mut bytes = [0; 16];
    let length = crate::ir::decode_hex_into(insn.bytes.as_str(), &mut bytes)?;
    let instruction = crate::analysis::decode_x86(64, bytes.get(..length)?, insn.address);
    (instruction.code() != iced_x86::Code::INVALID).then_some(instruction)
}

/// RAX and XMM0, as bits of the walk, where `instruction` may read or write
/// them: a cheap answer for the instructions that name every register they
/// use, and both registers for any other.
fn touched(instruction: &Instruction) -> u8 {
    if !matches!(
        instruction.mnemonic(),
        Mnemonic::Mov
            | Mnemonic::Movzx
            | Mnemonic::Movsx
            | Mnemonic::Movsxd
            | Mnemonic::Lea
            | Mnemonic::Push
            | Mnemonic::Pop
            | Mnemonic::Add
            | Mnemonic::Sub
            | Mnemonic::And
            | Mnemonic::Or
            | Mnemonic::Xor
            | Mnemonic::Not
            | Mnemonic::Neg
            | Mnemonic::Inc
            | Mnemonic::Dec
            | Mnemonic::Shl
            | Mnemonic::Shr
            | Mnemonic::Sar
            | Mnemonic::Cmp
            | Mnemonic::Test
            | Mnemonic::Nop
            | Mnemonic::Endbr64
            | Mnemonic::Leave
            | Mnemonic::Movaps
            | Mnemonic::Movups
            | Mnemonic::Movdqa
            | Mnemonic::Movdqu
            | Mnemonic::Jmp
            | Mnemonic::Je
            | Mnemonic::Jne
            | Mnemonic::Ja
            | Mnemonic::Jae
            | Mnemonic::Jb
            | Mnemonic::Jbe
            | Mnemonic::Jg
            | Mnemonic::Jge
            | Mnemonic::Jl
            | Mnemonic::Jle
            | Mnemonic::Js
            | Mnemonic::Jns
    ) {
        return RAX | XMM0;
    }
    (0..instruction.op_count()).fold(0, |bits, operand| {
        bits | match instruction.op_kind(operand) {
            OpKind::Register => result_bit(instruction.op_register(operand)),
            OpKind::Memory => {
                result_bit(instruction.memory_base()) | result_bit(instruction.memory_index())
            }
            _ => 0,
        }
    })
}

/// The result register, as a bit of the walk, whose value is all that
/// `instruction` makes.
fn value_made(factory: &mut InstructionInfoFactory, instruction: &Instruction) -> Option<u8> {
    // A port or a device answers `in`: it is read for its effect as well.
    if instruction.flow_control() != FlowControl::Next
        || matches!(instruction.mnemonic(), Mnemonic::Nop | Mnemonic::In)
    {
        return None;
    }
    let writes = |access| {
        matches!(
            access,
            OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        )
    };
    let info = factory.info(instruction);
    if info.used_memory().iter().any(|used| writes(used.access())) {
        return None;
    }
    let mut made = None;
    for used in info.used_registers() {
        if !writes(used.access()) {
            continue;
        }
        let bit = result_bit(used.register());
        if !matches!(bit, RAX | XMM0) || made.is_some_and(|made| made != bit) {
            return None;
        }
        made = Some(bit);
    }
    made
}

/// Whether the value `instruction` makes in `result` reaches a return and
/// no instruction may read it.
fn only_returned(
    factory: &mut InstructionInfoFactory,
    code: &Code,
    instruction: &Instruction,
    result: u8,
    rounds: bool,
    steps: &mut usize,
) -> bool {
    let copy =
        instruction.mnemonic() == Mnemonic::Mov && instruction.op1_kind() == OpKind::Register;
    // Eight vector registers pass arguments.
    let count = clear_of(instruction).is_some()
        || (instruction.mnemonic() == Mnemonic::Mov
            && instruction.op0_kind() == OpKind::Register
            && matches!(
                instruction.op1_kind(),
                OpKind::Immediate8
                    | OpKind::Immediate32
                    | OpKind::Immediate64
                    | OpKind::Immediate32to64
            )
            && instruction.immediate(1) <= 8);
    let mut returned = false;
    let mut seen = HashSet::new();
    // An address and the flags of `instruction` still set there.
    let mut work = vec![(instruction.next_ip(), instruction.rflags_modified())];
    while let Some((address, flags)) = work.pop() {
        if !seen.insert((address, flags)) {
            continue;
        }
        *steps += 1;
        if *steps > MAX_STEPS {
            return false;
        }
        let Some(next) = &code.at(address) else {
            return false;
        };
        if next.rflags_read() & flags != RflagsBits::NONE {
            return false;
        }
        let flags = flags & !next.rflags_modified();
        match next.flow_control() {
            FlowControl::Return => {
                returned = true;
                continue;
            }
            FlowControl::Exception => continue,
            // The callee may leave anything in RAX.
            FlowControl::Call | FlowControl::IndirectCall
                if result == RAX && !count && !copy && passes(factory, next, RAX).is_some() =>
            {
                continue;
            }
            FlowControl::Next
            | FlowControl::UnconditionalBranch
            | FlowControl::ConditionalBranch => {}
            _ => return false,
        }
        match passes(factory, next, result) {
            None => return false,
            Some(0) if copy && !(rounds && next.ip() == instruction.ip()) => return false,
            Some(0) => continue,
            Some(_) => {}
        }
        if next.flow_control() != FlowControl::Next {
            let Some(target) = near_target(next) else {
                return false;
            };
            work.push((target, flags));
        }
        if next.flow_control() != FlowControl::UnconditionalBranch {
            work.push((next.next_ip(), flags));
        }
    }
    returned
}

/// The result registers still live after one instruction, as [`step`] gives
/// them; one that only names a live register (`or eax, -1`) counts as a
/// reader of it here.
fn passes(factory: &mut InstructionInfoFactory, instruction: &Instruction, live: u8) -> Option<u8> {
    let mut named_only = false;
    step(factory, instruction, live, &mut named_only).filter(|_| !named_only)
}

/// Whether `instruction` is one of a run of clears directly before a return
/// that clears a register no value is returned in: `xor eax, eax;
/// xor edx, edx; xor ecx, ecx; ret`. Only a compiler asked to leave nothing
/// in the registers a function used (GCC's `-fzero-call-used-regs`, which
/// the Linux kernel is built with) writes such a register there.
fn clears_registers(code: &Code, instruction: &Instruction) -> bool {
    if clear_of(instruction).is_none() {
        return false;
    }
    let returns_nothing = |instruction: &Instruction| match clear_of(instruction) {
        Some(Clear::General) => !matches!(
            instruction.op0_register().full_register(),
            Register::RAX | Register::RDX
        ),
        Some(Clear::Vector(number)) => number > 1,
        Some(Clear::X87Push | Clear::X87Pop) | None => false,
    };
    let mut other = false;
    let mut address = instruction.next_ip();
    loop {
        match code.at(address) {
            Some(next) if next.flow_control() == FlowControl::Return => break,
            Some(next) if clear_of(&next).is_some() => {
                other |= returns_nothing(&next);
                address = next.next_ip();
            }
            _ => return false,
        }
    }
    let mut start = instruction.ip();
    while let Some(last) = code.in_front_of(start) {
        if last.next_ip() != start || clear_of(&last).is_none() {
            break;
        }
        other |= returns_nothing(&last);
        start = last.ip();
    }
    other
}
