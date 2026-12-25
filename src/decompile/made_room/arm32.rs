//! The pushes and pops of 32-bit ARM code, for `made_room`.
//!
//! The stack pointer is a multiple of eight at a call, and a push of LR and an
//! even number of other registers would leave it four off, so R3 goes along:
//! `push {r3, lr}` and `pop {r3, pc}`. A list moves several words at once.
//! Which register a word belongs to follows from its place: the lowest one has
//! the lowest address.

pub(crate) mod body;

use std::collections::HashMap;

use crate::decompile::hir::{Function, Op, ValueId, VarId};
use crate::decompile::origin::InsnIx;
use crate::decompile::ssa_build;
use crate::decompile::stack_arguments::deep_stack_offset;
use crate::ir::{BinaryOp, Effect, FunctionIr, Location, Value};
use crate::ssa::Variable;

const SP: &str = "arm_r13";
/// The return address of the caller, which every push of a frame saves.
pub(super) const LINK: &str = "arm_r14";
/// The bytes of a register on the stack.
pub(super) const WORD: i64 = 4;
/// The argument registers.
const ARGUMENTS: [&str; 4] = ["arm_r0", "arm_r1", "arm_r2", "arm_r3"];

/// Whether a pop into `register` can be there only to move the stack pointer.
/// The first two argument registers are the result registers too.
pub(super) fn may_drop(register: &str) -> bool {
    !ARGUMENTS[..2].contains(&register)
}

/// Whether `register` is the one that is pushed and popped only to keep the
/// stack pointer a multiple of eight.
pub(super) fn is_filler(register: &str) -> bool {
    register == ARGUMENTS[3]
}

/// The registers one instruction moves, by ascending address.
struct List<'a> {
    push: bool,
    registers: Vec<&'a str>,
}

/// The pushes and pops of a function, and where its stack pointer is.
pub(super) struct Transfers<'a> {
    ir: &'a FunctionIr,
    /// How far the stack pointer lies from its value at the entry where each
    /// block begins, if every path to it says the same.
    starts: Vec<Option<i64>>,
}

impl<'a> Transfers<'a> {
    pub fn new(ir: &'a FunctionIr) -> Self {
        Self {
            ir,
            starts: starts(ir),
        }
    }

    /// The register that `at` pushes to, or pops from, the word `offset` bytes
    /// from the stack pointer at the entry. `None` where it is no push or pop,
    /// or its place in the frame is not known.
    pub fn register(
        &self,
        function: &Function,
        at: InsnIx,
        push: bool,
        offset: i64,
    ) -> Option<&'a str> {
        let insn = function.insns.get(at as usize)?;
        let number = insn.ir_block as usize;
        let block = self.ir.blocks.get(number)?;
        let index = insn.ir_index as usize;
        let instruction = block.instructions.get(index)?;
        let list = list(&instruction.effects)
            .filter(|list| list.push == push && instruction.address == insn.address)?;
        let before = block.instructions[..index]
            .iter()
            .try_fold((*self.starts.get(number)?)?, |offset, instruction| {
                after(offset, &instruction.effects, self.ir.schema_version)
            })?;
        let below = if push {
            WORD * list.registers.len() as i64
        } else {
            0
        };
        let distance = offset - (before - below);
        (distance % WORD == 0)
            .then(|| usize::try_from(distance / WORD).ok())
            .flatten()
            .and_then(|place| list.registers.get(place).copied())
    }
}

/// Whether what reads the frame of `function` may not all be seen, so that no
/// push of it counts.
///
/// The stack pointer has a value that is not known, or the function may be a
/// variadic one, which keeps its registers for `va_arg`: R3 lies directly below
/// the arguments on the stack, or one push stores all four argument registers.
pub(super) fn is_not_known(ir: &FunctionIr, function: &Function, sp: VarId) -> bool {
    let unknown = function
        .values
        .iter()
        .any(|value| matches!(value.op, Op::Unknown { var, .. } if var == sp));
    let below_the_stack = |id: &ValueId| {
        let Op::Store { addr, v, .. } = function.value(*id).op else {
            return false;
        };
        function.is_entry_value(v, ARGUMENTS[3])
            && deep_stack_offset(function, addr, sp) == Some(-WORD)
    };
    let mut stored = function.blocks.iter().flat_map(|block| &block.body);
    let instructions = ir.blocks.iter().flat_map(|block| &block.instructions);
    let mut lists = instructions.filter_map(|instruction| list(&instruction.effects));
    unknown
        || stored.any(below_the_stack)
        || lists.any(|list| {
            let mut arguments = ARGUMENTS.iter();
            list.push && arguments.all(|register| list.registers.contains(register))
        })
}

/// The registers `effects` push or pop: words from or to consecutive
/// addresses at the stack pointer, which moves over them.
fn list(effects: &[Effect]) -> Option<List<'_>> {
    let effects = match effects {
        [effects @ .., Effect::Arm32Return { .. }] => effects,
        effects => effects,
    };
    let (writeback, words) = effects.split_last()?;
    let moved = moved(writeback)?;
    if let [Effect::StoreWords32 { address, values }] = words {
        let registers = values.iter().map(whole_register);
        let registers = registers.collect::<Option<Vec<_>>>()?;
        let bytes = WORD * registers.len() as i64;
        let below = address.index.is_none()
            && address.displacement == -bytes
            && address.base.as_ref().is_some_and(|base| base.root == *SP);
        return (below && moved == -bytes).then_some(List {
            push: true,
            registers,
        });
    }
    let mut registers = Vec::with_capacity(words.len());
    for (place, word) in words.iter().enumerate() {
        let Effect::Write {
            destination: Location::Register { slice },
            value: Value::Read { location },
            ..
        } = word
        else {
            return None;
        };
        let Location::Memory { address, bits: 32 } = &**location else {
            return None;
        };
        if address.index.is_some()
            || address.displacement != WORD * place as i64
            || address.base.as_ref().is_none_or(|base| base.root != *SP)
        {
            return None;
        }
        registers.push(&*slice.root);
    }
    // The word of the PC lies behind the others.
    (!registers.is_empty() && moved >= WORD * registers.len() as i64).then_some(List {
        push: false,
        registers,
    })
}

fn whole_register(value: &Value) -> Option<&str> {
    let Value::Read { location } = value else {
        return None;
    };
    match &**location {
        Location::Register { slice } if slice.bits == 32 => Some(&*slice.root),
        _ => None,
    }
}

/// How far `effect` moves the stack pointer, where that is all it does.
fn moved(effect: &Effect) -> Option<i64> {
    let Effect::Write {
        destination: Location::Register { slice },
        value:
            Value::Binary {
                op,
                left,
                right,
                bits: 32,
            },
        ..
    } = effect
    else {
        return None;
    };
    let Value::Constant { value, .. } = **right else {
        return None;
    };
    let by = i64::from(value as u32 as i32);
    if slice.root != *SP || whole_register(left) != Some(SP) {
        return None;
    }
    match op {
        BinaryOp::Add => Some(by),
        BinaryOp::Subtract => Some(-by),
        _ => None,
    }
}

/// Where the stack pointer is behind `effects`, `None` where they set it to
/// something else or may have.
fn after(offset: i64, effects: &[Effect], schema: u32) -> Option<i64> {
    effects.iter().try_fold(offset, |offset, effect| {
        if let Some(by) = moved(effect) {
            return Some(offset + by);
        }
        if matches!(effect, Effect::Opaque { .. }) {
            return None;
        }
        let writes = crate::ssa::effect_variables(effect, schema)
            .map(|(_, writes)| writes)
            .or_else(|| ssa_build::registers_of(effect).map(|(_, writes)| writes))?;
        let sets = writes
            .iter()
            .any(|variable| matches!(variable, Variable::Register { root } if root == SP));
        (!sets).then_some(offset)
    })
}

/// [`Transfers::starts`].
fn starts(ir: &FunctionIr) -> Vec<Option<i64>> {
    let numbers: HashMap<u64, usize> = (ir.blocks.iter().enumerate())
        .map(|(number, block)| (block.start, number))
        .collect();
    // Not reached yet, or what the paths so far say. Two that disagree leave
    // `Some(None)`, so a block is looked at twice at most.
    let mut found: Vec<Option<Option<i64>>> = vec![None; ir.blocks.len()];
    let mut work: Vec<(usize, Option<i64>)> = numbers
        .get(&ir.entry)
        .map(|&entry| (entry, Some(0)))
        .into_iter()
        .collect();
    while let Some((number, offset)) = work.pop() {
        let met = match found[number] {
            None => offset,
            Some(known) if known == offset => continue,
            Some(_) => None,
        };
        if found[number] == Some(met) {
            continue;
        }
        found[number] = Some(met);
        let block = &ir.blocks[number];
        let end = met.and_then(|offset| {
            block
                .instructions
                .iter()
                .try_fold(offset, |offset, instruction| {
                    after(offset, &instruction.effects, ir.schema_version)
                })
        });
        let next = block.successors.iter().filter_map(|next| numbers.get(next));
        work.extend(next.map(|&next| (next, end)));
    }
    found.into_iter().map(Option::flatten).collect()
}
