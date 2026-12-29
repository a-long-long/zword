//! Registers that hold the same behind a call as in front of it, however deep
//! the callee calls (0.2.7).
//!
//! The graph of a function names the registers that each function it calls
//! hands back (`callee_effects`). For that it looks at the callee and at two
//! levels of the functions called there. A constructor that calls the one of its
//! base class and returns its own argument, `call base; mov rax, rcx; ret`, can
//! stand on more levels, and then the text of the outer ones showed no result at
//! all, because what they return was not known.
//!
//! Here the code of such a callee is asked with the walk that answers for the
//! register of a result (`void_callees::resolve`): through all functions that it
//! ends in or calls, up to a bound of their number and of the instructions of
//! each. Only a register that an instruction behind the call reads is asked
//! about, and only a callee that is read completely keeps one.
//!
//! Such a register still holds its value at the calls that follow. That does not
//! make it an argument of one: a compiler leaves a value of its own there.
//! [`carried`] says where, and `calls::arguments` then lists it only if the
//! callee's code reads it, or a declaration has a parameter there.

use std::collections::BTreeMap;

use smallvec::SmallVec;

use super::calls::CalleeSource;
use super::result_addresses::registers;
use crate::ir::{ControlTarget, Effect, FunctionIr, InstructionIr, Location};

/// Adds to `kept`, the registers that the callees of `ir` keep by its graph,
/// those that instructions behind a call read and the callee keeps by its code.
/// `candidates` are the registers the graph answers for
/// (`callee_effects::candidates`). What was added comes back, by callee.
pub(super) fn add(
    ir: &FunctionIr,
    candidates: &[&'static str],
    kept: &mut Vec<(u64, Vec<String>)>,
    callees: &dyn CalleeSource,
) -> BTreeMap<u64, u32> {
    let added = read_behind(ir, candidates, kept, |callee, asked| {
        callees.keeps_registers(callee, asked)
    });
    for (&callee, more) in &added {
        let names = (candidates.iter().enumerate())
            .filter(|(at, _)| more & 1 << at != 0)
            .map(|(_, name)| (*name).to_owned());
        match kept.iter_mut().find(|(known, _)| *known == callee) {
            Some((_, registers)) => registers.extend(names),
            None => kept.push((callee, names.collect())),
        }
    }
    added
}

/// The registers of `candidates` that hold, at a call or at the end of a block,
/// what they held in front of an earlier call that keeps them by `added`, on
/// some path and with no write since, by the address of the instruction. `ir` is
/// the function with what every call keeps written behind it
/// (`callee_effects::keep_across_calls`).
pub(super) fn carried(
    ir: &FunctionIr,
    candidates: &[&'static str],
    added: &BTreeMap<u64, u32>,
) -> BTreeMap<u64, Vec<&'static str>> {
    let mut found = BTreeMap::new();
    if added.is_empty() {
        return found;
    }
    let index: BTreeMap<u64, usize> = (ir.blocks.iter().enumerate())
        .map(|(at, block)| (block.start, at))
        .collect();
    let names = Names::new(candidates);
    let mut before = vec![0u32; ir.blocks.len()];
    let mut waiting: Vec<usize> = (0..ir.blocks.len()).collect();
    while let Some(at) = waiting.pop() {
        let block = &ir.blocks[at];
        let mut held = before[at];
        for (place, instruction) in block.instructions.iter().enumerate() {
            let step = Step::of(instruction, ir.schema_version, &names);
            held &= !step.writes;
            if step.call.is_some() || place + 1 == block.instructions.len() {
                let names = candidates.iter().enumerate();
                let names = names.filter(|(at, _)| held & 1 << at != 0);
                let names: Vec<_> = names.map(|(_, name)| *name).collect();
                if !names.is_empty() {
                    found.insert(instruction.address, names);
                }
            }
            if let Some(callee) = step.call {
                let kept = kept_by(instruction, candidates);
                let added = callee.and_then(|callee| added.get(&callee));
                held = (held | added.copied().unwrap_or(0)) & kept;
            }
        }
        for successor in &block.successors {
            if let Some(&next) = index.get(successor)
                && held & !before[next] != 0
            {
                before[next] |= held;
                waiting.push(next);
            }
        }
    }
    found
}

/// The registers of `candidates` that a callee of `ir` keeps by `added`, and that
/// nothing reads as the function received them unless such a call is in front.
/// `ir` is as for [`carried`].
pub(super) fn read_only_behind(
    ir: &FunctionIr,
    candidates: &[&'static str],
    added: &BTreeMap<u64, u32>,
) -> Vec<&'static str> {
    let mut only_behind = added.values().fold(0, |all, more| all | more);
    let index: BTreeMap<u64, usize> = (ir.blocks.iter().enumerate())
        .map(|(at, block)| (block.start, at))
        .collect();
    let Some(&entry) = index.get(&ir.entry).filter(|_| only_behind != 0) else {
        return Vec::new();
    };
    // What each block may be reached with: the register is as the function
    // received it, and no such call was passed.
    let names = Names::new(candidates);
    let mut before = vec![0u32; ir.blocks.len()];
    before[entry] = only_behind;
    let mut waiting = vec![entry];
    while let Some(at) = waiting.pop() {
        let block = &ir.blocks[at];
        let mut held = before[at];
        for instruction in &block.instructions {
            let step = Step::of(instruction, ir.schema_version, &names);
            only_behind &= !(held & step.reads);
            held &= !step.writes;
            if let Some(callee) = step.call {
                let kept = kept_by(instruction, candidates);
                let added = callee.and_then(|callee| added.get(&callee));
                held &= kept & !added.copied().unwrap_or(0);
            }
        }
        for successor in &block.successors {
            if let Some(&next) = index.get(successor)
                && held & !before[next] != 0
            {
                before[next] |= held;
                waiting.push(next);
            }
        }
    }
    let names = candidates.iter().enumerate();
    let names = names.filter(|(at, _)| only_behind & 1 << at != 0);
    names.map(|(_, name)| *name).collect()
}

/// The candidates that the call `instruction` keeps, one bit each.
fn kept_by(instruction: &InstructionIr, candidates: &[&str]) -> u32 {
    let kept = crate::callee_effects::kept_registers(&instruction.effects);
    (candidates.iter().enumerate())
        .filter(|(_, name)| kept.contains(*name))
        .fold(0, |set, (at, _)| set | 1 << at)
}

/// The candidates, as numbers: every register that an instruction names is
/// looked for among them.
struct Names {
    names: SmallVec<[u32; 16]>,
    /// Those of x86-64.
    x86: bool,
}

impl Names {
    fn new(candidates: &[&str]) -> Self {
        Self {
            // A name that has no number is not found.
            names: (candidates.iter())
                .map(|name| Self::number(name).unwrap_or(u32::MAX))
                .collect(),
            x86: candidates.first().is_some_and(|name| name.starts_with('r')),
        }
    }

    /// The bytes of a name of up to four, which no other name has.
    fn number(name: &str) -> Option<u32> {
        let bytes = name.as_bytes().iter();
        (name.len() <= 4).then(|| bytes.fold(0, |all, &byte| all << 8 | u32::from(byte)))
    }

    /// The bit of a register, or none.
    fn bit(&self, root: &str) -> u32 {
        if self.x86 && !root.starts_with('r') {
            return 0;
        }
        let at = Self::number(root).and_then(|root| self.names.iter().position(|&one| one == root));
        at.map_or(0, |at| 1 << at)
    }
}

/// What an instruction does to the candidates, one bit each.
struct Step {
    /// It reads them before anything else.
    reads: u32,
    writes: u32,
    /// It calls a function, known by its address or not.
    call: Option<Option<u64>>,
}

impl Step {
    /// A write of a part of a register leaves the rest as it was, and that is no
    /// read. It counts as a write of the whole: what stands behind it nearly
    /// always reads the part.
    fn of(instruction: &InstructionIr, schema: u32, candidates: &Names) -> Self {
        let all = (1 << candidates.names.len()) - 1;
        let bit = |root: &str| candidates.bit(root);
        let mut step = Self {
            reads: 0,
            writes: 0,
            call: None,
        };
        for effect in &instruction.effects {
            let target = match effect {
                Effect::AbiCall { target, .. } | Effect::Call { target } => target,
                Effect::Write {
                    destination: Location::Register { slice },
                    zero_extend_upper: false,
                    ..
                } if slice.bits != slice.root_bits() => {
                    // The last of the reads is the one of the old value.
                    let part = bit(&slice.root);
                    let (mut others, mut last) = (0, 0);
                    let reads = |root: &str| {
                        others |= last;
                        last = bit(root);
                    };
                    if registers(effect, schema, reads, |_| {}).is_some() {
                        step.reads |= others & !step.writes;
                    }
                    step.writes |= part;
                    continue;
                }
                _ => {
                    let reads = |root: &str| step.reads |= bit(root) & !step.writes;
                    let mut writes = 0;
                    if registers(effect, schema, reads, |root| writes |= bit(root)).is_none() {
                        writes = all;
                    }
                    if let Effect::BoundedOpaque { registers, .. } = effect {
                        writes |= registers.iter().fold(0, |set, root| set | bit(root));
                    }
                    step.writes |= writes;
                    continue;
                }
            };
            step.call = Some(match target {
                ControlTarget::Direct { address } => Some(*address),
                // Not what the convention lets the callee read.
                ControlTarget::Indirect { .. } => {
                    let pointer = Effect::Call {
                        target: target.clone(),
                    };
                    let reads = |root: &str| step.reads |= bit(root) & !step.writes;
                    registers(&pointer, schema, reads, |_| {});
                    None
                }
            });
            break;
        }
        if step.reads & step.writes != 0
            && candidates.x86
            && forgets_its_register(&instruction.bytes)
        {
            step.reads = 0;
        }
        step
    }
}

/// Whether an x86-64 instruction names its register and leaves there what does
/// not depend on it: `xor esi, esi`, `or rcx, -1`, or the carry flag in every
/// bit, `sbb cl, cl`. The byte forms (`xor r8b, r8b`, `or cl, -1`) leave the
/// bits above the byte, and do not read them. So no callee is asked for the
/// register because of one of these.
fn forgets_its_register(text: &str) -> bool {
    let mut bytes = [0; 4];
    let Some(bytes) = bytes.get_mut(..text.len().div_ceil(2)) else {
        return false;
    };
    for (at, byte) in bytes.iter_mut().enumerate() {
        let digits = text.get(2 * at..2 * at + 2);
        let Some(value) = digits.and_then(|digits| u8::from_str_radix(digits, 16).ok()) else {
            return false;
        };
        *byte = value;
    }
    let bytes: &[u8] = bytes;
    let (rex, code) = match bytes {
        [rex @ 0x40..=0x4f, code @ ..] => (*rex, code),
        code => (0, code),
    };
    match *code {
        // `sbb`, `sub` and `xor`, of 8 bits or more.
        [0x18..=0x1b | 0x28..=0x2b | 0x30..=0x33, both] => {
            both >> 6 == 3 && (both >> 3) & 7 == both & 7 && (rex >> 2) & 1 == rex & 1
        }
        // `or` with a sign-extended byte, or of 8 bits.
        [0x80 | 0x83, register, 0xff] => register & 0xf8 == 0xc8,
        _ => false,
    }
}

/// The registers of `candidates` that an instruction of `ir` reads behind a call
/// and that the callee keeps, by callee, beyond those `kept` names. `ask` says
/// which of some registers a function keeps, and is asked for each once.
fn read_behind(
    ir: &FunctionIr,
    candidates: &[&'static str],
    kept: &[(u64, Vec<String>)],
    mut ask: impl FnMut(u64, u32) -> u32,
) -> BTreeMap<u64, u32> {
    let direct = |effect: &Effect| {
        let (Effect::AbiCall { target, .. } | Effect::Call { target }) = effect else {
            return false;
        };
        matches!(target, ControlTarget::Direct { .. })
    };
    if candidates.is_empty() {
        return BTreeMap::new();
    }
    // The place of the first call in each block.
    let calls: Vec<Option<usize>> = (ir.blocks.iter())
        .map(|block| {
            let mut instructions = block.instructions.iter();
            instructions.position(|one| one.effects.iter().any(direct))
        })
        .collect();
    if calls.iter().all(Option::is_none) {
        return BTreeMap::new();
    }
    let index: BTreeMap<u64, usize> = (ir.blocks.iter().enumerate())
        .map(|(at, block)| (block.start, at))
        .collect();
    let mut before: Vec<Vec<usize>> = vec![Vec::new(); ir.blocks.len()];
    for (at, block) in ir.blocks.iter().enumerate() {
        for successor in &block.successors {
            if let Some(&next) = index.get(successor) {
                before[next].push(at);
            }
        }
    }
    // What is read in front of every call asks nothing: a block no call leads
    // to counts from its own first call on, or not at all.
    let mut behind = vec![false; ir.blocks.len()];
    let mut waiting: Vec<usize> = (0..calls.len()).filter(|&at| calls[at].is_some()).collect();
    while let Some(at) = waiting.pop() {
        for successor in &ir.blocks[at].successors {
            if let Some(&next) = index.get(successor)
                && !std::mem::replace(&mut behind[next], true)
            {
                waiting.push(next);
            }
        }
    }
    let names = Names::new(candidates);
    // Each block back from its end, without the instructions that do nothing
    // with these registers.
    let steps: Vec<Vec<Step>> = (ir.blocks.iter().enumerate())
        .map(|(at, block)| {
            let first = if behind[at] { Some(0) } else { calls[at] };
            let first = first.unwrap_or(block.instructions.len());
            let steps = block.instructions[first..].iter().rev();
            let steps = steps.map(|one| Step::of(one, ir.schema_version, &names));
            let steps = steps.filter(|step| step.reads | step.writes != 0 || step.call.is_some());
            steps.collect()
        })
        .collect();
    // By callee, what it was asked about and what of that it keeps.
    let mut answers: BTreeMap<u64, (u32, u32)> = BTreeMap::new();
    for (callee, names) in kept {
        let known = names.iter().filter_map(|name| {
            let at = candidates.iter().position(|root| root == name)?;
            Some(1 << at)
        });
        let known = known.fold(0, |set: u32, bit: u32| set | bit);
        answers.insert(*callee, (known, known));
    }
    let known = answers.clone();
    // The registers whose value is read behind the end of each block, found
    // backwards. A callee that keeps one hands the question on.
    let mut wanted = vec![0u32; ir.blocks.len()];
    let mut waiting: Vec<usize> = (0..ir.blocks.len()).collect();
    while let Some(at) = waiting.pop() {
        let mut live = wanted[at];
        for step in &steps[at] {
            if let Some(callee) = step.call {
                live = callee.filter(|_| live != 0).map_or(0, |callee| {
                    let (asked, keeps) = answers.entry(callee).or_default();
                    let open = live & !*asked;
                    if open != 0 {
                        *asked |= open;
                        *keeps |= ask(callee, open) & open;
                    }
                    live & *keeps
                });
            }
            live = live & !step.writes | step.reads;
        }
        for &previous in &before[at] {
            if live & !wanted[previous] != 0 {
                wanted[previous] |= live;
                waiting.push(previous);
            }
        }
    }
    let more = answers.into_iter().map(|(callee, (_, keeps))| {
        let old = known.get(&callee).map_or(0, |&(_, keeps)| keeps);
        (callee, keeps & !old)
    });
    more.filter(|&(_, more)| more != 0).collect()
}

#[cfg(test)]
mod tests {
    use super::{Names, forgets_its_register};

    #[test]
    fn each_candidate_is_found_by_its_name_alone() {
        for (architecture, format) in [("x86_64", "pe"), ("x86_64", "elf"), ("aarch64", "elf")] {
            let candidates = crate::callee_effects::candidates(architecture, format);
            assert!(!candidates.is_empty());
            let names = Names::new(candidates);
            assert_eq!(names.x86, architecture == "x86_64");
            for (at, name) in candidates.iter().enumerate() {
                assert_eq!(names.bit(name), 1 << at, "{name}");
            }
            for other in [
                "", "rax", "rsp", "x0", "x16", "x19", "x123", "xmm0", "xmm10", "rflags",
            ] {
                assert_eq!(names.bit(other), 0, "{other}");
            }
        }
    }

    #[test]
    fn an_instruction_may_leave_what_does_not_depend_on_its_register() {
        // xor esi, esi; xor r8d, r8d; sub rcx, rcx; sbb r8b, r8b; sbb eax, eax;
        // xor cl, cl; or rcx, -1; or r9d, -1; or cl, -1; xor r8b, r8b, in both
        // encodings; or r8b, -1.
        for bytes in [
            "31f6", "4531c0", "4829c9", "4518c0", "19c0", "30c9", "4883c9ff", "4183c9ff", "80c9ff",
            "4530c0", "4532c0", "4180c8ff",
        ] {
            assert!(forgets_its_register(bytes), "{bytes}");
        }
        // xor esi, edi; xor r8d, eax; sbb cl, al; xor [rcx], ecx; or ecx, 1;
        // and ecx, -1; adc ecx, ecx; add ecx, ecx; no code.
        for bytes in [
            "31fe", "4131c0", "18c1", "3109", "83c901", "83e1ff", "11c9", "01c9", "", "3", "31f",
            "31é",
        ] {
            assert!(!forgets_its_register(bytes), "{bytes}");
        }
    }
}
