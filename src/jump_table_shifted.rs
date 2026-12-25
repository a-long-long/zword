//! Guarded jump tables indexed by a shifted or masked copy of the value the
//! bounds check compares (`DispatchForms::shifted`).
//!
//! GCC compiles `switch (x >> 3)` with cases 0 to 4 at `-O2` as
//!
//! ```text
//! mov  eax, edi            ; a copy of x
//! shr  eax, 3              ; the row
//! cmp  edi, 0x27           ; the bound of x, not of the row
//! ja   default
//! lea  rdx, [rip + table]
//! movsxd rax, dword ptr [rdx + rax*4]
//! add  rax, rdx
//! jmp  rax
//! ```
//!
//! The guard bounds `x` to `0 ..= 0x27`; the row is `(x >> 3) & m` for the
//! shifts and masks between the copy and the load. Each admitted value of
//! `x` is mapped to its row one by one, and only the rows some value
//! reaches are read and recorded: a row no admitted value selects may be
//! other data. The rows are the evidence's entries; the selector proof
//! (`SelectorProof::RoundedUnsigned`, with no addend) says how a value of
//! `x` selects one, so the decompiler checks every value again
//! (`decompile::switch`).
//!
//! What is read: the guard's block and the dispatch block, straight-line
//! code each. Every instruction between the copy and the load is decoded;
//! one that writes the copy other than by a shift right or an AND with a
//! constant, or that writes `x` before the comparison, refuses the table,
//! as does any instruction that cannot be decoded.

use iced_x86::{Code, Instruction, InstructionInfoFactory, OpAccess, OpKind, Register};

use crate::analysis::{FunctionGraph, InstructionRecord};
use crate::image::Image;

use super::{
    Dispatch, ENTRY_BYTES, JumpTableEntry, JumpTableEvidence, MAX_ENTRIES, SelectorProof, decode,
    decode_any, decode_jump,
};

/// Most values of the compared register one table is checked for, value by
/// value: the decompiler's limit for one switch (`decompile::switch::MAX_CASES`).
const MAX_VALUES: u64 = 1024;
/// Most instructions of the guard's block, before the comparison, read for
/// the copy and what changes it.
const MAX_BEFORE: usize = 8;

/// What a register holds in terms of the compared register `x` at the
/// comparison: `(x >> shift) & mask`.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Derived {
    shift: u32,
    mask: u64,
    /// The instructions that made it, in order.
    calculations: [u64; 4],
    calculation_count: usize,
}

impl Derived {
    fn push(mut self, address: u64) -> Option<Self> {
        *self.calculations.get_mut(self.calculation_count)? = address;
        self.calculation_count += 1;
        Some(self)
    }
}

/// The straight-line register state of the reader: what each 64-bit
/// register holds, where it is a derivation of `x`.
struct State {
    factory: InstructionInfoFactory,
    legacy_immediates: bool,
    compared: Register,
    /// The width of the comparison in bits (32 or 64).
    width: u32,
    derived: Vec<(Register, Derived)>,
    /// Whether the comparison has been passed.
    compared_yet: bool,
    /// Whether the compared register still holds the compared value: it
    /// is written after the comparison. Before the comparison a write of
    /// it makes what was derived from it unknown instead.
    holds_compared: bool,
}

impl State {
    fn get(&self, register: Register) -> Option<Derived> {
        self.derived
            .iter()
            .find(|(held, _)| *held == register)
            .map(|(_, derived)| *derived)
    }

    fn set(&mut self, register: Register, value: Option<Derived>) {
        self.derived.retain(|(held, _)| *held != register);
        if let Some(value) = value {
            self.derived.push((register, value));
        }
    }

    /// Apply one instruction. `None` refuses the table: an instruction the
    /// reader does not follow.
    fn step(&mut self, instruction: &Instruction) -> Option<()> {
        // The general-purpose registers the instruction writes; an
        // instruction that writes more than a few is not followed.
        let mut written = [Register::None; 4];
        let mut count = 0;
        for used in self.factory.info(instruction).used_registers() {
            let register = used.register().full_register();
            if matches!(used.access(), OpAccess::Read | OpAccess::CondRead)
                || !register.is_gpr64()
                || written[..count].contains(&register)
            {
                continue;
            }
            *written.get_mut(count)? = register;
            count += 1;
        }
        let written = &written[..count];
        let compared = self.compared.full_register();
        let copies = self.holds_compared;
        if written.contains(&compared) {
            if self.compared_yet {
                self.holds_compared = false;
            } else {
                // `x` changes before it is compared: what was derived from
                // it is not derived from the compared value.
                self.derived.clear();
            }
        }
        let destination = (instruction.op0_kind() == OpKind::Register)
            .then(|| instruction.op0_register())
            .filter(|register| register.is_gpr32() || register.is_gpr64());
        let derived = match (instruction.code(), destination) {
            // A copy of `x`, at the comparison's width or narrower.
            (Code::Mov_r32_rm32 | Code::Mov_rm32_r32, Some(to))
                if instruction.op1_kind() == OpKind::Register
                    && instruction.op1_register().full_register() == compared
                    && copies =>
            {
                let from = instruction.op1_register();
                (from.is_gpr32() && to.is_gpr32())
                    .then_some(Derived {
                        shift: 0,
                        mask: u64::from(u32::MAX),
                        calculations: [0; 4],
                        calculation_count: 0,
                    })
                    .and_then(|derived| derived.push(instruction.ip()))
            }
            (Code::Mov_r64_rm64 | Code::Mov_rm64_r64, Some(to))
                if instruction.op1_kind() == OpKind::Register
                    && instruction.op1_register() == compared
                    && self.width == 64
                    && copies =>
            {
                to.is_gpr64()
                    .then_some(Derived {
                        shift: 0,
                        mask: u64::MAX,
                        calculations: [0; 4],
                        calculation_count: 0,
                    })
                    .and_then(|derived| derived.push(instruction.ip()))
            }
            (Code::Shr_rm32_imm8 | Code::Shr_rm64_imm8, Some(to)) => {
                let wide = instruction.code() == Code::Shr_rm64_imm8;
                self.get(to.full_register()).and_then(|held| {
                    let bits = if wide { 63 } else { 31 };
                    let count = u32::from(instruction.immediate8()) & bits;
                    let mask = if wide {
                        held.mask
                    } else {
                        held.mask & u64::from(u32::MAX)
                    };
                    let shift = held.shift.checked_add(count).filter(|shift| *shift < 64)?;
                    Derived {
                        shift,
                        mask: mask >> count,
                        ..held
                    }
                    .push(instruction.ip())
                })
            }
            (Code::And_rm32_imm8 | Code::And_rm32_imm32 | Code::And_EAX_imm32, Some(to)) => {
                self.get(to.full_register()).and_then(|held| {
                    let constant = immediate(instruction, self.legacy_immediates)?;
                    Derived {
                        mask: held.mask & u64::from(u32::MAX) & constant,
                        ..held
                    }
                    .push(instruction.ip())
                })
            }
            (Code::And_rm64_imm8 | Code::And_rm64_imm32 | Code::And_RAX_imm32, Some(to)) => {
                self.get(to.full_register()).and_then(|held| {
                    let constant = immediate(instruction, self.legacy_immediates)?;
                    Derived {
                        mask: held.mask & constant,
                        ..held
                    }
                    .push(instruction.ip())
                })
            }
            _ => None,
        };
        // A derivation's operand is a register written as a 32-bit or
        // 64-bit destination; every other write leaves its register unknown.
        for &register in written {
            let value =
                derived.filter(|_| destination.is_some_and(|to| to.full_register() == register));
            self.set(register, value);
        }
        Some(())
    }
}

/// The table behind the guard `compare`, `branch` at the end of a block
/// whose instructions before the comparison are `before`, when its row is
/// a shifted or masked copy of the compared value.
/// `resolved` names the jumps another reader already resolved, which are
/// not read again.
pub(super) fn infer(
    image: &Image,
    graph: &FunctionGraph,
    before: &[InstructionRecord],
    compare_record: &InstructionRecord,
    branch_record: &InstructionRecord,
    legacy_immediates: bool,
    resolved: &dyn Fn(u64) -> bool,
) -> Option<Dispatch> {
    let compare = decode(compare_record)?;
    let width = match compare.code() {
        Code::Cmp_rm32_imm8 | Code::Cmp_rm32_imm32 | Code::Cmp_EAX_imm32 => 32,
        Code::Cmp_rm64_imm8 | Code::Cmp_rm64_imm32 | Code::Cmp_RAX_imm32 => 64,
        _ => return None,
    };
    if compare.op0_kind() != OpKind::Register {
        return None;
    }
    let compared = compare.op0_register();
    // A negative immediate is a large unsigned bound. The table budget
    // below excludes it, except when replaying the old raw-byte rule.
    let upper = immediate(&compare, legacy_immediates)?;
    let values = upper
        .checked_add(1)
        .filter(|values| *values <= MAX_VALUES)?;
    let branch = decode(branch_record)?;
    if !matches!(branch.code(), Code::Ja_rel8_64 | Code::Ja_rel32_64)
        || compare.next_ip() != branch.ip()
    {
        return None;
    }
    let default_address = branch.near_branch_target();
    let fallthrough = branch.next_ip();
    let dispatch_block = graph
        .blocks
        .binary_search_by_key(&fallthrough, |block| block.start)
        .ok()
        .and_then(|at| graph.blocks.get(at))?;
    let [setup @ .., load, add, jump] = dispatch_block.instructions.as_slice() else {
        return None;
    };
    if setup.is_empty()
        || setup.len() > 4
        || jump.flow != "indirect_branch"
        || resolved(jump.address)
    {
        return None;
    }

    let mut state = State {
        factory: InstructionInfoFactory::new(),
        legacy_immediates,
        compared,
        width,
        derived: Vec::new(),
        compared_yet: false,
        holds_compared: true,
    };
    let before = &before[before.len().saturating_sub(MAX_BEFORE)..];
    for record in before {
        if record.flow != "next" {
            return None;
        }
        state.step(&decode_any(record)?)?;
    }
    state.compared_yet = true;
    // The dispatch sequence, contiguous from the guard's fallthrough.
    let setup: Vec<Instruction> = setup.iter().map(decode).collect::<Option<_>>()?;
    let load = decode(load)?;
    let add = decode(add)?;
    let jump = decode_jump(jump)?;
    let mut expected = fallthrough;
    for instruction in setup.iter().chain([&load, &add, &jump]) {
        if instruction.ip() != expected {
            return None;
        }
        expected = instruction.next_ip();
    }
    let mut lea = None;
    for instruction in &setup {
        if instruction.code() == Code::Lea_r64_m && instruction.memory_base() == Register::RIP {
            if lea.is_some() {
                return None;
            }
            lea = Some(*instruction);
        }
        state.step(instruction)?;
    }
    let lea = lea?;
    let base = lea.op0_register();
    let target = load.op0_register();
    let index = load.memory_index();
    if load.code() != Code::Movsxd_r64_rm32
        || load.op1_kind() != OpKind::Memory
        || load.memory_base() != base
        || load.memory_index_scale() != ENTRY_BYTES as u32
        || load.memory_displ_size() != 0
        || target == base
        || index == base
        || !index.is_gpr64()
        || !matches!(add.code(), Code::Add_rm64_r64 | Code::Add_r64_rm64)
        || add.op0_kind() != OpKind::Register
        || add.op1_kind() != OpKind::Register
        || add.op0_register() != target
        || add.op1_register() != base
        || jump.code() != Code::Jmp_rm64
        || jump.op0_kind() != OpKind::Register
        || jump.op0_register() != target
    {
        return None;
    }
    // The base still holds the table: nothing after the `lea` wrote it.
    if setup
        .iter()
        .skip_while(|instruction| instruction.ip() != lea.ip())
        .skip(1)
        .any(|instruction| writes(instruction, base))
    {
        return None;
    }
    let derived = state.get(index)?;
    // Every admitted value, mapped to its row.
    let rows = (0..values).map(|value| (value >> derived.shift) & derived.mask);
    // The plain guarded form, which `infer_guarded` reads.
    if rows
        .clone()
        .enumerate()
        .all(|(value, row)| value as u64 == row)
    {
        return None;
    }
    let count = rows.clone().max()?.checked_add(1)?;
    if count > u64::from(MAX_ENTRIES) {
        return None;
    }
    let dispatch_end = jump.next_ip();
    let guarded_start = compare.ip();
    let valid_destination = |address| {
        !(guarded_start..dispatch_end).contains(&address) && image.is_executable_address(address)
    };
    if !valid_destination(default_address) {
        return None;
    }
    let table_address = lea.ip_rel_memory_address();
    if image.info.format == "pe" && table_address % ENTRY_BYTES as u64 != 0 {
        return None;
    }
    // A PE table is read as the other PE readers read theirs: from bytes
    // no loader write reaches, in code or read-only data.
    let length = count as usize * ENTRY_BYTES;
    let (table_file_offset, bytes) = if image.info.format == "pe" {
        image
            .read_static_dispatch_table(table_address, length)
            .ok()?
    } else {
        super::guarded_table_bytes(image, table_address, length)?
    };
    let mut reached = vec![false; count as usize];
    for row in rows {
        reached[row as usize] = true;
    }
    let mut entries = Vec::new();
    for (index, _) in reached.iter().enumerate().filter(|(_, reached)| **reached) {
        let offset = index * ENTRY_BYTES;
        let row: [u8; ENTRY_BYTES] = bytes.get(offset..offset + ENTRY_BYTES)?.try_into().ok()?;
        let target_address = table_address.checked_add_signed(i32::from_le_bytes(row).into())?;
        if !valid_destination(target_address) {
            return None;
        }
        entries.push(JumpTableEntry {
            index: u32::try_from(index).ok()?,
            entry_address: table_address.checked_add(offset as u64)?,
            file_offset: table_file_offset.checked_add(offset as u64)?,
            bytes: format!("{:08x}", u32::from_be_bytes(row)),
            target_address,
        });
    }
    // `(x >> s) & m` is `(x & (m << s)) >> s`, the proof's form.
    let mask = derived.mask.checked_shl(derived.shift)?;
    if mask >> derived.shift != derived.mask {
        return None;
    }
    Some(Dispatch {
        jump_address: jump.ip(),
        protected_start: guarded_start.checked_add(1)?,
        compare_address: compare.ip(),
        evidence: JumpTableEvidence {
            encoding: "x86_64_rip_relative_i32".to_owned(),
            selector: register_name(index),
            guard_address: branch.ip(),
            alternate_guard_address: None,
            index_remap: None,
            selector_proof: Some(SelectorProof::RoundedUnsigned {
                compare_address: compare.ip(),
                source: register_name(compared),
                input_upper_bound: upper,
                addend: 0,
                mask,
                shift: u8::try_from(derived.shift).ok()?,
                calculation_addresses: derived.calculations[..derived.calculation_count].to_vec(),
            }),
            reentry_guards: Vec::new(),
            default_address: Some(default_address),
            table_address,
            table_file_offset,
            target_base: None,
            entries,
            assumptions: Vec::new(),
        },
    })
}

/// CMP and AND sign-extend their short immediate to the operand width.
/// Reading the decoder's raw imm32 slot was the rule for v144 and v145.
fn immediate(instruction: &Instruction, legacy: bool) -> Option<u64> {
    match instruction.op1_kind() {
        OpKind::Immediate8to32 if !legacy => Some(u64::from(instruction.immediate8to32() as u32)),
        OpKind::Immediate8to64 if !legacy => Some(instruction.immediate8to64() as u64),
        OpKind::Immediate8to32 | OpKind::Immediate32 => Some(u64::from(instruction.immediate32())),
        OpKind::Immediate8to64 | OpKind::Immediate32to64 => {
            Some(instruction.immediate32to64() as u64)
        }
        _ => None,
    }
}

/// Whether `instruction` writes the 64-bit register `register` or a part of it.
fn writes(instruction: &Instruction, register: Register) -> bool {
    let mut factory = InstructionInfoFactory::new();
    factory
        .info(instruction)
        .used_registers()
        .iter()
        .any(|used| {
            used.register().full_register() == register.full_register()
                && !matches!(used.access(), OpAccess::Read | OpAccess::CondRead)
        })
}

fn register_name(register: Register) -> String {
    format!("{register:?}").to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_immediates_follow_the_operand_width_in_both_cmp_and_and() {
        for (bytes, expected) in [
            (&[0x83, 0xff, 0xff][..], u64::from(u32::MAX)),
            (&[0x48, 0x83, 0xff, 0xff][..], u64::MAX),
            (&[0x83, 0xe0, 0xf8][..], 0xffff_fff8),
            (&[0x48, 0x83, 0xe0, 0xf8][..], u64::MAX - 7),
        ] {
            let instruction =
                iced_x86::Decoder::new(64, bytes, iced_x86::DecoderOptions::NONE).decode();
            assert_eq!(immediate(&instruction, false), Some(expected));
            assert_eq!(immediate(&instruction, true), Some(expected & 0xff));
        }
    }
}
