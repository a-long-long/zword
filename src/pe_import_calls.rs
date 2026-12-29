//! Recognize byte-backed references to PE import slots. The slot identifies a
//! loader-managed pointer, not its runtime value.

use iced_x86::{Code, Instruction, OpKind, Register};
use serde::{Deserialize, Serialize};

use crate::analysis::{Block, InstructionRecord, InstructionSet};
use crate::ir::decode_hex;
use crate::pe_metadata::PeImportTarget;
use crate::x86_32_abi;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeImportUse {
    pub slot_address: u64,
    pub load_address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_address: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeImportTransfer {
    pub use_site: PeImportUse,
    pub target: PeImportTarget,
}

impl PeImportTransfer {
    /// What a DOS program as a whole says of the instruction, no import.
    pub(crate) fn dos_program(&self) -> Option<crate::mz::Note<'_>> {
        (self.target.table == crate::pe_metadata::PeImportTable::DosProgram).then(|| {
            crate::mz::Note {
                value: self.target.slot_address,
                reason: self.target.name.as_ref().map(|reason| reason.text.as_str()),
                facts: crate::mz::Facts::unpack(self.target.lookup_file_offset),
            }
        })
    }
}

/// Whether the analysis ends a path of 32-bit PE code at the call of an
/// import that does not return (`AnalysisProfile::Current` from 0.2.5 on, and
/// the graphs of callees that its stack evidence is read from,
/// `crate::x86_32_abi`). Set on the analysing thread.
pub(crate) mod pe32_ends {
    use std::cell::Cell;

    thread_local! {
        static ACTIVE: Cell<bool> = const { Cell::new(false) };
    }

    /// Restores the previous setting when dropped.
    pub(crate) struct Guard(bool);

    impl Drop for Guard {
        fn drop(&mut self) {
            ACTIVE.set(self.0);
        }
    }

    pub(crate) fn enter(active: bool) -> Guard {
        Guard(ACTIVE.replace(active))
    }

    pub(crate) fn active() -> bool {
        ACTIVE.get()
    }
}

pub(crate) fn find_slot(isa: InstructionSet, block: &Block, index: usize) -> Option<PeImportUse> {
    match isa {
        InstructionSet::X86 => x86_slot(block, index),
        InstructionSet::X86_32 => x86_32_slot(block, index),
        InstructionSet::X86_16
        | InstructionSet::Arm32(_)
        | InstructionSet::MipsI
        | InstructionSet::R5900
        | InstructionSet::Cell(_)
        | InstructionSet::Riscv(_)
        | InstructionSet::Power(_)
        | InstructionSet::Sparc(_)
        | InstructionSet::Avr
        | InstructionSet::Xtensa => None,
        InstructionSet::Mips(_) | InstructionSet::M68k(_) => None,
        InstructionSet::Aarch64 => arm64_slot(block, index),
    }
}

fn previous(block: &Block, index: usize) -> Option<&InstructionRecord> {
    let current = block.instructions.get(index)?;
    let previous = block.instructions.get(index.checked_sub(1)?)?;
    (previous.address.checked_add(u64::from(previous.size))? == current.address).then_some(previous)
}

fn x86_slot(block: &Block, index: usize) -> Option<PeImportUse> {
    let transfer = block.instructions.get(index)?;
    let (instruction, bytes) = x86_record(transfer, 0xff)?;
    if !matches!(instruction.code(), Code::Call_rm64 | Code::Jmp_rm64) {
        return None;
    }
    let (slot_address, load_address) = match instruction.op0_kind() {
        OpKind::Memory => (rip_slot(&instruction, &bytes)?, transfer.address),
        OpKind::Register => {
            let load = previous(block, index)?;
            let (mov, mov_bytes) = x86_record(load, 0x8b)?;
            if mov.code() != Code::Mov_r64_rm64
                || mov.op0_register() != instruction.op0_register()
                || mov.op1_kind() != OpKind::Memory
            {
                return None;
            }
            (rip_slot(&mov, &mov_bytes)?, load.address)
        }
        _ => return None,
    };
    Some(PeImportUse {
        slot_address,
        load_address,
        setup_address: None,
    })
}

/// The slot of `call dword ptr [slot]`, or of `call reg` right behind
/// `mov reg, dword ptr [slot]`. A register loaded further up is followed over
/// the graph by `crate::x86_32_abi`, which names the import; whether a call
/// returns is not asked of one.
fn x86_32_slot(block: &Block, index: usize) -> Option<PeImportUse> {
    let transfer = block.instructions.get(index)?;
    let instruction = x86_32_abi::decode(transfer)?;
    let (slot_address, load_address) = match instruction.op0_kind() {
        OpKind::Memory => (x86_32_abi::absolute_slot(&instruction)?, transfer.address),
        OpKind::Register if matches!(instruction.code(), Code::Call_rm32 | Code::Jmp_rm32) => {
            let load = previous(block, index)?;
            let mov = x86_32_abi::decode(load)?;
            if !matches!(mov.code(), Code::Mov_r32_rm32 | Code::Mov_EAX_moffs32)
                || mov.op0_register() != instruction.op0_register()
                || mov.op1_kind() != OpKind::Memory
            {
                return None;
            }
            (x86_32_abi::absolute_operand(&mov)?, load.address)
        }
        _ => return None,
    };
    Some(PeImportUse {
        slot_address,
        load_address,
        setup_address: None,
    })
}

/// The slot that the import thunk `jmp dword ptr [slot]` at the start of
/// `bytes` jumps through.
pub(crate) fn x86_32_thunk_slot(address: u64, bytes: &[u8]) -> Option<u64> {
    let instruction = crate::analysis::decode_x86(32, bytes, address);
    (instruction.code() == Code::Jmp_rm32)
        .then(|| x86_32_abi::absolute_slot(&instruction))
        .flatten()
}

fn x86_record(record: &InstructionRecord, opcode: u8) -> Option<(Instruction, Vec<u8>)> {
    if !(2..=15).contains(&record.size) || record.bytes.byte_len() != record.size as usize {
        return None;
    }
    let bytes = decode_hex(&record.bytes)?;
    let lead = *bytes.first()?;
    // Admit only the opcode and, optionally, a single REX byte. This
    // excludes legacy segment, address-size, repeat, and lock prefixes.
    let opcode_index = usize::from((0x40..=0x4f).contains(&lead));
    if bytes.get(opcode_index).copied()? != opcode {
        return None;
    }
    let instruction = crate::analysis::decode_x86(64, &bytes, record.address);
    (!instruction.is_invalid()
        && instruction.len() == bytes.len()
        && instruction.next_ip() == record.address.checked_add(u64::from(record.size))?)
    .then_some((instruction, bytes))
}

fn rip_slot(instruction: &Instruction, bytes: &[u8]) -> Option<u64> {
    if instruction.memory_base() != Register::RIP
        || instruction.memory_index() != Register::None
        || instruction.memory_size().size() != 8
    {
        return None;
    }
    let displacement =
        i32::from_le_bytes(bytes.get(bytes.len().checked_sub(4)?..)?.try_into().ok()?);
    let slot = instruction
        .next_ip()
        .checked_add_signed(i64::from(displacement))?;
    (slot == instruction.ip_rel_memory_address()).then_some(slot)
}

fn arm64_slot(block: &Block, index: usize) -> Option<PeImportUse> {
    let transfer = block.instructions.get(index)?;
    let branch = arm64_word(transfer)?;
    if !matches!(branch & 0xffff_fc1f, 0xd61f_0000 | 0xd63f_0000) {
        return None;
    }
    let load = previous(block, index)?;
    let ldr = arm64_word(load)?;
    let target = ldr & 31;
    if ldr & 0xffc0_0000 != 0xf940_0000 || target == 31 || (branch >> 5) & 31 != target {
        return None;
    }
    let setup = previous(block, index.checked_sub(1)?)?;
    let adrp = arm64_word(setup)?;
    let page_register = adrp & 31;
    if adrp & 0x9f00_0000 != 0x9000_0000 || page_register == 31 || (ldr >> 5) & 31 != page_register
    {
        return None;
    }
    let page_offset = u64::from((ldr >> 10) & 0xfff) * 8;
    if page_offset >= 4096 {
        return None;
    }
    let immediate = ((adrp >> 29) & 3) | (((adrp >> 5) & 0x7ffff) << 2);
    let signed_pages = i64::from((immediate << 11) as i32 >> 11);
    let page = (setup.address & !0xfff).checked_add_signed(signed_pages * 4096)?;
    Some(PeImportUse {
        slot_address: page.checked_add(page_offset)?,
        load_address: load.address,
        setup_address: Some(setup.address),
    })
}

fn arm64_word(record: &InstructionRecord) -> Option<u32> {
    if record.size != 4 || record.bytes.byte_len() != 4 || !record.address.is_multiple_of(4) {
        return None;
    }
    Some(u32::from_le_bytes(
        decode_hex(&record.bytes)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(start: u64, instructions: &[&[u8]]) -> Block {
        let mut address = start;
        let instructions = instructions
            .iter()
            .map(|bytes| {
                let size = bytes.len() as u32;
                let record = InstructionRecord {
                    address,
                    size,
                    bytes: crate::analysis::RecordBytes::new(&bytes),
                    text: "untrusted disassembly text".to_owned(),
                    flow: Default::default(),
                    successors: smallvec::SmallVec::new(),
                    jump_table: None,
                    go_call: None,
                    thumb_it: None,
                    pe_import: None,
                    xbe_kernel_import: None,
                };
                address += u64::from(size);
                record
            })
            .collect();
        Block {
            start,
            instructions,
            successors: smallvec::SmallVec::new(),
        }
    }

    #[test]
    fn x86_direct_rip_and_register_loaded_import_slots() {
        let call = block(0x1000, &[&[0xff, 0x15, 0xfa, 0x0f, 0, 0]]);
        let jump = block(0x3000, &[&[0xff, 0x25, 0xfa, 0xef, 0xff, 0xff]]);
        for (block, load_address) in [(call, 0x1000), (jump, 0x3000)] {
            assert_eq!(
                find_slot(InstructionSet::X86, &block, 0),
                Some(PeImportUse {
                    slot_address: 0x2000,
                    load_address,
                    setup_address: None
                })
            );
        }
        let mov = [0x4c, 0x8b, 0x1d, 0xf9, 0x0f, 0, 0];
        for transfer in [[0x41, 0xff, 0xd3], [0x41, 0xff, 0xe3]] {
            let mut block = block(0x1000, &[&mov, &transfer]);
            let found = find_slot(InstructionSet::X86, &block, 1).unwrap();
            assert_eq!((found.slot_address, found.load_address), (0x2000, 0x1000));
            block.instructions[1].address += 1;
            assert_eq!(find_slot(InstructionSet::X86, &block, 1), None);
        }
    }

    #[test]
    fn x86_32_absolute_and_register_loaded_import_slots() {
        let found = |instructions: &[&[u8]], index| {
            let found = find_slot(
                InstructionSet::X86_32,
                &block(0x401000, instructions),
                index,
            )?;
            assert_eq!(found.setup_address, None);
            Some((found.slot_address, found.load_address))
        };
        const CALL: &[u8] = &[0xff, 0x15, 0x60, 0x20, 0x40, 0];
        assert_eq!(found(&[CALL], 0), Some((0x402060, 0x401000)));
        // mov eax, [0x402060] in both forms, and mov esi, [0x402060]
        for (load, call) in [
            (&[0xa1, 0x60, 0x20, 0x40, 0][..], &[0xff, 0xd0]),
            (&[0x8b, 0x05, 0x60, 0x20, 0x40, 0], &[0xff, 0xd0]),
            (&[0x8b, 0x35, 0x60, 0x20, 0x40, 0], &[0xff, 0xd6]),
        ] {
            assert_eq!(found(&[load, call], 1), Some((0x402060, 0x401000)));
            // Another register, and one loaded further up.
            assert_eq!(found(&[load, &[0xff, 0xd3]], 1), None);
            assert_eq!(found(&[load, &[0x90], call], 2), None);
        }
        for other in [
            &[0x64, 0xff, 0x15, 0x60, 0x20, 0x40, 0][..], // call fs:[0x402060]
            &[0xff, 0x14, 0x85, 0x60, 0x20, 0x40, 0],     // call [eax*4+0x402060]
            &[0xff, 0x50, 0x10],                          // call [eax+0x10]
            &[0xff, 0x35, 0x60, 0x20, 0x40, 0],           // push [0x402060]
            &[0xff, 0x1d, 0x60, 0x20, 0x40, 0],           // far call
        ] {
            assert_eq!(found(&[other], 0), None, "{other:02x?}");
        }
    }

    #[test]
    fn x86_rejects_far_prefixed_mismatched_and_noncanonical_uses() {
        for bytes in [
            &[0xff, 0x1d, 0, 0, 0, 0][..], // far call
            &[0xff, 0x2d, 0, 0, 0, 0],     // far jump
            &[0x64, 0xff, 0x15, 0, 0, 0, 0],
            &[0x65, 0xff, 0x15, 0, 0, 0, 0],
            &[0x67, 0xff, 0x15, 0, 0, 0, 0],
            &[0x3e, 0xff, 0x15, 0, 0, 0, 0],
            &[0xf2, 0xff, 0x15, 0, 0, 0, 0],
            &[0xff, 0x15, 0, 0, 0, 0, 0x90],
        ] {
            assert_eq!(
                find_slot(InstructionSet::X86, &block(0x1000, &[bytes]), 0),
                None
            );
        }
        let branch = [0xff, 0xd0]; // call rax
        for mov in [
            &[0x48, 0x8b, 0x0d, 0, 0, 0, 0][..], // wrong destination
            &[0x8b, 0x05, 0, 0, 0, 0],           // eax destination
            &[0x64, 0x48, 0x8b, 0x05, 0, 0, 0, 0],
            &[0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0], // absolute SIB
        ] {
            assert_eq!(
                find_slot(InstructionSet::X86, &block(0x1000, &[mov, &branch]), 1),
                None
            );
        }
        let wraps = block(1, &[&[0xff, 0x15, 0, 0, 0, 0x80]]);
        assert_eq!(find_slot(InstructionSet::X86, &wraps, 0), None);
    }

    fn arm_block(start: u64, adrp: u32, ldr: u32, branch: u32) -> Block {
        block(
            start,
            &[
                &adrp.to_le_bytes(),
                &ldr.to_le_bytes(),
                &branch.to_le_bytes(),
            ],
        )
    }

    #[test]
    fn arm64_checks_signed_adrp_and_adjacent_register_chain() {
        let adrp = 0xd0ff_fff0; // adrp x16, two pages backward
        let ldr = 0xf940_0000 | (0x2a << 10) | (16 << 5) | 17; // ldr x17, [x16,#0x150]
        for branch in [0xd63f_0000 | (17 << 5), 0xd61f_0000 | (17 << 5)] {
            let block = arm_block(0x5004, adrp, ldr, branch);
            assert_eq!(
                find_slot(InstructionSet::Aarch64, &block, 2),
                Some(PeImportUse {
                    slot_address: 0x3150,
                    load_address: 0x5008,
                    setup_address: Some(0x5004)
                })
            );
            assert_eq!(
                find_slot(
                    InstructionSet::Aarch64,
                    &arm_block(0x1004, adrp, ldr, branch),
                    2
                ),
                None
            );
        }
        let branch = 0xd63f_0000 | (17 << 5);
        for (ldr, branch) in [
            (ldr ^ (1 << 5), branch),
            (ldr, branch ^ (1 << 5)),
            (ldr ^ (1 << 30), branch),     // 32-bit load
            (ldr | (0x200 << 10), branch), // scaled offset beyond the page
            (ldr, branch | 1),             // different branch encoding
        ] {
            assert_eq!(
                find_slot(
                    InstructionSet::Aarch64,
                    &arm_block(0x5004, adrp, ldr, branch),
                    2
                ),
                None
            );
        }
        let mut gap = arm_block(0x5004, adrp, ldr, branch);
        gap.instructions[0].address -= 4;
        assert_eq!(find_slot(InstructionSet::Aarch64, &gap, 2), None);
    }
}
