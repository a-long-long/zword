//! ELF and Mach-O x86-64 dispatch tables with no guard before the jump, whose
//! selector a mask bounds, as compilers emit them for a `match` on a value whose
//! range the language guarantees (a Rust enum discriminant, `x & 3`):
//!
//! ```text
//! and    eax, 3
//! lea    rB, [rip + table]
//! movsxd rJ, dword ptr [rB + rX*4]
//! add    rJ, rB
//! jmp    rJ
//! ```
//!
//! The setup's last write to the selector is `and` with an immediate
//! `2^k - 1` to its 32- or 64-bit register. The selector is then at most the mask (a 32-bit
//! destination also clears the upper half, Intel SDM volume 1, section
//! 3.4.1.1), so the table has at most the mask plus one rows, and that bound
//! holds whatever else points into the table. The table is read only when
//! every one of those rows leads to a case the function can reach: inside
//! the function extent the image's function table declares, or in a part of the
//! function outside it, and not inside an instruction the function's graph
//! decodes. As for `general::infer_masked`, nothing may enter the
//! instructions after the `and` but the `and` itself
//! (`analysis::verified_dispatch`). Its evidence then names the `and` as
//! the guard and assumes nothing of the rows. A jump whose
//! selector no mask bounds stays unresolved.

use iced_x86::{Code, Instruction, InstructionInfoFactory, OpAccess, OpKind, Register};

use super::general::Facts;
use super::{Dispatch, JumpTableEntry, JumpTableEvidence, PeSwitchProfile, decode_any};
use crate::analysis::{Block, FunctionGraph, InstructionRecord};
use crate::image::Image;

/// Most rows a table without a guard is read for.
const MAX_ROWS: usize = 512;
/// Longest setup, in instructions, before the jump.
const MAX_SETUP: usize = 12;
/// Largest function, by its declared extent, whose tables are read.
const MAX_EXTENT: u64 = 256 * 1024;

/// What the backward walk from the jump looks for next.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Add,
    Load,
    Lea,
}

/// The mask-bounded table that ends at the indirect jump of `block`, if
/// any. `facts` holds the register facts of the whole function, computed on
/// the first table whose base the jump's block does not set.
pub(super) fn infer(
    image: &Image,
    graph: &FunctionGraph,
    block: &Block,
    facts: &mut Option<Facts>,
) -> Option<Dispatch> {
    let [setup @ .., before_jump, jump_record] = block.instructions.as_slice() else {
        return None;
    };
    if jump_record.flow != "indirect_branch" {
        return None;
    }
    let jump = decode_any(jump_record)?;
    if jump.code() != Code::Jmp_rm64 || jump.op0_kind() != OpKind::Register {
        return None;
    }
    let destination = jump.op0_register().full_register();
    let mut info = InstructionInfoFactory::new();
    let mut step = Step::Add;
    let mut base = Register::None;
    let mut selector = Register::None;
    let mut load = None;
    let mut table = None;
    let window = setup.len().saturating_sub(MAX_SETUP - 1);
    let walk = std::iter::once((setup.len(), before_jump)).chain(
        setup[window..]
            .iter()
            .enumerate()
            .rev()
            .map(|(offset, record)| (window + offset, record)),
    );
    for (at, record) in walk {
        let instruction = decode_any(record)?;
        match step {
            Step::Add if is_add(&instruction, destination) => {
                base = instruction.op1_register().full_register();
                step = Step::Load;
                continue;
            }
            Step::Load if is_row_load(&instruction, destination, base) => {
                selector = instruction.memory_index().full_register();
                load = Some(at);
                step = Step::Lea;
                continue;
            }
            Step::Lea
                if instruction.code() == Code::Lea_r64_m
                    && instruction.op0_register().full_register() == base
                    && instruction.memory_base() == Register::RIP =>
            {
                table = Some((instruction.memory_displacement64(), false));
                break;
            }
            _ => {}
        }
        // Between the steps, nothing may change a register still traced.
        let traced: &[Register] = match step {
            Step::Add => &[destination],
            Step::Load => &[destination, base],
            Step::Lea => &[base],
        };
        if writes_any(&mut info, &instruction, traced) {
            return None;
        }
    }
    let load_at = load?;
    // Checked first: it is the bound, and a jump without one needs nothing
    // else read.
    let (rows, mask_address) = masked_selector_rows(setup.get(..load_at)?, selector, &mut info)?;
    let extent = function_extent(image, graph.entry)?;
    if !extent.contains(&jump.ip()) {
        return None;
    }
    // A base the block does not set: the address the function's register
    // facts give it at the row load, set up before a call or another block.
    let (table, base_assumed) = match table {
        Some(table) => table,
        None => facts
            .get_or_insert_with(|| Facts::compute(image, graph, false, PeSwitchProfile::Original))
            .address_at(&image.info.format, block, load_at, base)?,
    };
    let (table_file_offset, bytes) = image.read_static_dispatch_table(table, rows * 4).ok()?;
    let jump_range = jump.ip()..jump.next_ip();
    let table_range = table..table.saturating_add((rows * 4) as u64);
    let mut entries = Vec::with_capacity(rows);
    for (index, row) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let target_address = table.checked_add_signed(i64::from(i32::from_le_bytes(*row)))?;
        // Every row the mask admits must lead to a case.
        if (!extent.contains(&target_address) && !in_function_part(image, graph, target_address))
            || jump_range.contains(&target_address)
            || table_range.contains(&target_address)
            || inside_instruction(graph, target_address)
        {
            return None;
        }
        let row_offset = (index * 4) as u64;
        entries.push(JumpTableEntry {
            index: u32::try_from(index).ok()?,
            entry_address: table.checked_add(row_offset)?,
            file_offset: table_file_offset.checked_add(row_offset)?,
            bytes: crate::analysis::hex(row),
            target_address,
        });
    }
    if entries.len() != rows {
        return None;
    }
    let assumptions = if base_assumed {
        vec![format!(
            "{} keeps its value across a call, as the System V AMD64 calling convention requires",
            format!("{base:?}").to_ascii_lowercase()
        )]
    } else {
        Vec::new()
    };
    Some(Dispatch {
        jump_address: jump.ip(),
        // Nothing may enter the instructions after the mask but the mask
        // itself (`analysis::verified_dispatch`): an edge into them, a row
        // of this table included, would reach the load with a selector no
        // mask bounds.
        protected_start: mask_address.checked_add(1)?,
        compare_address: mask_address,
        evidence: JumpTableEvidence {
            encoding: "x86_64_rip_relative_i32".to_owned(),
            selector: format!("{selector:?}").to_ascii_lowercase(),
            guard_address: mask_address,
            alternate_guard_address: None,
            reentry_guards: Vec::new(),
            default_address: None,
            table_address: table,
            table_file_offset,
            target_base: None,
            index_remap: None,
            selector_proof: None,
            entries,
            assumptions,
        },
    })
}

/// The rows a selector admits, and the address of the mask, when the last
/// write to it in `before` (the setup ahead of the row load) is `and` with
/// an immediate `2^k - 1` to its 32- or 64-bit register: exactly the mask
/// plus one, from 2 to `MAX_ROWS`, as `general::infer_masked` reads them.
fn masked_selector_rows(
    before: &[InstructionRecord],
    selector: Register,
    info: &mut InstructionInfoFactory,
) -> Option<(usize, u64)> {
    for record in before.iter().rev() {
        let instruction = decode_any(record)?;
        if !writes_any(info, &instruction, &[selector]) {
            continue;
        }
        let masked = matches!(
            instruction.code(),
            Code::And_rm32_imm8
                | Code::And_rm32_imm32
                | Code::And_EAX_imm32
                | Code::And_rm64_imm8
                | Code::And_rm64_imm32
                | Code::And_RAX_imm32
        ) && instruction.op0_kind() == OpKind::Register
            && instruction.op0_register().full_register() == selector;
        if !masked {
            return None;
        }
        // A sign-extended negative mask keeps the high bits: no bound. A
        // mask that is not all low bits leaves values with no row of their
        // own between its bits, which the switch cannot show.
        return usize::try_from(instruction.immediate(1))
            .ok()
            .filter(|mask| (1..MAX_ROWS).contains(mask) && (mask + 1).is_power_of_two())
            .map(|mask| (mask + 1, instruction.ip()));
    }
    None
}

/// Whether `address`, outside the function's declared extent, lies in a
/// part of it: an instruction its graph decodes starts there, or the unwind
/// table describes a range holding it as code entered in another function's
/// frame (a compiler-split cold part, [`crate::unwind_fragments`]).
fn in_function_part(image: &Image, graph: &FunctionGraph, address: u64) -> bool {
    let after = graph.blocks.partition_point(|block| block.start <= address);
    graph.blocks[..after].iter().rev().take(4).any(|block| {
        block
            .instructions
            .binary_search_by_key(&address, |record| record.address)
            .is_ok()
    }) || image
        .unwind_facts()
        .fragments
        .range(..=address)
        .next_back()
        .is_some_and(|(_, &end)| address < end)
}

/// Whether `address` lies inside, not at the start of, an instruction of
/// the graph. Blocks are sorted by start; the instruction holding the
/// address starts in one of the last blocks that start at or below it.
fn inside_instruction(graph: &FunctionGraph, address: u64) -> bool {
    let after = graph.blocks.partition_point(|block| block.start <= address);
    graph.blocks[..after].iter().rev().take(4).any(|block| {
        let at = block
            .instructions
            .partition_point(|record| record.address < address);
        at.checked_sub(1)
            .and_then(|at| block.instructions.get(at))
            .is_some_and(|record| address < record.address.saturating_add(u64::from(record.size)))
    })
}

/// The function's extent as the image's function table declares it (up to the
/// next function when no size is given, as in `LC_FUNCTION_STARTS`), within
/// the executable segment.
fn function_extent(image: &Image, entry: u64) -> Option<std::ops::Range<u64>> {
    let extents = image.function_extents();
    let declared_end = *extents.get(&entry)?;
    let segment_end = image
        .info
        .segments
        .iter()
        .filter(|segment| segment.executable)
        .find_map(|segment| {
            let end = segment.address.checked_add(segment.memory_size)?;
            (segment.address..end).contains(&entry).then_some(end)
        })?;
    let end = declared_end
        .or_else(|| {
            extents
                .range(entry.saturating_add(1)..)
                .next()
                .map(|(&next, _)| next)
        })
        .unwrap_or(segment_end)
        .min(segment_end);
    (end > entry && end - entry <= MAX_EXTENT).then_some(entry..end)
}

fn is_add(instruction: &Instruction, destination: Register) -> bool {
    matches!(instruction.code(), Code::Add_rm64_r64 | Code::Add_r64_rm64)
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Register
        && instruction.op0_register().full_register() == destination
        && instruction.op1_register().full_register() != destination
}

fn is_row_load(instruction: &Instruction, destination: Register, base: Register) -> bool {
    instruction.code() == Code::Movsxd_r64_rm32
        && instruction.op0_register().full_register() == destination
        && instruction.op1_kind() == OpKind::Memory
        // A 64-bit address: a 32-bit one would truncate the base.
        && instruction.memory_base() == base
        && instruction.memory_index().is_gpr64()
        && instruction.memory_index() != base
        && instruction.memory_index_scale() == 4
        && instruction.memory_displacement64() == 0
}

fn writes_any(
    info: &mut InstructionInfoFactory,
    instruction: &Instruction,
    registers: &[Register],
) -> bool {
    info.info(instruction).used_registers().iter().any(|used| {
        matches!(
            used.access(),
            OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        ) && registers.contains(&used.register().full_register())
    })
}

#[cfg(test)]
pub(super) mod tests {
    use crate::analysis::{AnalysisProfile, FunctionGraph, Limits, analyze_function_with_profile};
    use crate::image::Image;
    use crate::jump_table::JumpTableEvidence;

    const TEXT: u64 = 0x40_1000;
    const RODATA: u64 = 0x40_2000;

    /// The graph of the function at `TEXT` of the image `bytes` under
    /// `profile`, and the table of its jump at `jump`, if one was read.
    fn analyzed(
        bytes: &[u8],
        jump: u64,
        profile: AnalysisProfile,
        name: &str,
    ) -> anyhow::Result<(FunctionGraph, Option<JumpTableEvidence>)> {
        let path = std::env::temp_dir().join(format!(
            "zword-unguarded-{name}-{:?}-{}",
            std::thread::current().id(),
            std::process::id()
        ));
        std::fs::write(&path, bytes)?;
        let image = Image::open(&path);
        std::fs::remove_file(&path)?;
        let limits = Limits {
            max_instructions: 256,
            max_blocks: 64,
        };
        let graph = analyze_function_with_profile(&image?, TEXT, limits, profile, None)?;
        let table = graph
            .blocks
            .iter()
            .filter_map(|block| block.instructions.last())
            .find(|record| record.address == jump)
            .and_then(|record| record.jump_table.as_deref().cloned());
        Ok((graph, table))
    }

    fn targets(table: &JumpTableEvidence) -> Vec<u64> {
        table.entries.iter().map(|row| row.target_address).collect()
    }

    /// An ELF x86-64 executable with `code` at `TEXT`, one function symbol
    /// over its first `function_size` bytes, and `rodata` at `RODATA`.
    fn build_elf(code: &[u8], function_size: u64, rodata: &[u8]) -> Vec<u8> {
        const TEXT_OFFSET: usize = 0x1000;
        const RODATA_OFFSET: usize = 0x2000;
        const SYMTAB: usize = 0x2100;
        const STRTAB: usize = 0x2140;
        const SHSTRTAB: usize = 0x2160;
        const HEADERS: usize = 0x2200;
        let strtab = b"\0switch_fn\0";
        let shstrtab = b"\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0";
        let mut elf = vec![0_u8; HEADERS + 6 * 64];
        let put = |elf: &mut [u8], at: usize, value: &[u8]| {
            elf[at..at + value.len()].copy_from_slice(value);
        };
        put(&mut elf, 0, b"\x7fELF\x02\x01\x01");
        put(&mut elf, 16, &2_u16.to_le_bytes()); // ET_EXEC
        put(&mut elf, 18, &62_u16.to_le_bytes()); // EM_X86_64
        put(&mut elf, 20, &1_u32.to_le_bytes());
        put(&mut elf, 24, &TEXT.to_le_bytes());
        put(&mut elf, 32, &64_u64.to_le_bytes());
        put(&mut elf, 40, &(HEADERS as u64).to_le_bytes());
        for (at, value) in [(52, 64_u16), (54, 56), (56, 2), (58, 64), (60, 6), (62, 5)] {
            put(&mut elf, at, &value.to_le_bytes());
        }
        // Two PT_LOAD segments: the code (r-x) and the data (r--).
        for (index, flags, offset, address, size) in [
            (0, 5_u32, TEXT_OFFSET, TEXT, code.len()),
            (1, 4, RODATA_OFFSET, RODATA, rodata.len()),
        ] {
            let at = 64 + index * 56;
            put(&mut elf, at, &1_u32.to_le_bytes());
            put(&mut elf, at + 4, &flags.to_le_bytes());
            put(&mut elf, at + 8, &(offset as u64).to_le_bytes());
            put(&mut elf, at + 16, &address.to_le_bytes());
            put(&mut elf, at + 24, &address.to_le_bytes());
            put(&mut elf, at + 32, &(size as u64).to_le_bytes());
            put(&mut elf, at + 40, &(size as u64).to_le_bytes());
            put(&mut elf, at + 48, &0x1000_u64.to_le_bytes());
        }
        let mut symbol = [0_u8; 24];
        symbol[0..4].copy_from_slice(&1_u32.to_le_bytes());
        symbol[4] = (1 << 4) | 2; // STB_GLOBAL, STT_FUNC
        symbol[6..8].copy_from_slice(&1_u16.to_le_bytes());
        symbol[8..16].copy_from_slice(&TEXT.to_le_bytes());
        symbol[16..24].copy_from_slice(&function_size.to_le_bytes());
        put(&mut elf, TEXT_OFFSET, code);
        put(&mut elf, RODATA_OFFSET, rodata);
        put(&mut elf, SYMTAB + 24, &symbol);
        put(&mut elf, STRTAB, strtab);
        put(&mut elf, SHSTRTAB, shstrtab);
        // Section headers: name, type, flags, address, offset, size, link,
        // info, entry size.
        let sections = [
            [
                1,
                1,
                6,
                TEXT,
                TEXT_OFFSET as u64,
                code.len() as u64,
                0,
                0,
                0,
            ],
            [
                7,
                1,
                2,
                RODATA,
                RODATA_OFFSET as u64,
                rodata.len() as u64,
                0,
                0,
                0,
            ],
            [15, 2, 0, 0, SYMTAB as u64, 48, 4, 1, 24],
            [23, 3, 0, 0, STRTAB as u64, strtab.len() as u64, 0, 0, 0],
            [31, 3, 0, 0, SHSTRTAB as u64, shstrtab.len() as u64, 0, 0, 0],
        ];
        for (index, [name, kind, flags, address, offset, size, link, info, entry]) in
            sections.into_iter().enumerate()
        {
            let at = HEADERS + (index + 1) * 64;
            put(&mut elf, at, &(name as u32).to_le_bytes());
            put(&mut elf, at + 4, &(kind as u32).to_le_bytes());
            put(&mut elf, at + 8, &flags.to_le_bytes());
            put(&mut elf, at + 16, &address.to_le_bytes());
            put(&mut elf, at + 24, &offset.to_le_bytes());
            put(&mut elf, at + 32, &size.to_le_bytes());
            put(&mut elf, at + 40, &(link as u32).to_le_bytes());
            put(&mut elf, at + 44, &(info as u32).to_le_bytes());
            put(&mut elf, at + 48, &8_u64.to_le_bytes());
            put(&mut elf, at + 56, &entry.to_le_bytes());
        }
        elf
    }

    /// Rows of an i32 table at `RODATA`, relative to it.
    fn rows_to(targets: &[u64]) -> Vec<u8> {
        targets
            .iter()
            .flat_map(|&target| ((target as i64 - RODATA as i64) as i32).to_le_bytes())
            .collect()
    }

    /// `mov eax, edi`, then `mask` (three bytes), then the dispatch through
    /// the table at `RODATA` (jump at 0x401013) and four cases of six bytes
    /// from 0x401015.
    fn masked_code(mask: [u8; 3]) -> Vec<u8> {
        #[rustfmt::skip]
        let mut code = vec![
            0x89, 0xf8,                               // 0x401000 mov eax, edi
            0, 0, 0,                                  // 0x401002 the mask
            0x48, 0x8d, 0x0d, 0xf4, 0x0f, 0x00, 0x00, // 0x401005 lea rcx, [rip + 0xff4]
            0x48, 0x63, 0x14, 0x81,                   // 0x40100c movsxd rdx, [rcx + rax*4]
            0x48, 0x01, 0xca,                         // 0x401010 add rdx, rcx
            0xff, 0xe2,                               // 0x401013 jmp rdx
            0xb8, 1, 0, 0, 0, 0xc3,                   // 0x401015 mov eax, 1; ret
            0xb8, 2, 0, 0, 0, 0xc3,                   // 0x40101b
            0xb8, 3, 0, 0, 0, 0xc3,                   // 0x401021
            0xb8, 4, 0, 0, 0, 0xc3,                   // 0x401027
        ];
        code[2..5].copy_from_slice(&mask);
        code
    }

    /// The four cases of [`masked_code`].
    const CASES: [u64; 4] = [0x40_1015, 0x40_101b, 0x40_1021, 0x40_1027];

    /// An image whose function at 0x401000 masks its selector with
    /// `and eax, 3` and jumps at 0x401013 through a table of the four rows
    /// the mask admits, then a row into the first case's `mov`.
    pub(crate) fn elf_fixture() -> Vec<u8> {
        let code = masked_code([0x83, 0xe0, 0x03]);
        let mut cases = CASES.to_vec();
        cases.push(0x40_1016);
        build_elf(&code, code.len() as u64, &rows_to(&cases))
    }

    #[test]
    fn a_selector_masked_with_and_bounds_its_table_without_assumption() -> anyhow::Result<()> {
        let image = elf_fixture();
        let (_, table) = analyzed(&image, 0x40_1013, AnalysisProfile::Current, "mask")?;
        let table = table.expect("the masked table");
        // The fifth row, which the mask leaves out, is not read.
        assert_eq!(targets(&table), CASES);
        assert_eq!(table.default_address, None);
        assert!(table.assumptions.is_empty(), "{:?}", table.assumptions);
        // Sweep v186 keeps the jump unresolved.
        let (_, frozen) = analyzed(
            &image,
            0x40_1013,
            AnalysisProfile::PreUnguardedTables,
            "mask-frozen",
        )?;
        assert!(frozen.is_none());
        Ok(())
    }

    #[test]
    fn a_mask_admitting_more_rows_than_lead_to_cases_refuses_the_table() -> anyhow::Result<()> {
        let code = masked_code([0x83, 0xe0, 0x03]);
        // Three rows, then one outside the image's code; then three rows and
        // one into the first case's `mov`.
        for (rows, name) in [
            ([0x40_1015, 0x40_101b, 0x40_1021, 0x50_0000], "outside"),
            ([0x40_1015, 0x40_101b, 0x40_1021, 0x40_1016], "inside"),
        ] {
            let image = build_elf(&code, code.len() as u64, &rows_to(&rows));
            let (_, table) = analyzed(&image, 0x40_1013, AnalysisProfile::Current, name)?;
            assert!(table.is_none(), "{name}: {table:?}");
        }
        Ok(())
    }

    /// `and rax, -16` sign-extends its immediate: it keeps the selector's
    /// high bits and bounds nothing, so the jump stays unresolved.
    #[test]
    fn a_negative_mask_bounds_no_table() -> anyhow::Result<()> {
        let mut code = masked_code([0, 0, 0]);
        // and rax, -16 is four bytes: the lea's displacement shrinks by one.
        code.splice(2..5, [0x48, 0x83, 0xe0, 0xf0]);
        code[9] = 0xf3;
        let rows = rows_to(&[0x40_1016, 0x40_101c, 0x40_1022, 0x40_1028]);
        let image = build_elf(&code, code.len() as u64, &rows);
        let (_, table) = analyzed(&image, 0x40_1014, AnalysisProfile::Current, "negative")?;
        assert!(table.is_none(), "{table:?}");
        Ok(())
    }

    /// A second `lea` names row 3 of an eight-row table: it does not shorten
    /// the rows the mask bounds, and the function is complete, its dispatch
    /// a switch with a case for each of them.
    #[test]
    fn a_reference_into_the_rows_does_not_shorten_a_masked_table() -> anyhow::Result<()> {
        use crate::decompile::{DecompilationStatus, pipeline};
        #[rustfmt::skip]
        let code = [
            0x89, 0xf8,                               // mov eax, edi
            0x83, 0xe0, 0x07,                         // and eax, 7
            0x48, 0x8d, 0x0d, 0xf4, 0x0f, 0x00, 0x00, // lea rcx, [0x402000]
            0x4c, 0x8d, 0x05, 0xf9, 0x0f, 0x00, 0x00, // lea r8, [0x40200c]
            0x48, 0x63, 0x04, 0x81,                   // movsxd rax, [rcx + rax*4]
            0x48, 0x01, 0xc8, 0xff, 0xe0,             // add rax, rcx; jmp rax
            0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3,
            0xb8, 3, 0, 0, 0, 0xc3, 0xb8, 4, 0, 0, 0, 0xc3,
            0xb8, 5, 0, 0, 0, 0xc3, 0xb8, 6, 0, 0, 0, 0xc3,
            0xb8, 7, 0, 0, 0, 0xc3, 0xb8, 8, 0, 0, 0, 0xc3,
        ];
        let cases: [u64; 8] = std::array::from_fn(|i| 0x40_101c + i as u64 * 6);
        let image = build_elf(&code, code.len() as u64, &rows_to(&cases));
        let (graph, table) = analyzed(&image, 0x40_101a, AnalysisProfile::Current, "lea")?;
        let table = table.expect("the table");
        assert_eq!(targets(&table), cases);
        assert!(table.assumptions.is_empty());
        let document = pipeline::run(&graph, &pipeline::Context::current()).decompilation;
        let text: String = document
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect();
        assert!(
            text.contains("switch (") && text.contains("case 7:"),
            "{text}"
        );
        assert_eq!(document.status, DecompilationStatus::Complete, "{text}");
        Ok(())
    }

    /// A row into code outside the function's declared extent is a case
    /// when the function's graph decodes that code (a GCC `.cold` part it
    /// jumps to). When nothing ties that code to the function, the table is
    /// refused.
    #[test]
    fn a_row_into_a_cold_part_of_the_function_is_a_case() -> anyhow::Result<()> {
        #[rustfmt::skip]
        let mut code = vec![
            0x85, 0xff,                               // 0x401000 test edi, edi
            0x0f, 0x85, 0x38, 0x00, 0x00, 0x00,       // 0x401002 jne 0x401040, the cold part
            0x83, 0xe0, 0x03,                         // 0x401008 and eax, 3
            0x48, 0x8d, 0x0d, 0xee, 0x0f, 0x00, 0x00, // 0x40100b lea rcx, [rip + 0xfee]
            0x48, 0x63, 0x14, 0x81,                   // 0x401012 movsxd rdx, [rcx + rax*4]
            0x48, 0x01, 0xca,                         // 0x401016 add rdx, rcx
            0xff, 0xe2,                               // 0x401019 jmp rdx
            0xb8, 1, 0, 0, 0, 0xc3,                   // 0x40101b mov eax, 1; ret
            0xb8, 2, 0, 0, 0, 0xc3,                   // 0x401021
            0xb8, 3, 0, 0, 0, 0xc3,                   // 0x401027
        ];
        code.resize(0x40, 0xcc);
        code.extend([0xb8, 4, 0, 0, 0, 0xc3]); // 0x401040 mov eax, 4; ret
        let rows = rows_to(&[0x40_101b, 0x40_1021, 0x40_1040, 0x40_1027]);
        let image = build_elf(&code, 0x2d, &rows);
        let (_, table) = analyzed(&image, 0x40_1019, AnalysisProfile::Current, "cold")?;
        assert_eq!(
            targets(&table.expect("the table")),
            [0x40_101b, 0x40_1021, 0x40_1040, 0x40_1027]
        );
        // Without the jump, nothing ties the code at 0x401040 to the function.
        code[2..8].copy_from_slice(&[0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00]);
        let image = build_elf(&code, 0x2d, &rows);
        let (_, loose) = analyzed(&image, 0x40_1019, AnalysisProfile::Current, "loose")?;
        assert!(loose.is_none(), "{loose:?}");
        Ok(())
    }

    /// The base a block before the dispatch sets is read from the
    /// function's register facts.
    #[test]
    fn a_table_base_set_in_an_earlier_block_is_followed() -> anyhow::Result<()> {
        #[rustfmt::skip]
        let code = [
            0x48, 0x8d, 0x1d, 0xf9, 0x0f, 0x00, 0x00, // 0x401000 lea rbx, [rip + 0xff9]
            0x85, 0xff, 0x74, 0x02,                   // 0x401007 test edi, edi; je 0x40100d
            0x31, 0xff,                               // 0x40100b xor edi, edi
            0x83, 0xe0, 0x03,                         // 0x40100d and eax, 3
            0x48, 0x63, 0x04, 0x83,                   // 0x401010 movsxd rax, [rbx + rax*4]
            0x48, 0x01, 0xd8,                         // 0x401014 add rax, rbx
            0xff, 0xe0,                               // 0x401017 jmp rax
            0xb8, 1, 0, 0, 0, 0xc3,                   // 0x401019 mov eax, 1; ret
            0xb8, 2, 0, 0, 0, 0xc3,                   // 0x40101f
            0xb8, 3, 0, 0, 0, 0xc3,                   // 0x401025
            0xb8, 4, 0, 0, 0, 0xc3,                   // 0x40102b
        ];
        let cases = [0x40_1019, 0x40_101f, 0x40_1025, 0x40_102b];
        let image = build_elf(&code, code.len() as u64, &rows_to(&cases));
        let (_, table) = analyzed(&image, 0x40_1017, AnalysisProfile::Current, "hoisted")?;
        let table = table.expect("the table");
        assert_eq!(targets(&table), cases);
        assert_eq!(table.table_address, RODATA);
        assert!(table.assumptions.is_empty());
        Ok(())
    }

    /// A mask that does not bound the index register, or that leaves values
    /// with no row of their own, or a later write to the index, or a 32-bit
    /// address, bounds no table: the jump stays unresolved.
    #[test]
    fn a_mask_that_does_not_bound_the_index_reads_no_table() -> anyhow::Result<()> {
        let four = rows_to(&CASES);
        let six = rows_to(&[CASES[0], CASES[1], CASES[2], CASES[3], CASES[0], CASES[1]]);
        let mut later = masked_code([0, 0, 0]);
        // and eax, 3; mov eax, edi: the mask is not the last write.
        later[..5].copy_from_slice(&[0x83, 0xe0, 0x03, 0x89, 0xf8]);
        let mut narrow = masked_code([0x83, 0xe0, 0x03]);
        // movsxd rdx, dword ptr [ecx + eax*4]: one byte longer.
        narrow.splice(12..16, [0x67, 0x48, 0x63, 0x14, 0x81]);
        let shifted = rows_to(&CASES.map(|case| case + 1));
        for (code, rows, jump, name) in [
            // and ecx, 3: another register than the index.
            (masked_code([0x83, 0xe1, 0x03]), &four, 0x40_1013, "other"),
            // and eax, 5 leaves 0, 1, 4 and 5, which no switch of six rows
            // shows.
            (masked_code([0x83, 0xe0, 0x05]), &six, 0x40_1013, "sparse"),
            // and al, 3; nop: the upper bits stay.
            (masked_code([0x24, 0x03, 0x90]), &four, 0x40_1013, "byte"),
            (later, &four, 0x40_1013, "later"),
            (narrow, &shifted, 0x40_1014, "address32"),
        ] {
            let image = build_elf(&code, code.len() as u64, rows);
            let (_, table) = analyzed(&image, jump, AnalysisProfile::Current, name)?;
            assert!(table.is_none(), "{name}: {table:?}");
        }
        Ok(())
    }

    /// `and rax, 7` bounds an eight-row table as `and eax, 7` does.
    #[test]
    fn a_64_bit_mask_bounds_its_table() -> anyhow::Result<()> {
        #[rustfmt::skip]
        let mut code = vec![
            0x89, 0xf8,                               // 0x401000 mov eax, edi
            0x48, 0x83, 0xe0, 0x07,                   // 0x401002 and rax, 7
            0x48, 0x8d, 0x0d, 0xf3, 0x0f, 0x00, 0x00, // 0x401006 lea rcx, [rip + 0xff3]
            0x48, 0x63, 0x14, 0x81,                   // 0x40100d movsxd rdx, [rcx + rax*4]
            0x48, 0x01, 0xca,                         // 0x401011 add rdx, rcx
            0xff, 0xe2,                               // 0x401014 jmp rdx
        ];
        let cases: [u64; 8] = std::array::from_fn(|i| 0x40_1016 + i as u64 * 6);
        for value in 1..=8 {
            code.extend([0xb8, value, 0, 0, 0, 0xc3]);
        }
        let image = build_elf(&code, code.len() as u64, &rows_to(&cases));
        let (_, table) = analyzed(&image, 0x40_1014, AnalysisProfile::Current, "wide")?;
        let table = table.expect("the table");
        assert_eq!(targets(&table), cases);
        assert_eq!(table.guard_address, 0x40_1002);
        Ok(())
    }

    /// A row that enters the dispatch after the mask would reach the row
    /// load with a selector no mask bounds: the table is dropped.
    #[test]
    fn a_row_into_the_dispatch_after_the_mask_drops_the_table() -> anyhow::Result<()> {
        let code = masked_code([0x83, 0xe0, 0x03]);
        // The last row is the row load at 0x40100c, after the mask.
        let rows = rows_to(&[CASES[0], CASES[1], CASES[2], 0x40_100c]);
        let image = build_elf(&code, code.len() as u64, &rows);
        let (_, table) = analyzed(&image, 0x40_1013, AnalysisProfile::Current, "reenter")?;
        assert!(table.is_none(), "{table:?}");
        Ok(())
    }
}
