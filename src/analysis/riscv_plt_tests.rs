//! The entries of a RISC-V procedure linkage table, as GNU ld and lld write
//! them: `auipc t3, hi`; `ld t3, lo(t3)`; `jalr t1, t3`; `nop`.

use super::*;
use crate::ir::Effect;

const CODE: u64 = 0x1000;

/// ELF64 RISC-V executable with `code` at [`CODE`] and no sections.
fn image(code: &[u32]) -> Image {
    let mut b = vec![0_u8; 0x1000];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    let mut put = |at: usize, value: &[u8]| b[at..at + value.len()].copy_from_slice(value);
    put(16, &2_u16.to_le_bytes());
    put(18, &crate::riscv::EM_RISCV.to_le_bytes());
    put(20, &1_u32.to_le_bytes());
    put(24, &CODE.to_le_bytes());
    put(32, &64_u64.to_le_bytes());
    put(52, &64_u16.to_le_bytes());
    put(54, &56_u16.to_le_bytes());
    put(56, &1_u16.to_le_bytes());
    put(64, &1_u32.to_le_bytes());
    put(68, &5_u32.to_le_bytes());
    let size = 4 * code.len() as u64;
    for (at, value) in [0x1000, CODE, CODE, size, size, 0x1000].iter().enumerate() {
        put(72 + 8 * at, &value.to_le_bytes());
    }
    b.extend(code.iter().flat_map(|word| word.to_le_bytes()));
    Image::open_snapshot_bytes("plt.elf".as_ref(), b.into()).unwrap()
}

fn graph(image: &Image, profile: AnalysisProfile) -> FunctionGraph {
    let limits = Limits {
        max_instructions: 256,
        max_blocks: 64,
    };
    analyze_function_with_profile(image, CODE, limits, profile, None).unwrap()
}

#[test]
fn an_entry_ends_in_its_jump_and_not_in_the_entry_behind_it() {
    let entry = [0x0000_2e17, 0x178e_3e03, 0x000e_0367, 0x0000_0013];
    let image = image(&[entry, entry, entry].concat());

    let new = graph(&image, AnalysisProfile::Current);
    assert_eq!(new.blocks.len(), 1);
    let [_, _, jump] = &new.blocks[0].instructions[..] else {
        panic!("{:?}", new.blocks[0].instructions);
    };
    assert_eq!(jump.flow, "indirect_branch");
    assert!(jump.successors.is_empty());
    let lifted = crate::riscv_ir::lift_block(&new.blocks[0], crate::riscv::Xlen::Rv64);
    let [Effect::Write { .. }, Effect::Branch { condition, .. }] = &lifted[2].effects[..] else {
        panic!("{:?}", lifted[2].effects);
    };
    assert!(condition.is_none());

    // The graph of a plan made before 0.2.5 goes on, as it did.
    let before = graph(&image, AnalysisProfile::PreOutputs025);
    let records: Vec<_> = before
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .collect();
    assert_eq!(records.len(), 12);
    assert_eq!(records[2].flow, "indirect_call");
}

/// A call through a register is one, also right behind a load.
#[test]
fn a_call_through_a_loaded_register_returns() {
    // auipc t3, 0x2; ld t3, 0x178(t3); jalr ra, t3; ret
    let image = image(&[0x0000_2e17, 0x178e_3e03, 0x000e_00e7, 0x0000_8067]);
    let graph = graph(&image, AnalysisProfile::Current);
    let records: Vec<_> = graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .collect();
    assert_eq!(records.len(), 4);
    assert_eq!(records[2].flow, "indirect_call");
}
