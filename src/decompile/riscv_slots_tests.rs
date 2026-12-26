//! RISC-V calls and jumps through an import slot under the 0.2.5 outputs (profile bit
//! 60): `jalr` clears bit 0 of the address it loaded, and the import has its
//! name all the same.

use super::calls::CalleeSource;
use super::pipeline::{GraphSideInfo, native};
use super::profile::{self, OUTPUTS_025_PROFILE_OFFSET, SemanticProfile};
use super::ssa_build::BuildOptions;
use super::system_float_values_tests::graph;
use crate::ir::lift_function_for_schema;

/// One import, bound to the slot 0x3178.
struct Slots;

impl CalleeSource for Slots {
    fn slot_name(&self, slot: u64) -> Option<String> {
        (slot == 0x3178).then(|| "regerror".to_owned())
    }
}

/// The text of the instructions `words` at 0x1000, those at `flows` with that
/// flow, and whether it was made with bit 60.
fn text(
    words: &[u32],
    flows: &[(usize, &'static str)],
    dispatcher: &'static SemanticProfile,
) -> (bool, String) {
    let bytes: Vec<[u8; 4]> = words.iter().map(|word| word.to_le_bytes()).collect();
    let code: Vec<&[u8]> = bytes.iter().map(|word| &word[..]).collect();
    let mut graph = graph("elf", "riscv64", 0x1000, &[(&code, &[])]);
    for &(index, flow) in flows {
        graph.blocks[0].instructions[index].flow = flow.into();
    }
    let selected = profile::for_graph(dispatcher, &graph);
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    let ir = lift_function_for_schema(&graph, selected.ir_schema);
    let side = GraphSideInfo::for_semantics(&graph, selected, &Slots);
    let output = native(ir, side, selected, &options, &Slots);
    (
        selected.id & OUTPUTS_025_PROFILE_OFFSET != 0,
        output.decompilation.text(),
    )
}

/// The third instruction is a jump through a register.
const JUMP: &[(usize, &str)] = &[(2, "indirect_branch")];

#[test]
fn a_jump_through_an_import_slot_has_the_name_of_the_import() {
    for words in [
        // auipc t3, 0x2; ld t3, 0x178(t3); jalr t1, t3: a PLT entry
        [0x0000_2e17, 0x178e_3e03, 0x000e_0367],
        // auipc a5, 0x2; ld a5, 0x178(a5); jr a5: a tail call without one
        [0x0000_2797, 0x1787_b783, 0x0007_8067],
    ] {
        let (bit, after) = text(&words, JUMP, profile::current());
        assert!(bit && after.contains("regerror("), "{after}");
        assert!(!after.contains("0xfffffffffffffffe"), "{after}");
        let (bit, before) = text(&words, JUMP, profile::before_outputs_025());
        assert!(!bit && !before.contains("regerror("), "{before}");
    }
}

#[test]
fn a_jump_behind_what_the_slot_holds_is_not_the_import() {
    // jr 8(a5)
    let words = [0x0000_2797, 0x1787_b783, 0x0087_8067];
    let (_, text) = text(&words, JUMP, profile::current());
    assert!(!text.contains("regerror("), "{text}");
}

/// A call as `-fno-plt` compiles it.
#[test]
fn a_call_through_an_import_slot_has_the_name_of_the_import() {
    // addi sp, sp, -16; sd ra, 8(sp); auipc a5, 0x2; ld a5, 0x170(a5);
    // jalr a5; ld ra, 8(sp); addi sp, sp, 16; ret
    let words = [
        0xff01_0113,
        0x0011_3423,
        0x0000_2797,
        0x1707_b783,
        0x0007_80e7,
        0x0081_3083,
        0x0101_0113,
        0x0000_8067,
    ];
    let flows = [(4, "indirect_call"), (7, "return")];
    let (bit, after) = text(&words, &flows, profile::current());
    assert!(bit && after.contains("regerror("), "{after}");
    let (bit, before) = text(&words, &flows, profile::before_outputs_025());
    assert!(!bit && !before.contains("regerror("), "{before}");
}
