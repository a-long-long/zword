//! What a 68000-family function leaves for its caller: the plan the
//! builder observes. The text is checked end to end in `tests/m68k.rs`.

use super::*;
use crate::analysis::{Block, InstructionRecord};
use crate::decompile::ssa_build::tests::function;
use crate::ir::IrBlock;

fn bytes(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    (0..text.len() / 2)
        .map(|index| u8::from_str_radix(&text[2 * index..2 * index + 2], 16).unwrap())
        .collect()
}

/// Blocks of code at their addresses, with their successors.
fn lift(blocks: &[(u64, &str, &[u64])], abi: Abi) -> FunctionIr {
    let convention = (abi == Abi::Gcc).then_some(crate::ir::CallConvention::M68kGcc);
    let mut ir = function(
        blocks
            .iter()
            .map(|&(start, code, successors)| {
                let code = bytes(code);
                let mut instructions = Vec::new();
                let mut offset = 0;
                while offset < code.len() {
                    let address = start + offset as u64;
                    let decoded = crate::m68k::decode(address, &code[offset..], Cpu::M68000)
                        .unwrap_or_else(|| panic!("undecodable at {address:#x}"));
                    let size = usize::from(decoded.len);
                    instructions.push(InstructionRecord {
                        address,
                        size: size as u32,
                        bytes: crate::analysis::RecordBytes::new(&code[offset..offset + size]),
                        text: decoded.to_string(),
                        flow: "next".into(),
                        successors: smallvec::SmallVec::new(),
                        thumb_it: None,
                        jump_table: None,
                        go_call: None,
                        pe_import: None,
                        xbe_kernel_import: None,
                    });
                    offset += size;
                }
                let block = Block {
                    start,
                    instructions,
                    successors: smallvec::SmallVec::new(),
                };
                IrBlock {
                    start,
                    successors: successors.to_vec(),
                    instructions: crate::m68k_ir::lift_block(&block, Cpu::M68000, convention),
                }
            })
            .collect(),
    );
    ir.entry = blocks[0].0;
    ir
}

fn planned(code: &str, abi: Abi) -> Plan {
    plan(&lift(&[(0x1000, code, &[])], abi), Cpu::M68000, abi)
}

/// The registers left other than D0. D0 is planned whenever it is written:
/// the return statement shows it, and it is reported only where no return
/// statement does (`settle`).
fn registers(plan: &Plan) -> Vec<&'static str> {
    plan.registers
        .values()
        .flatten()
        .copied()
        .filter(|&name| name != "m68k_d0")
        .collect()
}

/// Nothing but D0 is left.
fn nothing(plan: &Plan) -> bool {
    plan.flags.is_empty() && registers(plan).is_empty()
}

#[test]
fn a_value_written_to_another_register_is_left() {
    // move.l d0,d1; add.l d1,d1; rts
    let plan = planned("2200 d281 4e75", Abi::None);
    assert_eq!(plan.registers, BTreeMap::from([(0x1004, vec!["m68k_d1"])]));
    assert!(plan.flags.is_empty());
    // lea ($106e,pc),a0; adda.l d0,a0; rts
    let plan = planned("41fa 006a d1c0 4e75", Abi::None);
    assert_eq!(registers(&plan), ["m68k_a0"]);
    // D0 alone is the shown result: planned, for the return to observe.
    let plan = planned("7005 4e75", Abi::None);
    assert_eq!(plan.registers, BTreeMap::from([(0x1002, vec!["m68k_d0"])]));
    assert!(nothing(&plan));
}

#[test]
fn a_register_restored_from_its_own_save_is_not_left() {
    // movem.l d2-d3/a2,-(sp); move.l d0,d2; move.l d2,d3; add.l d3,d2;
    // movea.l d2,a2; move.l a2,d0; movem.l (sp)+,d2-d3/a2; rts
    let code = "48e7 3020 2400 2602 d483 2442 200a 4cdf 040c 4e75";
    assert!(nothing(&planned(code, Abi::None)));
    // The same without the restore of A2 (movem.l (sp)+,d2-d3; addq.l #4,sp).
    let code = "48e7 3020 2400 2602 d483 2442 200a 4cdf 000c 588f 4e75";
    assert_eq!(registers(&planned(code, Abi::None)), ["m68k_a2"]);
    // A restore from the wrong slot: move.l d2,-(sp); move.l d3,-(sp);
    // moveq #1,d2; moveq #2,d3; move.l (sp)+,d2; move.l (sp)+,d3; rts
    let code = "2f02 2f03 7401 7602 241f 261f 4e75";
    assert_eq!(registers(&planned(code, Abi::None)), ["m68k_d2", "m68k_d3"]);
    // link a6,#-4; move.l d2,-(sp); move.l (8,a6),d2; add.l d2,d2;
    // move.l d2,(-4,a6); move.l (-4,a6),d0; move.l (sp)+,d2; unlk a6; rts
    let code = "4e56 fffc 2f02 242e 0008 d482 2d42 fffc 202e fffc 241f 4e5e 4e75";
    assert!(nothing(&planned(code, Abi::None)));
    // A store over the save slot loses it: move.l d2,-(sp); moveq #1,d2;
    // move.l d2,(sp); move.l (sp)+,d2; rts
    assert_eq!(
        registers(&planned("2f02 7401 2e82 241f 4e75", Abi::None)),
        ["m68k_d2"]
    );
    // A frame pointer left set up: link a6,#0; moveq #0,d0; rts
    assert_eq!(
        registers(&planned("4e56 0000 7000 4e75", Abi::None)),
        ["m68k_a6"]
    );
}

#[test]
fn only_a_compare_nothing_reads_leaves_its_condition_codes() {
    // cmpi.w #10,d0; rts
    let plan = planned("0c40 000a 4e75", Abi::None);
    assert_eq!(plan.flags, BTreeSet::from([0x1004]));
    assert!(plan.registers.is_empty());
    // tst.l d0; rts
    assert_eq!(planned("4a80 4e75", Abi::None).flags.len(), 1);
    // ori #1,ccr; rts (the carry as an error flag)
    assert_eq!(planned("003c 0001 4e75", Abi::None).flags.len(), 1);
    // A move sets them beside its result: moveq #1,d0; rts
    assert!(planned("7001 4e75", Abi::None).flags.is_empty());
    // A compare something after it overwrites: tst.l d0; moveq #1,d0; rts
    assert!(planned("4a80 7001 4e75", Abi::None).flags.is_empty());
    // A compare a branch reads, on both paths to the return:
    // tst.l d0; beq.s +2 | moveq #1,d0 | rts
    let ir = lift(
        &[
            (0x1000, "4a80 6702", &[0x1004, 0x1006]),
            (0x1004, "7001", &[0x1006]),
            (0x1006, "4e75", &[]),
        ],
        Abi::None,
    );
    assert!(nothing(&super::plan(&ir, Cpu::M68000, Abi::None)));
    // A compare read by `scc`: tst.l d1; seq d0; rts leaves seq's nothing
    // (seq writes no condition code, and it read the test).
    assert!(planned("4a81 57c0 4e75", Abi::None).flags.is_empty());
}

#[test]
fn a_value_written_on_one_path_is_left() {
    // tst.l d0; beq.s +2 | moveq #1,d1 | rts
    let ir = lift(
        &[
            (0x1000, "4a80 6702", &[0x1004, 0x1006]),
            (0x1004, "7201", &[0x1006]),
            (0x1006, "4e75", &[]),
        ],
        Abi::None,
    );
    let found = super::plan(&ir, Cpu::M68000, Abi::None);
    assert_eq!(found.registers, BTreeMap::from([(0x1006, vec!["m68k_d1"])]));
}

#[test]
fn what_a_call_left_is_not_the_function_s_value() {
    // bsr.s +2; rts | rts: every register is the callee's.
    assert!(nothing(&planned("6102 4e75 4e75", Abi::None)));
    // move.l d2,-(sp); bsr.s +6; move.l (sp)+,d2; rts: the save survives
    // the call.
    assert!(nothing(&planned(
        "2f02 6106 241f 4e75 4e71 4e71 4e75",
        Abi::None
    )));
    // bsr.s +2; moveq #1,d1; rts: written after the call.
    assert_eq!(
        registers(&planned("6102 7201 4e75", Abi::None)),
        ["m68k_d1"]
    );
}

#[test]
fn the_gcc_convention_reports_only_what_breaks_it() {
    // Scratch registers and condition codes are the callee's to use:
    // move.l d0,d1; add.l d1,d1; cmpi.w #10,d0; rts
    assert!(nothing(&planned("2200 d281 0c40 000a 4e75", Abi::Gcc)));
    // movea.l d0,a1; rts
    assert!(nothing(&planned("2240 4e75", Abi::Gcc)));
    // A preserved register returned changed: move.l d0,d2; rts
    assert_eq!(registers(&planned("2400 4e75", Abi::Gcc)), ["m68k_d2"]);
    // A0 alone may be a pointer result: lea ($106e,pc),a0; rts
    assert_eq!(registers(&planned("41fa 006c 4e75", Abi::Gcc)), ["m68k_a0"]);
    // With D0 written as well it is shown there: lea; move.l a0,d0; rts
    assert!(nothing(&planned("41fa 006c 2008 4e75", Abi::Gcc)));
    // A preserved register a call kept is still the caller's:
    // move.l d2,-(sp); bsr.s +6; move.l (sp)+,d2; rts
    assert!(nothing(&planned(
        "2f02 6106 241f 4e75 4e71 4e71 4e75",
        Abi::Gcc
    )));
}

/// `jsr f; move.l a1, d0; rts`, where `f` may have changed A1. On other
/// processors such a copy is a result from 0.2.7 (`summary::returns_copies`).
/// Nobody has compared that with 68000 functions known to return nothing, so the
/// text stays as it was.
#[test]
fn a_copy_of_a_register_that_a_call_may_have_changed_is_no_result() {
    use crate::decompile::emit::tests::{run_profile, side, text};
    use crate::decompile::profile;
    let ir = lift(&[(0x1000, "4eb9 0040 0020 2009 4e75", &[])], Abi::Gcc);
    let side = || Some(side("raw", "m68k_gcc"));
    let now = text(&run_profile(&ir, side(), profile::current()));
    assert!(now.contains("void sub_1000()"), "{now}");
    assert!(!now.contains("return "), "{now}");
    let before = text(&run_profile(&ir, side(), profile::before_outputs_027()));
    assert_eq!(now, before);
}
