//! VCVT from a fixed-point number reads only the bits of its register that the
//! number has. Instructions are lifted from their bytes, once as A32 code and
//! once as T32 code.

use crate::arm32::ArmMode;
use crate::decompile::calls::CalleeSource;
use crate::decompile::pipeline::{GraphSideInfo, build_options, native};
use crate::decompile::profile;
use crate::decompile::system_float_values_tests::graph;
use crate::ir::lift_function_for_profile;

struct HardFloat;

impl CalleeSource for HardFloat {
    fn arm32_vfp_arguments(&self) -> bool {
        true
    }
}

const MOVE: u32 = 0xee00_0a10; // vmov s0, r0
const RETURN: u32 = 0xe12f_ff1e; // bx lr

/// The text of `words`, A32 instructions that T32 encodes alike, and a return.
/// `outputs`: with the 0.2.5 outputs.
fn text(words: &[u32], mode: ArmMode, outputs: bool) -> String {
    let bytes = |word: u32| {
        let [b0, b1, b2, b3] = word.to_le_bytes();
        match mode {
            ArmMode::Arm => vec![b0, b1, b2, b3],
            ArmMode::Thumb if word == RETURN => vec![0x70, 0x47],
            ArmMode::Thumb => vec![b2, b3, b0, b1],
        }
    };
    let code: Vec<Vec<u8>> = words
        .iter()
        .chain([&RETURN])
        .map(|&word| bytes(word))
        .collect();
    let code: Vec<&[u8]> = code.iter().map(Vec::as_slice).collect();
    let mut graph = graph("elf", "arm", 0x8000, &[(&code, &[])]);
    graph.arm_mode = Some(mode);
    let last = code.len() - 1;
    for (index, insn) in graph.blocks[0].instructions.iter_mut().enumerate() {
        if index == last {
            insn.flow = "return".into();
        } else {
            insn.successors = vec![insn.address + u64::from(insn.size)].into();
        }
    }
    let requested = if outputs {
        profile::current()
    } else {
        profile::before_outputs_025()
    };
    let profile = profile::for_graph(requested, &graph);
    assert_eq!(profile.has_outputs_025_later(), outputs);
    let ir = lift_function_for_profile(&graph, profile);
    let side = GraphSideInfo::for_semantics(&graph, profile, &HardFloat);
    let output = native(ir, side, profile, &build_options(profile), &HardFloat);
    output.decompilation.text()
}

const MODES: [ArmMode; 2] = [ArmMode::Arm, ArmMode::Thumb];

/// The number stands in S0, which the function wrote; the other half of D0 is
/// no parameter of it.
#[test]
fn the_half_beside_the_number_is_not_read() {
    for conversion in [
        0xeeba_0bc4, // vcvt.f64.s32 d0, d0, #24
        0xeebb_0bc4, // vcvt.f64.u32 d0, d0, #24
        0xeeba_0b44, // vcvt.f64.s16 d0, d0, #8
        0xeebb_0b44, // vcvt.f64.u16 d0, d0, #8
    ] {
        for mode in MODES {
            let words = [MOVE, conversion];
            let new = text(&words, mode, true);
            assert!(!new.contains("arm_d0"), "{conversion:x} {mode:?} {new}");
            assert!(new.contains("arm_r0"), "{conversion:x} {mode:?} {new}");
            let old = text(&words, mode, false);
            assert!(old.contains("arm_d0"), "{conversion:x} {mode:?} {old}");
        }
    }
}

/// What the function received in D0 stays a parameter where the number is in
/// it, and where an instruction reads all of it.
#[test]
fn what_is_read_stays_a_parameter() {
    for words in [
        &[0xeeba_0bc4][..],          // vcvt.f64.s32 d0, d0, #24
        &[0xeeba_0a44],              // vcvt.f32.s16 s0, s0, #8
        &[MOVE, 0xee30_0b00],        // vadd.f64 d0, d0, d0
        &[0xee00_0a90, 0xeeba_0bc4], // vmov s1, r0; the number is in s0
    ] {
        for mode in MODES {
            let text = text(words, mode, true);
            assert!(text.contains("arm_d0"), "{words:x?} {mode:?} {text}");
        }
    }
}
