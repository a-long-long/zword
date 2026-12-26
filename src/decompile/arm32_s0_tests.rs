//! Thumb VFP argument inference. Instructions are lifted from their bytes.

use crate::arm32::ArmMode;
use crate::decompile::calls::CalleeSource;
use crate::decompile::pipeline::{GraphSideInfo, Output, build_options, native};
use crate::decompile::profile::{self, SemanticProfile};
use crate::decompile::system_float_values_tests::graph;
use crate::ir::lift_function_for_profile;

struct Abi(bool, Option<&'static str>);

impl CalleeSource for Abi {
    fn arm32_vfp_arguments(&self) -> bool {
        self.0
    }

    fn defined_name(&self, _: u64) -> Option<String> {
        self.1.map(str::to_owned)
    }
}

const RETURN: &[u8] = &[0x70, 0x47]; // bx lr
const SQUARE: &[u8] = &[0x20, 0xee, 0x00, 0x0a]; // vmul.f32 s0, s0, s0
const TO_INT: &[u8] = &[0xfd, 0xee, 0xc0, 0x7a]; // vcvt.s32.f32 s15, s0
const INT_RESULT: &[u8] = &[0x17, 0xee, 0x90, 0x0a]; // vmov r0, s15

fn run(code: &[&[u8]], profile: &'static SemanticProfile, hard: bool) -> Output {
    run_with(code, profile, Abi(hard, None))
}

fn run_with(code: &[&[u8]], profile: &'static SemanticProfile, abi: Abi) -> Output {
    let mut graph = graph("elf", "arm", 0x8000, &[(code, &[])]);
    graph.arm_mode = Some(ArmMode::Thumb);
    for insn in &mut graph.blocks[0].instructions {
        if insn.bytes.as_slice() == RETURN {
            insn.flow = "return".into();
        } else {
            insn.successors = vec![insn.address + u64::from(insn.size)].into();
        }
    }
    let profile = profile::for_graph(profile, &graph);
    let ir = lift_function_for_profile(&graph, profile);
    let side = GraphSideInfo::for_semantics(&graph, profile, &abi);
    native(ir, side, profile, &build_options(profile), &abi)
}

fn versions(code: &[&[u8]], hard: bool) -> (String, String) {
    let old = run(code, profile::before_arm32_call_arguments(), hard);
    let new = run(code, profile::before_aarch64_call_arguments(), hard);
    assert_eq!(
        old.profile.id ^ new.profile.id,
        profile::ARM32_CALL_ARGUMENTS_PROFILE_OFFSET
    );
    assert_eq!(old.decompilation.status, new.decompilation.status);
    assert_eq!(
        old.emitted.as_ref().map(|e| &e.summary),
        new.emitted.as_ref().map(|e| &e.summary)
    );
    assert_eq!(
        old.decompilation.coverage.rendered_instructions,
        new.decompilation.coverage.rendered_instructions
    );
    crate::decompile::emit::tests::check_citations("S0", &new);
    (old.decompilation.text(), new.decompilation.text())
}

#[test]
fn single_precision_input_is_passed_by_its_bits() {
    for code in [
        &[SQUARE, RETURN][..],
        &[TO_INT, INT_RESULT, RETURN],
        &[&[0xb5, 0xee, 0x40, 0x0a], &[0xf1, 0xee, 0x10, 0x0a], RETURN], // vcmp.f32 s0, #0; vmrs r0, fpscr
        &[TO_INT, &[0xf1, 0xee, 0x10, 0x0a], RETURN], // only the exception flags survive
    ] {
        let (old, new) = versions(code, true);
        assert!(old.contains("uint64_t arm_d0"), "{old}");
        assert!(new.contains("float arm_d0"), "{new}");
        assert!(new.contains("zw_bits32(arm_d0)"), "{new}");
        // Preserve FPSCR controls, exception operations, and the return lane.
        let expected = old
            .replace("uint64_t arm_d0", "float arm_d0")
            .replace("(uint32_t)arm_d0", "zw_bits32(arm_d0)");
        assert_eq!(new, expected);
    }
}

#[test]
fn keep_original_when_not_single_precision() {
    for code in [
        &[&[0x30, 0xee, 0x00, 0x0b][..], RETURN][..], // vadd.f64 d0, d0, d0
        &[&[0x30, 0xee, 0x20, 0x0a], RETURN],         // vadd.f32 s0, s0, s1
        &[&[0x10, 0xee, 0x10, 0x0a], RETURN],         // vmov r0, s0
        &[&[0xb8, 0xee, 0xc0, 0x0a], RETURN],         // vcvt.f32.s32 s0, s0
        &[&[0xb7, 0xee, 0xc0, 0x0a], RETURN],         // vcvt.f64.f32 d0, s0
        // Even a dead vmov r3, s1 or vmov r3, s0 conflicts with the arithmetic evidence.
        &[&[0x10, 0xee, 0x90, 0x3a], SQUARE, RETURN],
        &[&[0x10, 0xee, 0x10, 0x3a], SQUARE, RETURN],
        // Integer and VFP parameters, and a store of the incoming bits.
        &[TO_INT, &[0x17, 0xee, 0x90, 0x1a], &[0x08, 0x44], RETURN], // vmov r1, s15; add r0, r1
        &[&[0x8d, 0xed, 0x01, 0x0a], SQUARE, RETURN],                // vstr s0, [sp, #4]
    ] {
        let (old, new) = versions(code, true);
        assert!(old.contains("uint64_t arm_d0"), "{old}");
        assert_eq!(old, new);
    }
    let (old, new) = versions(&[TO_INT, INT_RESULT, RETURN], false);
    assert!(!old.contains("float arm_d0"));
    assert_eq!(old, new);
}

#[test]
fn keep_the_register_when_the_definition_shadows_the_helper() {
    let run = |profile| {
        run_with(&[SQUARE, RETURN], profile, Abi(true, Some("zw_bits32")))
            .decompilation
            .text()
    };
    let old = run(profile::before_arm32_call_arguments());
    assert!(old.contains("zw_bits32(uint64_t arm_d0)"));
    assert_eq!(run(profile::current()), old);
}

#[test]
fn keep_the_register_if_the_extract_becomes_a_temporary() {
    // The first operand uses up the expression budget. The S0 read then
    // becomes an assignment to a uint32_t, which can omit its low cast.
    const ONE: &[u8] = &[0xb7, 0xee, 0x00, 0x7a]; // vmov.f32 s14, #1
    const SQRT: &[u8] = &[0xb1, 0xee, 0xc7, 0x7a]; // vsqrt.f32 s14, s14
    const ADD: &[u8] = &[0x37, 0xee, 0x00, 0x0a]; // vadd.f32 s0, s14, s0
    let mut code = vec![ONE];
    code.extend(std::iter::repeat_n(SQRT, 11));
    code.extend([ADD, RETURN]);
    let (old, new) = versions(&code, true);
    assert!(old.contains(" = arm_d0;"), "{old}");
    assert_eq!(old, new);
}

#[test]
fn incomplete_lifts_ambiguous_paths_and_budget_limits_decline() {
    use crate::decompile::pipeline::SsaDocument;
    use crate::ir::LiftStatus;
    let mut out = run(&[TO_INT, INT_RESULT, RETURN], profile::current(), true);
    let SsaDocument::Pruned(ssa) = &out.ssa else {
        panic!("expected native SSA")
    };
    let e = out.emitted.as_ref().unwrap();
    let input =
        |ir: &crate::ir::FunctionIr| super::arm32_s0::input(ir, &ssa.function, &e.tree, &e.summary);
    assert!(input(&out.ir).is_some());
    for status in [LiftStatus::Partial, LiftStatus::Opaque] {
        out.ir.blocks[0].instructions[0].status = status;
        assert!(input(&out.ir).is_none());
    }
    out.ir.blocks[0].instructions[0].status = LiftStatus::Exact;
    out.ir.blocks[0].successors.push(0x8000);
    assert!(input(&out.ir).is_none());
    out.ir.blocks[0].successors.clear();
    let insn = out.ir.blocks[0].instructions[0].clone();
    out.ir.blocks[0].instructions.resize(129, insn);
    assert!(input(&out.ir).is_none());
}
