//! Floating-point results a text shows or names: what a hard-float ARM32
//! function returns in D0 to D3 when the value is an argument moved over
//! from another register, the registers no text shows on other CPUs, and
//! what a function wrote behind a call. Instructions are lifted from their
//! bytes.

use super::calls::{CalleeSource, NoCallees};
use super::hir::{FloatRegister, Function, IssueKind, Op, RetLoc, Terminator};
use super::listing::issue_reason;
use super::overwritten::tests::words;
use super::pipeline::{GraphSideInfo, Output, build_options, native};
use super::profile::{self, SemanticProfile};
use super::system_float_values_tests::graph;
use crate::analysis::FunctionGraph;
use crate::arm32::ArmMode;
use crate::decompile::DecompilationStatus;
use crate::ir::lift_function_for_profile;

const ENTRY: u64 = 0x8000;
const RETURN: &[u8] = &[0x1e, 0xff, 0x2f, 0xe1]; // bx lr
const D0_FROM_D1: &[u8] = &[0x41, 0x0b, 0xb0, 0xee]; // vmov.f64 d0, d1
const D0_FROM_D2: &[u8] = &[0x42, 0x0b, 0xb0, 0xee]; // vmov.f64 d0, d2
const D1_FROM_D0: &[u8] = &[0x40, 0x1b, 0xb0, 0xee]; // vmov.f64 d1, d0
const S0_FROM_S1: &[u8] = &[0x60, 0x0a, 0xb0, 0xee]; // vmov.f32 s0, s1
const S0_FROM_S2: &[u8] = &[0x41, 0x0a, 0xb0, 0xee]; // vmov.f32 s0, s2
const S15_FROM_S0: &[u8] = &[0x40, 0x7a, 0xf0, 0xee]; // vmov.f32 s15, s0
const S0_FROM_S15: &[u8] = &[0x67, 0x0a, 0xb0, 0xee]; // vmov.f32 s0, s15
const S1_FROM_S15: &[u8] = &[0x67, 0x0a, 0xf0, 0xee]; // vmov.f32 s1, s15
const D16_FROM_D0: &[u8] = &[0x40, 0x0b, 0xf0, 0xee]; // vmov.f64 d16, d0
const D0_FROM_D16: &[u8] = &[0x60, 0x0b, 0xb0, 0xee]; // vmov.f64 d0, d16
const D17_FROM_D1: &[u8] = &[0x41, 0x1b, 0xf0, 0xee]; // vmov.f64 d17, d1
const D1_FROM_D17: &[u8] = &[0x61, 0x1b, 0xb0, 0xee]; // vmov.f64 d1, d17
const COMPARE: &[u8] = &[0x00, 0x00, 0x50, 0xe3]; // cmp r0, #0
const COMPARE_DOUBLES: &[u8] = &[0x42, 0x1b, 0xb4, 0xee]; // vcmp.f64 d1, d2
const FLAGS: &[u8] = &[0x10, 0xfa, 0xf1, 0xee]; // vmrs APSR_nzcv, fpscr
const SKIP_ONE: &[u8] = &[0x00, 0x00, 0x00, 0x0a]; // beq, over one instruction

struct Abi(bool);

impl CalleeSource for Abi {
    fn arm32_vfp_arguments(&self) -> bool {
        self.0
    }
}

/// An A32 graph: the blocks of [`graph`], with the flow of its branches and
/// returns.
fn arm(units: &[(&[&[u8]], &[usize])]) -> FunctionGraph {
    let mut graph = graph("elf", "arm", ENTRY, units);
    graph.arm_mode = Some(ArmMode::Arm);
    for block in &mut graph.blocks {
        let successors = block.successors.clone();
        let last = block.instructions.len() - 1;
        for (position, insn) in block.instructions.iter_mut().enumerate() {
            if insn.bytes.as_slice() == RETURN {
                insn.flow = "return".into();
            } else if position == last {
                insn.successors = successors.clone().into();
                if insn.bytes.as_slice() == SKIP_ONE {
                    insn.flow = "conditional_branch".into();
                }
            } else {
                insn.successors = vec![insn.address + 4].into();
            }
        }
    }
    graph
}

fn run(graph: &FunctionGraph, profile: &'static SemanticProfile, abi: &dyn CalleeSource) -> Output {
    let profile = profile::for_graph(profile, graph);
    let ir = lift_function_for_profile(graph, profile);
    let side = GraphSideInfo::for_semantics(graph, profile, abi);
    native(ir, side, profile, &build_options(profile), abi)
}

/// The function under the profile before bit 60 and the current one.
fn versions(units: &[(&[&[u8]], &[usize])]) -> (Output, Output) {
    let graph = arm(units);
    (
        run(&graph, profile::before_outputs_025(), &Abi(true)),
        run(&graph, profile::current(), &Abi(true)),
    )
}

fn straight(code: &[&[u8]]) -> (Output, Output) {
    versions(&[(code, &[])])
}

fn reasons(output: &Output) -> Vec<&str> {
    output
        .decompilation
        .unknowns
        .iter()
        .map(|unknown| unknown.reason.as_str())
        .collect()
}

/// The last statement of the text, where it is a return with a value.
fn returned(output: &Output) -> Option<String> {
    let text = output.decompilation.text();
    let last = text.lines().rfind(|line| line.starts_with("    "))?;
    last.trim()
        .strip_prefix("return ")
        .map(|value| value.trim_end_matches(';').to_owned())
}

fn assert_shown(output: &Output, register: &str, issues: &[IssueKind]) {
    let text = output.decompilation.text();
    assert!(
        returned(output).is_some_and(|value| value.contains(register)),
        "{text}"
    );
    let expected: Vec<&str> = issues.iter().map(|&kind| issue_reason(kind)).collect();
    assert_eq!(reasons(output), expected, "{text}");
    assert_eq!(
        output.decompilation.status,
        if issues.is_empty() {
            DecompilationStatus::Complete
        } else {
            DecompilationStatus::Partial
        },
        "{text}"
    );
}

/// `double second(double a, double b) { return b; }`: before bit 60 a
/// complete `void` function with nothing in it.
#[test]
fn a_double_moved_from_another_argument_is_returned() {
    let (old, new) = straight(&[D0_FROM_D1, RETURN]);
    assert_eq!(old.decompilation.status, DecompilationStatus::Complete);
    assert_eq!(returned(&old), None, "{}", old.decompilation.text());
    assert_shown(&new, "arm_d1", &[]);
}

/// `struct pair turn(struct pair a, double y) { return (struct pair){y,
/// a.re}; }`: D0 is shown, and D1 is named as left.
#[test]
fn the_second_half_of_a_turned_pair_is_named() {
    let (old, new) = straight(&[D1_FROM_D0, D0_FROM_D2, RETURN]);
    assert_eq!(old.decompilation.status, DecompilationStatus::Complete);
    assert_eq!(returned(&old), None, "{}", old.decompilation.text());
    assert_shown(&new, "arm_d2", &[IssueKind::FloatLeft(FloatRegister::D1)]);
    assert!(reasons(&new)[0].contains("d1"));
}

/// S1 is the high half of D0: moved to S0 it is another value of the same
/// register, not the register left alone.
#[test]
fn a_float_moved_within_the_register_is_returned() {
    let (_, new) = straight(&[S0_FROM_S1, RETURN]);
    assert_shown(&new, "arm_d0", &[]);
    let value = returned(&new).unwrap();
    assert!(value.contains("20") || value.contains("32"), "{value}");
    let (_, new) = straight(&[S0_FROM_S2, RETURN]);
    assert_shown(&new, "arm_d1", &[]);
}

/// Every form of the move alone: the register it writes against the one it
/// reads, whole and by halves.
#[test]
fn each_form_of_the_move_is_shown_or_named() {
    let s1_from_s0: &[u8] = &[0x40, 0x0a, 0xf0, 0xee]; // vmov.f32 s1, s0
    for (moved, shown) in [
        (D0_FROM_D1, "arm_d1"),
        (D0_FROM_D2, "arm_d2"),
        (S0_FROM_S1, "arm_d0"),
        (S0_FROM_S2, "arm_d1"),
    ] {
        let (_, new) = straight(&[moved, RETURN]);
        assert_shown(&new, shown, &[]);
    }
    // D0, or its low half, stays as received: there is no first member, and
    // the value beside it is named.
    for (moved, issue) in [
        (D1_FROM_D0, IssueKind::FloatLeft(FloatRegister::D1)),
        (s1_from_s0, IssueKind::FloatLeft(FloatRegister::D0)),
    ] {
        let (old, new) = straight(&[moved, RETURN]);
        assert_eq!(old.decompilation.status, DecompilationStatus::Complete);
        assert_eq!(new.decompilation.status, DecompilationStatus::Partial);
        assert_eq!(returned(&new), None, "{}", new.decompilation.text());
        assert_eq!(reasons(&new), [issue_reason(issue)]);
    }
}

/// `int second(int a, int b) { return b; }`: the integer registers were
/// always compared.
#[test]
fn an_integer_moved_from_another_argument_is_returned() {
    let (old, new) = straight(&[&[0x01, 0x00, 0xa0, 0xe1], RETURN]); // mov r0, r1
    for output in [&old, &new] {
        assert_shown(output, "arm_r1", &[]);
    }
}

/// D0 stored and loaded again is how code without optimization returns its
/// argument, and it was a result before bit 60 as well.
#[test]
fn a_register_loaded_from_the_stack_is_returned() {
    let push: &[u8] = &[0x02, 0x0b, 0x2d, 0xed]; // vpush {d0}
    let pop: &[u8] = &[0x02, 0x0b, 0xbd, 0xec]; // vpop {d0}
    let (old, new) = straight(&[push, D0_FROM_D1, pop, RETURN]);
    let value = returned(&old).expect("a result");
    assert!(value.starts_with("/*double*/ "), "{value}");
    assert_eq!(new.decompilation.text(), old.decompilation.text());
    assert_eq!(new.decompilation.status, old.decompilation.status);
}

/// D0 never written, and D0 kept in another register and put back, whole or
/// by its low half: nothing is returned and nothing is said.
#[test]
fn an_untouched_register_is_no_result() {
    for code in [
        &[RETURN][..],
        &[D16_FROM_D0, D0_FROM_D1, D0_FROM_D16, RETURN],
        &[S15_FROM_S0, S0_FROM_S2, S0_FROM_S15, RETURN],
        &[D17_FROM_D1, D1_FROM_D0, D1_FROM_D17, RETURN],
    ] {
        let (old, new) = straight(code);
        assert_eq!(returned(&new), None, "{}", new.decompilation.text());
        assert_eq!(reasons(&new), Vec::<&str>::new());
        assert_eq!(new.decompilation.status, DecompilationStatus::Complete);
        assert_eq!(new.decompilation.text(), old.decompilation.text());
    }
}

/// One path moves D1 to D0 and the other leaves D0 as received: the result
/// is open, and the text says so without choosing.
#[test]
fn a_move_on_one_path_leaves_the_result_open() {
    let (old, new) = versions(&[
        (&[COMPARE, SKIP_ONE], &[2, 1]),
        (&[D0_FROM_D1], &[2]),
        (&[RETURN], &[]),
    ]);
    assert_eq!(old.decompilation.status, DecompilationStatus::Complete);
    let text = new.decompilation.text();
    assert_eq!(new.decompilation.status, DecompilationStatus::Partial);
    assert_eq!(returned(&new), None, "{text}");
    assert_eq!(
        reasons(&new),
        [issue_reason(IssueKind::FloatLeft(FloatRegister::D0))]
    );
    assert!(
        text.contains("whether it returns a floating-point result is not decided"),
        "{text}"
    );
}

/// Both paths move a value: the join is the result.
#[test]
fn a_move_on_every_path_is_returned() {
    let (_, new) = versions(&[
        (&[COMPARE_DOUBLES, FLAGS, D0_FROM_D2, SKIP_ONE], &[2, 1]),
        (&[D0_FROM_D1], &[2]),
        (&[RETURN], &[]),
    ]);
    let text = new.decompilation.text();
    assert_eq!(
        new.decompilation.status,
        DecompilationStatus::Complete,
        "{:?} {text}",
        reasons(&new)
    );
    assert!(returned(&new).is_some(), "{text}");
    assert!(text.contains("arm_d1") && text.contains("arm_d2"), "{text}");
}

/// Two `float` members swapped: S0 is shown and S1 named, in either order
/// of the writes. S1 as a step of the computation is neither.
#[test]
fn the_second_float_of_a_pair_is_named() {
    let (_, new) = straight(&[S15_FROM_S0, S0_FROM_S1, S1_FROM_S15, RETURN]);
    assert_eq!(new.decompilation.status, DecompilationStatus::Partial);
    assert_eq!(
        reasons(&new),
        [issue_reason(IssueKind::FloatLeft(FloatRegister::D0))]
    );
    // vmov.f32 s14, s1; vmov.f32 s1, s0; vmov.f32 s0, s14
    let (_, new) = straight(&[
        &[0x60, 0x7a, 0xb0, 0xee],
        &[0x40, 0x0a, 0xf0, 0xee],
        &[0x47, 0x0a, 0xb0, 0xee],
        RETURN,
    ]);
    assert_shown(&new, "arm_d0", &[IssueKind::FloatLeft(FloatRegister::S1)]);
    // vmul.f32 s1, s1, s0; vadd.f32 s0, s1, s1
    let (old, new) = straight(&[&[0x80, 0x0a, 0x60, 0xee], &[0xa0, 0x0a, 0x30, 0xee], RETURN]);
    assert_shown(&new, "bits32_add_32", &[]);
    assert_eq!(new.decompilation.text(), old.decompilation.text());
}

/// Without the hard-float ABI the registers are no argument registers, and
/// nothing changes.
#[test]
fn a_soft_float_function_keeps_its_answer() {
    for code in [
        &[D0_FROM_D1, RETURN][..],
        &[D1_FROM_D0, D0_FROM_D2, RETURN],
        &[S0_FROM_S1, RETURN],
    ] {
        let graph = arm(&[(code, &[])]);
        let old = run(&graph, profile::before_outputs_025(), &Abi(false));
        let new = run(&graph, profile::current(), &Abi(false));
        assert_eq!(new.decompilation.text(), old.decompilation.text());
        assert_eq!(reasons(&new), reasons(&old));
        assert_eq!(new.decompilation.status, old.decompilation.status);
    }
}

/// The same function on the other CPUs, where the registers were always
/// compared: the second argument is returned before bit 60 and after it.
#[test]
fn the_other_conventions_return_a_moved_argument() {
    let movapd: &[&[u8]] = &[&[0x66, 0x0f, 0x28, 0xc1], &[0xc3]]; // movapd xmm0, xmm1; ret
    let ret = &0xd65f_03c0u32.to_le_bytes();
    let double = &0x1e60_4020u32.to_le_bytes(); // fmov d0, d1
    let single = &0x1e20_4020u32.to_le_bytes(); // fmov s0, s1
    for (format, architecture, code, register) in [
        ("elf", "x86_64", movapd, "xmm1"),
        ("pe", "x86_64", movapd, "xmm1"),
        ("elf", "aarch64", &[double, ret], "v1"),
        ("elf", "aarch64", &[single, ret], "v1"),
    ] {
        let graph = graph(format, architecture, ENTRY, &[(code, &[])]);
        for profile in [profile::before_outputs_025(), profile::current()] {
            let output = run(&graph, profile, &NoCallees);
            assert!(
                returned(&output).is_some_and(|value| value.contains(register)),
                "{format} {architecture}: {}",
                output.decompilation.text()
            );
        }
    }
}

const RISCV_RET: u32 = 0x0000_8067;
const PPC_BLR: u32 = 0x4e80_0020;
const MIPS_JR_RA: u32 = 0x03e0_0008;

/// The two versions of a function of `architecture`, given as words.
fn other(architecture: &str, code: &[u32]) -> (Output, Output) {
    let graph = words("elf", architecture, code);
    (
        run(&graph, profile::before_outputs_025(), &NoCallees),
        run(&graph, profile::current(), &NoCallees),
    )
}

/// `double get(double *p) { return *p; }` and its like where the text shows
/// no floating-point register: a complete `void` function before bit 60,
/// and partial with the register named from it.
#[test]
fn a_result_no_text_shows_is_named_on_the_other_cpus() {
    for (architecture, code, register) in [
        // fld fa0, 0(a0); fmv.d fa0, fa1; fld fa1, 8(a0)
        ("riscv64", &[0x0005_3507, RISCV_RET][..], FloatRegister::Fa0),
        ("riscv64", &[0x22b5_8553, RISCV_RET], FloatRegister::Fa0),
        ("riscv64", &[0x0085_3587, RISCV_RET], FloatRegister::Fa1),
        // `return 0.5;`, whose address or bits the text showed as the
        // result: lui a0, 0x10; fld fa0, 0x158(a0) and lui a0, 0x3f000;
        // fmv.w.x fa0, a0
        (
            "riscv64",
            &[0x0001_0537, 0x1585_3507, RISCV_RET],
            FloatRegister::Fa0,
        ),
        (
            "riscv64",
            &[0x3f00_0537, 0xf005_0553, RISCV_RET],
            FloatRegister::Fa0,
        ),
        // lfd f1, 0(r3); lfd f2, 8(r3)
        ("ppc", &[0xc823_0000, PPC_BLR], FloatRegister::F1),
        ("ppc64", &[0xc823_0000, PPC_BLR], FloatRegister::F1),
        ("ppc64le", &[0xc823_0000, PPC_BLR], FloatRegister::F1),
        ("ppc64le", &[0xc843_0008, PPC_BLR], FloatRegister::F2),
        // ldc1 $f0, 0($a0)
        ("mips32", &[0xd480_0000, MIPS_JR_RA, 0], FloatRegister::F0),
        ("mips32le", &[0xd480_0000, MIPS_JR_RA, 0], FloatRegister::F0),
        ("mips64", &[0xd480_0000, MIPS_JR_RA, 0], FloatRegister::F0),
        ("mips64le", &[0xd480_0000, MIPS_JR_RA, 0], FloatRegister::F0),
        // lui $at, 1; ldc1 $f0, 0x148($at), and lwc1 $f0, 0x150($at)
        (
            "mips32le",
            &[0x3c01_0001, 0xd420_0148, MIPS_JR_RA, 0],
            FloatRegister::F0,
        ),
        (
            "mips32",
            &[0x3c01_0001, 0xc420_0150, MIPS_JR_RA, 0],
            FloatRegister::F0,
        ),
        (
            "mips64",
            &[0x3c01_0001, 0xd420_0148, MIPS_JR_RA, 0],
            FloatRegister::F0,
        ),
    ] {
        let (old, new) = other(architecture, code);
        let text = new.decompilation.text();
        assert_eq!(
            old.decompilation.status,
            DecompilationStatus::Complete,
            "{architecture}: {}",
            old.decompilation.text()
        );
        assert_eq!(
            new.decompilation.status,
            DecompilationStatus::Partial,
            "{architecture}: {text}"
        );
        assert_eq!(
            reasons(&new),
            [issue_reason(IssueKind::FloatLeft(register))],
            "{architecture}: {text}"
        );
    }
}

/// A register the function reads again is a step of its work, and one it
/// never writes is as the caller left it: nothing is said.
#[test]
fn a_float_the_function_reads_is_no_result_on_the_other_cpus() {
    for (architecture, code) in [
        // fld fa0, 0(a0); fsd fa0, 8(a0), and the store alone
        ("riscv64", &[0x0005_3507, 0x00a5_3427, RISCV_RET][..]),
        ("riscv64", &[0x00a5_3427, RISCV_RET]),
        // lfd f1, 0(r3); stfd f1, 8(r3)
        ("ppc", &[0xc823_0000, 0xd823_0008, PPC_BLR]),
        ("ppc64le", &[0xc823_0000, 0xd823_0008, PPC_BLR]),
        // ldc1 $f0, 0($a0); sdc1 $f0, 8($a0)
        ("mips32", &[0xd480_0000, 0xf480_0008, MIPS_JR_RA, 0]),
        ("mips64le", &[0xd480_0000, 0xf480_0008, MIPS_JR_RA, 0]),
    ] {
        let (old, new) = other(architecture, code);
        let text = new.decompilation.text();
        // The header declares the `fa0` that a function only stores.
        let known = text.replace(", uint64_t fa0)", ")");
        assert_eq!(known, old.decompilation.text(), "{architecture}");
        // Beside an integer parameter its place is not known.
        let order = |reason: &&str| {
            reason.starts_with("the order between integer and floating-point parameters")
        };
        let (open, status) = if known == text {
            (0, DecompilationStatus::Complete)
        } else {
            (1, DecompilationStatus::Partial)
        };
        let found = reasons(&new);
        assert_eq!(found.len(), open, "{architecture}: {found:?} {text}");
        assert!(found.iter().all(order), "{architecture}: {found:?} {text}");
        assert_eq!(new.decompilation.status, status, "{architecture}: {text}");
    }
}

/// Every return is judged from one look at the body: 20,000 returns, half of
/// them behind a value the function also stores, take a fraction of a second
/// in a build without optimization.
#[test]
fn many_returns_are_judged_in_one_look_at_the_body() {
    // beqz a0, over the return; fld fa0, 0(a1); fsd fa0, 8(a1); ret
    let words = |code: &[u32]| -> Vec<[u8; 4]> { code.iter().map(|w| w.to_le_bytes()).collect() };
    let branch = words(&[0x0005_0863]);
    let left = words(&[0x0005_b507, 0x0000_0013, RISCV_RET]);
    let stored = words(&[0x0005_b507, 0x00a5_b427, RISCV_RET]);
    let slices =
        |code: &Vec<[u8; 4]>| -> Vec<Vec<u8>> { code.iter().map(|w| w.to_vec()).collect() };
    let (branch, left, stored) = (slices(&branch), slices(&left), slices(&stored));
    let row = |code: &'static [Vec<u8>]| -> Vec<&'static [u8]> {
        code.iter().map(Vec::as_slice).collect()
    };
    let [branch, left, stored] = [branch, left, stored].map(|code| row(code.leak()));
    const PAIRS: usize = 100;
    let mut units: Vec<(&[&[u8]], Vec<usize>)> = Vec::new();
    for index in 0..PAIRS {
        units.push((&branch, vec![2 * index + 1, 2 * index + 2]));
        units.push((if index % 2 == 0 { &left } else { &stored }, vec![]));
    }
    units.push((&left, vec![]));
    let units: Vec<(&[&[u8]], &[usize])> = units
        .iter()
        .map(|(code, next)| (*code, next.as_slice()))
        .collect();
    let graph = graph("elf", "riscv64", ENTRY, &units);
    let output = run(&graph, profile::current(), &NoCallees);
    let super::pipeline::SsaDocument::Pruned(ssa) = output.ssa else {
        panic!("not built");
    };
    let mut function = ssa.function;
    // The rows of the returns that were not reported are gone: put them back.
    let register = function.blocks.iter().find_map(|block| match &block.term {
        Terminator::Return { values, .. } => values.iter().find_map(|&(place, _)| match place {
            RetLoc::Live(var) if function.var_is(var, "fa0") => Some(place),
            _ => None,
        }),
        _ => None,
    });
    let register = register.expect("no return was reported");
    let stores: Vec<_> = function
        .blocks
        .iter()
        .map(|block| {
            block
                .body
                .iter()
                .find_map(|&id| match function.value(id).op {
                    Op::Store { v, .. } => Some(v),
                    _ => None,
                })
        })
        .collect();
    for (block, stored) in function.blocks.iter_mut().zip(&stores) {
        if let (Terminator::Return { values, .. }, Some(stored)) = (&mut block.term, stored) {
            values.push((register, *stored));
        }
    }
    let rows = |function: &Function| -> usize {
        let returns = function
            .blocks
            .iter()
            .filter_map(|block| match &block.term {
                Terminator::Return { values, .. } => Some(values),
                _ => None,
            });
        returns
            .flatten()
            .filter(|(place, _)| *place == register)
            .count()
    };
    let blocks = function.blocks.clone();
    for _ in 1..20_000 / PAIRS {
        function.blocks.extend(blocks.iter().cloned());
    }
    let (all, open) = (PAIRS + 1, PAIRS / 2 + 1);
    let copies = 20_000 / PAIRS;
    assert_eq!(rows(&function), all * copies);
    function.issues.clear();
    function.omitted_issues = 0;
    let started = std::time::Instant::now();
    super::left_floats::settle(&mut function, &["fa0", "fa1"], &[]);
    let taken = started.elapsed();
    assert_eq!(rows(&function), open * copies);
    let reason = IssueKind::FloatLeft(FloatRegister::Fa0);
    assert!(function.issues.iter().all(|issue| issue.kind == reason));
    assert_eq!(function.issues.len(), open);
    assert!(taken < std::time::Duration::from_secs(5), "{taken:?}");
}

/// A return that shows an integer states a result: a value beside it is
/// named where every path leaves one, and not where one path does.
#[test]
fn a_value_beside_a_shown_integer_is_named_when_every_path_leaves_it() {
    // mv a2, a0; li a0, 1; beqz a2, over the load; fld fa0, 0(a2); ret
    let head = [0x0005_0613u32, 0x0010_0513, 0x0006_0463].map(u32::to_le_bytes);
    let load = 0x0006_3507u32.to_le_bytes();
    let ret = RISCV_RET.to_le_bytes();
    let straight: &[(&[&[u8]], &[usize])] = &[(&[&head[0], &head[1], &load, &ret], &[])];
    let forked: &[(&[&[u8]], &[usize])] = &[
        (&[&head[0], &head[1], &head[2]], &[2, 1]),
        (&[&load], &[2]),
        (&[&ret], &[]),
    ];
    // mov r0, #1; vldr d0, [r1]; bx lr, and the load on one path
    let one: &[u8] = &[0x01, 0x00, 0xa0, 0xe3];
    let vldr: &[u8] = &[0x00, 0x0b, 0x91, 0xed];
    let arm_straight: &[(&[&[u8]], &[usize])] = &[(&[one, vldr, RETURN], &[])];
    let arm_forked: &[(&[&[u8]], &[usize])] = &[
        (&[COMPARE, one, SKIP_ONE], &[2, 1]),
        (&[vldr], &[2]),
        (&[RETURN], &[]),
    ];
    for (architecture, every, some, register) in [
        ("riscv64", straight, forked, FloatRegister::Fa0),
        ("arm", arm_straight, arm_forked, FloatRegister::D0),
    ] {
        let shown = |units| {
            if architecture == "arm" {
                return versions(units);
            }
            let graph = graph("elf", architecture, ENTRY, units);
            (
                run(&graph, profile::before_outputs_025(), &NoCallees),
                run(&graph, profile::current(), &NoCallees),
            )
        };
        let (old, new) = shown(every);
        assert_eq!(old.decompilation.status, DecompilationStatus::Complete);
        assert_eq!(returned(&new).as_deref(), Some("1"), "{architecture}");
        assert_eq!(new.decompilation.status, DecompilationStatus::Partial);
        assert_eq!(
            reasons(&new),
            [issue_reason(IssueKind::FloatLeft(register))],
            "{architecture}"
        );
        let (_, new) = shown(some);
        let text = new.decompilation.text();
        assert_eq!(returned(&new).as_deref(), Some("1"), "{text}");
        assert_eq!(reasons(&new), Vec::<&str>::new(), "{text}");
        assert_eq!(
            new.decompilation.status,
            DecompilationStatus::Complete,
            "{text}"
        );
    }
}

/// `double twice(double x) { return x * 2.0; }`: the constant in D1 is a step
/// of the work, also where the multiplication has it for its operand.
#[test]
fn a_constant_the_function_multiplies_by_is_no_second_result() {
    // fmov d1, #2.0; fmul d0, d0, d1; ret
    let code = [0x1e60_1001u32, 0x1e61_0800, A64_RET].map(u32::to_le_bytes);
    let code: Vec<&[u8]> = code.iter().map(<[u8; 4]>::as_slice).collect();
    let graph = graph("elf", "aarch64", ENTRY, &[(&code, &[])]);
    let new = run(&graph, profile::current(), &NoCallees);
    let text = new.decompilation.text();
    assert_eq!(reasons(&new), Vec::<&str>::new(), "{text}");
    assert_eq!(new.decompilation.status, DecompilationStatus::Complete);
    assert!(text.contains("return /*double*/ "), "{text}");
}
/// The two versions of a function whose first block calls another one at
/// `position` of its instructions.
fn calling(
    architecture: &str,
    units: &[(&[&[u8]], &[usize])],
    position: usize,
) -> (Output, Output) {
    let mut graph = graph("elf", architecture, ENTRY, units);
    graph.blocks[0].instructions[position].flow = "call".into();
    (
        run(&graph, profile::before_outputs_025(), &NoCallees),
        run(&graph, profile::current(), &NoCallees),
    )
}

const A64_RET: u32 = 0xd65f_03c0;

/// `return 0.5;`: the instruction says whether the constant is a `double` or
/// a `float`, and the text showed the whole register without a type.
#[test]
fn a_moved_constant_has_the_width_of_its_move() {
    for (code, value) in [
        // fmov d0, #0.5; fmov s0, #0.5
        (&[0x1e6c_1000u32][..], "/*double*/ 0x3fe0000000000000"),
        (&[0x1e2c_1000], "/*float*/ 0x3f000000"),
        // fmov d1, #0.5; fmov d0, d1
        (&[0x1e6c_1001, 0x1e60_4020], "/*double*/ 0x3fe0000000000000"),
        // movi d0, #0 clears it for a `float` too: no width is stated.
        (&[0x2f00_e400], "/*v0*/ 0"),
    ] {
        let code: Vec<[u8; 4]> = [code, &[A64_RET]]
            .concat()
            .iter()
            .map(|word| word.to_le_bytes())
            .collect();
        let code: Vec<&[u8]> = code.iter().map(<[u8; 4]>::as_slice).collect();
        let graph = graph("elf", "aarch64", ENTRY, &[(&code, &[])]);
        let old = run(&graph, profile::before_outputs_025(), &NoCallees);
        let new = run(&graph, profile::current(), &NoCallees);
        assert_eq!(reasons(&new), reasons(&old), "{value}");
        assert_eq!(new.decompilation.status, DecompilationStatus::Complete);
        assert_eq!(
            returned(&new).as_deref(),
            Some(value),
            "{}",
            new.decompilation.text()
        );
        assert!(returned(&old).is_some_and(|value| value.starts_with("/*v0*/")));
    }
}

/// `double f(void *s) { return get(s) / 4294967296.0; }`, one conversion
/// with 32 fraction bits: the text showed what `get` left in X0 and was
/// complete. It shows the converted value.
#[test]
fn an_integer_converted_behind_a_call_is_the_result() {
    let code = [
        0xa9bf_7bfdu32, // stp x29, x30, [sp, #-16]!
        0x9400_0100,    // bl
        0x9e43_8000,    // ucvtf d0, x0, #32
        0xa8c1_7bfd,    // ldp x29, x30, [sp], #16
        0xd65f_03c0,    // ret
    ]
    .map(u32::to_le_bytes);
    let code: Vec<&[u8]> = code.iter().map(<[u8; 4]>::as_slice).collect();
    let (old, new) = calling("aarch64", &[(&code, &[])], 1);
    let (before, text) = (old.decompilation.text(), new.decompilation.text());
    assert_eq!(
        old.decompilation.status,
        DecompilationStatus::Complete,
        "{before}"
    );
    assert!(!before.contains("double"), "{before}");
    assert_eq!(reasons(&new), reasons(&old), "{text}");
    assert_eq!(
        new.decompilation.status,
        DecompilationStatus::Complete,
        "{text}"
    );
    assert!(
        returned(&new).is_some_and(|value| value.starts_with("/*double*/")),
        "{text}"
    );
}

/// `struct pair { double re, im; }` comes back in D0 and D1, and the text
/// shows D0 alone. A D1 the function reads again is a step of its work.
#[test]
fn a_second_member_beside_a_shown_one_is_named() {
    // fmov d2, d0; fmov d0, d1; fmov d1, d2
    let swap = [0x1e60_4002u32, 0x1e60_4020, 0x1e60_4041, A64_RET];
    // fmov d1, #2.0; fmul d0, d0, d1
    let twice = [0x1e60_1001u32, 0x1e61_0800, A64_RET];
    for (code, named) in [(&swap[..], true), (&twice[..], false)] {
        let (old, new) = other("aarch64", code);
        let text = new.decompilation.text();
        assert_eq!(
            old.decompilation.status,
            DecompilationStatus::Complete,
            "{}",
            old.decompilation.text()
        );
        assert_eq!(returned(&new), returned(&old), "{text}");
        if named {
            assert_eq!(new.decompilation.status, DecompilationStatus::Partial);
            assert_eq!(
                reasons(&new),
                [issue_reason(IssueKind::FloatLeft(FloatRegister::V1))],
                "{text}"
            );
        } else {
            assert_eq!(text, old.decompilation.text());
            assert_eq!(new.decompilation.status, DecompilationStatus::Complete);
        }
    }
}

/// `push rbx; mov rbx, rdi; call`, and `pop rbx; ret`.
const AMD64_HEAD: [&[u8]; 3] = [
    &[0x53],
    &[0x48, 0x89, 0xfb],
    &[0xe8, 0x00, 0x01, 0x00, 0x00],
];
const AMD64_TAIL: [&[u8]; 2] = [&[0x5b], &[0xc3]];
const AMD64_LOAD: &[u8] = &[0x0f, 0x10, 0x03]; // movups xmm0, [rbx]
const AMD64_STORE: &[u8] = &[0x0f, 0x11, 0x43, 0x10]; // movups [rbx+16], xmm0

/// `stp x29, x30, [sp, #-32]!; str x19, [sp, #16]; mov x19, x0; bl`, and
/// `ldr x19, [sp, #16]; ldp x29, x30, [sp], #32; ret`.
const ARM64_HEAD: [&[u8]; 4] = [
    &0xa9be_7bfdu32.to_le_bytes(),
    &0xf900_0bf3u32.to_le_bytes(),
    &0xaa00_03f3u32.to_le_bytes(),
    &0x9400_0100u32.to_le_bytes(),
];
const ARM64_TAIL: [&[u8]; 3] = [
    &0xf940_0bf3u32.to_le_bytes(),
    &0xa8c2_7bfdu32.to_le_bytes(),
    &0xd65f_03c0u32.to_le_bytes(),
];
const ARM64_LOAD: &[u8] = &0x3dc0_0260u32.to_le_bytes(); // ldr q0, [x19]
const ARM64_STORE: &[u8] = &0x3d80_0660u32.to_le_bytes(); // str q0, [x19, #16]

/// `test rbx, rbx; je` and `cbz x19`, past one instruction.
const AMD64_FORK: [&[u8]; 2] = [&[0x48, 0x85, 0xdb], &[0x74, 0x03]];
const ARM64_FORK: [&[u8]; 1] = [&0xb400_0053u32.to_le_bytes()];

/// A vector the function wrote behind its last call, on every path or on one
/// (`v = g(); if (p) v = *p; return v;`), has no form in the text: the return
/// does not show what the call left in the integer register, and the function
/// is not complete.
#[test]
fn a_vector_written_behind_a_call_leaves_the_result_open() {
    let amd64 = [&AMD64_HEAD[..], &[AMD64_LOAD], &AMD64_TAIL].concat();
    let arm64 = [&ARM64_HEAD[..], &[ARM64_LOAD], &ARM64_TAIL].concat();
    let amd64_first = [&AMD64_HEAD[..], &AMD64_FORK].concat();
    let arm64_first = [&ARM64_HEAD[..], &ARM64_FORK].concat();
    let cases: [(&str, &[(&[&[u8]], &[usize])], usize); 4] = [
        ("x86_64", &[(&amd64, &[])], 2),
        ("aarch64", &[(&arm64, &[])], 3),
        (
            "x86_64",
            &[
                (&amd64_first, &[1, 2]),
                (&[AMD64_LOAD], &[2]),
                (&AMD64_TAIL, &[]),
            ],
            2,
        ),
        (
            "aarch64",
            &[
                (&arm64_first, &[1, 2]),
                (&[ARM64_LOAD], &[2]),
                (&ARM64_TAIL, &[]),
            ],
            3,
        ),
    ];
    for (architecture, units, position) in cases {
        let (old, new) = calling(architecture, units, position);
        let text = new.decompilation.text();
        assert_eq!(
            old.decompilation.status,
            DecompilationStatus::Complete,
            "{architecture}: {}",
            old.decompilation.text()
        );
        assert_eq!(returned(&new), None, "{architecture}: {text}");
        assert_eq!(
            new.decompilation.status,
            DecompilationStatus::Partial,
            "{architecture}: {text}"
        );
        assert!(
            reasons(&new).contains(&issue_reason(IssueKind::FloatReturnNotRendered)),
            "{architecture}: {text}"
        );
    }
}

/// The near misses, which keep their text: the register as scratch that the
/// function stores, and a write before the call that leaves the shown result.
/// They stay complete. Nothing is known of the callee, but a V0 that only
/// carries 16 bytes to the store is no argument of it.
#[test]
fn what_a_call_left_stays_the_result_beside_a_scratch_register() {
    for (architecture, head, tail, load, store) in [
        (
            "x86_64",
            &AMD64_HEAD[..],
            &AMD64_TAIL[..],
            AMD64_LOAD,
            AMD64_STORE,
        ),
        (
            "aarch64",
            &ARM64_HEAD[..],
            &ARM64_TAIL[..],
            ARM64_LOAD,
            ARM64_STORE,
        ),
    ] {
        let position = head.len() - 1;
        let stored = [head, &[load, store], tail].concat();
        let (before, call) = head.split_at(position);
        let earlier = [before, &[load, store], call, tail].concat();
        let units: [(&str, &[(&[&[u8]], &[usize])], usize); 2] = [
            ("stored", &[(&stored, &[])], position),
            ("before the call", &[(&earlier, &[])], position + 2),
        ];
        for (name, units, position) in units {
            let (old, new) = calling(architecture, units, position);
            let text = new.decompilation.text();
            assert_eq!(text, old.decompilation.text(), "{architecture} {name}");
            assert_eq!(
                reasons(&new),
                reasons(&old),
                "{architecture} {name}: {text}"
            );
            assert_eq!(
                new.decompilation.status,
                DecompilationStatus::Complete,
                "{architecture} {name}: {text}"
            );
        }
    }
}
