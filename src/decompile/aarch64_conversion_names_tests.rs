//! Scalar conversion names in the native AArch64 printer.

use crate::decompile::DecompilationStatus;
use crate::decompile::calls::NoCallees;
use crate::decompile::limits::{Budget, WORK_BUDGET};
use crate::decompile::pipeline::{GraphSideInfo, Output, build_options, native};
use crate::decompile::profile::{self, SemanticProfile};
use crate::decompile::system_float_values_tests::graph;
use crate::decompile::variable_names_tests::renumbered;
use crate::ir::lift_function_for_profile;

fn run(format: &str, words: &[u32], dispatcher: &'static SemanticProfile) -> Output {
    let body: Vec<_> = words
        .iter()
        .copied()
        .chain([0xd65f_03c0]) // ret
        .map(u32::to_le_bytes)
        .collect();
    let code: Vec<_> = body.iter().map(|row| row.as_slice()).collect();
    let graph = graph(format, "aarch64", 0x1000, &[(&code, &[])]);
    let selected = profile::for_graph(dispatcher, &graph);
    assert_eq!(
        selected.id,
        profile::for_graph_with_callees(dispatcher, &graph, &NoCallees).id
    );
    let ir = lift_function_for_profile(&graph, selected);
    let side = GraphSideInfo::for_semantics(&graph, selected, &NoCallees);
    native(ir, side, selected, &build_options(selected), &NoCallees)
}

// Only the intrinsic's base name changes. Check the result suffix, arguments,
// register uses and all other text against the earlier print of the same IR.
fn check(format: &str, words: &[u32], former: &str, current: &str) {
    let old = run(format, words, profile::before_aarch64_call_arguments());
    // The 0.2.5 outputs change more than a name.
    let new = run(format, words, profile::before_outputs_025());
    let prior = run(format, words, profile::before_ssa_provenance());
    assert_eq!(old.profile.id ^ prior.profile.id, 1 << 117);
    // A variable of the text that had the name of a register has the next
    // number instead.
    assert_eq!(prior.profile.id ^ new.profile.id, 1 << 105);
    assert_eq!(renumbered(&prior), renumbered(&new));
    assert_eq!(old.profile.id & (1 << 117), 0);
    assert_eq!(profile::profile(old.profile.id), Some(old.profile));
    assert_eq!(
        serde_json::to_vec(&old.ir).unwrap(),
        serde_json::to_vec(&new.ir).unwrap()
    );
    assert_eq!(
        old.decompilation.status,
        DecompilationStatus::Complete,
        "{words:x?} {}",
        old.decompilation.text()
    );
    assert_eq!(new.decompilation.status, old.decompilation.status);
    assert_eq!(
        old.emitted.as_ref().unwrap().summary,
        new.emitted.as_ref().unwrap().summary
    );
    crate::decompile::emit::tests::check_citations("AArch64 conversion", &new);
    let before = renumbered(&old);
    let from = format!("__aarch64_{former}__");
    let to = format!("__aarch64_{current}__");
    assert_eq!(before.matches(&from).count(), 1, "{words:x?} {before}");
    assert_eq!(renumbered(&new), before.replace(&from, &to), "{words:x?}");
}

// Define the merge input, then read the converted low lane explicitly.
const FMOV_D1_X0: u32 = 0x9e67_0001;
const FMOV_X0_D1: u32 = 0x9e66_0020;
const FMOV_S1_W0: u32 = 0x1e27_0001;
const FMOV_W0_S1: u32 = 0x1e26_0020;

#[test]
fn fixed_conversions_keep_both_widths_scale_and_sign() {
    // SCVTF and UCVTF differ only in bit 16. The old 72-byte label lost
    // their sign, even when the fractional part took a single digit.
    let from = "float_fixed_floating_bits64_fractional_bits0_integer_bits64_from";
    check(
        "elf",
        &[FMOV_D1_X0, 0x9e62_0001, FMOV_X0_D1],
        from,
        "float_fixed_bits64_from_i64_frac0_fpcr",
    );
    check(
        "elf",
        &[FMOV_D1_X0, 0x9e63_0001, FMOV_X0_D1],
        from,
        "float_fixed_bits64_from_u64_frac0_fpcr",
    );
    check(
        "macho",
        &[FMOV_D1_X0, 0x9e42_4c01, FMOV_X0_D1], // scvtf d1, x0, #45
        "float_fixed_floating_bits64_fractional_bits45_integer_bits64_fro",
        "float_fixed_bits64_from_i64_frac45_fpcr",
    );
    check(
        "elf",
        &[0x1e38_0000], // fcvtzs w0, s0
        "float_fixed_floating_bits32_fractional_bits0_integer_bits32",
        "float_fixed_bits32_to_i32_frac0_toward_zero",
    );
    check(
        "macho",
        &[0x9e18_0000], // fcvtzs x0, s0, #64
        "float_fixed_floating_bits32_fractional_bits64_integer_bits64",
        "float_fixed_bits32_to_i64_frac64_toward_zero",
    );
}

#[test]
fn zero_is_distinct_from_a_simd_source_that_aliases_the_merge() {
    // Both forms read FPCR and the previous V1. Only the second converts
    // V1's low bits. The first converts zero and reads V1 for merging.
    for (zero, simd, width, sign) in [
        (0x9e62_03e1, 0x5e61_d821, 64, 'i'), // scvtf d1, xzr / scvtf d1, d1
        (0x9e63_03e1, 0x7e61_d821, 64, 'u'), // ucvtf d1, xzr / ucvtf d1, d1
        (0x1e22_03e1, 0x5e21_d821, 32, 'i'), // scvtf s1, wzr / scvtf s1, s1
        (0x1e23_03e1, 0x7e21_d821, 32, 'u'), // ucvtf s1, wzr / ucvtf s1, s1
    ] {
        let (start, end) = if width == 64 {
            (FMOV_D1_X0, FMOV_X0_D1)
        } else {
            (FMOV_S1_W0, FMOV_W0_S1)
        };
        let zero = [start, zero, end];
        let simd = [start, simd, end];
        let former = profile::before_aarch64_call_arguments();
        let literal = run("macho", &zero, former);
        let aliased = run("macho", &simd, former);
        let old =
            format!("float_fixed_floating_bits{width}_fractional_bits0_integer_bits{width}_from");
        let name = format!("float_fixed_bits{width}_from_{sign}{width}");
        assert_eq!(literal.decompilation.text(), aliased.decompilation.text());
        assert!(
            literal
                .decompilation
                .text()
                .contains(&format!("__aarch64_{old}__v1("))
        );
        check("macho", &zero, &old, &format!("{name}_zero_frac0_fpcr"));
        check("macho", &simd, &old, &format!("{name}_frac0_fpcr"));
    }
}

#[test]
fn float_to_integer_keeps_the_signedness_and_rounding_mode() {
    let old = "float_fixed_floating_bits64_fractional_bits0_integer_bits64";
    for (word, mode) in [
        (0x9e60_0000, "nearest_even"),
        (0x9e64_0000, "nearest_away"),
        (0x9e68_0000, "positive_infinity"),
        (0x9e70_0000, "negative_infinity"),
        (0x9e78_0000, "toward_zero"),
    ] {
        for (bit, sign) in [(0, 'i'), (1 << 16, 'u')] {
            let name = format!("float_fixed_bits64_to_{sign}64_frac0_{mode}");
            check("elf", &[word | bit], old, &name);
        }
    }
}

#[test]
fn round_to_integral_distinguishes_the_fpcr_exact_variant() {
    for (word, mnemonic) in [
        (0x1e64_4000, "frintn"),
        (0x1e64_c000, "frintp"),
        (0x1e65_4000, "frintm"),
        (0x1e65_c000, "frintz"),
        (0x1e66_4000, "frinta"),
        (0x1e67_4000, "frintx"),
        (0x1e67_c000, "frinti"),
    ] {
        check(
            "macho",
            &[word],
            "float_bits64",
            &format!("float_bits64_{mnemonic}"),
        );
    }
}

/// Windows and raw code: two conversions, or two roundings, that differ
/// only in what the generic label leaves out had one text until 0.2.4.
#[test]
fn pe_and_raw_code_say_the_sign_and_the_rounding() {
    for format in ["pe", "raw_firmware"] {
        for (code, names) in [
            // fcvtzs w0, d0; fcvtzu w0, d0
            (
                [0x1e78_0000, 0x1e79_0000],
                [
                    "float_fixed_bits64_to_i32_frac0_toward_zero__x0(",
                    "float_fixed_bits64_to_u32_frac0_toward_zero__x0(",
                ],
            ),
            // frintm d0, d0; frintp d0, d0
            (
                [0x1e65_4000, 0x1e64_c000],
                ["float_bits64_frintm__v0(", "float_bits64_frintp__v0("],
            ),
        ] {
            let text = |word, dispatcher| {
                // The result is read, whatever the format returns:
                // str q0, [x1]; str x0, [x1].
                let output = run(format, &[word, 0x3d80_0020, 0xf900_0020], dispatcher);
                output.decompilation.text()
            };
            let before = code.map(|word| text(word, profile::before_outputs_025()));
            assert_eq!(before[0], before[1], "{format}");
            for (word, name) in code.into_iter().zip(names) {
                let now = text(word, profile::current());
                assert!(now.contains(name), "{format}: {now}");
            }
        }
    }
}

#[test]
fn a_label_does_not_establish_a_float_return() {
    // SCVTF D0, X0 followed by RET, without a proven use of D0.
    let code = &[0x9e62_0000];
    let before = run("elf", code, profile::before_aarch64_call_arguments());
    let now = run("elf", code, profile::before_outputs_025());
    assert_eq!(before.decompilation.status, DecompilationStatus::Partial);
    assert_eq!(now.decompilation.status, DecompilationStatus::Partial);
    assert_eq!(now.decompilation.text(), before.decompilation.text());
    let text = now.decompilation.text();
    assert!(text.contains("void sub_1000() {"), "{text}");
    // The 0.2.5 outputs take the width from the instruction and not from the
    // label: a number converted to D0 behind which nothing follows is what the
    // function returns.
    let text = run("elf", code, profile::current()).decompilation.text();
    assert!(text.contains("/*double*/ uint64_t sub_1000("), "{text}");
    assert!(text.contains("    return /*double*/ "), "{text}");
}

#[test]
fn other_operations_and_profiles_keep_their_names() {
    let old = profile::before_aarch64_call_arguments();
    let divide = "float_bits64_divide";
    check("elf", &[0x1e62_1820], divide, divide);
    // PE code has no bit 117, and kept the names until bit 60.
    let code = &[0x9e60_0000]; // fcvtns x0, d0
    let before = run("pe", code, old);
    let pe = run("pe", code, profile::before_outputs_025());
    let prior = run("pe", code, profile::before_ssa_provenance());
    assert_eq!(before.profile.id, prior.profile.id);
    assert_eq!(prior.profile.id ^ pe.profile.id, 1 << 105);
    assert_eq!(before.decompilation.status, pe.decompilation.status);
    assert_eq!(before.decompilation.text(), pe.decompilation.text());

    let output = run("elf", code, profile::current());
    let earlier = run("elf", code, old);
    for value in [&output, &earlier] {
        assert_eq!(value.decompilation.status, DecompilationStatus::Complete);
    }
    let emitted = output.emitted.as_ref().unwrap();
    let reprint = |profile: &SemanticProfile, aarch64| {
        let mut calls = emitted.calls.clone();
        calls.aarch64 = aarch64;
        let (printed, _) = super::emit_recorded(
            &output.ir,
            output.ssa.hir().unwrap(),
            &calls,
            &emitted.summary,
            profile,
            &[],
            Budget::new(WORK_BUDGET),
            emitted.types.as_ref(),
        )
        .unwrap();
        assert_eq!(printed.decompilation.status, DecompilationStatus::Complete);
        printed.decompilation.text()
    };
    let baseline = earlier.decompilation.text();
    let helper = "__aarch64_float_fixed_floating_bits64_fractional_bits0_integer_bits64";
    assert!(baseline.contains(&format!("{helper}__x0(")), "{baseline}");
    assert_eq!(reprint(output.profile, true), output.decompilation.text());
    assert_eq!(reprint(earlier.profile, true), baseline);
    assert_eq!(reprint(profile::before_outputs_025(), true), baseline);
    assert_eq!(
        reprint(profile::current(), true),
        output.decompilation.text()
    );
    assert_eq!(reprint(output.profile, false), baseline);
    let legacy = reprint(profile::without_valid_c(output.profile), true);
    assert!(
        legacy.contains(&format!("{helper}(fpcr=fpcr, v0=v0).x0")),
        "{legacy}"
    );
}
