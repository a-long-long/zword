//! Additions with a carry, logic that sets the flags and operands shifted by a
//! register (`arm32_ir::carry`) through the pipeline, over
//! `tests/fixtures/arm32_carry` (see its README, which says how the same text
//! is executed against the instructions). Expected values come from `forms.S`
//! and the Arm ARM, never from zword's output.

use super::DecompilationStatus;
use super::arm32_predicated_tests::{decompile, graph_in};
use super::emit::tests::{check_citations, check_traces};
use super::profile;

const FORMS: &[u8] = include_bytes!("../../tests/fixtures/arm32_carry/forms.elf");

/// The functions that become whole, A32 and Thumb.
const WHOLE: [&str; 22] = [
    "w_add64",
    "w_sub64",
    "w_neg64",
    "w_less64",
    "w_below64",
    "w_add96",
    "w_ands_reg",
    "w_ands_carry",
    "w_orrs",
    "w_orrs_reg_carry",
    "w_bics",
    "w_eors_v",
    "w_rrx",
    "w_lsl_reg",
    "w_asrs_reg",
    "t_add64",
    "t_sub64",
    "t_less64",
    "t_bics",
    "t_orrs_carry",
    "t_orns",
    "t_rors",
];

/// Every form is whole, says what its IR does on every seed and cites every
/// instruction; before the 0.2.5 generation it was partial. Two were whole:
/// `EORS` of two registers without a shift, which leaves the carry as it is,
/// and `ASRS` by a register.
#[test]
fn the_forms_are_whole_now_and_were_partial() {
    let mut wrong = Vec::new();
    for name in WHOLE {
        let graph = graph_in(FORMS, name);
        let (ir, output) = decompile(&graph, profile::current());
        let text = output.decompilation.text();
        assert_eq!(
            (ir.partial_count, ir.opaque_count),
            (0, 0),
            "{name}: {text}"
        );
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Complete,
            "{name}: {text}"
        );
        assert!(!text.contains("__opaque"), "{name}: {text}");
        assert!(!text.contains("unknown_"), "{name}: {text}");
        assert_eq!(check_traces(name, &ir, &output), 6, "{name}");
        check_citations(name, &output);

        let (_, before) = decompile(&graph, profile::before_outputs_025());
        let was_whole = matches!(name, "w_eors_v" | "w_asrs_reg");
        if (before.decompilation.status == DecompilationStatus::Partial) == was_whole {
            wrong.push(format!(
                "{name}: {:?} {}",
                before.decompilation.status,
                before.decompilation.text()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Flags with a carry under a condition, and an operand the Arm ARM calls
/// UNPREDICTABLE, stay partial.
#[test]
fn what_is_not_modeled_stays_partial() {
    for name in ["n_adcs_ne", "n_ands_pc"] {
        let (_, output) = decompile(&graph_in(FORMS, name), profile::current());
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Partial,
            "{name}: {}",
            output.decompilation.text()
        );
    }
}
