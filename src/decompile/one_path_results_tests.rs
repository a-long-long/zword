//! Results that only one path sets, by profile. `tests/dropped_results.rs` reads
//! them from compiled files.

use super::DecompilationStatus;
use super::emit::tests::{run_profile, side, text};
use super::profile::{self, SemanticProfile};
use super::system_float_values_tests::graph;

const RET: &[u8] = &[0xc3];

/// The status and the text of a function of these blocks, each with the indexes
/// of its successors.
fn answer(
    units: &[(&[&[u8]], &[usize])],
    profile: &'static SemanticProfile,
) -> (DecompilationStatus, String) {
    let graph = graph("elf", "x86_64", 0x1100, units);
    let selected = profile::for_graph(profile, &graph);
    let ir = crate::ir::lift_function_for_schema(&graph, selected.ir_schema);
    let output = run_profile(&ir, Some(side("elf", "x86_64")), selected);
    (output.decompilation.status, text(&output))
}

/// The text shows the value and the path that does not set it. A plan of 0.2.6
/// keeps the text without a result.
#[test]
fn a_value_that_one_path_loads_is_returned_since_0_2_7() {
    // test edi, edi; je +4; mov rax, [rsi+8]; ret.
    let units: &[(&[&[u8]], &[usize])] = &[
        (&[&[0x85, 0xff], &[0x74, 4]], &[2, 1]),
        (&[&[0x48, 0x8b, 0x46, 8]], &[2]),
        (&[RET], &[]),
    ];
    let (status, now) = answer(units, profile::current());
    assert_eq!(status, DecompilationStatus::Partial, "{now}");
    assert!(!now.contains("void "), "{now}");
    // Only the path that sets nothing says so.
    let received = "return rax; /* rax as the function received it */";
    assert!(now.contains(received), "{now}");
    assert_eq!(now.matches("received it */").count(), 1, "{now}");
    let (status, before) = answer(units, profile::before_outputs_027());
    assert_eq!(status, DecompilationStatus::Complete, "{before}");
    assert!(before.contains("void "), "{before}");
    assert!(!before.contains("return "), "{before}");
}

/// The value has to be made for this return. One that a function makes for
/// another says nothing: the code of a function that it ends in a jump to can
/// stand behind it, with a result of its own.
#[test]
fn a_value_made_for_another_return_changes_nothing() {
    // test edi, edi; je L; mov rax, [rsi]; mov [rdx], rax; test ecx, ecx; je L;
    // mov eax, [rsi+8]; ret; L: ret.
    let stores: &[&[u8]] = &[
        &[0x48, 0x8b, 0x06],
        &[0x48, 0x89, 0x02],
        &[0x85, 0xc9],
        &[0x74, 4],
    ];
    let units: &[(&[&[u8]], &[usize])] = &[
        (&[&[0x85, 0xff], &[0x74, 0x0e]], &[3, 1]),
        (stores, &[3, 2]),
        (&[&[0x8b, 0x46, 8], RET], &[]),
        (&[RET], &[]),
    ];
    let (status, now) = answer(units, profile::current());
    assert!(!now.contains("on one path"), "{now}");
    assert_eq!((status, now), answer(units, profile::before_outputs_027()));
}
