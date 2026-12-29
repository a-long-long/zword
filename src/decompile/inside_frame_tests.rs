//! That code entered inside the frame of a function, a landing pad or an exception
//! continuation, shows the registers it stores there.

use super::calls::NoCallees;
use super::pipeline::{GraphSideInfo, build_options, native};
use super::profile;
use super::system_float_values_tests::graph;
use crate::ir::lift_function_for_profile;

/// The text of one block of `code`, entered inside a frame or by a call.
fn text(
    format: &str,
    architecture: &str,
    code: &[&[u8]],
    dispatcher: &'static profile::SemanticProfile,
    landing_pad: bool,
) -> String {
    let graph = graph(format, architecture, 0x8000, &[(code, &[])]);
    let profile = profile::for_graph(dispatcher, &graph);
    let ir = lift_function_for_profile(&graph, profile);
    let mut side = GraphSideInfo::for_semantics(&graph, profile, &NoCallees);
    side.as_mut().unwrap().landing_pad = landing_pad;
    let output = native(ir, side, profile, &build_options(profile), &NoCallees);
    output.decompilation.text()
}

/// The store sets a field of an object in the frame, which the next call reads. A
/// function that a call enters has saved the register for its caller there.
#[test]
fn a_landing_pad_shows_the_registers_it_stores() {
    for (format, architecture, register, slot, code) in [
        // mov [rsp + 0x28], rbx; ret
        (
            "elf",
            "x86_64",
            "rbx",
            "0x28",
            [&[0x48_u8, 0x89, 0x5c, 0x24, 0x28][..], &[0xc3]],
        ),
        // mov [rsp + 0x30], rdi; ret
        (
            "pe",
            "x86_64",
            "rdi",
            "0x30",
            [&[0x48, 0x89, 0x7c, 0x24, 0x30], &[0xc3]],
        ),
        // The slot of an argument, where a function keeps its own:
        // mov [rsp + 0x10], rcx; ret
        (
            "pe",
            "x86_64",
            "rcx",
            "0x10",
            [&[0x48, 0x89, 0x4c, 0x24, 0x10], &[0xc3]],
        ),
        // str x26, [sp, 0x28]; ret
        (
            "elf",
            "aarch64",
            "x26",
            "0x28",
            [&[0xfa, 0x17, 0x00, 0xf9], &[0xc0, 0x03, 0x5f, 0xd6]],
        ),
        (
            "macho",
            "aarch64",
            "x26",
            "0x28",
            [&[0xfa, 0x17, 0x00, 0xf9], &[0xc0, 0x03, 0x5f, 0xd6]],
        ),
    ] {
        let at = format!("{format} {architecture} {register}");
        let hidden = format!("saves of {register} not shown");
        let stored = |text: &str| {
            text.lines().any(|line| {
                line.contains(slot) && line.trim_end().ends_with(&format!(" = {register};"))
            })
        };
        let run =
            |dispatcher, landing_pad| text(format, architecture, &code, dispatcher, landing_pad);
        let pad = run(profile::current(), true);
        assert!(stored(&pad) && !pad.contains("not shown"), "{at}: {pad}");
        let called = run(profile::current(), false);
        assert!(
            !stored(&called) && called.contains(&hidden),
            "{at}: {called}"
        );
        // A plan of 0.2.6 keeps its texts.
        assert_eq!(
            run(profile::before_outputs_027(), true),
            run(profile::before_outputs_027(), false)
        );
    }
}

/// A landing pad can end in a jump to a function whose code is shown behind it.
/// That function saves registers as any other.
#[test]
fn a_function_that_a_landing_pad_jumps_to_saves_its_registers() {
    // pop rcx; push rbp; mov rbp, rsp; pop rbp; ret
    let code: [&[u8]; 5] = [&[0x59], &[0x55], &[0x48, 0x89, 0xe5], &[0x5d], &[0xc3]];
    let text = text("elf", "x86_64", &code, profile::current(), true);
    assert!(text.contains("saves of rbp not shown"), "{text}");
    assert!(!text.contains(" = rbp;"), "{text}");
}
