//! Tests of indirect tail jumps in a function that also leaves by a direct
//! jump to another function's start, from the instruction bytes of
//! BootabilityBrain (Mach-O arm64e) of the benchmark corpus.

use std::collections::HashMap;

use super::tail_paths_tests::{Code, graph_of};
use crate::analysis::FunctionGraph;
use crate::decompile::DecompilationStatus;
use crate::decompile::calls::CalleeSource;
use crate::decompile::hir::{Target, Terminator};
use crate::decompile::pipeline::{self, Context};
use crate::decompile::profile;

struct Names(HashMap<u64, &'static str>);

impl CalleeSource for Names {
    fn name(&self, address: u64) -> Option<String> {
        self.0.get(&address).map(|name| (*name).to_owned())
    }
}

/// The stub of `free` at 0x3bd190, which the image names.
fn names() -> Names {
    Names(HashMap::from([(0x3bd190, "free")]))
}

fn run(graph: &FunctionGraph, profile: &'static profile::SemanticProfile) -> pipeline::Output {
    pipeline::run_with(graph, &Context::for_profile(profile), &names())
}

/// How many direct and how many indirect tail calls the stored function
/// has.
fn tail_calls(output: &pipeline::Output) -> (usize, usize) {
    let function = output.ssa.hir().expect("a native profile keeps its HIR");
    let count = |direct: bool| {
        function
            .blocks
            .iter()
            .filter(|block| {
                matches!(&block.term, Terminator::TailCall { site, .. }
                    if matches!(site.target, Target::Direct { .. }) == direct)
            })
            .count()
    };
    (count(true), count(false))
}

/// BootabilityBrain `0x198560` (`UARPLayer2ReturnBuffer`) from its second
/// instruction: `ldr x2, [x0, #0x38]; cbz x2, L; <before>; <jump>; L: mov
/// x0, x1; b 0x3bd190`, and the stub at 0x3bd190. In the image `before` is
/// `ldr x0, [x0, #0x288]` and `jump` is `braaz x2`. No instruction names
/// the stack pointer.
fn callback_or_free(before: &str, jump: &str) -> FunctionGraph {
    let stub: &[Code<'_>] = &[
        ("910200b0", "next", &[]),            // adrp x17, 0x40e000
        ("31020091", "next", &[]),            // add x17, x17, #0
        ("300240f9", "next", &[]),            // ldr x16, [x17]
        ("110a1fd7", "indirect_branch", &[]), // braa x16, x17
    ];
    graph_of(
        "macho",
        "aarch64",
        &[
            (
                0x198564,
                &[
                    ("021c40f9", "next", &[]), // ldr x2, [x0, #0x38]
                    ("820000b4", "conditional_branch", &[0x198578, 0x19856c]),
                ],
            ),
            (
                0x19856c,
                &[(before, "next", &[]), (jump, "indirect_branch", &[])],
            ),
            (
                0x198578,
                &[
                    ("e00301aa", "next", &[]),           // mov x0, x1
                    ("05930814", "branch", &[0x3bd190]), // b 0x3bd190
                ],
            ),
            (0x3bd190, stub),
        ],
    )
}

/// `ldr x0, [x0, #0x288]`.
const LOAD_CONTEXT: &str = "004441f9";

#[test]
fn an_authenticated_register_jump_beside_a_direct_tail_jump_is_a_tail_call() {
    // `braaz x2`, as in the image.
    let graph = callback_or_free(LOAD_CONTEXT, "5f081fd6");
    let old = run(&graph, profile::before_mixed_tail_jumps());
    assert!(!old.profile.has_mixed_tail_jumps());
    let old_text = old.decompilation.text();
    // Before: converting the jump to `free` named the stack pointer, and
    // the register jump, whose observed values do not list it, was left.
    assert_eq!(tail_calls(&old), (1, 0), "{old_text}");
    assert!(old_text.contains("__jump_indirect("), "{old_text}");
    assert_eq!(old.decompilation.status, DecompilationStatus::Partial);
    let new = run(&graph, profile::current());
    assert!(new.profile.has_mixed_tail_jumps());
    let text = new.decompilation.text();
    println!("{old_text}\n----\n{text}");
    assert_eq!(tail_calls(&new), (1, 1), "{text}");
    assert!(!text.contains("__jump_indirect"), "{text}");
    assert_eq!(text.matches("/* tail call */").count(), 2, "{text}");
    // `free` returns nothing, and the other path may return a value.
    assert!(text.contains(" free(x1, "), "{text}");
    let end = "; return; /* tail call */ /* free returns nothing */";
    assert!(text.contains(end), "{text}");
    assert_eq!(new.decompilation.status, DecompilationStatus::Complete);
}

#[test]
fn every_register_jump_form_in_tail_position_is_a_tail_call() {
    // The form, its bytes and the target the tail call prints: for an
    // authenticated branch the authentication with its key (`ia`, `ib`),
    // the pointer and, where the form has one, the modifier register. X2,
    // which holds the target, is no argument; X1 in front of it holds what
    // the function received and is marked.
    let through = |pointer: &str| {
        format!(
            "return (((uint64_t (*)()){pointer})(x0->field_288, /*?*/ x1) \
             /* arguments inferred */); /* tail call */"
        )
    };
    for (name, jump, target) in [
        ("br x2", "40001fd6", None),
        (
            "braaz x2",
            "5f081fd6",
            Some("uint64_t v1 = __aarch64_pointer_auth_ia_authenticate__x2(x2=x0->field_38);"),
        ),
        (
            "brabz x2",
            "5f0c1fd6",
            Some("uint64_t v1 = __aarch64_pointer_auth_ib_authenticate__x2(x2=x0->field_38);"),
        ),
        (
            "braa x2, x3",
            "43081fd7",
            Some(
                "uint64_t v1 = __aarch64_pointer_auth_ia_authenticate__x2(x2=x0->field_38, x3=x3);",
            ),
        ),
        (
            "brab x2, x3",
            "430c1fd7",
            Some(
                "uint64_t v1 = __aarch64_pointer_auth_ib_authenticate__x2(x2=x0->field_38, x3=x3);",
            ),
        ),
    ] {
        let graph = callback_or_free(LOAD_CONTEXT, jump);
        let old = run(&graph, profile::before_mixed_tail_jumps());
        assert_eq!(tail_calls(&old), (1, 0), "{name}");
        let new = run(&graph, profile::current());
        let text = new.decompilation.text();
        assert_eq!(tail_calls(&new), (1, 1), "{name}: {text}");
        assert!(!text.contains("__jump_indirect"), "{name}: {text}");
        match target {
            // The authentication is a statement of its own, and the call
            // goes through its result.
            Some(target) => {
                assert!(text.contains(target), "{name}: {text}");
                assert!(text.contains(&through("v1")), "{name}: {text}");
            }
            // `br x2` calls through the loaded pointer itself.
            None => assert!(text.contains(&through("v1")), "{name}: {text}"),
        }
        assert_eq!(
            new.decompilation.status,
            DecompilationStatus::Complete,
            "{name}: {text}"
        );
    }
}

/// The register jump stays an indirect jump and the function partial,
/// under the layer as before it.
fn stays_a_jump(name: &str, graph: &FunctionGraph) {
    for profile in [profile::before_mixed_tail_jumps(), profile::current()] {
        let output = run(graph, profile);
        let text = output.decompilation.text();
        assert_eq!(tail_calls(&output), (1, 0), "{name}: {text}");
        assert!(text.contains("__jump_indirect("), "{name}: {text}");
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Partial,
            "{name}: {text}"
        );
    }
}

#[test]
fn a_register_jump_through_a_table_stays_a_jump() {
    // `ldr x2, [x2, x1, lsl #3]; br x2`: the target is read from a table
    // the jump indexes (a switch or a computed goto).
    stays_a_jump("table", &callback_or_free("427861f8", "40001fd6"));
    // `add x2, x2, x1, lsl #3; br x2`: the target is computed by scaling
    // an index.
    stays_a_jump("scaled", &callback_or_free("420c018b", "40001fd6"));
    // `add x2, x2, x1; br x2`: a target computed without scaling an index
    // is accepted, as for a function with one such jump.
    let unscaled = run(
        &callback_or_free("4200018b", "40001fd6"),
        profile::current(),
    );
    assert_eq!(
        tail_calls(&unscaled),
        (1, 1),
        "{}",
        unscaled.decompilation.text()
    );
}

#[test]
fn a_register_jump_with_a_frame_or_a_changed_register_stays_a_jump() {
    // `sub sp, sp, #0x10`: the stack pointer is not as at entry.
    stays_a_jump("frame", &callback_or_free("ff4300d1", "5f081fd6"));
    // `mov x19, x1`: X19, which AAPCS64 preserves, is not restored.
    stays_a_jump("x19", &callback_or_free("f30301aa", "5f081fd6"));
    // `adr x30, .`: the link register holds an address of the function,
    // so the target returns into it.
    stays_a_jump("link", &callback_or_free("1e000010", "5f081fd6"));
}

/// A function of one block: `body`, then the register jump `jump`.
fn lone(body: &[&'static str], jump: &'static str) -> FunctionGraph {
    let mut code: Vec<Code<'static>> = body
        .iter()
        .map(|&bytes| -> Code<'static> { (bytes, "next", &[]) })
        .collect();
    code.push((jump, "indirect_branch", &[]));
    graph_of("macho", "aarch64", &[(0x198564, &code)])
}

const BR_X2: &str = "40001fd6";
/// `ldr x2, [x0, #0x38]`.
const LOAD_TARGET: &str = "021c40f9";
/// `stp x29, x30, [sp, #-16]!` and `mov x29, sp`.
const PUSH_RECORD: [&str; 2] = ["fd7bbfa9", "fd030091"];
/// `ldp x29, x30, [sp], #16`.
const POP_RECORD: &str = "fd7bc1a8";

/// The lone jump was a tail call of a complete function before bit 101
/// and is an indirect jump of a partial one under it.
fn no_longer_a_tail_call(name: &str, graph: &FunctionGraph) {
    let old = run(graph, profile::before_mixed_tail_jumps());
    let old_text = old.decompilation.text();
    assert_eq!(tail_calls(&old), (0, 1), "{name}: {old_text}");
    assert_eq!(
        old.decompilation.status,
        DecompilationStatus::Complete,
        "{name}"
    );
    let new = run(graph, profile::current());
    let text = new.decompilation.text();
    assert_eq!(tail_calls(&new), (0, 0), "{name}: {text}");
    assert!(text.contains("__jump_indirect("), "{name}: {text}");
    assert_eq!(
        new.decompilation.status,
        DecompilationStatus::Partial,
        "{name}: {text}"
    );
}

/// The lone jump is a tail call of a complete function before and under
/// bit 101.
fn still_a_tail_call(name: &str, graph: &FunctionGraph) {
    for profile in [profile::before_mixed_tail_jumps(), profile::current()] {
        let output = run(graph, profile);
        let text = output.decompilation.text();
        assert_eq!(tail_calls(&output), (0, 1), "{name}: {text}");
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Complete,
            "{name}: {text}"
        );
    }
}

#[test]
fn a_register_jump_with_another_return_address_is_no_tail_call() {
    // `ldr x2, [x0, #0x38]; mov x30, x4; br x2`: the target returns to
    // X4, not to the caller.
    no_longer_a_tail_call("register", &lone(&[LOAD_TARGET, "fe0304aa"], BR_X2));
    // `ldr x30, [x0]; br x2`: a return address read from memory.
    no_longer_a_tail_call("memory", &lone(&[LOAD_TARGET, "1e0040f9"], BR_X2));
    // Beside a direct tail jump (`cbz x2, L; mov x30, x4; br x2`).
    stays_a_jump("beside", &callback_or_free("fe0304aa", BR_X2));
    // The link register untouched.
    still_a_tail_call("entry", &lone(&[LOAD_TARGET], BR_X2));
}

#[test]
fn a_direct_jump_with_another_return_address_is_no_tail_call() {
    // `ldr x2, [x0, #0x38]; cbz x2, L; mov x30, x4; b free; L: mov x0,
    // x1; b free`.
    let stub: &[Code<'_>] = &[
        ("910200b0", "next", &[]),
        ("31020091", "next", &[]),
        ("300240f9", "next", &[]),
        ("110a1fd7", "indirect_branch", &[]),
    ];
    let graph = graph_of(
        "macho",
        "aarch64",
        &[
            (
                0x198564,
                &[
                    (LOAD_TARGET, "next", &[]),
                    ("820000b4", "conditional_branch", &[0x198578, 0x19856c]),
                ],
            ),
            (
                0x19856c,
                &[
                    ("fe0304aa", "next", &[]),           // mov x30, x4
                    ("08930814", "branch", &[0x3bd190]), // b 0x3bd190
                ],
            ),
            (
                0x198578,
                &[
                    ("e00301aa", "next", &[]),           // mov x0, x1
                    ("05930814", "branch", &[0x3bd190]), // b 0x3bd190
                ],
            ),
            (0x3bd190, stub),
        ],
    );
    // The jump behind `mov x30, x4` is refused, so the stub is put back
    // into the function and neither jump to it leaves the function.
    let new = run(&graph, profile::current());
    let text = new.decompilation.text();
    assert_eq!(tail_calls(&new), (0, 0), "{text}");
    assert!(!text.contains("/* tail call */"), "{text}");
    assert_eq!(
        new.decompilation.status,
        DecompilationStatus::Partial,
        "{text}"
    );
    // Before the bits the stub's jump, reached with X30 changed on one
    // path, was a tail call of a complete function.
    let old = run(&graph, profile::before_repeated_tail_jumps());
    let old_text = old.decompilation.text();
    assert!(old_text.contains("/* tail call */"), "{old_text}");
    assert_eq!(
        old.decompilation.status,
        DecompilationStatus::Complete,
        "{old_text}"
    );
}

#[test]
fn a_return_address_reloaded_from_its_save_is_the_callers() {
    let [push, frame] = PUSH_RECORD;
    // The frame record saved and reloaded.
    still_a_tail_call(
        "record",
        &lone(&[push, frame, LOAD_TARGET, POP_RECORD], BR_X2),
    );
    // Signed with PACIBSP, saved, reloaded and authenticated with AUTIBSP.
    still_a_tail_call(
        "signed",
        &lone(
            &["7f2303d5", push, frame, LOAD_TARGET, POP_RECORD, "ff2303d5"],
            BR_X2,
        ),
    );
    // `ldp x30, x29, [sp], #16`: X30 reloads the slot X29 was saved in.
    no_longer_a_tail_call(
        "other slot",
        &lone(&[push, frame, LOAD_TARGET, "fe77c1a8"], BR_X2),
    );
    // `str x1, [sp, #8]` overwrites the save of X30.
    no_longer_a_tail_call(
        "overwritten",
        &lone(&[push, frame, LOAD_TARGET, "e10700f9", POP_RECORD], BR_X2),
    );
    // Signed with PACIBSP and authenticated with AUTIASP: another key.
    no_longer_a_tail_call(
        "other key",
        &lone(
            &["7f2303d5", push, frame, LOAD_TARGET, POP_RECORD, "bf2303d5"],
            BR_X2,
        ),
    );
}

#[test]
fn a_changed_low_half_of_v8_is_no_tail_call() {
    // `ldr x2, [x0, #0x38]; fmov d8, x1; br x2`: D8 is preserved under
    // AAPCS64.
    no_longer_a_tail_call("d8", &lone(&[LOAD_TARGET, "2800679e"], BR_X2));
    // `mov x19, x1`.
    no_longer_a_tail_call("x19", &lone(&[LOAD_TARGET, "f30301aa"], BR_X2));
    // `mov x9, x1`: X9 is a scratch register.
    still_a_tail_call("x9", &lone(&[LOAD_TARGET, "e90301aa"], BR_X2));
}
