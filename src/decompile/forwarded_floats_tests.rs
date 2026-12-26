//! Tests of floating-point argument registers a tail call passes on as the
//! function received them, from the instruction bytes of a delay-load
//! resolver thunk of shell32.dll (PE x86-64) of the benchmark corpus.

use super::tail_paths_tests::{Code, graph_of};
use crate::analysis::FunctionGraph;
use crate::decompile::DecompilationStatus;
use crate::decompile::calls::NoCallees;
use crate::decompile::hir::IssueKind;
use crate::decompile::pipeline::{self, Context};
use crate::decompile::profile;

fn run(graph: &FunctionGraph, profile: &'static profile::SemanticProfile) -> pipeline::Output {
    pipeline::run_with(graph, &Context::for_profile(profile), &NoCallees)
}

/// The floating-point argument issues of the stored function.
fn float_issues(output: &pipeline::Output) -> usize {
    let function = output.ssa.hir().expect("a native profile keeps its HIR");
    function
        .issues
        .iter()
        .filter(|issue| issue.kind == IssueKind::FloatCallArgumentNotRendered)
        .count()
}

/// `lea rcx, [rip + 0x50fd50]`: the resolver's first argument in the image.
const DESCRIPTOR: &str = "488d0d50fd5000";
/// `movdqa xmm0, [rsp+0x20]`: the reload of XMM0 in the image.
const RELOAD_XMM0: &str = "660f6f442420";
/// `jmp rax` after the `jmp short` to it, as in the image.
const JUMP_RAX: &[Code<'static>] = &[("ffe0", "indirect_branch", &[])];

/// shell32.dll `0x1801f7516`: the four integer argument registers go to
/// the home space and XMM0 to XMM3 to the frame, the resolver at
/// 0x1800f1e20 is called with `first` in RCX, `after` stands behind the
/// call, the eight registers are reloaded (XMM0 by `reload`), the frame is
/// released and `exit` leaves.
fn thunk(first: &str, after: &[Code<'_>], reload: &str, exit: &[Code<'_>]) -> FunctionGraph {
    assert_eq!(first.len(), 14);
    assert_eq!(reload.len(), 12);
    let mut entry: Vec<Code<'_>> = vec![
        ("48894c2408", "next", &[]),   // mov [rsp+8], rcx
        ("4889542410", "next", &[]),   // mov [rsp+0x10], rdx
        ("4c89442418", "next", &[]),   // mov [rsp+0x18], r8
        ("4c894c2420", "next", &[]),   // mov [rsp+0x20], r9
        ("4883ec68", "next", &[]),     // sub rsp, 0x68
        ("660f7f442420", "next", &[]), // movdqa [rsp+0x20], xmm0
        ("660f7f4c2430", "next", &[]), // movdqa [rsp+0x30], xmm1
        ("660f7f542440", "next", &[]), // movdqa [rsp+0x40], xmm2
        ("660f7f5c2450", "next", &[]), // movdqa [rsp+0x50], xmm3
        ("488bd0", "next", &[]),       // mov rdx, rax
        (first, "next", &[]),
        ("e8cba8efff", "call", &[]), // call 0x1800f1e20
    ];
    entry.extend_from_slice(after);
    let size: u64 = after
        .iter()
        .map(|(bytes, _, _)| bytes.len() as u64 / 2)
        .sum();
    // The address of the block that leaves.
    let exit_at = 0x1801f758d + size;
    let successors = [exit_at];
    entry.extend_from_slice(&[
        (reload, "next", &[]),
        ("660f6f4c2430", "next", &[]),     // movdqa xmm1, [rsp+0x30]
        ("660f6f542440", "next", &[]),     // movdqa xmm2, [rsp+0x40]
        ("660f6f5c2450", "next", &[]),     // movdqa xmm3, [rsp+0x50]
        ("488b4c2470", "next", &[]),       // mov rcx, [rsp+0x70]
        ("488b542478", "next", &[]),       // mov rdx, [rsp+0x78]
        ("4c8b842480000000", "next", &[]), // mov r8, [rsp+0x80]
        ("4c8b8c2488000000", "next", &[]), // mov r9, [rsp+0x88]
        ("4883c468", "next", &[]),         // add rsp, 0x68
        ("eb00", "branch", &successors),   // jmp short
    ]);
    let mut graph = graph_of("pe", "x86_64", &[(0x1801f7516, &entry), (exit_at, exit)]);
    graph.call_targets = vec![0x1800f1e20];
    graph
}

#[test]
fn a_thunk_that_reloads_its_spilled_vector_arguments_passes_them_on() {
    let graph = thunk(DESCRIPTOR, &[], RELOAD_XMM0, JUMP_RAX);
    let old = run(&graph, profile::before_forwarded_floats());
    assert!(!old.profile.has_forwarded_floats());
    let old_text = old.decompilation.text();
    // Before: each reload of XMM0 to XMM3 was a value the text left out.
    assert_eq!(float_issues(&old), 4, "{old_text}");
    assert_eq!(old.decompilation.status, DecompilationStatus::Partial);
    let new = run(&graph, profile::current());
    assert!(new.profile.has_forwarded_floats());
    let text = new.decompilation.text();
    println!("{old_text}\n----\n{text}");
    assert_eq!(float_issues(&new), 0, "{text}");
    assert_eq!(new.decompilation.status, DecompilationStatus::Complete);
    // The text is the same: the callee takes what the caller passed. But
    // for the note that RAX, which the function hands to its first call, is
    // no parameter: the stub that jumps here sets it.
    let note = "rax is read as the function received it, and is not declared as a parameter; ";
    assert!(text.contains(note), "{text}");
    assert_eq!(text.replace(note, ""), old_text);
    assert!(
        text.contains("((uint64_t (*)())v1)(/* unknown arguments */)); /* tail call */"),
        "{text}"
    );
    assert!(
        text.contains("saves of rcx, rdx, r8, r9, xmm0, xmm1, xmm2, xmm3 not shown"),
        "{text}"
    );
}

/// The function stays partial under the layer, with `issues`
/// floating-point argument issues or, with `None`, the resolver's jump
/// left as the indirect jump it is.
fn stays_partial(name: &str, graph: &FunctionGraph, issues: Option<usize>) {
    for profile in [profile::before_forwarded_floats(), profile::current()] {
        let output = run(graph, profile);
        let text = output.decompilation.text();
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Partial,
            "{name}: {text}"
        );
        match issues {
            Some(issues) => assert_eq!(float_issues(&output), issues, "{name}: {text}"),
            None => assert!(text.contains("__jump_indirect("), "{name}: {text}"),
        }
    }
}

#[test]
fn a_reload_after_the_slot_was_overwritten_is_a_new_value() {
    // `mov qword [rsp+0x20], 0` after the call writes the slot of XMM0.
    let store: &[Code<'_>] = &[("48c744242000000000", "next", &[])];
    stays_partial(
        "store",
        &thunk(DESCRIPTOR, store, RELOAD_XMM0, JUMP_RAX),
        None,
    );
    // `mov [rax], rcx` after the call: a store at an address that is not
    // known may write any slot.
    let unknown: &[Code<'_>] = &[("488908", "next", &[])];
    stays_partial(
        "unknown store",
        &thunk(DESCRIPTOR, unknown, RELOAD_XMM0, JUMP_RAX),
        None,
    );
}

#[test]
fn a_reload_after_the_slot_escaped_is_a_new_value() {
    // `lea rcx, [rsp+0x20]; nop; nop`: the resolver is given the address
    // of the slot of XMM0 and may write it.
    stays_partial(
        "escape",
        &thunk("488d4c24209090", &[], RELOAD_XMM0, JUMP_RAX),
        None,
    );
}

#[test]
fn a_reload_of_another_slot_or_width_is_a_new_value() {
    // `movdqa xmm0, [rsp+0x30]`: the slot XMM1 was saved in.
    stays_partial(
        "slot",
        &thunk(DESCRIPTOR, &[], "660f6f442430", JUMP_RAX),
        None,
    );
    // `movq xmm0, [rsp+0x20]`: the low 8 bytes only; the rest is zero.
    stays_partial(
        "width",
        &thunk(DESCRIPTOR, &[], "f30f7e442420", JUMP_RAX),
        None,
    );
}

#[test]
fn the_rule_is_the_reload_not_the_shape_of_the_thunk() {
    // The same spills and reloads before `jmp [rip + 0x2fea00]`, a jump
    // through a fixed pointer slot instead of to the resolver's result.
    let slot: &[Code<'_>] = &[("ff2500ea2f00", "indirect_branch", &[])];
    let graph = thunk(DESCRIPTOR, &[], RELOAD_XMM0, slot);
    let old = run(&graph, profile::before_forwarded_floats());
    let new = run(&graph, profile::current());
    let (old_text, text) = (old.decompilation.text(), new.decompilation.text());
    println!("{old_text}\n----\n{text}");
    assert_eq!(float_issues(&old), 4, "{old_text}");
    assert_eq!(float_issues(&new), 0, "{text}");
    assert!(text.contains("/* tail call */"), "{text}");
    // With the slot of XMM0 overwritten its reload stays a value of the
    // function's own: one issue, for that register alone.
    let store: &[Code<'_>] = &[("48c744242000000000", "next", &[])];
    let graph = thunk(DESCRIPTOR, store, RELOAD_XMM0, slot);
    let output = run(&graph, profile::current());
    let text = output.decompilation.text();
    assert_eq!(float_issues(&output), 1, "{text}");
    assert_eq!(output.decompilation.status, DecompilationStatus::Partial);
}

/// `movaps [rsp+0x10], xmm0; <frame>; call 0x1800f1e20; <release>; movaps
/// xmm0, [rsp+0x10]; jmp [rip + 0x2fea00]`: XMM0 is saved in the
/// function's own home space, and `frame` and `release` (equal sizes) move
/// the stack pointer around the call.
fn home_save(frame: &str, release: &str) -> FunctionGraph {
    assert_eq!(frame.len(), release.len());
    let mut graph = graph_of(
        "pe",
        "x86_64",
        &[(
            0x1801f7516,
            &[
                ("0f29442410", "next", &[]), // movaps [rsp+0x10], xmm0
                (frame, "next", &[]),
                ("e8cba8efff", "call", &[]),
                (release, "next", &[]),
                ("0f28442410", "next", &[]), // movaps xmm0, [rsp+0x10]
                ("ff2500ea2f00", "indirect_branch", &[]),
            ],
        )],
    );
    graph.call_targets = vec![0x1800f1e20];
    graph
}

#[test]
fn a_home_space_save_under_the_callees_home_space_is_a_new_value() {
    // `sub rsp, 0x28` and `add rsp, 0x28`: the callee's home space ends
    // below the save, and XMM0 is passed on as received.
    let clear = run(&home_save("4883ec28", "4883c428"), profile::current());
    let text = clear.decompilation.text();
    println!("{text}");
    assert_eq!(float_issues(&clear), 0, "{text}");
    assert!(text.contains("/* tail call */"), "{text}");
    // `push rbx` and `pop rbx`: the call is made with the stack pointer 8
    // below the entry value, so the callee's home space covers the save.
    let covered = run(&home_save("53", "5b"), profile::current());
    let text = covered.decompilation.text();
    println!("{text}");
    assert_eq!(float_issues(&covered), 1, "{text}");
    assert_eq!(covered.decompilation.status, DecompilationStatus::Partial);
}
