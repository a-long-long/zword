//! Mach-O arm64 cleanup landing pads rendered as routines (semantic
//! profile bit 71).

use super::*;
use crate::analysis::RecordBytes;
use crate::decompile::macho_cleanup::tests::fixture;
use crate::decompile::{DecompilationStatus, pipeline, profile};

/// The fixture's owner: one `ret`, and two cleanup pads. The pad at 0xfc8
/// branches to the pad at 0xfcc, which saves X0 in X19, passes `sp + 16`
/// to a call, and passes X19 to a call that does not return, as the
/// detached traversal's warning says.
fn graph() -> FunctionGraph {
    let mut graph = fixture();
    graph.warnings = vec![
        MACHO_PAD_ENTRY_WARNING.to_owned(),
        format!(
            "{MACHO_DETACHED_WARNING_PREFIX}noreturn: call at 0xfdc to 0x1088: it is the import stub of slot 0x2000, and _Unwind_Resume does not return"
        ),
    ];
    graph
}

/// The fixture as the graph analysis leaves it when the pads' traversal
/// says nothing more: its only warning is the unmodeled entry state.
fn bare() -> FunctionGraph {
    let mut graph = fixture();
    graph.warnings = vec![MACHO_PAD_ENTRY_WARNING.to_owned()];
    graph
}

fn run(graph: &FunctionGraph) -> crate::decompile::Decompilation {
    pipeline::run(graph, &pipeline::Context::current()).decompilation
}

fn run_before(graph: &FunctionGraph) -> crate::decompile::Decompilation {
    let pads = profile::before_call_reads();
    let before = profile::before_landing_pads();
    assert_eq!(pads.id, profile::with_landing_pads(before).id);
    pipeline::run(graph, &pipeline::Context::for_profile(before)).decompilation
}

fn reasons(decompilation: &crate::decompile::Decompilation) -> Vec<&str> {
    decompilation
        .unknowns
        .iter()
        .map(|unknown| unknown.reason.as_str())
        .collect()
}

#[test]
fn only_a_graph_with_the_unmodeled_entry_warning_selects_landing_pads() {
    let mut graph = graph();
    assert!(has_landing_pads(&graph));
    assert!(profile::for_graph(profile::current(), &graph).has_landing_pads());

    graph.warnings.clear();
    assert!(!has_landing_pads(&graph));
    assert!(!profile::for_graph(profile::current(), &graph).has_landing_pads());

    // A catch row (with an action) is not a cleanup pad.
    let mut graph = self::graph();
    for row in &mut graph
        .exception_cleanup
        .as_mut()
        .unwrap()
        .evidence
        .call_sites
    {
        row.action = std::num::NonZeroU64::new(1);
    }
    assert!(!has_landing_pads(&graph));

    let mut graph = self::graph();
    graph.format = "pe".to_owned();
    assert!(!has_landing_pads(&graph));
}

#[test]
fn each_landing_pad_is_a_routine_entered_from_its_lsda_row() {
    let graph = graph();
    let before = run_before(&graph);
    assert_eq!(before.status, DecompilationStatus::Partial);
    assert!(!before.text().contains("landing pad"));

    let now = run(&graph);
    let text = now.text();
    assert_eq!(now.status, DecompilationStatus::Complete, "{text}\n{now:?}");
    assert!(now.unknowns.is_empty(), "{:?}", now.unknowns);
    for (old, new) in before.lines.iter().zip(&now.lines) {
        assert_eq!(old.text, new.text);
    }
    assert!(
        text.contains("// landing pad 0xfc8: cleanup code"),
        "{text}"
    );
    assert!(
        text.contains("// landing pad 0xfcc: cleanup code"),
        "{text}"
    );
    assert!(
        text.contains(
            "// observed: the LSDA at 0x1468 names this landing pad, with no action (cleanup), for the calls in 0xd54..0xd58 (call-site record at file offset 0x146c, bytes 0004f40400)"
        ),
        "{text}"
    );
    assert!(text.contains("// inferred (Itanium C++ ABI, libunwind)"));
    assert!(text.contains("landing_pad_fc8("), "{text}");
    assert!(text.contains("landing_pad_fcc("), "{text}");
    // The pad at 0xfc8 runs into the pad at 0xfcc: its routine takes that
    // code in instead of leaving the transfer out.
    assert!(!text.contains("reaches landing pad"), "{text}");
    let first = text.find("landing_pad_fc8(").unwrap();
    let second = text.find("// landing pad 0xfcc").unwrap();
    assert!(text[first..second].contains("sp + 0x10"), "{text}");
}

/// The text of a function whose table is not followed says so in one line in
/// front (semantic bit 88), and nothing else of it changes. The warnings are
/// spelled out: they are in stored graphs.
#[test]
fn an_exception_table_that_is_not_followed_is_named_in_the_text() {
    for (warning, reason) in [
        (
            "Mach-O typed LSDA personality binding is unverified",
            "it names types of exceptions to catch, and its personality routine is not one that is known from a system library",
        ),
        (
            "Mach-O exception cleanup call-site limit reached",
            "it has more call sites than are followed",
        ),
    ] {
        let mut graph = graph();
        graph.exception_cleanup = None;
        graph.warnings = vec![warning.to_owned()];
        let before = pipeline::run(
            &graph,
            &pipeline::Context::for_profile(profile::before_outputs_027()),
        )
        .decompilation;
        assert!(!before.text().contains("exception"), "{}", before.text());
        let now = run(&graph);
        assert_eq!(
            now.text(),
            format!(
                "// exception table not read: {reason}; the code that runs when an exception is thrown is not shown\n{}",
                before.text()
            )
        );
        assert_eq!(before.status, DecompilationStatus::Partial);
        assert_eq!(now.status, DecompilationStatus::Partial);
        assert_eq!(reasons(&now), reasons(&before));
        // Another reason to be partial says nothing of a table.
        graph.warnings = vec!["Mach-O exception cleanup exceeds remaining graph limits".to_owned()];
        assert!(!run(&graph).text().contains("exception table"));
    }
}

#[test]
fn a_terminal_call_in_a_detached_pad_is_not_a_trap() {
    let mut graph = graph();
    // Only the detached cleanup ends in a call. Both pad entries reach it.
    assert!(!profile::graph_has_terminal_call(&graph));
    let before = run_before(&graph);
    let now = run(&graph);
    assert_eq!(before.status, DecompilationStatus::Partial);
    assert!(!before.text().contains("landing_pad_"));
    assert!(now.text().starts_with(&before.text()));
    assert_eq!(now.status, DecompilationStatus::Complete);
    assert!(!now.text().contains("__trap()"), "{}", now.text());
    let inferred: Vec<_> = now
        .lines
        .iter()
        .filter(|line| line.text.trim() == "__no_fallthrough(); /* inferred after call */")
        .collect();
    assert_eq!(inferred.len(), 2, "{}", now.text());
    for line in inferred {
        assert!(line.source.is_none() && line.call_sites.is_empty());
    }
    let calls: Vec<_> = now
        .lines
        .iter()
        .flat_map(|line| &line.call_sites)
        .filter(|site| site.source.address == 0xfdc)
        .map(|site| site.source.bytes.as_str())
        .collect();
    assert_eq!(calls, ["2b000094", "2b000094"]);

    // A real BRK at the same address still carries its instruction bytes.
    let cleanup = graph.exception_cleanup.as_mut().unwrap();
    let last = &mut cleanup.blocks[1].instructions[4];
    last.bytes = RecordBytes::from_hex("200020d4").unwrap();
    last.flow = "trap".into();
    cleanup
        .evidence
        .call_targets
        .retain(|target| *target != 0x1088);
    graph.warnings.truncate(1);
    let trapped = run(&graph);
    assert!(!trapped.text().contains("__no_fallthrough"));
    let traps: Vec<_> = trapped
        .lines
        .iter()
        .filter(|line| line.text.contains("__trap()"))
        .map(|line| {
            let source = line.source.as_ref().unwrap();
            (source.address, source.bytes.as_str())
        })
        .collect();
    assert_eq!(traps, [(0xfdc, "200020d4"); 2]);
}

#[test]
fn a_landing_pad_that_reads_an_undefined_register_stays_partial() {
    let mut graph = graph();
    // `mov x19, x8` in place of `mov x19, x0`: the unwinder leaves X8
    // undefined at the pad.
    let pad = &mut graph.exception_cleanup.as_mut().unwrap().blocks[1].instructions[0];
    pad.bytes = RecordBytes::from_hex("f30308aa").unwrap();
    let now = run(&graph);
    let text = now.text();
    assert_eq!(now.status, DecompilationStatus::Partial, "{text}");
    assert!(
        reasons(&now).contains(
            &"a landing pad reads x8 before writing it; the unwinder leaves it undefined"
        ),
        "{:?}",
        now.unknowns
    );
}

#[test]
fn a_landing_pad_inherits_only_the_low_half_of_v8() {
    for (store, expected) in [
        ("080000fd", DecompilationStatus::Complete), // str d8, [x0]
        ("0800803d", DecompilationStatus::Partial),  // str q8, [x0]
    ] {
        let mut graph = graph();
        let pad = &mut graph.exception_cleanup.as_mut().unwrap().blocks[1].instructions[1];
        pad.bytes = RecordBytes::from_hex(store).unwrap();
        let now = run(&graph);
        assert_eq!(now.status, expected, "{}\n{:?}", now.text(), now.unknowns);
        if expected == DecompilationStatus::Partial {
            assert!(
                reasons(&now)
                    .iter()
                    .any(|reason| reason.contains("v8") && reason.contains("undefined")),
                "{:?}",
                now.unknowns
            );
        }
    }
}

#[test]
fn a_partial_graph_with_no_other_warning_stays_partial() {
    // The graph is partial and nothing but the modeled entry state says
    // why: an unexplained gap.
    let graph = bare();
    assert!(pad_warnings(&graph).is_empty());
    assert_eq!(run(&graph).status, DecompilationStatus::Partial);
}

#[test]
fn a_traversal_warning_of_the_pads_keeps_the_function_partial() {
    let mut graph = bare();
    graph.warnings.push(format!(
        "{MACHO_DETACHED_WARNING_PREFIX}control flow has unresolved successors"
    ));
    assert_eq!(
        pad_warnings(&graph),
        vec!["control flow has unresolved successors".to_owned()]
    );
    let now = run(&graph);
    assert_eq!(now.status, DecompilationStatus::Partial, "{}", now.text());

    let mut graph = bare();
    graph.exception_cleanup.as_mut().unwrap().evidence.status = AnalysisStatus::Partial;
    assert_eq!(
        pad_warnings(&graph),
        vec!["Mach-O exception cleanup traversal is partial".to_owned()]
    );
    assert_eq!(run(&graph).status, DecompilationStatus::Partial);
}
