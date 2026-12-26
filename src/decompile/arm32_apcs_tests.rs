//! APCS frames and profiling calls of ARM32 ELF code (semantic profile bit
//! 97, `AnalysisProfile::Current`'s APCS analyzer) through the pipeline,
//! over the GCC output in `tests/fixtures/arm32_apcs` (see its README).
//! Expected expressions come from `apcs.c`, `stubs.S` and the reference
//! disassembly next to them, never from zword's output.

use crate::analysis::{
    AnalysisProfile, AnalysisStatus, FunctionGraph, Limits, PROFILING_CALL_WARNING_PREFIX,
    analyze_function_with_profile,
};
use crate::decompile::DecompilationStatus;
use crate::decompile::calls::NoCallees;
use crate::decompile::pipeline::{GraphSideInfo, Output, build_options, native};
use crate::decompile::profile::{self, SemanticProfile};
use crate::image::Image;
use crate::ir::lift_function_for_profile;

const FIXTURES: [(&str, &[u8]); 4] = [
    (
        "apcs-O0",
        include_bytes!("../../tests/fixtures/arm32_apcs/apcs-O0.elf"),
    ),
    (
        "apcs-O2",
        include_bytes!("../../tests/fixtures/arm32_apcs/apcs-O2.elf"),
    ),
    (
        "pg-O0",
        include_bytes!("../../tests/fixtures/arm32_apcs/pg-O0.elf"),
    ),
    (
        "pg-O2",
        include_bytes!("../../tests/fixtures/arm32_apcs/pg-O2.elf"),
    ),
];

/// The functions with an APCS frame that have no jump table: every one
/// is whole under the layer.
const FRAMED: [&str; 8] = [
    "add3",
    "sum_list",
    "many_args",
    "early_out",
    "fill",
    "locals",
    "old_frame",
    "old_profiled",
];

fn open(bytes: &'static [u8]) -> Image {
    Image::open_snapshot_bytes("apcs.elf".as_ref(), bytes.into()).unwrap()
}

fn address(image: &Image, name: &str) -> u64 {
    image
        .function_symbols(1 << 16)
        .unwrap()
        .entries
        .into_values()
        .find(|symbol| symbol.name.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no symbol {name}"))
        .address
}

fn graph(image: &Image, name: &str, analysis: AnalysisProfile) -> FunctionGraph {
    analyze_function_with_profile(
        image,
        address(image, name),
        Limits {
            max_instructions: 4096,
            max_blocks: 512,
        },
        analysis,
        None,
    )
    .unwrap()
}

fn decompile(graph: &FunctionGraph, dispatcher: &'static SemanticProfile) -> Output {
    let profile = profile::for_graph(dispatcher, graph);
    let ir = lift_function_for_profile(graph, profile);
    let side = GraphSideInfo::for_semantics(graph, profile, &NoCallees);
    native(ir, side, profile, &build_options(profile), &NoCallees)
}

/// Every framed function of every fixture is whole under the APCS
/// analyzer and bit 97, with its arguments as the source has them; the
/// analysis and the profile before them leave each one partial, as every
/// earlier build did.
#[test]
fn framed_functions_are_whole_under_the_layer_and_partial_before_it() {
    let mut whole = 0;
    let mut whole_before = 0;
    for (fixture, bytes) in FIXTURES {
        let image = open(bytes);
        for name in FRAMED {
            let at = format!("{fixture} {name}");
            let now = graph(&image, name, AnalysisProfile::Current);
            assert_eq!(now.status, AnalysisStatus::Complete, "{at}");
            let output = decompile(&now, profile::current());
            assert!(output.profile.has_arm32_apcs_frames(), "{at}");
            let text = output.decompilation.text();
            assert_eq!(
                output.decompilation.status,
                DecompilationStatus::Complete,
                "{at}: {text}"
            );
            whole += 1;
            // No frame word is left as a store through the stack pointer,
            // an unknown continuation or an opaque effect, and the
            // profiling call is not printed.
            // Nor is the word the push stores for the PC: no local, no
            // constant, no unknown.
            for gap in [
                "arm_r13 -",
                "__unknown",
                "__opaque",
                "mcount",
                "local_4 =",
                "arm_pc_store",
                "unknown_",
            ] {
                assert!(!text.contains(gap), "{at}: {gap} in {text}");
            }

            let before = graph(&image, name, AnalysisProfile::PreArm32ApcsFrames);
            assert_ne!(before.status, AnalysisStatus::Complete, "{at}");
            assert!(
                !before
                    .warnings
                    .iter()
                    .any(|warning| warning.starts_with(PROFILING_CALL_WARNING_PREFIX)),
                "{at}"
            );
            let old = decompile(&before, profile::before_arm32_apcs_frames());
            assert!(!old.profile.has_arm32_apcs_frames(), "{at}");
            whole_before += usize::from(old.decompilation.status == DecompilationStatus::Complete);
            // A request with the bit selects the same profile for the
            // earlier graph's other words, and the bit alone changes
            // nothing the earlier analysis did not record.
            let asked = decompile(&before, profile::current());
            if !asked.profile.has_arm32_apcs_frames() {
                assert_eq!(asked.profile, old.profile, "{at}");
                assert_eq!(asked.decompilation.text(), old.decompilation.text(), "{at}");
            }
            // The APCS analyzer's graph without the bit is not whole: the
            // frame words are lifted by the bit only.
            let unlifted = decompile(&now, profile::before_arm32_apcs_frames());
            assert_ne!(
                unlifted.decompilation.status,
                DecompilationStatus::Complete,
                "{at}"
            );
        }
    }
    assert_eq!((whole, whole_before), (32, 0));
}

/// The parameters and the frame of the unoptimized functions, where every
/// argument is stored to the frame through FP and read back.
#[test]
fn arguments_and_frame_slots_resolve_through_the_frame_pointer() {
    for (fixture, bytes) in [FIXTURES[0], FIXTURES[2]] {
        let image = open(bytes);
        let text = |name: &str| {
            let output = decompile(
                &graph(&image, name, AnalysisProfile::Current),
                profile::current(),
            );
            format!("{fixture}: {}", output.decompilation.text())
        };
        // int add3(int a, int b, int c) { return a + b * 2 + c * 3; }
        let add3 = text("add3");
        assert!(
            add3.contains("(uint32_t arm_r0, uint32_t arm_r1, uint32_t arm_r2) {"),
            "{add3}"
        );
        assert!(
            add3.contains("arm_r1 << 1") && add3.contains("arm_r2 << 1"),
            "{add3}"
        );
        // int many_args(a, b, c, d, e, f) { return ext_sink(a + e, b + f) + c - d; }
        let many = text("many_args");
        assert!(
            many.contains(
                "(uint32_t arm_r0, uint32_t arm_r1, uint32_t arm_r2, uint32_t arm_r3, \
                 uint32_t stack_0, uint32_t stack_4) {"
            ),
            "{many}"
        );
        assert!(many.contains("+ arm_r2 - arm_r3"), "{many}");
        // int old_frame(int a, int b) { return ext_sink(a, b) + b; }: R4
        // holds b across the call and is reloaded by ldmdb fp.
        let old = text("old_frame");
        assert!(
            old.contains("(uint32_t arm_r0, uint32_t arm_r1) {"),
            "{old}"
        );
        assert!(old.contains("+ arm_r1"), "{old}");
        // int old_profiled(int a, int b) { return a ? a - b : 7; }
        let profiled = text("old_profiled");
        assert!(
            profiled.contains("(uint32_t arm_r0, uint32_t arm_r1) {"),
            "{profiled}"
        );
        assert!(
            profiled.contains("arm_r0 - arm_r1") && profiled.contains("return 7"),
            "{profiled}"
        );
    }
}

/// A profiling call is named by the APCS analyzer from the symbol it
/// calls, in the `-pg` builds and in the hand-written `mov ip, lr; bl
/// mcount`; the arguments pass it untouched.
#[test]
fn profiling_calls_are_named_and_leave_the_arguments() {
    for (fixture, bytes) in FIXTURES {
        let image = open(bytes);
        let profiled = fixture.starts_with("pg-");
        for name in FRAMED {
            let graph = graph(&image, name, AnalysisProfile::Current);
            let named: Vec<_> = graph
                .warnings
                .iter()
                .filter(|warning| warning.starts_with(PROFILING_CALL_WARNING_PREFIX))
                .collect();
            let expected = match name {
                "old_profiled" => Some("mcount,"),
                "old_frame" => None,
                _ if profiled => Some("__gnu_mcount_nc,"),
                _ => None,
            };
            assert_eq!(
                named.len(),
                usize::from(expected.is_some()),
                "{fixture} {name}"
            );
            if let Some(expected) = expected {
                assert!(named[0].contains(expected), "{}", named[0]);
            }
            // A named call is lifted as what the entry does, not as a
            // call: the one call of each of these functions is the
            // profiling call.
            if matches!(name, "add3" | "sum_list" | "fill" | "old_profiled") {
                let profile = profile::for_graph(profile::current(), &graph);
                let ir = lift_function_for_profile(&graph, profile);
                let calls = ir
                    .blocks
                    .iter()
                    .flat_map(|block| &block.instructions)
                    .flat_map(|instruction| &instruction.effects)
                    .filter(|effect| {
                        matches!(
                            effect,
                            crate::ir::Effect::Call { .. } | crate::ir::Effect::AbiCall { .. }
                        )
                    })
                    .count();
                assert_eq!(calls, 0, "{fixture} {name}");
                assert_eq!(ir.opaque_count, 0, "{fixture} {name}");
            }
        }
        // int early_out(int *p, int n): -22 without p, -1 for a negative
        // n, else ext_sink(*p, n) after g_counter += n.
        let output = decompile(
            &graph(&image, "early_out", AnalysisProfile::Current),
            profile::current(),
        );
        let text = output.decompilation.text();
        assert!(
            text.contains("(uint32_t arm_r0, uint32_t arm_r1) {"),
            "{fixture}: {text}"
        );
        assert!(
            text.contains("arm_r0 == 0") && text.contains("0xffffffea"),
            "{fixture}: {text}"
        );
    }
}

/// The switch of `classify` is a table of addresses after `ldrls pc, [pc,
/// r0, lsl #2]`, which no analysis resolves yet: the function stays
/// partial and says so.
#[test]
fn an_unresolved_address_table_stays_partial() {
    for (fixture, bytes) in FIXTURES {
        let image = open(bytes);
        let graph = graph(&image, "classify", AnalysisProfile::Current);
        assert_ne!(graph.status, AnalysisStatus::Complete, "{fixture}");
        let output = decompile(&graph, profile::current());
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Partial,
            "{fixture}"
        );
    }
}

/// ARM32 ELF code without a frame word, a profiling call, a `NOP` hint
/// or a `MOVT` gets under the APCS analyzer the graph it had, and the bit
/// is not selected for it.
#[test]
fn other_arm32_code_keeps_its_graphs_and_profiles() {
    for (bytes, entry) in [
        (
            &include_bytes!("../../tests/fixtures/arm32_modes/cortex-a-uniform.elf")[..],
            0x101bc_u64,
        ),
        (
            &include_bytes!("../../tests/fixtures/arm32_modes/cortex-a.elf")[..],
            0x100a8,
        ),
        (
            &include_bytes!("../../tests/fixtures/arm32_modes/cortex-m.elf")[..],
            0x0800_0038,
        ),
    ] {
        let image = Image::open_snapshot_bytes("other.elf".as_ref(), bytes.into()).unwrap();
        let analyze = |analysis| {
            analyze_function_with_profile(
                &image,
                entry,
                Limits {
                    max_instructions: 4096,
                    max_blocks: 512,
                },
                analysis,
                None,
            )
            .unwrap()
        };
        let now = analyze(AnalysisProfile::Current);
        let before = analyze(AnalysisProfile::PreArm32ApcsFrames);
        assert_eq!(
            serde_json::to_value(&now).unwrap(),
            serde_json::to_value(&before).unwrap(),
            "{entry:#x}"
        );
        let chosen = profile::for_graph(profile::before_outputs_025(), &now);
        assert!(!chosen.has_arm32_apcs_frames(), "{entry:#x}");
        assert_eq!(
            chosen,
            profile::for_graph(profile::before_arm32_apcs_frames(), &now),
            "{entry:#x}"
        );
    }
}

/// `idiom.elf`: a program with a function of its own named `mcount`, and
/// hand-written calls and frame loads that do not stand where the
/// compiler's do (`idiom.c`, `idiom.S`).
const IDIOM: &[u8] = include_bytes!("../../tests/fixtures/arm32_apcs/idiom.elf");

fn profiling_warnings(graph: &FunctionGraph) -> usize {
    graph
        .warnings
        .iter()
        .filter(|warning| warning.starts_with(PROFILING_CALL_WARNING_PREFIX))
        .count()
}

/// The calls of the lift of `graph` under the profile chosen for it.
fn lifted_calls(graph: &FunctionGraph) -> usize {
    let profile = profile::for_graph(profile::current(), graph);
    lift_function_for_profile(graph, profile)
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .flat_map(|instruction| &instruction.effects)
        .filter(|effect| {
            matches!(
                effect,
                crate::ir::Effect::Call { .. } | crate::ir::Effect::AbiCall { .. }
            )
        })
        .count()
}

/// `int counts(struct list *l, int k) { int s = ext_sink(k, 1); return s +
/// mcount(l); }`: the program's own `mcount` is called after another call,
/// where no compiler puts the profiling call. It stays a call, with the
/// list as its argument.
#[test]
fn a_function_of_the_program_named_mcount_keeps_its_call_and_argument() {
    let image = open(IDIOM);
    let graph = graph(&image, "counts", AnalysisProfile::Current);
    assert_eq!(graph.status, AnalysisStatus::Complete);
    assert_eq!(profiling_warnings(&graph), 0, "{:?}", graph.warnings);
    assert_eq!(lifted_calls(&graph), 2);
    let output = decompile(&graph, profile::current());
    let text = output.decompilation.text();
    assert_eq!(
        output.decompilation.status,
        DecompilationStatus::Complete,
        "{text}"
    );
    // mcount is at 0x10000 (no callee names in this test); l is the first
    // parameter.
    assert_eq!(address(&image, "mcount"), 0x10000);
    assert!(text.contains("sub_10000(arm_r0"), "{text}");
    // The same holds for `__gnu_mcount_nc` without `push {lr}` before it.
    let bare = self::graph(&image, "bare_nc", AnalysisProfile::Current);
    assert_eq!(profiling_warnings(&bare), 0, "{:?}", bare.warnings);
    assert_eq!(lifted_calls(&bare), 1);
    // And the idiom itself, in the same image, is named.
    let named = self::graph(&image, "with_nc", AnalysisProfile::Current);
    assert_eq!(profiling_warnings(&named), 1, "{:?}", named.warnings);
    assert_eq!(lifted_calls(&named), 0);
    let output = decompile(&named, profile::current());
    assert_eq!(
        output.decompilation.status,
        DecompilationStatus::Complete,
        "{}",
        output.decompilation.text()
    );
}

/// `blne mcount` as the first call of the entry block, and `blne
/// __gnu_mcount_nc` after `push {lr}`: a call with a condition is no
/// profiling call, and is not lifted as one that always runs. Before the
/// 0.2.5 outputs (bit 60) it is not modeled, and says so. With them the
/// first is an ordinary call, alone in a block that a branch on its
/// condition guards; the second, whose callee pops the pushed word, is not
/// modeled still.
#[test]
fn a_conditional_call_to_a_profiling_entry_is_no_profiling_call() {
    let image = open(IDIOM);
    for name in ["cond_plain", "cond_nc"] {
        let graph = graph(&image, name, AnalysisProfile::Current);
        assert_eq!(
            profiling_warnings(&graph),
            0,
            "{name}: {:?}",
            graph.warnings
        );
        let earlier = profile::before_outputs_025();
        let ir = lift_function_for_profile(&graph, profile::for_graph(earlier, &graph));
        let call = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| instruction.bytes.as_str().ends_with("1b"))
            .unwrap_or_else(|| panic!("{name}: no blne"));
        // The conditional call is what it is without the layer: not
        // modeled, and said so.
        assert_ne!(call.status, crate::ir::LiftStatus::Exact, "{name}");
        let profile = profile::for_graph(profile::current(), &graph);
        let ir = lift_function_for_profile(&graph, profile);
        let is_call = |instruction: &crate::ir::InstructionIr| {
            instruction.effects.iter().any(|effect| {
                matches!(
                    effect,
                    crate::ir::Effect::Call { .. } | crate::ir::Effect::AbiCall { .. }
                )
            })
        };
        if name == "cond_nc" {
            assert!(
                !ir.blocks
                    .iter()
                    .flat_map(|block| &block.instructions)
                    .any(is_call)
            );
            let output = decompile(&graph, profile::current());
            assert_eq!(output.decompilation.status, DecompilationStatus::Partial);
            continue;
        }
        let calls: Vec<_> = ir
            .blocks
            .iter()
            .filter(|block| block.instructions.iter().any(is_call))
            .collect();
        assert_eq!(calls.len(), 1, "{name}");
        assert_eq!(calls[0].instructions.len(), 1, "{name}");
        assert_ne!(calls[0].start, ir.entry, "{name}");
        let guard = ir
            .blocks
            .iter()
            .find(|block| block.successors.contains(&calls[0].start))
            .unwrap_or_else(|| panic!("{name}: no guard"));
        assert_eq!(guard.successors.len(), 2, "{name}");
        assert!(
            matches!(
                guard.instructions.last().unwrap().effects[..],
                // `beq` around `blne`.
                [crate::ir::Effect::Arm32Branch {
                    condition: crate::ir::Arm32Condition::Nzcv { code: 0 },
                    ..
                }]
            ),
            "{name}"
        );
        let output = decompile(&graph, earlier);
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Partial,
            "{name}: {}",
            output.decompilation.text()
        );
    }
}

/// `ldr r0, [fp]` after the frame push reads the word the push stored for
/// the PC: an unknown of the push, not the memory of before it and not a
/// constant; the function is partial and says so.
#[test]
fn the_pc_word_of_a_frame_push_reads_back_unknown() {
    let image = open(IDIOM);
    let graph = graph(&image, "reads_pc_word", AnalysisProfile::Current);
    assert_eq!(graph.status, AnalysisStatus::Complete);
    let output = decompile(&graph, profile::current());
    let text = output.decompilation.text();
    assert_eq!(
        output.decompilation.status,
        DecompilationStatus::Partial,
        "{text}"
    );
    // The push is at 0x100f4.
    assert!(text.contains("unknown_arm_pc_store_100f4"), "{text}");
    assert!(!text.contains("arm_r13 - 4"), "{text}");
    assert!(
        !text.contains("0x100f") && !text.contains("0x1010"),
        "{text}"
    );
}

/// A profiling entry may change IP, and the older one LR: a store of
/// either after the call stores an unknown, where the registers of the
/// call's arguments are as they were (`with_nc` above).
#[test]
fn registers_a_profiling_entry_may_change_are_unknown_after_it() {
    let image = open(IDIOM);
    for (name, unknown) in [
        ("reads_ip", "unknown_arm_r12_"),
        ("reads_lr", "unknown_arm_r14_"),
    ] {
        let graph = graph(&image, name, AnalysisProfile::Current);
        assert_eq!(
            profiling_warnings(&graph),
            1,
            "{name}: {:?}",
            graph.warnings
        );
        let output = decompile(&graph, profile::current());
        let text = output.decompilation.text();
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Partial,
            "{name}: {text}"
        );
        assert!(text.contains(unknown), "{name}: {text}");
        assert!(text.contains("*(uint32_t*)arm_r0 ="), "{name}: {text}");
    }
}

/// A load of FP, SP and the PC, or of FP, SP and LR, in a function that
/// pushed no frame is not trusted from the word alone: the graph and the
/// text are what they were before the APCS analyzer and the layer.
#[test]
fn a_frame_load_without_a_frame_push_is_as_it_was() {
    let image = open(IDIOM);
    for name in ["bare_return", "bare_restore"] {
        let now = graph(&image, name, AnalysisProfile::Current);
        let before = graph(&image, name, AnalysisProfile::PreArm32ApcsFrames);
        assert_eq!(
            serde_json::to_value(&now).unwrap(),
            serde_json::to_value(&before).unwrap(),
            "{name}"
        );
        let output = decompile(&now, profile::current());
        let old = decompile(&before, profile::before_arm32_apcs_frames());
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Partial,
            "{name}"
        );
        assert_eq!(
            output.decompilation.text(),
            old.decompilation.text(),
            "{name}"
        );
    }
    // `ldm sp, {fp, sp, pc}` without a frame is no return.
    let bare = graph(&image, "bare_return", AnalysisProfile::Current);
    assert_ne!(bare.status, AnalysisStatus::Complete);
    assert!(
        bare.blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .all(|record| record.flow != "return")
    );
}
