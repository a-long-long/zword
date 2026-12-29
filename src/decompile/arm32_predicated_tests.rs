//! A32 loads, stores and calls under a condition, `BX` through a register
//! and `STRD` (`arm32_ir::predicated`, semantic profile bit 60) through the
//! pipeline, over `tests/fixtures/arm32_predicated` (see its README, which
//! says how the same text is executed against the instructions).
//! Expected values come from `forms.S` and the Arm ARM, never from zword's
//! output.

use crate::analysis::{AnalysisProfile, FunctionGraph, Limits, analyze_function_with_profile};
use crate::decompile::DecompilationStatus;
use crate::decompile::calls::NoCallees;
use crate::decompile::emit::tests::{check_citations, check_traces};
use crate::decompile::eval::{self, Event, Exit};
use crate::decompile::pipeline::{GraphSideInfo, Output, build_options, native};
use crate::decompile::profile::{self, PassSet, SemanticProfile};
use crate::image::Image;
use crate::ir::{Effect, FunctionIr, LiftStatus, lift_function_for_profile};

const FORMS: &[u8] = include_bytes!("../../tests/fixtures/arm32_predicated/forms.elf");
const WAYS: &[u8] = include_bytes!("../../tests/fixtures/arm32_predicated/ways.elf");

/// The functions the layer makes whole.
const WHOLE: [&str; 26] = [
    "p_ldr",
    "p_ldr_null",
    "p_ldrb_post",
    "p_ldrh_pre",
    "p_ldr_scaled",
    "p_str",
    "p_str_post",
    "p_str_pre",
    "p_strb",
    "p_strh",
    "p_conds",
    "p_both",
    "p_chain",
    "p_subs",
    "p_ldrd",
    "p_strd",
    "p_strd_wb",
    "p_ldm",
    "p_stm",
    "p_loop",
    "p_pop",
    "strd_near",
    "strd_pre",
    "strd_over",
    "c_call",
    "t_call",
];

/// The functions the layer has nothing to say about.
const UNTOUCHED: [&str; 5] = ["p_ret", "ldrd_base", "n_overlap", "n_overlap_ne", "n_thumb"];

fn graph(name: &str) -> FunctionGraph {
    graph_in(FORMS, name)
}

/// The graph of the function `name` of the image `file`.
pub(super) fn graph_in(file: &'static [u8], name: &str) -> FunctionGraph {
    let image = Image::open_snapshot_bytes("forms.elf".as_ref(), file.into()).unwrap();
    let address = image
        .function_symbols(1 << 16)
        .unwrap()
        .entries
        .into_values()
        .find(|symbol| symbol.name.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no symbol {name}"))
        .address;
    analyze_function_with_profile(
        &image,
        address,
        Limits {
            max_instructions: 4096,
            max_blocks: 512,
        },
        AnalysisProfile::Current,
        None,
    )
    .unwrap()
}

pub(super) fn decompile(
    graph: &FunctionGraph,
    dispatcher: &'static SemanticProfile,
) -> (FunctionIr, Output) {
    let profile = profile::for_graph(dispatcher, graph);
    let ir = lift_function_for_profile(graph, profile);
    let side = GraphSideInfo::for_semantics(graph, profile, &NoCallees);
    let output = native(
        ir.clone(),
        side,
        profile,
        &build_options(profile),
        &NoCallees,
    );
    (ir, output)
}

fn now(name: &str) -> (FunctionIr, Output) {
    decompile(&graph(name), profile::current())
}

fn text(name: &str) -> String {
    now(name).1.decompilation.text()
}

fn assert_text(name: &str, expected: &[&str], absent: &[&str]) {
    let text = text(name);
    for expected in expected {
        assert!(text.contains(expected), "{name}: no {expected} in {text}");
    }
    for absent in absent {
        assert!(!text.contains(absent), "{name}: {absent} in {text}");
    }
}

/// Every form is whole under the layer and partial before it, says what
/// its IR does on every seed, and cites every instruction.
#[test]
fn the_forms_are_whole_under_the_layer_and_partial_before_it() {
    for name in WHOLE {
        let graph = graph(name);
        let (ir, output) = decompile(&graph, profile::current());
        let text = output.decompilation.text();
        assert!(output.profile.has_arm32_predicated_effects(), "{name}");
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Complete,
            "{name}: {text}"
        );
        assert!(
            !text.contains("__opaque") && !text.contains("unknown_"),
            "{name}: {text}"
        );
        assert_eq!(check_traces(name, &ir, &output), 6, "{name}");
        check_citations(name, &output);
        // The split adds blocks, not instructions of its own to count.
        assert_eq!(
            ir.exact_count + ir.partial_count + ir.opaque_count,
            graph
                .blocks
                .iter()
                .map(|block| block.instructions.len())
                .sum::<usize>(),
            "{name}"
        );

        let (_, before) = decompile(&graph, profile::before_outputs_025());
        assert!(!before.profile.has_arm32_predicated_effects(), "{name}");
        assert_eq!(
            before.decompilation.status,
            DecompilationStatus::Partial,
            "{name}"
        );
        // The later outputs of bit 88 stand over the layer.
        assert_eq!(
            output.profile.id ^ before.profile.id,
            (1 << 60) | (1 << 88),
            "{name}"
        );
        assert_eq!(
            output.profile.passes,
            before
                .profile
                .passes
                .union(PassSet::ARM32_PREDICATED_EFFECTS)
                .union(PassSet::SHARED_RESULTS)
                .union(PassSet::WIN64_DECLARED_FLOATS)
                .union(PassSet::WIN64_XMM0_JOINS)
                .union(PassSet::SHOWN_STORES)
                .union(PassSet::FRAMEWORK_IMPORTS)
                .union(PassSet::ARM32_IMPORT_STUBS)
                .union(PassSet::OUTPUTS_025_LATER)
                .union(PassSet::OUTPUTS_027),
            "{name}"
        );
    }
}

/// `VLDR` and `VSTR` under a condition print a guarded load and store. The
/// one reason left is the rule every VFP load follows, with a condition or
/// without: the register it leaves could be a floating-point result.
#[test]
fn predicated_vfp_transfers_have_no_unmodeled_effect() {
    for name in ["v_move", "v_moved", "v_keep"] {
        let (ir, output) = now(name);
        let text = output.decompilation.text();
        assert!(!text.contains("__opaque"), "{name}: {text}");
        assert_eq!((ir.partial_count, ir.opaque_count), (0, 0), "{name}");
        assert_eq!(check_traces(name, &ir, &output), 6, "{name}");
        let reasons: Vec<_> = output
            .decompilation
            .unknowns
            .iter()
            .map(|unknown| unknown.reason.as_str())
            .collect();
        assert_eq!(
            reasons,
            ["floating-point return value is not rendered"],
            "{name}: {text}"
        );
    }
    assert_text(
        "v_move",
        &["if (arm_r1 != 0) *(uint32_t*)(arm_r0 + 0xc) = *(uint32_t*)(arm_r0 + 4);"],
        &[],
    );
}

/// Code without one of the forms, a predicated return, the UNPREDICTABLE
/// write-back forms and Thumb code keep their IR, and all but the predicated
/// return and the Thumb code their text. `ldrd_base` stores the word it leaves
/// in R0, and the assumptions say so.
#[test]
fn other_code_keeps_its_ir_and_text() {
    for name in UNTOUCHED {
        let graph = graph(name);
        let (ir, output) = decompile(&graph, profile::current());
        let (old_ir, old) = decompile(&graph, profile::before_outputs_025());
        assert_eq!(
            *output.profile,
            profile::with_outputs_027(profile::with_outputs_025(old.profile)),
            "{name}"
        );
        assert_eq!(
            serde_json::to_value(&ir).unwrap(),
            serde_json::to_value(&old_ir).unwrap(),
            "{name}"
        );
        // It printed an empty `void` body, complete, until 0.2.5.
        if name == "p_ret" {
            assert!(old.decompilation.text().contains("void "), "{name}");
            let text = output.decompilation.text();
            assert!(text.contains("return arm_r0;") && text.contains("return arm_r2;"));
            continue;
        }
        // `mov r0, r2` is a result, also where R2 is not known behind the
        // predicated load. It was dropped without a word until 0.2.7.
        if name == "n_thumb" {
            let expected = (old.decompilation.text())
                .replace("void ", "uint32_t ")
                .replace("\n}", "\n    return unknown_arm_r2_10300;\n}");
            assert_eq!(output.decompilation.text(), expected, "{name}");
            assert_eq!(output.decompilation.status, DecompilationStatus::Partial);
            continue;
        }
        let text = output.decompilation.text();
        let body = text.strip_prefix(
            "// assumes: the result is a value that the code itself reads and left in arm_r0: nothing shows that it is for the caller\n",
        );
        assert_eq!(body.is_some(), name == "ldrd_base", "{name}: {text}");
        assert_eq!(body.unwrap_or(&text), old.decompilation.text(), "{name}");
    }
    // Stores of a register the same instruction moves conflict for real.
    for name in ["n_overlap", "n_overlap_ne"] {
        assert_eq!(
            now(name).1.decompilation.status,
            DecompilationStatus::Partial,
            "{name}"
        );
    }
    // `bx lr` and `bxne lr` are returns.
    assert_text("p_ret", &[], &["tail call", "__jump"]);
}

type Oracle = fn(u32, u32, u32, u32) -> (bool, Vec<(u32, u16, u32)>);

/// A failed condition writes no memory and moves no base; a holding one
/// stores the old values at the addresses of the Arm ARM. Each oracle gets
/// R0 to R3 and gives whether the condition holds and the stores in order.
#[test]
fn effects_run_only_under_their_condition() {
    let rows: [(&str, Oracle); 6] = [
        // strbgt r3, [r0, #5]
        ("p_strb", |p, a, b, c| {
            let holds = a as i32 > b as i32;
            (
                holds,
                holds
                    .then_some((p.wrapping_add(5), 8, c & 0xff))
                    .into_iter()
                    .collect(),
            )
        }),
        // strhle r3, [r0, #-6]
        ("p_strh", |p, a, b, c| {
            let holds = a as i32 <= b as i32;
            (
                holds,
                holds
                    .then_some((p.wrapping_sub(6), 16, c & 0xffff))
                    .into_iter()
                    .collect(),
            )
        }),
        // strcs r3, [r0], #8; str r2, [r0, #4]
        ("p_str_post", |p, a, b, c| {
            let holds = a >= b;
            let mut stores = Vec::new();
            if holds {
                stores.push((p, 32, c));
            }
            stores.push((p.wrapping_add(if holds { 12 } else { 4 }), 32, b));
            (holds, stores)
        }),
        // strvs r3, [r0, #-8]!; str r2, [r0, #4]
        ("p_str_pre", |p, a, b, c| {
            let holds = (a as i32).overflowing_sub(b as i32).1;
            let mut stores = Vec::new();
            if holds {
                stores.push((p.wrapping_sub(8), 32, c));
            }
            let base = if holds { p.wrapping_sub(8) } else { p };
            stores.push((base.wrapping_add(4), 32, b));
            (holds, stores)
        }),
        // mov r1, #0; str r1, [r0, #8]; strd r2, r3, [r0]; str r1, [r0, #12]
        ("strd_near", |p, _, b, c| {
            (
                true,
                vec![
                    (p.wrapping_add(8), 32, 0),
                    (p, 32, b),
                    (p.wrapping_add(4), 32, c),
                    (p.wrapping_add(12), 32, 0),
                ],
            )
        }),
        // strd r2, r3, [r0]; str r1, [r0, #4]
        ("strd_over", |p, a, b, c| {
            (
                true,
                vec![
                    (p, 32, b),
                    (p.wrapping_add(4), 32, c),
                    (p.wrapping_add(4), 32, a),
                ],
            )
        }),
    ];
    for (name, oracle) in rows {
        let (ir, _) = now(name);
        let mut held = [0; 2];
        for seed in 0..64 {
            let register = |n: u32| eval::initial_register(seed, &format!("arm_r{n}")) as u32;
            let (holds, expected) = oracle(register(0), register(1), register(2), register(3));
            held[usize::from(holds)] += 1;
            let trace = eval::run_ir(&ir, seed, 64).unwrap();
            assert!(matches!(trace.exit, Exit::Return { .. }), "{name} {seed}");
            let stores: Vec<_> = trace
                .events
                .iter()
                .map(|event| match event {
                    Event::Store {
                        address,
                        bits,
                        value,
                    } => (*address as u32, *bits, value.unwrap() as u32),
                    other => panic!("{name} {seed}: {other:?}"),
                })
                .collect();
            assert_eq!(stores, expected, "{name} seed {seed}");
        }
        if !name.starts_with("strd") {
            assert!(held.iter().all(|&count| count > 0), "{name}: {held:?}");
        }
    }
}

/// Every memory read of a predicated load stands in a block only the
/// holding condition reaches: no value select reads memory.
#[test]
fn a_predicated_load_is_behind_a_branch() {
    for name in ["p_ldr", "p_ldr_null", "p_ldrd", "v_move", "p_ldm"] {
        let (ir, output) = now(name);
        assert!(ir.blocks.len() >= 3, "{name}");
        let branches = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .filter(|instruction| {
                instruction.status == LiftStatus::Exact
                    && matches!(instruction.effects[..], [Effect::Arm32Branch { .. }])
            })
            .count();
        assert_eq!(branches, 1, "{name}: one run, one branch");
        let text = output.decompilation.text();
        assert!(!text.contains("__select"), "{name}: {text}");
    }
    // The old value survives.
    assert_text(
        "p_ldr",
        &[
            "if (arm_r1 == 0) return arm_r2;",
            "return *(uint32_t*)arm_r0;",
        ],
        &[],
    );
    assert_text(
        "p_str",
        &["if (arm_r1 != 0) *(uint32_t*)(arm_r0 + 4) = arm_r2;"],
        &[],
    );
}

/// A branch right behind a run asks the same question, or the inverse one:
/// each side goes on where it leads, and nothing asks twice. In the near
/// misses the flags or the condition are others, or the branch leads to one
/// place, and it stays behind both sides. `strgt r3, [r0]` stands in front of
/// each; the oracles are read off `ways.S`.
#[test]
fn a_branch_behind_a_run_on_its_condition_is_answered() {
    // The store of the run, then the one of the way the branch goes.
    fn stores(run: Option<(u32, u32)>, taken: bool, [p, a, b]: [u32; 3]) -> Vec<(u32, u16, u32)> {
        let way = if taken {
            (p.wrapping_add(8), b)
        } else {
            (p.wrapping_add(4), a)
        };
        let all = run.into_iter().chain([way]);
        all.map(|(address, value)| (address, 32, value)).collect()
    }
    let rows: [(&str, usize, Oracle); 10] = [
        ("b_other", 1, |p, a, b, c| {
            let holds = a as i32 > b as i32;
            (holds, stores(holds.then_some((p, c)), !holds, [p, a, b]))
        }),
        ("b_same", 1, |p, a, b, c| {
            let holds = a as i32 > b as i32;
            (holds, stores(holds.then_some((p, c)), holds, [p, a, b]))
        }),
        ("b_both_other", 1, |p, a, b, c| {
            let holds = a as i32 > b as i32;
            let run = if holds { p } else { p.wrapping_add(12) };
            (holds, stores(Some((run, c)), !holds, [p, a, b]))
        }),
        ("b_both_same", 1, |p, a, b, c| {
            let holds = a as i32 > b as i32;
            let run = if holds { p } else { p.wrapping_add(12) };
            (holds, stores(Some((run, c)), holds, [p, a, b]))
        }),
        ("b_loop", 1, |p, a, b, c| {
            let count = a & 7;
            let at = |index: u32| p.wrapping_add(4 * index);
            let mut all: Vec<_> = (0..count).map(|index| (at(index), 32, c)).collect();
            all.push((at(count), 32, b));
            (count > 0, all)
        }),
        ("b_return", 1, |p, a, b, c| {
            let holds = a as i32 > b as i32;
            let store = if holds {
                (p, 32, c)
            } else {
                (p.wrapping_add(8), 32, b)
            };
            (holds, vec![store])
        }),
        ("n_flags", 2, |p, a, b, c| {
            let holds = a as i32 > b as i32;
            let taken = !(holds && b as i32 > c as i32);
            (holds, stores(holds.then_some((p, c)), taken, [p, a, b]))
        }),
        ("n_later", 2, |p, a, b, c| {
            let holds = a as i32 > b as i32;
            let taken = c as i32 <= b as i32;
            (holds, stores(holds.then_some((p, c)), taken, [p, a, b]))
        }),
        ("n_question", 2, |p, a, b, c| {
            let holds = a as i32 > b as i32;
            (holds, stores(holds.then_some((p, c)), a > b, [p, a, b]))
        }),
        ("n_next", 2, |p, a, b, c| {
            let holds = a as i32 > b as i32;
            let mut all = vec![(p.wrapping_add(8), 32, b)];
            if holds {
                all.insert(0, (p, 32, c));
            }
            (holds, all)
        }),
    ];
    for (name, questions, expected) in rows {
        let graph = graph_in(WAYS, name);
        let (ir, output) = decompile(&graph, profile::current());
        let text = output.decompilation.text();
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Complete,
            "{name}: {text}"
        );
        let asked = ir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .filter(|instruction| matches!(instruction.effects[..], [Effect::Arm32Branch { .. }]))
            .count();
        assert_eq!(asked, questions, "{name}: {text}");
        assert_eq!(check_traces(name, &ir, &output), 6, "{name}");
        check_citations(name, &output);
        // Each instruction of the graph is there once, beside the branch in
        // front of the run.
        for record in graph.blocks.iter().flat_map(|block| &block.instructions) {
            let code = ir.blocks.iter().flat_map(|block| &block.instructions);
            let own = code.filter(|own| own.address == record.address && own.size == record.size);
            assert_eq!(own.count(), 1, "{name}: {:x}", record.address);
        }

        let mut held = [0; 2];
        for seed in 0..64 {
            let register = |n: u32| eval::initial_register(seed, &format!("arm_r{n}")) as u32;
            let (holds, expected) = expected(register(0), register(1), register(2), register(3));
            held[usize::from(holds)] += 1;
            let trace = eval::run_ir(&ir, seed, 256).unwrap();
            assert!(matches!(trace.exit, Exit::Return { .. }), "{name} {seed}");
            let stores: Vec<_> = trace
                .events
                .iter()
                .map(|event| match event {
                    Event::Store {
                        address,
                        bits,
                        value,
                    } => (*address as u32, *bits, value.unwrap() as u32),
                    other => panic!("{name} {seed}: {other:?}"),
                })
                .collect();
            assert_eq!(stores, expected, "{name} seed {seed}");
        }
        assert!(held.iter().all(|&count| count > 0), "{name}: {held:?}");
    }

    // The flags behind a call are the callee's, so the branch asks them.
    let (ir, output) = decompile(&graph_in(WAYS, "n_call"), profile::current());
    let text = output.decompilation.text();
    assert!(text.contains("unknown_nzcv"), "{text}");
    assert!(check_traces("n_call", &ir, &output) > 0);
}

/// `strd` is two stores of its own next to its neighbours.
#[test]
fn a_pair_store_does_not_conflict_with_its_neighbours() {
    assert_text(
        "strd_near",
        &[
            "*(uint32_t*)(arm_r0 + 8) = 0;",
            "*(uint32_t*)arm_r0 = arm_r2;",
            "*(uint32_t*)(arm_r0 + 4) = arm_r3;",
            "*(uint32_t*)(arm_r0 + 0xc) = 0;",
        ],
        &["conflicting"],
    );
    // Two stores of one instruction conflict as they did: the layer lifts
    // the pair as one store and changes no rule about writes.
    let (_, before) = decompile(&graph("strd_near"), profile::before_outputs_025());
    let text = before.decompilation.text();
    assert!(text.contains("conflicting writes"), "{text}");
}

/// `bx r2` with the return address and the stack of the entry is a tail
/// call. A call made by hand and a return through IP are not, and stay
/// partial.
#[test]
fn only_a_branch_that_leaves_the_frame_is_a_tail_call() {
    assert_text(
        "t_call",
        &["/* tail call */", "return ", "arm_r0"],
        &["__jump"],
    );
    for name in ["n_linked", "n_return"] {
        let (_, output) = now(name);
        let text = output.decompilation.text();
        assert!(!text.contains("tail call"), "{name}: {text}");
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Partial,
            "{name}: {text}"
        );
    }
}

/// A call under a condition runs in its block; the instruction after it
/// with the same condition reads the flags the callee left, which are not
/// known.
#[test]
fn a_conditional_call_leaves_the_flags_to_its_callee() {
    assert_text("c_call", &["if (arm_r1 == 0)", "(arm_r2)"], &["__opaque"]);
    let (ir, output) = now("c_after");
    let text = output.decompilation.text();
    assert_eq!(
        output.decompilation.status,
        DecompilationStatus::Partial,
        "{text}"
    );
    assert!(text.contains("unknown_nzcv"), "{text}");
    assert!(check_traces("c_after", &ir, &output) > 0);
}
