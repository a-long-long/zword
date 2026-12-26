//! The emitter's scalar proofs also reach the saved type report.

use crate::arm32::ArmMode;
use crate::decomp_store;
use crate::decompile::calls::CalleeSource;
use crate::decompile::limits::{Budget, WORK_BUDGET};
use crate::decompile::pipeline::{self, Context, Output};
use crate::decompile::system_float_values_tests::graph;
use crate::decompile::{Decompilation, DecompilationStatus, profile};

const MULSD: &[u8] = &[0xf2, 0x0f, 0x59, 0xc1]; // mulsd xmm0, xmm1
const RET: &[u8] = &[0xc3];

fn scalars(output: &Decompilation) -> Vec<(&str, &str)> {
    output
        .library_types
        .iter()
        .flat_map(|report| &report.inferred)
        .filter(|row| row.kind == "parameter" && matches!(row.ty.as_str(), "float" | "double"))
        .map(|row| {
            assert_eq!(row.ty, row.c_type);
            assert_eq!(row.source, "inferred_from_use");
            assert!(row.via.is_empty());
            assert!(
                row.role
                    .contains(if row.name == "arm_d0" { "S0" } else { "SSE" })
            );
            (row.name.as_str(), row.ty.as_str())
        })
        .collect()
}

fn sse(format: &str, body: &[&[u8]]) -> (Output, Output) {
    let graph = graph(format, "x86_64", 0x1000, &[(body, &[])]);
    let before = Context::for_profile(profile::before_scalar_floats());
    (
        pipeline::run(&graph, &before),
        pipeline::run(&graph, &Context::current()),
    )
}

fn thumb(hard_float: bool, instruction: &[u8]) -> (Output, Output) {
    struct Abi(bool);
    impl CalleeSource for Abi {
        fn arm32_vfp_arguments(&self) -> bool {
            self.0
        }
    }
    let mut graph = graph(
        "elf",
        "arm",
        0x8000,
        &[(&[instruction, &[0x70, 0x47]], &[])],
    );
    graph.arm_mode = Some(ArmMode::Thumb);
    let insns = &mut graph.blocks[0].instructions;
    insns[0].successors = vec![0x8004].into();
    insns[1].flow = "return".into();
    let run =
        |profile| pipeline::run_with(&graph, &Context::for_profile(profile), &Abi(hard_float));
    (
        run(profile::before_arm32_call_arguments()),
        run(profile::current()),
    )
}

#[test]
fn scalar_inputs_have_the_header_type_and_follow_the_reprint_profile() {
    for (op, ty) in [(MULSD, "double"), (&[0xf3, 0x0f, 0x59, 0xc1][..], "float")] {
        let (old, new) = sse("elf", &[op, RET]);
        assert!(
            old.decompilation
                .text()
                .contains("uint128_t xmm0, uint128_t xmm1")
        );
        assert!(scalars(&old.decompilation).is_empty());
        assert_eq!(new.decompilation.status, DecompilationStatus::Complete);
        assert!(
            new.decompilation
                .text()
                .contains(&format!("{ty} xmm0, {ty} xmm1"))
        );
        assert_eq!(scalars(&new.decompilation), [("xmm0", ty), ("xmm1", ty)]);
        check_reprints(&new);

        // Reuse the current body and summary with both printers.
        let emitted = new.emitted.as_ref().unwrap();
        for expected in [&old, &new] {
            let (printed, _) = super::emit_recorded(
                &new.ir,
                new.ssa.hir().unwrap(),
                &emitted.calls,
                &emitted.summary,
                expected.profile,
                &[],
                Budget::new(WORK_BUDGET),
                emitted.types.as_ref(),
            )
            .unwrap();
            assert_eq!(printed.decompilation.text(), expected.decompilation.text());
            assert_eq!(
                printed.decompilation.library_types,
                expected.decompilation.library_types
            );
        }
    }
}

const SQUARE: &[u8] = &[0x20, 0xee, 0x00, 0x0a]; // vmul.f32 s0, s0, s0

#[test]
fn only_a_proven_scalar_lane_gets_a_parameter_record() {
    let (old, new) = thumb(true, SQUARE);
    assert!(old.decompilation.text().contains("uint64_t arm_d0"));
    assert!(scalars(&old.decompilation).is_empty());
    assert!(new.decompilation.text().contains("float arm_d0"));
    assert_eq!(scalars(&new.decompilation), [("arm_d0", "float")]);
    check_reprints(&new);
    // The unused floating-point positions between XMM0 and XMM7 are gaps.
    let (_, gaps) = sse("elf", &[&[0xf2, 0x0f, 0x59, 0xc7], RET]); // mulsd xmm0, xmm7
    assert_eq!(
        scalars(&gaps.decompilation),
        [("xmm0", "double"), ("xmm7", "double")]
    );
    // A memory operand and an XMM parameter on System V have no proven
    // relative argument order, even with an exact scalar operation.
    let (_, mixed) = sse("elf", &[&[0xf2, 0x0f, 0x59, 0x07], RET]); // mulsd xmm0, [rdi]
    assert_eq!(mixed.decompilation.status, DecompilationStatus::Partial);
    assert!(scalars(&mixed.decompilation).is_empty());
    // R8 is slot 2 on Microsoft x64. Its use leaves XMM0 and XMM1
    // independently visible in the first two argument positions.
    let (_, whole) = sse("pe", &[MULSD, &[0x41, 0x0f, 0x11, 0x00], RET]); // movups [r8], xmm0
    assert!(
        whole
            .decompilation
            .text()
            .contains("uint128_t xmm0, uint128_t xmm1")
    );
    assert!(scalars(&whole.decompilation).is_empty());
    for (_, rejected) in [
        thumb(false, SQUARE),
        thumb(true, &[0x30, 0xee, 0x20, 0x0a]), // reads S1 too
        sse("elf", &[MULSD, &[0xf3, 0x0f, 0x58, 0xc1], RET]), // mixed precision
    ] {
        assert!(scalars(&rejected.decompilation).is_empty());
    }
}

#[test]
fn saved_scalar_evidence_is_visible_on_the_first_page_of_each_new_pin() -> anyhow::Result<()> {
    let scratch =
        crate::store::Materialization::new(&crate::store::trust::tests::scratch("scalar-inputs"))?;
    let root = scratch.directory();
    let binary = "a".repeat(64);
    let graph_id = "b".repeat(64);
    let (old, new) = sse("pe", &[MULSD, RET]);
    let counts = |out: &Output| out.decompilation.library_types.as_ref().unwrap().counts;
    assert_eq!(counts(&new).parameters, counts(&old).parameters);
    assert_eq!(counts(&new).typed_parameters, counts(&old).typed_parameters);
    let previous = decomp_store::save_output(root, &binary, &graph_id, &old)?;
    let current = decomp_store::save_output(root, &binary, &graph_id, &new)?;
    let compact = decomp_store::save_output_for_sweep(root, &binary, &graph_id, &new, None)?;
    for (pin, expected) in [(current, &new), (compact, &new), (previous, &old)] {
        let page =
            decomp_store::read_decompilation_page(root, &binary, 0x1000, &pin.artifact_id, 0, 1)?;
        assert_eq!(page.lines.len(), 1);
        assert_eq!(page.lines[0].tokens, expected.decompilation.lines[0].tokens);
        assert_eq!(
            page.artifact.library_types,
            expected.decompilation.library_types
        );
        let json = serde_json::to_value(&page)?;
        if expected.profile.has_scalar_floats() {
            let typed = json["library_types"]["inferred"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["name"] == "xmm0")
                .unwrap();
            assert_eq!(typed["type"], "double");
            assert_eq!(typed["kind"], "parameter");
        } else {
            assert!(scalars(&expected.decompilation).is_empty());
        }
    }
    Ok(())
}

fn check_reprints(out: &Output) {
    let emitted = out.emitted.as_ref().unwrap();
    let body = out.ssa.hir().unwrap();
    let direct = super::emit_typed(
        &out.ir,
        body,
        &emitted.calls,
        &emitted.summary,
        out.profile,
        &[],
        Budget::new(WORK_BUDGET),
        emitted.types.as_ref(),
    )
    .unwrap();
    let (recorded, _) = super::emit_recorded(
        &out.ir,
        body,
        &emitted.calls,
        &emitted.summary,
        out.profile,
        &[],
        Budget::new(WORK_BUDGET),
        emitted.types.as_ref(),
    )
    .unwrap();
    assert_eq!(
        direct.decompilation.library_types,
        out.decompilation.library_types
    );
    assert_eq!(
        recorded.decompilation.library_types,
        out.decompilation.library_types
    );
    assert_eq!(
        serde_json::to_value(&direct.decompilation.lines).unwrap(),
        serde_json::to_value(&recorded.decompilation.lines).unwrap()
    );
    // Without the owner's finalized evidence the same body can belong
    // to a split frame. A standalone invocation only prints the body.
    let raw = super::emit(
        &out.ir,
        body,
        &emitted.calls,
        &emitted.summary,
        out.profile,
        &[],
        Budget::new(WORK_BUDGET),
    )
    .unwrap();
    assert!(scalars(&raw.decompilation).is_empty());
}

#[test]
fn late_unwind_owner_evidence_withholds_scalar_arguments() {
    use crate::decompile::confidence::Confidence;
    use crate::decompile::unwind_parts::{PartEvidence, UnwindEntry};
    use std::sync::Arc;

    struct Part(PartEvidence);
    impl CalleeSource for Part {
        fn unwind_entry(&self, entry: u64) -> Option<Arc<UnwindEntry>> {
            Some(Arc::new(UnwindEntry {
                start: entry,
                end: entry + 5,
                record: None,
                record_file_offset: None,
                record_kind: None,
                part: Some(self.0.clone()),
                exceptions: None,
            }))
        }
    }

    for (format, evidence) in [
        (
            "pe",
            PartEvidence::PeChained {
                unwind_info: 0x2000,
                chained_record: 0x2004,
                primary_start: 0x800,
                primary_end: 0x900,
                links: 1,
            },
        ),
        (
            "pe",
            PartEvidence::PeChainUnresolved {
                unwind_data: 0x2000,
            },
        ),
        (
            "elf",
            PartEvidence::ElfMidFrame {
                rule: "CFA is rsp + 32".into(),
                pad_owner: None,
                pad_owner_unread: None,
                branch_owner: None,
                branch_owner_unread: None,
            },
        ),
    ] {
        let graph = graph(format, "x86_64", 0x1000, &[(&[MULSD, RET], &[])]);
        let callee = Part(evidence);
        let context = Context::current();
        let borrowed = pipeline::run_with(&graph, &context, &callee);
        let owned = pipeline::run_owned_with(graph.clone(), &context, &callee);
        let selected = pipeline::run_owned_with_signature(graph, &context, &callee, None);
        for out in [&borrowed, &owned, &selected] {
            assert_eq!(
                out.before_unwind_parts.unwrap().0,
                DecompilationStatus::Complete
            );
            let text = &out.decompilation;
            assert_eq!(text.status, DecompilationStatus::Partial);
            assert_eq!(text.confidence.as_ref().unwrap().min, Confidence::Low);
            assert!(text.text().contains("double xmm0, double xmm1"));
            assert!(scalars(text).is_empty());
            assert_eq!(text.library_types, borrowed.decompilation.library_types);
            check_reprints(out);
        }
    }
}

#[test]
fn scalar_printing_respects_disabled_reporting_layers() {
    let graph = graph("pe", "x86_64", 0x1000, &[(&[MULSD, RET], &[])]);
    for requested in [
        profile::without_library_types(profile::current()),
        profile::without_inferred_types(profile::current()),
    ] {
        let out = pipeline::run(&graph, &Context::for_profile(requested));
        assert!(out.profile.has_scalar_floats());
        assert!(
            out.decompilation
                .text()
                .contains("double xmm0, double xmm1")
        );
        assert!(scalars(&out.decompilation).is_empty());
        if !requested.has_library_types() {
            assert!(out.decompilation.library_types.is_none());
        }
    }
}

#[test]
fn scalar_reports_preserve_conflicts_capacity_and_incomplete_results() {
    use crate::decompile::library_types::{MAX_REPORTED, TypeConflict};

    let (_, mut output) = thumb(true, SQUARE);
    let emitted = output.emitted.as_ref().unwrap();
    let inputs = emitted.types.as_ref().unwrap().scalar_inputs;
    let print = |value: &mut Decompilation| {
        inputs.report(value, &emitted.summary);
    };
    let value = &mut output.decompilation;
    let original = value.library_types.clone();
    print(value);
    assert_eq!(value.library_types, original);
    let report = value.library_types.as_mut().unwrap();
    let row = report.inferred.pop().unwrap();
    report.variables.push(row.clone());
    print(value);
    assert!(scalars(value).is_empty());
    let report = value.library_types.as_mut().unwrap();
    report.variables.clear();
    report.conflicts.push(TypeConflict {
        name: row.name.clone(),
        types: vec!["float".into(), "double".into()],
        via: Vec::new(),
    });
    report.counts.conflicts = 1;
    print(value);
    assert!(scalars(value).is_empty());
    let report = value.library_types.as_mut().unwrap();
    report.conflicts.clear();
    report.counts.conflicts = 0;
    let mut local = row;
    local.kind = "local".into();
    local.name = "v1".into();
    report.inferred.resize(MAX_REPORTED, local);
    let full = value.library_types.clone();
    print(value);
    assert_eq!(value.library_types, full);
    value.library_types = None;
    value.status = DecompilationStatus::Partial;
    print(value);
    assert!(value.library_types.is_none());
}
