//! AArch64 LDG is a decoded fall-through even under the older profile.
use super::*;
use crate::decompile::calls::NoCallees;
use crate::decompile::hir::{IntrinsicDef, IssueKind, Op};
use crate::decompile::origin::Basis;
use crate::decompile::pipeline::{self, Context};
use crate::decompile::{DecompilationStatus, profile};
use crate::ssa::Variable;

const PC: u64 = 0x1000;

fn graph(words: &[u32]) -> FunctionGraph {
    let mut g = arm64e_x1_tests::graph(words[0], PC, "next");
    let insns = &mut g.blocks[0].instructions;
    for &word in &words[1..] {
        let at = PC + 4 * insns.len() as u64;
        insns.extend(
            arm64e_x1_tests::graph(word, at, "next")
                .blocks
                .remove(0)
                .instructions,
        );
    }
    let at = PC + 4 * insns.len() as u64;
    let mut ret = arm64e_x1_tests::graph(0xd65f_03c0, at, "return");
    ret.blocks[0].instructions[0].successors.clear();
    insns.extend(ret.blocks.remove(0).instructions);
    g.instruction_count = insns.len();
    g
}

#[test]
fn ldg_fields_and_signed_granule_offsets_keep_prior_graph_flow() {
    let prior = profile::before_aarch64_ldg();
    let request = profile::with_aarch64_ldg(prior);
    // Same-register cases, offset extremes, separate operands and XZR.
    for (word, base, dest, displacement) in [
        (0xd960_0129, "x9", Some("x9"), 0),
        (0xd960_01ce, "x14", Some("x14"), 0),
        (0xd960_02f7, "x23", Some("x23"), 0),
        (0xd960_1020, "x1", Some("x0"), 16),
        (0xd97f_f020, "x1", Some("x0"), -16),
        (0xd970_03fe, "sp", Some("x30"), -4096),
        (0xd96f_f3df, "x30", None, 4080),
        (0xd960_03ff, "sp", None, 0),
    ] {
        let g = graph(&[word]);
        assert!(graph_has_aarch64_ldg(&g, request.ir_schema));
        let old = profile::for_graph(prior, &g);
        let new = profile::for_graph(request, &g);
        assert!(!old.has_aarch64_ldg() && new.has_aarch64_ldg());
        for (dispatcher, selected) in [(prior, old), (request, new)] {
            assert_eq!(
                profile::for_graph_with_callees(dispatcher, &g, &NoCallees),
                selected
            );
        }
        let before = lift_function_for_profile(&g, old);
        let after = lift_function_for_profile(&g, new);
        let was = &before.blocks[0].instructions[0];
        let now = &after.blocks[0].instructions[0];
        assert_eq!(was.status, LiftStatus::Opaque);
        assert_eq!(now.status, LiftStatus::Partial);
        assert_eq!(was.bytes, now.bytes);
        assert_eq!(
            (before.opaque_count, after.opaque_count, after.partial_count),
            (1, 0, 1)
        );
        assert_eq!(
            serde_json::to_vec(&before.blocks[0].instructions[1..]).unwrap(),
            serde_json::to_vec(&after.blocks[0].instructions[1..]).unwrap()
        );
        assert!(aarch64_ldg_partial(now));
        let [
            Effect::Aarch64LoadTag {
                base: rn,
                offset,
                destination,
            },
        ] = now.effects.as_slice()
        else {
            panic!("{now:?}");
        };
        assert_eq!((rn.root.as_str(), rn.bits, rn.low_bit), (base, 64, 0));
        assert_eq!(destination.as_ref().map(|r| r.root.as_str()), dest);
        assert_eq!(*offset, displacement);
        let mut malformed = now.clone();
        malformed.bytes = "00000000".into();
        assert!(!aarch64_ldg_partial(&malformed));
        malformed.bytes = now.bytes.clone();
        malformed.status = LiftStatus::Exact;
        assert!(!aarch64_ldg_partial(&malformed));
    }
}

#[test]
fn ldg_refuses_neighbors_other_formats_and_broken_fallthrough() {
    let old = profile::before_aarch64_ldg();
    let new = profile::with_aarch64_ldg(old);
    let check = |g: &FunctionGraph| {
        assert!(!graph_has_aarch64_ldg(g, new.ir_schema));
        assert_eq!(profile::for_graph(new, g), profile::for_graph(old, g));
        let a = lift_function_for_profile(g, old);
        let b = lift_function_for_profile(g, new);
        assert_eq!(
            serde_json::to_vec(&a).unwrap(),
            serde_json::to_vec(&b).unwrap()
        );
    };
    for other in [
        0xd920_0020,
        0xd960_0420,
        0xd960_0820,
        0xd960_0c20,
        0xd9a0_0020,
    ] {
        check(&graph(&[other]));
    }
    let g = graph(&[0xd960_0020]);
    assert!(!graph_has_aarch64_ldg(
        &g,
        AARCH64_PE_GAPS_IR_SCHEMA_VERSION - 1
    ));
    for format in ["elf", "pe"] {
        let mut other = g.clone();
        other.format = format.into();
        check(&other);
    }
    for flow in ["invalid", "opaque", "branch"] {
        let mut other = g.clone();
        other.blocks[0].instructions[0].flow = flow.into();
        check(&other);
    }
    let mut other = g.clone();
    other.blocks[0].instructions[0].successors.clear();
    check(&other);
    let mut other = g;
    other.blocks[0].instructions[0].address += 1;
    check(&other);
}

fn assert_rejected_tag_ir(ir: &FunctionIr) {
    use crate::decompile::hir::{Fate, Status, Terminator};
    use crate::decompile::ssa_build::{BuildOptions, build};

    let f = build(ir, &BuildOptions::default()).unwrap().function;
    f.validate().unwrap();
    assert_eq!(f.status, Status::Partial);
    assert_eq!(f.insns[0].fate, Fate::Opaque);
    assert!(!f.intrinsics.iter().any(|def| {
        matches!(def, IntrinsicDef::Effect { effect, .. }
            if matches!(effect.as_ref(), Effect::Aarch64LoadTag { .. }))
    }));
    assert!(f.insns[0].import.is_none());
    assert!(f.imports.is_empty());
    assert!(f.values.iter().any(|v| {
        matches!(v.op, Op::OpaqueEffect { memory: true, .. })
            && v.basis == Basis::Unknown
            && f.origins.members(v.origin) == [0]
    }));
    assert_eq!(f.insns[1].fate, Fate::Lowered);
    assert!(matches!(f.blocks[0].term, Terminator::Return { .. }));
}

#[test]
fn ldg_requires_a_supported_tag_schema_even_for_matching_ir_bytes() {
    let g = graph(&[0xd960_1020]);
    let request = profile::with_aarch64_ldg(profile::before_aarch64_ldg());
    let mut ir = lift_function_for_profile(&g, profile::for_graph(request, &g));
    assert!(aarch64_ldg_partial(&ir.blocks[0].instructions[0]));
    // A supported A64 schema that predates the tag layer's minimum.
    ir.schema_version = AARCH64_SYSTEM_IR_SCHEMA_VERSION;
    assert!(supports_schema(ir.schema_version));
    assert!(!graph_has_aarch64_ldg(&g, ir.schema_version));
    assert_rejected_tag_ir(&ir);
}

#[test]
fn ldg_refuses_pe_import_evidence_in_the_graph_and_in_supplied_ir() {
    use crate::pe_import_calls::PeImportUse;
    use crate::pe_metadata::{PeImportTable, PeImportTarget, PeString};

    let mut g = graph(&[0xd960_1020]);
    let old = profile::before_aarch64_ldg();
    let request = profile::with_aarch64_ldg(old);
    let mut ir = lift_function_for_profile(&g, profile::for_graph(request, &g));
    assert!(aarch64_ldg_partial(&ir.blocks[0].instructions[0]));
    let import = Box::new(PeImportTransfer {
        use_site: PeImportUse {
            slot_address: 0x8000,
            load_address: PC,
            setup_address: None,
        },
        target: PeImportTarget {
            slot_address: 0x8000,
            iat_file_offset: 0x800,
            descriptor_file_offset: 0x700,
            lookup_file_offset: 0x780,
            library: PeString {
                text: "example.dll".into(),
                file_offset: 0x900,
            },
            name: None,
            ordinal: Some(1),
            table: PeImportTable::Ordinary,
        },
    });
    ir.blocks[0].instructions[0].pe_import = Some(import.clone());
    assert_rejected_tag_ir(&ir);
    assert!(!aarch64_ldg_partial(&ir.blocks[0].instructions[0]));

    g.blocks[0].instructions[0].pe_import = Some(import);
    assert!(!graph_has_aarch64_ldg(&g, request.ir_schema));
    assert_eq!(profile::for_graph(request, &g), profile::for_graph(old, &g));
    assert_eq!(
        serde_json::to_vec(&lift_function_for_profile(&g, request)).unwrap(),
        serde_json::to_vec(&lift_function_for_profile(&g, old)).unwrap()
    );
}

#[test]
fn ldg_consumes_old_xt_and_base_even_when_the_destination_is_discarded() {
    let old = profile::before_aarch64_ldg();
    let new = profile::with_aarch64_ldg(old);
    // x0 = LDG(old x0, x1 + 16), x0 = LDG(old x0, x0), LDG XZR,[SP].
    for (word, inputs, output, label) in [
        (0xd960_1020, &["x0", "x1"][..], Some("x0"), "__aarch64_ldg"),
        (
            0xd960_0000,
            &["x0"][..],
            Some("x0"),
            "__aarch64_ldg_in_place",
        ),
        (0xd960_03ff, &["sp"][..], None, "__aarch64_ldg_discard"),
    ] {
        let g = graph(&[word]);
        let before = pipeline::run(&g, &Context::for_profile(old));
        let out = pipeline::run(&g, &Context::for_profile(new));
        let text = out.decompilation.text();
        assert!(out.fallback.is_none(), "{text}");
        assert_eq!(before.ir.opaque_count, 1);
        assert_eq!(out.ir.partial_count, 1);
        assert_eq!(out.decompilation.status, DecompilationStatus::Partial);
        assert!(text.contains(label), "{text}");
        assert!(
            out.decompilation
                .unknowns
                .iter()
                .any(|u| u.address == Some(PC))
        );
        let f = out.ssa.hir().unwrap();
        assert_eq!(
            f.issues
                .iter()
                .filter(|i| i.kind == IssueKind::UnmodeledInstruction && i.address == Some(PC))
                .count(),
            1,
            "{text}"
        );
        assert_eq!(f.unknown_count(), 0, "{text}");
        let (value, reads, writes) = f
            .values
            .iter()
            .find_map(|value| {
                let Op::Intrinsic { name, ref args } = value.op else {
                    return None;
                };
                let IntrinsicDef::Effect {
                    effect,
                    reads,
                    writes,
                    side_effect,
                } = &f.intrinsics[name as usize]
                else {
                    return None;
                };
                if !matches!(effect.as_ref(), Effect::Aarch64LoadTag { .. }) {
                    return None;
                }
                assert!(*side_effect);
                assert_eq!(args.len(), reads.len());
                Some((value, reads, writes))
            })
            .expect("tag read survives lowering");
        assert_eq!(value.basis, Basis::Unknown);
        assert_eq!(reads.len(), inputs.len() + 1);
        for input in inputs {
            assert!(reads.iter().any(|&r| f.var_is(r, input)));
        }
        assert!(
            reads
                .iter()
                .any(|&v| f.vars[usize::from(v)].variable == Variable::Memory)
        );
        assert_eq!(writes.len(), usize::from(output.is_some()));
        if let Some(root) = output {
            assert!(f.var_is(writes[0], root));
        }
    }
}

#[test]
fn ldg_mixed_with_a_bounded_opaque_effect_downgrades_the_whole_instruction() {
    use crate::decompile::hir::{Fate, Status, Terminator};
    use crate::decompile::ssa_build::{BuildOptions, build, tests::bounded_opaque};

    // LDG x0, [x1, #16]; ADD x0, x0, #1; RET. The ADD observes the
    // reaching definition even when no return register is requested.
    let g = graph(&[0xd960_1020, 0x9100_0400]);
    let requested = profile::with_aarch64_ldg(profile::before_aarch64_ldg());
    let valid = lift_function_for_profile(&g, profile::for_graph(requested, &g));
    let lower = |ir: &FunctionIr| {
        let f = build(ir, &BuildOptions::default()).unwrap().function;
        f.validate().unwrap();
        assert_eq!(f.status, Status::Partial);
        assert_eq!(f.insns[0].address, PC);
        assert_eq!(f.insns[1].fate, Fate::Lowered);
        assert_eq!(f.insns[2].fate, Fate::Lowered);
        assert!(matches!(f.blocks[0].term, Terminator::Return { .. }));
        f
    };
    let tag = |def: &IntrinsicDef| {
        matches!(def, IntrinsicDef::Effect { effect, .. }
            if matches!(effect.as_ref(), Effect::Aarch64LoadTag { .. }))
    };
    let f = lower(&valid);
    assert_eq!(f.insns[0].fate, Fate::Lowered);
    assert!(f.intrinsics.iter().any(tag));
    let bounded = bounded_opaque(&["x9"], false, false);
    let mut ordinary = valid.clone();
    ordinary.blocks[0].instructions[0].effects = vec![bounded.clone()];
    let f = lower(&ordinary);
    assert_eq!(f.insns[0].fate, Fate::Lowered);
    assert!(!f.intrinsics.iter().any(tag));
    assert_eq!(f.unknown_count(), 0);

    for status in [LiftStatus::Partial, LiftStatus::Exact] {
        for index in [0, 1] {
            let mut ir = valid.clone();
            if status == LiftStatus::Exact {
                ir.partial_count -= 1;
                ir.exact_count += 1;
                ir.status = AnalysisStatus::Complete;
            }
            let mixed = &mut ir.blocks[0].instructions[0];
            mixed.status = status;
            mixed.effects.insert(index, bounded.clone());
            assert!(!aarch64_ldg_partial(mixed));
            let f = lower(&ir);
            assert_eq!(f.insns[0].fate, Fate::Opaque, "{status:?}, index={index}");
            assert!(!f.intrinsics.iter().any(tag));
            assert!(f.issues.iter().any(|issue| {
                issue.address == Some(PC)
                    && matches!(
                        issue.kind,
                        IssueKind::UnmodeledInstruction | IssueKind::MalformedEffect
                    )
            }));
            assert!(f.values.iter().any(|v| {
                matches!(v.op, Op::OpaqueEffect { memory: true, .. })
                    && v.basis == Basis::Unknown
                    && f.origins.members(v.origin) == [0]
            }));
            assert!(f.values.iter().any(|v| {
                matches!(v.op, Op::Unknown { var, cause: 0 } if f.var_is(var, "x0"))
                    && v.tainted
                    && v.basis == Basis::Unknown
                    && f.origins.members(v.origin) == [0]
            }));
        }
    }
}

#[test]
fn ldg_keeps_a_preceding_flag_value_and_unrelated_registers() {
    // cmp x0, #0; ldg x3, [x2]; cset w0, eq; ret
    let g = graph(&[0xf100_001f, 0xd960_0043, 0x1a9f_17e0]);
    let selected = profile::with_aarch64_ldg(profile::before_aarch64_ldg());
    let out = pipeline::run(&g, &Context::for_profile(selected));
    let text = out.decompilation.text();
    assert!(
        out.fallback.is_none() && text.contains("__aarch64_ldg"),
        "{text}"
    );
    assert_eq!(out.ir.partial_count, 1);
    assert_eq!(out.ir.opaque_count, 0);
    let f = out.ssa.hir().unwrap();
    assert_eq!(f.unknown_count(), 0, "{text}");
    assert!(text.contains("x0"), "{text}");
}
