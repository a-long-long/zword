//! V2 selects the extended decoder independently of the observed subtype.

use super::*;
use crate::{fileset_view, image::fileset_starts, store::Snapshot};

fn collection() -> Vec<u8> {
    let mut bytes = fileset_starts::tests::kernel();
    bytes[8..12].copy_from_slice(&0xc000_000cu32.to_le_bytes());
    bytes
}

fn selected() -> Result<(Fixture, Snapshot)> {
    let fixture = Fixture::build_with_bytes(&collection());
    let parent = open_snapshot(&fixture.root, &fixture.binary_id)?;
    let (view, _) = fileset_view::select(&fixture.root, &parent, &fixture.binary_id, 0)?;
    assert!(fileset_view::is_x1_view(&fs::read(&view.path)?));
    Ok((fixture, view))
}

// Prepare a V2 view under an explicit key. Ordinary preparation selects
// v200 with the request of one-function commands. A v198 plan, or a v200 plan
// with the request it had before 0.2.6, can only be made this way.
fn prepare_key(
    root: &Path,
    id: &str,
    limits: DiscoveryLimits,
    key: ProfileKey,
) -> Result<SweepProgress> {
    let snapshot = match open_snapshot(root, id) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            let definitions = crate::function_definitions::load(root, id)?;
            let pin = detached_sweep_id(root, id, limits, key, &definitions)?.ok_or(error)?;
            return detached_sweep_progress(root, id, &pin);
        }
    };
    let source = ImageSource::resolve_in_store(root, &snapshot)?;
    ensure!(
        matches!(source, ImageSource::FilesetX1 { .. }),
        "expected V2"
    );
    let image = source.open()?;
    image.verify_fileset_x1_view(id)?;
    prepare_sweep_profile(root, id, limits, key, Some(&snapshot), || {
        Ok(SweepPlanImage::Verified(Box::new(image)))
    })
}

fn prepare_ldg(root: &Path, id: &str, limits: DiscoveryLimits) -> Result<SweepProgress> {
    prepare_key(root, id, limits, fileset_x1_ldg_key())
}

fn prepare_v198(root: &Path, id: &str, limits: DiscoveryLimits) -> Result<SweepProgress> {
    prepare_key(root, id, limits, before_itanium_names(fileset_x1_key()))
}

#[test]
fn v200_requires_both_the_exact_fileset_key_and_the_matching_view() -> Result<()> {
    let old = before_itanium_names(fileset_x1_key());
    let mut expected = old.clone();
    expected.semantic_profile |= 1 << 109;
    expected.discovery = Some(MACHO_FILESET_X1_LDG_DISCOVERY.to_owned());
    // The key 0.2.4 planned with stays valid; bit 60 stands over it.
    assert_eq!(prior_fileset_x1_ldg_key(), expected);
    assert!(valid_fileset_x1_key(&expected));
    expected.semantic_profile |= 1 << 60;
    assert!(MACHO_FILESET_X1_LDG_DISCOVERY.ends_with("+image-sweep-v200"));
    assert_eq!(fileset_x1_ldg_key(), expected);
    assert!(valid_fileset_x1_key(&old) && valid_fileset_x1_key(&expected));
    for change in [
        (|k: &mut ProfileKey| k.semantic_profile &= !(1 << 109)) as fn(&mut ProfileKey),
        |k| k.semantic_profile &= !(1 << 63),
        |k| k.discovery = Some(MACHO_FILESET_X1_DISCOVERY.to_owned()),
        |k| k.discovery = None,
        |k| k.name = MACHO_ARM64E_X1_SWEEP_PROFILE.to_owned(),
        |k| k.ir_schema_version = crate::ir::AARCH64_PE_GAPS_IR_SCHEMA_VERSION,
        |k| k.user_definitions = Some("invalid".to_owned()),
    ] {
        let mut bad = expected.clone();
        change(&mut bad);
        assert!(!valid_fileset_x1_key(&bad));
    }
    // Under the v117 name only v200 may add the tag layer to a request of the
    // name's own.
    let v143 =
        SnapshotCpu::Other.outputs_026_rendering_key(MACHO_AARCH64_OBJC_MESSAGES_SWEEP_PROFILE);
    assert!(valid_fileset_x1_key(&v143));
    let mut tagged = v143.clone();
    tagged.semantic_profile |= 1 << 109;
    assert!(!valid_fileset_x1_key(&tagged));
    let (bytes, _) = fileset_starts::tests::cssc_kernel(0xc000_000c);
    let fixture = Fixture::build_with_bytes(&bytes);
    let (root, parent_id) = (&fixture.root, &fixture.binary_id);
    let parent = open_snapshot(root, parent_id)?;
    let (v2, _) = fileset_view::select(root, &parent, parent_id, 0)?;
    let (sibling, _) = fileset_view::select(root, &parent, parent_id, 1)?;
    let mut bytes = fs::read(&v2.path)?;
    bytes[..8].copy_from_slice(b"ZWFSV001");
    let prior = crate::native_view::publish(root, &bytes)?;
    let limits = DiscoveryLimits::default();
    for wrong in [&sibling, &prior] {
        assert!(prepare_ldg(root, &wrong.binary_id, limits).is_err());
    }
    let plan = prepare_ldg(root, &v2.binary_id, limits)?;
    // Ordinary preparation of a V2 view selects v200 as well, with the
    // request of one-function commands and the graphs that belong to it.
    let shared = prepare_sweep(root, &v2.binary_id, limits)?;
    let key = SnapshotCpu::FilesetX1.rendering_key(MACHO_AARCH64_OBJC_MESSAGES_SWEEP_PROFILE);
    assert_eq!(shared.sweep_id, profile_id_for(limits, &key)?);
    assert_ne!(shared.sweep_id, plan.sweep_id);
    let runner = SweepRunner::open(root, &v2.binary_id, &shared.sweep_id)?;
    assert!(runner.writable && runner.batched && runner.context.fileset_x1);
    assert!(runner.context.analysis_profile == AnalysisProfile::Current);
    assert!(runner.context.semantic_profile.has_aarch64_ldg());
    drop(runner);
    let runner = SweepRunner::open(root, &v2.binary_id, &plan.sweep_id)?;
    assert!(runner.writable && runner.batched && runner.context.fileset_x1);
    assert!(runner.context.analysis_profile == AnalysisProfile::PreMachoUnwindRows);
    assert!(runner.context.semantic_profile.has_aarch64_ldg());
    for wrong in [&sibling, &prior] {
        let source = ImageSource::resolve_in_store(root, &wrong.path)?;
        assert!(runner.run(1, || source.open()).is_err());
    }
    assert_eq!(
        sweep_progress(root, &v2.binary_id, &plan.sweep_id)?.pending,
        plan.pending
    );
    Ok(())
}

#[test]
fn v200_changes_only_ldg_graphs_and_reopens_both_pins_in_either_order() -> Result<()> {
    use crate::decomp_store::{
        MAX_SEMANTIC_PAGE_BYTES, SemanticDocument, read_decompilation_page,
        read_semantic_document_page,
    };
    use crate::ir::{FunctionIr, LiftStatus};
    use base64::{Engine, engine::general_purpose::STANDARD};

    let limits = DiscoveryLimits::default();
    for (word, ldg) in [(0xd960_0129_u32, true), (0x1aca_6529, false)] {
        let (mut bytes, pc) = fileset_starts::tests::cssc_kernel(0xc000_000c);
        bytes[0x4000..0x4004].copy_from_slice(&word.to_le_bytes());
        for new_first in [true, false] {
            let fixture = Fixture::build_with_bytes(&bytes);
            let root = &fixture.root;
            let parent = open_snapshot(root, &fixture.binary_id)?;
            let (view, _) = fileset_view::select(root, &parent, &fixture.binary_id, 0)?;
            let id = &view.binary_id;
            let prepare = |trial| {
                if trial {
                    prepare_ldg(root, id, limits)
                } else {
                    prepare_v198(root, id, limits)
                }
            };
            let read = |trial: bool, sweep: &str| -> Result<_> {
                let row = read_sweep_page(root, id, sweep, 0, 16)?
                    .entries
                    .into_iter()
                    .find(|e| e.candidate.address == pc)
                    .and_then(|e| e.result)
                    .context("missing entry")?;
                let graph = row.graph_artifact_id.context("missing graph")?;
                let pin = row.decompilation_artifact_id.context("missing pin")?;
                let profile_id = crate::decomp_store::stored_semantic_profile(root, id, pc, &pin)?;
                let selected = semantic_profiles::profile(profile_id).context("missing row")?;
                assert_eq!(
                    semantic_profiles::fileset_ldg_overlay(profile_id),
                    trial && ldg
                );
                assert!(!selected.renders_float_returns());
                assert!(!selected.renders_float_parameters());
                assert!(!selected.scales_typed_pointer_steps());
                batch_pack::clear_caches();
                crate::decomp_store::clear_derived_documents();
                let page = read_semantic_document_page(
                    root,
                    id,
                    pc,
                    &pin,
                    SemanticDocument::Ir,
                    0,
                    MAX_SEMANTIC_PAGE_BYTES,
                )?;
                assert_eq!(page.next_offset, None);
                let ir: FunctionIr = serde_json::from_slice(&STANDARD.decode(&page.data_base64)?)?;
                assert_eq!(page.artifact_id, pin);
                assert_eq!(
                    page.schema_version,
                    u128::from(selected.document_ir_schema())
                );
                batch_pack::clear_caches();
                crate::decomp_store::clear_derived_documents();
                let ssa = read_semantic_document_page(
                    root,
                    id,
                    pc,
                    &pin,
                    SemanticDocument::Ssa,
                    0,
                    MAX_SEMANTIC_PAGE_BYTES,
                )?;
                assert_eq!(ssa.next_offset, None);
                assert_eq!(ssa.artifact_id, pin);
                assert_eq!(ssa.schema_version, u128::from(selected.ssa_schema));
                let cached = crate::decomp_store::cached_decompilation_for_profile(
                    root, id, pc, &graph, selected,
                )?
                .context("missing cache entry for selected schema")?;
                assert_eq!(cached.artifact_id, pin);
                let text = read_decompilation_page(root, id, pc, &pin, 0, 128)?;
                assert_eq!(text.next_offset, None);
                assert_eq!(text.artifact.graph_artifact_id, graph);
                assert_eq!(text.artifact.ir_schema_version, ir.schema_version);
                let insns = &ir.blocks[0].instructions;
                assert_eq!(insns[0].address, pc);
                assert_eq!(insns[1].status, LiftStatus::Exact);
                let active = ldg && trial;
                assert_eq!(crate::ir::aarch64_ldg_partial(&insns[0]), active);
                assert_eq!(
                    text.lines.iter().any(|l| l.text.contains("__aarch64_ldg")),
                    active
                );
                if active {
                    assert_eq!(
                        ir.schema_version,
                        crate::ir::AARCH64_PE_GAPS_IR_SCHEMA_VERSION
                    );
                    assert_eq!(text.artifact.status, DecompilationStatus::Partial);
                    assert!(text.artifact.unknown_count > 0);
                } else if ldg {
                    assert_eq!(insns[0].status, LiftStatus::Opaque);
                } else {
                    assert_eq!(insns[0].status, LiftStatus::Exact);
                }
                Ok((graph, pin, page.data_base64, ssa.data_base64, profile_id))
            };
            let mut records = Vec::new();
            for trial in [new_first, !new_first] {
                let plan = prepare(trial)?;
                let key = if trial {
                    fileset_x1_ldg_key()
                } else {
                    before_itanium_names(fileset_x1_key())
                };
                assert_eq!(plan.sweep_id, profile_id_for(limits, &key)?);
                let done = run_sweep_slice(root, id, &plan.sweep_id, 16)?;
                assert_eq!(done.pending + done.failed + done.unsupported, 0);
                let record = read(trial, &plan.sweep_id)?;
                records.push((trial, plan.sweep_id, record));
            }
            let [(_, first, a), (_, second, b)] = &records[..] else {
                unreachable!()
            };
            assert_ne!(first, second);
            assert_eq!(a.0, b.0);
            // The new plan selects bit 60 for every graph as well.
            assert_ne!(a.1, b.1);
            assert_eq!(a.2 != b.2, ldg);
            assert_eq!(a.4 ^ b.4, if ldg { 1 << 109 | 1 << 60 } else { 1 << 60 });
            if !ldg {
                // The text shows neither X9 nor X10, which the instruction
                // reads and the convention passes nothing in.
                assert_eq!(a.3, b.3);
            }
            fs::rename(&view.path, root.join("detached-view"))?;
            assert!(open_snapshot(root, id).is_err());
            for (trial, sweep, expected) in records {
                assert_eq!(prepare(trial)?.sweep_id, sweep);
                assert_eq!(read(trial, &sweep)?, expected);
            }
        }
    }
    Ok(())
}

#[test]
fn v198_keeps_v117_rendering_and_excludes_v196_ordered_starts() -> Result<()> {
    let (fixture, view) = selected()?;
    let root = &fixture.root;
    let id = &view.binary_id;
    let parent = open_snapshot(root, &fixture.binary_id)?;
    // The ordered kernel fixture would qualify with an ordinary parent.
    // The V1 profile of this x1 parent must stay at v143.
    let (name, cpu) = fileset_profile(&parent, 0)?;
    assert_eq!(name, MACHO_AARCH64_OBJC_MESSAGES_SWEEP_PROFILE);
    assert_eq!(cpu, SnapshotCpu::Other);
    let mut expected = cpu.outputs_026_rendering_key(name);
    assert_eq!(
        expected.discovery.as_deref(),
        Some(MACHO_UNWIND_STARTS_DISCOVERY)
    );
    let limits = DiscoveryLimits::default();
    let old_id = profile_id_for(limits, &expected)?;
    let plan = prepare_v198(root, id, limits)?;
    assert_ne!(plan.sweep_id, old_id);
    let fresh = prepare_sweep(root, id, limits)?;
    let shared = SnapshotCpu::FilesetX1.rendering_key(name);
    assert_eq!(fresh.sweep_id, profile_id_for(limits, &shared)?);
    assert_ne!(fresh.sweep_id, plan.sweep_id);
    // v198 plans were made before bit 60, which the v143 key now carries.
    expected.semantic_profile &= !(1 << 60);
    expected.semantic_profile |= 1 << 63;
    expected.discovery = Some(MACHO_FILESET_X1_DISCOVERY.to_owned());
    assert!(MACHO_FILESET_X1_DISCOVERY.ends_with("+image-sweep-v198"));
    assert_eq!(before_itanium_names(fileset_x1_key()), expected);
    assert_eq!(profile_id_for(limits, &expected)?, plan.sweep_id);
    assert_eq!(
        open_plan(root, id, &plan.sweep_id)?.1.profile,
        Some(expected)
    );
    let runner = SweepRunner::open(root, id, &plan.sweep_id)?;
    assert!(runner.writable && runner.batched && runner.context.fileset_x1);
    assert!(runner.context.analysis_profile == AnalysisProfile::PreMachoUnwindRows);
    assert!(runner.context.semantic_profile.has_arm64e_x1());
    assert!(runner.context.semantic_profile.has_arm_call_arguments());
    assert!(
        plan.discovery_warnings
            .iter()
            .any(|w| w.contains("runtime function table skipped"))
    );
    assert!(
        !plan
            .discovery_warnings
            .iter()
            .any(|w| w.contains("backward step at record"))
    );
    Ok(())
}

#[test]
fn v198_rejects_other_handles_and_modes_before_discovery_and_resume() -> Result<()> {
    let (fixture, view) = selected()?;
    let root = &fixture.root;
    let id = &view.binary_id;
    let parent = open_snapshot(root, &fixture.binary_id)?;
    let limits = DiscoveryLimits::default();
    let mut other = collection();
    other[0x5000..0x5004].copy_from_slice(&0xd503_201fu32.to_le_bytes());
    let wrong = Fixture::build_with_bytes(&other);
    let wrong_path = open_snapshot(&wrong.root, &wrong.binary_id)?;
    let wrong_parent = || ImageSource::FilesetX1 {
        parent: wrong_path.clone(),
        ordinal: 0,
    };
    let wrong_mode = || ImageSource::Fileset {
        parent: parent.clone(),
        ordinal: 0,
    };
    // Ordinary preparation selects v200, which shares v198's decoder checks.
    let key = SnapshotCpu::FilesetX1.rendering_key(MACHO_AARCH64_OBJC_MESSAGES_SWEEP_PROFILE);
    let sweep_id = profile_id_for(limits, &key)?;
    let manifest = sweep_dir(root, id, &sweep_id)?.join("manifest.json");
    for source in [wrong_parent(), wrong_mode()] {
        assert!(resolved_view_profile(&source, id).unwrap().is_err());
        assert!(
            prepare_sweep_with_verified_source(root, id, limits, &view.path, || Ok(source))
                .is_err()
        );
        assert!(!manifest.exists());
    }
    let mut bytes = fs::read(&view.path)?;
    bytes[..8].copy_from_slice(b"ZWFSV001");
    let v1 = crate::native_view::publish(root, &bytes)?;
    assert!(prepare_sweep_with_snapshot(root, id, limits, &v1.path).is_err());
    assert!(prepare_sweep_with_snapshot(root, &v1.binary_id, limits, &view.path).is_err());
    let plan = prepare_sweep(root, id, limits)?;
    assert_eq!(plan.sweep_id, sweep_id);
    let runner = SweepRunner::open(root, id, &sweep_id)?;
    assert!(plan.pending > 0);
    for source in [wrong_parent(), wrong_mode()] {
        assert!(runner.run(1, || source.open()).is_err());
        assert_eq!(sweep_progress(root, id, &sweep_id)?.pending, plan.pending);
    }
    assert_eq!(
        run_sweep_slice(root, id, &sweep_id, 1)?.pending,
        plan.pending - 1
    );
    Ok(())
}

#[test]
fn v1_checks_the_parent_and_ordinal_before_refusal_or_worker_lookup() -> Result<()> {
    let mut bytes = collection();
    bytes[0x2008..0x200c].copy_from_slice(&0xc000_000cu32.to_le_bytes());
    bytes[0x5000..0x5004].copy_from_slice(&0x1aca_6529u32.to_le_bytes());
    let fixture = Fixture::build_with_bytes(&bytes);
    let root = &fixture.root;
    let parent = open_snapshot(root, &fixture.binary_id)?;
    let descriptor = |ordinal: u64| {
        let mut data = b"ZWFSV001".to_vec();
        data.extend_from_slice(fixture.binary_id.as_bytes());
        data.extend_from_slice(&ordinal.to_le_bytes());
        crate::native_view::publish(root, &data)
    };
    let view = descriptor(0)?;
    let id = &view.binary_id;
    let limits = DiscoveryLimits::default();
    let key = SnapshotCpu::Other.rendering_key(MACHO_AARCH64_OBJC_MESSAGES_SWEEP_PROFILE);
    let sid = profile_id_for(limits, &key)?;
    let manifest = sweep_dir(root, id, &sid)?.join("manifest.json");

    // The other parent differs only in the inner subtype. Its code and
    // mappings are identical, but its V1 decoder would accept UMAX.
    bytes[0x1008..0x100c].copy_from_slice(&0xc000_000cu32.to_le_bytes());
    let other = Fixture::build_with_bytes(&bytes);
    let wrong_parent = open_snapshot(&other.root, &other.binary_id)?;
    let source = |path: &Path, ordinal| ImageSource::Fileset {
        parent: path.to_path_buf(),
        ordinal,
    };
    let wrong = [(&parent, 1), (&wrong_parent, 0)];
    for (path, ordinal) in wrong {
        let image = source(path, ordinal).open()?;
        assert!(image.is_fileset_view() && !image.is_fileset_x1_view());
        assert!(image.is_arm64e_x1());
        let error = prepare_sweep_with_verified_source(root, id, limits, &view.path, || {
            Ok(source(path, ordinal))
        })
        .unwrap_err();
        assert!(
            error.to_string().contains("does not match its binary ID"),
            "{error:#}"
        );
        assert!(!manifest.exists());
    }

    // A hash-backed alias of the original parent is still the same V1 view.
    let alias = root.join("external-fileset");
    fs::copy(&parent, &alias)?;
    let plan =
        prepare_sweep_with_verified_source(root, id, limits, &view.path, || Ok(source(&alias, 0)))?;
    assert_eq!(plan.sweep_id, sid);
    assert!(plan.pending > 0);
    let runner = SweepRunner::open(root, id, &sid)?;
    for (path, ordinal) in wrong {
        let error = runner.run(1, || source(path, ordinal).open()).unwrap_err();
        assert!(
            error.to_string().contains("does not match its binary ID"),
            "{error:#}"
        );
        assert_eq!(sweep_progress(root, id, &sid)?.pending, plan.pending);
    }
    let resumed = runner.run(1, || source(&alias, 0).open())?;
    assert_eq!(resumed.pending, plan.pending - 1);

    // On the sibling's own V1 identity the old refusal remains readable.
    let sibling = descriptor(1)?;
    let refused = prepare_sweep_profile(
        root,
        &sibling.binary_id,
        limits,
        key,
        Some(&sibling.path),
        || Ok(SweepPlanImage::Stored(source(&parent, 1))),
    )?;
    assert_eq!(refused.sweep_id, sid);
    assert_eq!(refused.discovery_status, DiscoveryStatus::Unsupported);
    assert_eq!(refused.candidate_count, 0);
    Ok(())
}

#[test]
fn v198_rechecks_external_and_repaired_parents_on_a_warm_plan() -> Result<()> {
    let (fixture, view) = selected()?;
    let root = &fixture.root;
    let id = &view.binary_id;
    let parent = open_snapshot(root, &fixture.binary_id)?;
    let outside = root.join("external-parent");
    fs::rename(&parent, &outside)?;
    let limits = DiscoveryLimits::default();
    let external = || {
        Ok(ImageSource::FilesetX1 {
            parent: outside.clone(),
            ordinal: 0,
        })
    };
    let prepare = || prepare_sweep_with_verified_source(root, id, limits, &view.path, external);
    let cold = prepare()?;
    assert_eq!(prepare()?.sweep_id, cold.sweep_id);
    assert!(prepare_sweep(root, id, limits).is_err());
    assert!(
        prepare_sweep_with_verified_source(root, id, limits, &view.path, || {
            Ok(ImageSource::Fileset {
                parent: outside.clone(),
                ordinal: 0,
            })
        })
        .is_err()
    );
    let alternate = parent.with_file_name("input-repaired.bin");
    fs::rename(&outside, &alternate)?;
    let mut different = collection();
    different[8..12].copy_from_slice(&2u32.to_le_bytes());
    // Private like every store file: a macOS store refuses one that is not.
    std::io::Write::write_all(
        &mut crate::store::private_file_options().open(&parent)?,
        &different,
    )?;
    assert_eq!(open_snapshot(root, &fixture.binary_id)?, alternate);
    let warm = prepare_sweep_with_verified_source(root, id, limits, &view.path, || {
        panic!("warm plan with verified in-store parent")
    })?;
    assert_eq!(warm.sweep_id, cold.sweep_id);
    Ok(())
}

#[test]
fn v198_definition_pin_survives_detached_lookup_and_annotation_edits() -> Result<()> {
    use crate::annotations::{Source, tools::Writer};
    use crate::function_definitions::{self, Requested};

    let (fixture, view) = selected()?;
    let root = &fixture.root;
    let id = &view.binary_id;
    let limits = DiscoveryLimits::default();
    let open = || {
        Ok((
            open_snapshot(root, id)?,
            crate::lookup::open_image_in_store(root, id)?,
        ))
    };
    let edit = |remove| {
        function_definitions::define(
            &crate::onecall::Session::new(root, id, &open),
            &[Requested {
                address: "0xfffffe0007008004".to_owned(),
                name: None,
            }],
            remove,
            &Writer {
                by: Source::User,
                ..Default::default()
            },
        )
    };
    let plain = prepare_sweep(root, id, limits)?;
    assert_eq!(edit(false)?["defined"], 1);
    let seeded = prepare_sweep(root, id, limits)?;
    assert!(seeded.user_definitions.is_some());
    assert_ne!(plain.sweep_id, seeded.sweep_id);
    let detached = || prepare_sweep_without_snapshot(root, id, limits, || panic!("saved v198 pin"));
    assert_eq!(detached()?.sweep_id, seeded.sweep_id);
    assert_eq!(edit(true)?["removed"], 1);
    assert_eq!(detached()?.sweep_id, plain.sweep_id);
    let done = run_sweep_slice(root, id, &seeded.sweep_id, 16)?;
    assert_eq!(done.user_definitions, seeded.user_definitions);
    assert_eq!(done.pending + done.failed + done.unsupported, 0);
    let page = read_sweep_page(root, id, &seeded.sweep_id, 0, 16)?;
    assert!(page.entries.iter().any(|e| {
        e.candidate.address == 0xffff_fe00_0700_8004
            && e.candidate.confidence == crate::discovery::CandidateConfidence::User
    }));
    Ok(())
}

#[test]
fn v198_refuses_impossible_keys_even_with_matching_seals_and_ids() -> Result<()> {
    let (fixture, view) = selected()?;
    let root = &fixture.root;
    let id = &view.binary_id;
    let limits = DiscoveryLimits::default();
    for v200 in [false, true] {
        let plan = if v200 {
            prepare_sweep(root, id, limits)?
        } else {
            prepare_v198(root, id, limits)?
        };
        let original = open_sweep(root, id, &plan.sweep_id)?.1;
        let key = original.profile.clone().unwrap();
        assert_eq!(key.semantic_profile & (1 << 109) != 0, v200);
        assert!(valid_fileset_x1_key(&key));
        // Toggling bit 109 also covers the other plan's discovery marker
        // with this plan's semantic profile.
        let changes: &[fn(&mut ProfileKey)] = &[
            |k| k.semantic_profile &= !(1 << 63),
            |k| k.semantic_profile &= !(1 << 117),
            |k| k.discovery = None,
            |k| k.name = MACHO_ARM64E_X1_SWEEP_PROFILE.to_owned(),
            |k| k.callee_sources = None,
            |k| k.ir_schema_version += 1,
            |k| k.user_definitions = Some("invalid".to_owned()),
            |k| k.semantic_profile ^= 1 << 109,
        ];
        for change in changes {
            let mut bad = key.clone();
            change(&mut bad);
            assert!(!valid_fileset_x1_key(&bad));
            let sid = profile_id_for(limits, &bad)?;
            let dir = sweep_dir(root, id, &sid)?;
            prepare_sweep_directories(root, id, &sid)?;
            link_sealed_plan(
                &dir,
                &dir.join("manifest.json"),
                id,
                &sid,
                bad,
                original.discovery.clone(),
                false,
            )?;
            assert!(SweepRunner::open(root, id, &sid).is_err());
            assert!(sweep_progress(root, id, &sid).is_err());
            assert!(read_sweep_page(root, id, &sid, 0, 1).is_err());
        }
        // The discovery marker of ordinary arm64e members does not go with the
        // request of v198. That of a new plan is the same for every view, so
        // with this marker the key is one of theirs, and the run of the sweep
        // refuses the image.
        let mut other = key;
        other.discovery = Some(MACHO_UNWIND_STARTS_DISCOVERY.to_owned());
        assert_eq!(valid_fileset_x1_key(&other), v200);
        if !v200 {
            continue;
        }
        let sid = profile_id_for(limits, &other)?;
        prepare_sweep_directories(root, id, &sid)?;
        let dir = sweep_dir(root, id, &sid)?;
        let path = dir.join("manifest.json");
        link_sealed_plan(&dir, &path, id, &sid, other, original.discovery, false)?;
        let error = SweepRunner::open(root, id, &sid)?
            .run(1, || {
                ImageSource::resolve_in_store(root, &view.path)?.open()
            })
            .unwrap_err();
        assert!(
            error.to_string().contains("does not match the sweep"),
            "{error:#}"
        );
    }
    Ok(())
}

#[test]
fn detached_lookup_keeps_a_v198_plan_until_a_v200_plan_exists() -> Result<()> {
    let (fixture, view) = selected()?;
    let root = &fixture.root;
    let id = &view.binary_id;
    let limits = DiscoveryLimits::default();
    let old = prepare_v198(root, id, limits)?;
    let done = run_sweep_slice(root, id, &old.sweep_id, 16)?;
    assert_eq!(done.pending + done.failed + done.unsupported, 0);
    let page = |sweep: &str| -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(
            &read_sweep_page(root, id, sweep, 0, 16)?.entries,
        )?)
    };
    let before = page(&old.sweep_id)?;
    let detached = || prepare_sweep_without_snapshot(root, id, limits, || panic!("saved pin"));
    let moved = root.join("detached-view");
    fs::rename(&view.path, &moved)?;
    assert_eq!(detached()?.sweep_id, old.sweep_id);
    fs::rename(&moved, &view.path)?;
    let fresh = prepare_sweep(root, id, limits)?;
    assert_ne!(fresh.sweep_id, old.sweep_id);
    let shared = SnapshotCpu::FilesetX1.rendering_key(MACHO_AARCH64_OBJC_MESSAGES_SWEEP_PROFILE);
    assert_eq!(fresh.sweep_id, profile_id_for(limits, &shared)?);
    fs::rename(&view.path, &moved)?;
    assert_eq!(detached()?.sweep_id, fresh.sweep_id);
    // The v198 plan still answers with its own key and rows.
    assert_eq!(
        open_plan(root, id, &old.sweep_id)?.1.profile,
        Some(before_itanium_names(fileset_x1_key()))
    );
    assert_eq!(page(&old.sweep_id)?, before);
    Ok(())
}
