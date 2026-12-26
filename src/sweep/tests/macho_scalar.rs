//! Saved x86-64 Mach-O sweeps with and without the System V float dispatcher.

use super::*;
use crate::decomp_store::{
    MAX_SEMANTIC_PAGE_BYTES, SemanticDocument, read_decompilation_page, read_semantic_document_page,
};
use base64::{Engine, engine::general_purpose::STANDARD};

#[path = "../../../tests/dyld_builder/mod.rs"]
mod dyld_builder;

const UNIVERSAL: &[u8] = include_bytes!("../../../tests/fixtures/universal/x1-universal.macho");
const ADD_ONE: u64 = 0x1_0000_03d0;

fn x64_slice() -> std::ops::Range<usize> {
    let word = |at: usize| u32::from_be_bytes(UNIVERSAL[at..at + 4].try_into().unwrap()) as usize;
    word(16)..word(16) + word(20)
}

fn check_documents(root: &Path, id: &str, address: u64, pin: &str, ir: u32) -> Result<()> {
    use SemanticDocument::{Hir, Ir, Ssa};
    let read =
        |doc| read_semantic_document_page(root, id, address, pin, doc, 0, MAX_SEMANTIC_PAGE_BYTES);
    for (doc, schema) in [(Ir, ir), (Ssa, 9)] {
        let page = read(doc)?;
        assert_eq!(page.artifact_id, pin);
        assert_eq!(page.schema_version, u128::from(schema));
        assert_eq!(page.next_offset, None);
        let bytes = STANDARD.decode(page.data_base64)?;
        assert_eq!(
            page.document_sha256,
            format!("{:x}", Sha256::digest(&bytes))
        );
        let body: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(body["entry"], address);
        assert_eq!(body["schema_version"], schema);
        if matches!(doc, Ssa) {
            assert_eq!(body["source_schema_version"], ir);
        }
    }
    // The native SSA slot holds provenance. The ordinary native pipeline
    // does not emit a separate HIR document for these functions.
    let error = read(Hir).unwrap_err();
    assert!(error.to_string().contains("has no HIR document"), "{error}");
    Ok(())
}

fn plan(root: &Path, id: &str, key: ProfileKey) -> Result<SweepProgress> {
    let path = open_snapshot(root, id)?;
    prepare_sweep_profile(
        root,
        id,
        DiscoveryLimits::default(),
        key,
        Some(&path),
        || ImageSource::resolve_in_store(root, &path).map(SweepPlanImage::Stored),
    )
}

fn read_rows(root: &Path, id: &str, sweep_id: &str) -> Result<Vec<SweepResult>> {
    assert_eq!(run_sweep_slice(root, id, sweep_id, 8)?.pending, 0);
    read_sweep_page(root, id, sweep_id, 0, 8)?
        .entries
        .into_iter()
        .map(|row| row.result.context("missing result"))
        .collect()
}

fn text(root: &Path, id: &str, row: &SweepResult) -> Result<String> {
    let pin = row
        .decompilation_artifact_id
        .as_deref()
        .context("missing text")?;
    let page = read_decompilation_page(root, id, row.address, pin, 0, 128)?;
    assert_eq!(page.next_offset, None);
    Ok(page
        .lines
        .into_iter()
        .map(|line| line.text)
        .collect::<Vec<_>>()
        .join("\n"))
}

// Check the status key, below the bit 60 keys, before the System V
// dispatcher, scalar spelling and the last key before scalar spelling.
fn scalar_keys(name: &str) -> [ProfileKey; 4] {
    let keys = expression_keys(&profile(name)).collect::<Vec<_>>();
    let mut keys = check_outputs_025_prefix(&keys).iter().cloned();
    let plans: [_; 4] = std::array::from_fn(|_| keys.next().expect("missing x64 plan"));
    let prior = check_status_prefix(&plans);
    let base = SnapshotCpu::X64.newest_key(name);
    assert_eq!(plans[0], before_outputs_025(base.clone()));
    // No Mach-O key takes bit 98 or bit 99.
    assert_eq!(plans[0], before_itanium_names(base.clone()));
    assert_eq!(plans[0], before_explicit_returns(base.clone()));
    assert!(!takes_explicit_returns(&plans[0]));
    assert_eq!(plans[0].semantic_profile & (3 << 98), 0);
    assert_eq!(prior[0], before_ssa_provenance(base));
    assert_eq!(prior[0], macho_scalar_dispatch(&prior[1]).unwrap());
    assert_eq!(prior[0].ir_schema_version, 60);
    assert_eq!(prior[1].ir_schema_version, 38);
    assert_eq!(prior[1], with_scalar_floats(prior[2].clone()));
    plans
}

fn assert_old_first(root: &Path, id: &str, name: &str, address: u64, expected: &str) -> Result<()> {
    let [_, _, old_key, _] = scalar_keys(name);
    assert_eq!(old_key.ir_schema_version, 38);
    assert!(semantic_profile_of(Some(&old_key)).has_scalar_floats());
    let old = plan(root, id, old_key)?;
    let before = read_rows(root, id, &old.sweep_id)?;
    let fresh = prepare_sweep(root, id, DiscoveryLimits::default())?;
    assert_eq!(
        fresh.sweep_id,
        profile_id_for(
            DiscoveryLimits::default(),
            &current_rendering(SnapshotCpu::X64.newest_key(name))
        )?
    );
    let after = read_rows(root, id, &fresh.sweep_id)?;
    assert_eq!(before.len(), after.len());
    assert!(before.iter().any(|row| row.address == address));
    for (earlier, later) in before.iter().zip(&after) {
        assert_eq!(earlier.address, later.address);
        assert_eq!(earlier.status, later.status);
        // The v194 plan with bit 60 reads jump tables: its graphs, and the
        // texts that name them, are its own. The analysis of v88 has one
        // name.
        let one_analysis = name == MACHO_EARLY_STACK_FAILURE_SWEEP_PROFILE;
        assert!(earlier.graph_artifact_id.is_some());
        assert_eq!(
            earlier.graph_artifact_id == later.graph_artifact_id,
            one_analysis
        );
        if later.address == address {
            assert_eq!(later.status, SweepResultStatus::Complete);
            assert_ne!(
                earlier.decompilation_artifact_id,
                later.decompilation_artifact_id
            );
            assert!(text(root, id, earlier)?.starts_with("void "));
            assert_eq!(text(root, id, later)?, expected);
            for (row, schema) in [(earlier, 36), (later, 60)] {
                check_documents(
                    root,
                    id,
                    address,
                    row.decompilation_artifact_id.as_deref().unwrap(),
                    schema,
                )?;
            }
        } else {
            // Bit 60 gives the row a key of its own, and the text stays.
            assert_ne!(
                earlier.decompilation_artifact_id,
                later.decompilation_artifact_id
            );
            assert_eq!(text(root, id, earlier)?, text(root, id, later)?);
        }
    }
    Ok(())
}

#[test]
fn dyld_v194_recovers_the_scalar_return_beside_the_earlier_plan() -> Result<()> {
    use dyld_builder::{Arch, B, FOO, Slide, Spec};
    let mut cache = dyld_builder::build(&Spec::new(Arch::X86_64, Slide::V2));
    let bytes = &mut cache.files[0].1;
    let at = (FOO - B) as usize;
    assert_eq!(&bytes[at..at + 4], &[0x55, 0x48, 0x89, 0xe5]);
    bytes[at..at + 5].copy_from_slice(&[0xf2, 0x0f, 0x59, 0xc1, 0xc3]);
    let input = Fixture::build_with_bytes(bytes);
    let root = &input.root;
    let parent = open_snapshot(root, &input.binary_id)?;
    let (view, _, _) =
        crate::dyld_view::select_cache_aware(root, &parent, &input.binary_id, 1, &[], None)?;
    assert_old_first(
        root,
        &view.binary_id,
        MACHO_VIEW_SWEEP_PROFILE,
        FOO,
        "double foo(double xmm0, double xmm1) {\n    return zw_mulsd(mxcsr, xmm0, xmm1);\n}",
    )
}

#[test]
fn verified_v88_reuses_a_saved_graph_but_recovers_the_scalar_return() -> Result<()> {
    let mut bytes = include_bytes!("../../../tests/fixtures/macho_scalar/stack.macho").to_vec();
    // The only chained word is a plain bind. Its representation is the
    // same in formats 2 and 6. The early verifier requires format 6.
    let format = 8192 + 32 + 24 + 6;
    assert_eq!(&bytes[format..format + 2], &2_u16.to_le_bytes());
    assert_eq!(&bytes[4096..4104], &(1_u64 << 63).to_le_bytes());
    let ordinary = Fixture::build_with_bytes(&bytes);
    // Without the loader's slots: the profile of every other thin image
    // (v206; v70 before).
    assert_eq!(
        ordinary.prepare().sweep_id,
        profile_id_for(
            DiscoveryLimits::default(),
            &SnapshotCpu::X64.rendering_key(MACHO_X64_DISPATCH_SWEEP_PROFILE)
        )?
    );
    bytes[format..format + 2].copy_from_slice(&6_u16.to_le_bytes());
    let input = Fixture::build_with_bytes(&bytes);
    assert_old_first(
        &input.root,
        &input.binary_id,
        MACHO_EARLY_STACK_FAILURE_SWEEP_PROFILE,
        0x1_0000_03b3,
        "double squares(double xmm0) {\n    return zw_mulsd(mxcsr, xmm0, xmm0);\n}",
    )
}

#[test]
fn mixed_precision_keeps_bit_helpers_even_when_the_prefilter_matches() -> Result<()> {
    let mut thin = UNIVERSAL[x64_slice()].to_vec();
    // mulsd xmm0, xmm1; addss xmm0, xmm1; ret
    thin[0x3d0..0x3d9].copy_from_slice(&[0xf2, 0x0f, 0x59, 0xc1, 0xf3, 0x0f, 0x58, 0xc1, 0xc3]);
    let input = Fixture::build_with_bytes(&thin);
    let rows = read_rows(&input.root, &input.binary_id, &input.prepare().sweep_id)?;
    let row = &rows[0];
    assert_eq!(row.address, ADD_ONE);
    let body = text(&input.root, &input.binary_id, row)?;
    assert!(
        body.contains("__x86_float_bits64_multiply") && body.contains("__x86_float_bits32_add"),
        "{body}"
    );
    assert!(
        !body.contains("zw_mulsd") && !body.contains("zw_addss"),
        "{body}"
    );
    Ok(())
}

#[test]
fn whole_register_store_stays_wide_and_reports_uncertain_parameter_order() -> Result<()> {
    let mut thin = UNIVERSAL[x64_slice()].to_vec();
    // mulsd xmm0, xmm1; movups [rdi], xmm0; ret
    thin[0x3d0..0x3d8].copy_from_slice(&[0xf2, 0x0f, 0x59, 0xc1, 0x0f, 0x11, 0x07, 0xc3]);
    let input = Fixture::build_with_bytes(&thin);
    let (root, id) = (&input.root, &input.binary_id);
    let [_, _, prior, _] = scalar_keys(SWEEP_PROFILE);
    let old = plan(root, id, prior)?;
    let before = read_rows(root, id, &old.sweep_id)?.remove(0);
    assert_eq!(before.status, SweepResultStatus::Complete);
    let after = read_rows(root, id, &input.prepare().sweep_id)?.remove(0);
    assert_eq!(after.address, ADD_ONE);
    assert_ne!(before.graph_artifact_id, after.graph_artifact_id);
    assert_eq!(after.status, SweepResultStatus::Partial);
    let diagnostics = crate::decomp_store::read_decompilation_diagnostics(
        root,
        id,
        ADD_ONE,
        after
            .decompilation_artifact_id
            .as_deref()
            .context("missing store text")?,
    )?;
    assert!(diagnostics.iter().any(|unknown| {
        unknown
            .reason
            .starts_with("the order between integer and floating-point parameters")
    }));
    let body = text(root, id, &after)?;
    assert!(body.contains("uint128_t xmm0, uint128_t xmm1"), "{body}");
    assert!(
        body.contains("*(uint128_t*)rdi = __x86_float_bits64_multiply"),
        "{body}"
    );
    assert!(!body.contains("zw_mulsd"), "{body}");
    Ok(())
}

#[test]
fn macho_x64_scalar_dispatch_preserves_old_text_and_neighbor_pins() -> Result<()> {
    use crate::lookup::{self, QuickOutcome};

    let mut fat = UNIVERSAL.to_vec();
    let start = x64_slice().start;
    // Replace only the beginning of _add_one. Leave the caller and
    // integer neighbor intact, and keep the x64 slice's original metadata.
    let code = start + 0x3d0;
    fat[code..code + 5].copy_from_slice(&[0xf2, 0x0f, 0x59, 0xc1, 0xc3]);
    let limits = DiscoveryLimits::default();
    for view in [false, true] {
        let fixture = Fixture::build_with_bytes(if view { &fat } else { &fat[x64_slice()] });
        let root = &fixture.root;
        let parent = open_snapshot(root, &fixture.binary_id)?;
        let (binary, path) = if view {
            let (slice, _) = crate::macho_slice_view::select(root, &parent, &fixture.binary_id, 0)?;
            (slice.binary_id, slice.path)
        } else {
            (fixture.binary_id.clone(), parent)
        };
        let id = &binary;
        let (name, _, cpu) = snapshot_sweep_profile(root, &path)?;
        assert_eq!(cpu, SnapshotCpu::X64);
        assert_eq!(
            name,
            if view {
                MACHO_SLICE_SWEEP_PROFILE
            } else {
                MACHO_X64_DISPATCH_SWEEP_PROFILE
            }
        );
        // A thin image planned v70 before v206: the keys of its v70 plans
        // are checked here, and the v206 plan beside them at the end.
        let name = if view { name } else { SWEEP_PROFILE };
        let [current, system, first, old] = &scalar_keys(name);
        let current = &with_outputs_025(current.clone());
        assert_eq!(*current, current_rendering(cpu.newest_key(name)));
        assert_eq!(*first, with_scalar_floats(old.clone()));
        assert_eq!(first.semantic_profile ^ old.semantic_profile, 1 << 118);
        assert_eq!(old.ir_schema_version, 38);
        assert_eq!(current.ir_schema_version, 60);
        let detached =
            || prepare_sweep_without_snapshot(root, id, limits, || anyhow::bail!("detached"));
        // 0.2.3 selected v183 even on an x64 slice. Locate the entire
        // historical key, including its original callee source digest.
        let (released_name, semantic, recorded_id, cli_id) = if view {
            (
                MACHO_BRANCH_PROOFS_SWEEP_PROFILE,
                7797319147748716447997634319196230_u128,
                "e194ec3bfe8d5cd320942eb59cbfcef15b67ae05fbf982b31914ecc68246c908",
                "7188b72e9d88287c14f848413930c3b59d30fa07d1d361b20745b051b86d858a",
            )
        } else {
            (
                SWEEP_PROFILE,
                333685562644394544758564910182397018160_u128,
                "a25214b5ff3d21af757855dad7d00570aeb9cbe44fb9ef17f85bebbe4ac25cbc",
                "5bc775f4ab4f866506927a45241dee08322444c0c7db5e1ccbac6ae697e18bb8",
            )
        };
        let released = keys_before_itanium_names(profile(released_name))
            .find(|key| key.semantic_profile == semantic)
            .context("missing released Mach-O sweep key")?;
        if !view {
            assert_eq!(&released, old);
        }
        // Unit tests use RECORDED_UNDER for persisted names. Restore the
        // package version on both names to check the released CLI's ID.
        let mut cli = released.clone();
        cli.name = cli.name.replacen(crate::RECORDED_UNDER, "0.2.3", 1);
        cli.discovery = cli
            .discovery
            .map(|marker| marker.replacen(crate::RECORDED_UNDER, "0.2.3", 1));
        assert_eq!(profile_id_for(limits, &cli)?, cli_id);
        let archived = plan(root, id, released)?;
        assert_eq!(archived.sweep_id, recorded_id);

        assert_eq!(detached()?.sweep_id, archived.sweep_id);
        let prior = plan(root, id, first.clone())?;
        assert_eq!(detached()?.sweep_id, prior.sweep_id);
        let dispatched = plan(root, id, system.clone())?;
        assert_eq!(dispatched.sweep_id, profile_id_for(limits, system)?);
        assert_eq!(detached()?.sweep_id, dispatched.sweep_id);
        let fresh = if view {
            prepare_sweep(root, id, limits)?
        } else {
            plan(root, id, current.clone())?
        };
        assert_eq!(fresh.sweep_id, profile_id_for(limits, current)?);
        assert_eq!(detached()?.sweep_id, fresh.sweep_id);
        assert_ne!(fresh.sweep_id, prior.sweep_id);
        assert_ne!(fresh.sweep_id, archived.sweep_id);
        assert_ne!(fresh.sweep_id, dispatched.sweep_id);
        assert_ne!(dispatched.sweep_id, prior.sweep_id);
        assert_ne!(dispatched.sweep_id, archived.sweep_id);
        let read = |sweep_id: &str| -> Result<_> {
            let rows = read_rows(root, id, sweep_id)?;
            assert_eq!(rows.len(), 3);
            rows.into_iter()
                .map(|row| {
                    assert_eq!(row.status, SweepResultStatus::Complete);
                    let text = text(root, id, &row)?;
                    let pin = row.decompilation_artifact_id.context("missing text pin")?;
                    if row.address == ADD_ONE {
                        check_documents(
                            root,
                            id,
                            ADD_ONE,
                            &pin,
                            if sweep_id == fresh.sweep_id || sweep_id == dispatched.sweep_id {
                                60
                            } else {
                                36
                            },
                        )?;
                    }
                    Ok((
                        row.graph_artifact_id.context("missing graph pin")?,
                        pin,
                        text,
                    ))
                })
                .collect::<Result<Vec<_>>>()
        };
        // Older plans must still be writable after the new text was cached.
        let new = read(&fresh.sweep_id)?;
        let prior_dispatch = read(&dispatched.sweep_id)?;
        // The v195 plan with bit 60 reads jump tables: its graphs are its
        // own. A v70 plan keeps the analysis it had.
        assert_eq!(new[0].0 == prior_dispatch[0].0, !view);
        assert_ne!(new[0].1, prior_dispatch[0].1);
        assert_eq!(new[0].2, prior_dispatch[0].2);
        // The two callers take bit 60 in artifacts of their own. `add_one` reads XMM0 and XMM1, which `twice` hands on as it
        // received them, and so does `main`: they stand at the calls and in
        // the headers. No code that is called reads `counter`.
        for (now, before) in new[1..].iter().zip(&prior_dispatch[1..]) {
            assert_eq!(now.0 == before.0, !view);
            assert_ne!(now.1, before.1);
        }
        const HEADER: &str = "(uint128_t xmm0, uint128_t xmm1) {";
        const HANDED: &str = "/*double*/ (uint64_t)xmm0, /*double*/ (uint64_t)xmm1)";
        for (index, header, call) in [
            (1, "uint64_t twice", "add_one("),
            (2, "uint64_t main", "twice(/*?*/ counter, "),
        ] {
            let text = &new[index].2;
            assert!(text.contains(&format!("{header}{HEADER}")), "{text}");
            assert!(text.contains(&format!("{call}{HANDED}")), "{text}");
        }
        assert!(prior_dispatch[1].2.contains("uint64_t twice() {"));
        assert!(prior_dispatch[1].2.contains("add_one();"));
        assert!(prior_dispatch[2].2.contains("uint64_t main() {"));
        assert!(prior_dispatch[2].2.contains("twice(counter)"));
        let initial = read(&prior.sweep_id)?;
        let previous = read(&archived.sweep_id)?;
        assert_eq!(prior_dispatch[0].0, initial[0].0);
        assert_eq!(prior_dispatch[1..], initial[1..]);
        if !view {
            assert_eq!(initial[0].0, previous[0].0);
            assert_eq!(initial[1..], previous[1..]);
        }
        assert_ne!(new[0].1, initial[0].1);
        assert_ne!(new[0].1, previous[0].1);
        assert_eq!(initial[0].2, "void add_one() {\n}");
        assert_eq!(previous[0].2, initial[0].2);
        assert_eq!(
            new[0].2,
            "double add_one(double xmm0, double xmm1) {\n    return zw_mulsd(mxcsr, xmm0, xmm1);\n}"
        );
        let direct = lookup::decompile_at(root, id, ADD_ONE, 128, || {
            lookup::open_image_in_store(root, id)
        })?;
        let QuickOutcome::Decompiled(direct) = direct else {
            panic!("missing direct result")
        };
        assert_eq!(
            direct
                .decompilation
                .lines
                .into_iter()
                .map(|line| line.text)
                .collect::<Vec<_>>()
                .join("\n"),
            new[0].2
        );
        assert_eq!(read(&archived.sweep_id)?, previous);
        assert_eq!(read(&prior.sweep_id)?, initial);
        assert_eq!(read(&dispatched.sweep_id)?, prior_dispatch);
        assert_eq!(read(&fresh.sweep_id)?, new);
        let newest = prepare_sweep(root, id, limits)?;
        if view {
            assert_eq!(newest.sweep_id, fresh.sweep_id);
        } else {
            // A new plan is v206, which a detached store then resumes;
            // the v70 plans beside it keep their rows.
            assert_eq!(
                newest.sweep_id,
                profile_id_for(limits, &cpu.rendering_key(MACHO_X64_DISPATCH_SWEEP_PROFILE))?
            );
            assert_ne!(newest.sweep_id, fresh.sweep_id);
            assert_eq!(detached()?.sweep_id, newest.sweep_id);
            assert_eq!(read(&fresh.sweep_id)?, new);
            assert_eq!(read(&archived.sweep_id)?, previous);
        }
        if !view {
            // v88 still requires the loader's stack failure slots.
            let v88 = plan(
                root,
                id,
                before_itanium_names(cpu.newest_key(MACHO_EARLY_STACK_FAILURE_SWEEP_PROFILE)),
            )?;
            let runner = SweepRunner::open(root, id, &v88.sweep_id)?;
            let error = runner
                .context
                .open_attached(&|| ImageSource::resolve_in_store(root, &path)?.open())
                .err()
                .context("missing v88 refusal")?;
            assert!(
                error.to_string().contains("verified loader evidence"),
                "{error}"
            );
        }
    }
    Ok(())
}

#[test]
fn macho_x64_scalar_sweep_replays_the_folded_read_only_load() -> Result<()> {
    use crate::decomp_store::{artifact_contents, stored_semantic_profile};
    use SemanticDocument::{Ir, Ssa};

    // artifact_contents returns the stored blobs in pack order, as hex.
    fn callee_tag(artifact: &serde_json::Value) -> Result<u8> {
        assert!(artifact["manifest"]["callees"].is_object());
        let tag = artifact["blobs"]
            .as_array()
            .and_then(|blobs| blobs.last())
            .and_then(|log| log.as_str()?.get(..2))
            .context("missing callee log tag")?;
        Ok(u8::from_str_radix(tag, 16)?)
    }

    const ENTRY: u64 = 0x1_0000_0300;
    const HELPER: u64 = ENTRY + 15;
    let mut bytes = crate::strings::fixtures::macho64();
    // Give the second read-only __TEXT section a plain __const word.
    let section = 0x20 + 72 + 80;
    assert_eq!(&bytes[section..section + 9], b"__cstring");
    assert_eq!(&bytes[section + 64..section + 68], &2_u32.to_le_bytes());
    bytes[section..section + 9].copy_from_slice(b"__const\0\0");
    bytes[section + 64..section + 68].fill(0);
    bytes[0x320..0x328].copy_from_slice(&0x1122_3344_0400_0100_u64.to_le_bytes());
    // Move _local_helper to the last ret. The store keeps the read live
    // independently of the scalar result in XMM0.
    assert_eq!(&bytes[0x408..0x410], &(ENTRY + 8).to_le_bytes());
    bytes[0x408..0x410].copy_from_slice(&HELPER.to_le_bytes());
    bytes[0x300..0x310].copy_from_slice(&[
        0x48, 0x8b, 0x05, 0x19, 0, 0, 0, // mov rax, [rip + 0x19]
        0x48, 0x89, 0x07, // mov [rdi], rax
        0xf2, 0x0f, 0x59, 0xc1, // mulsd xmm0, xmm1
        0xc3, 0xc3, // ret; _local_helper: ret
    ]);
    let input = Fixture::build_with_bytes(&bytes);
    let (root, id) = (&input.root, &input.binary_id);
    let [current, prior, _, _] = scalar_keys(SWEEP_PROFILE);
    let read = |sweep: &SweepProgress| -> Result<_> {
        let rows = read_rows(root, id, &sweep.sweep_id)?;
        let get = |address| -> Result<_> {
            let row = rows
                .iter()
                .find(|row| row.address == address)
                .context("missing Mach-O row")?;
            let pin = row
                .decompilation_artifact_id
                .as_deref()
                .context("missing text")?;
            let selected = stored_semantic_profile(root, id, address, pin)?;
            let page = read_decompilation_page(root, id, address, pin, 0, 128)?;
            assert_eq!(page.next_offset, None);
            assert_eq!(page.artifact.binary_id, *id);
            assert_eq!(page.artifact.address, address);
            assert_eq!(page.artifact.artifact_id, pin);
            assert_eq!(
                row.graph_artifact_id.as_ref(),
                Some(&page.artifact.graph_artifact_id)
            );
            assert_eq!(row.decompilation_status, Some(page.artifact.status));
            Ok((selected, page))
        };
        Ok((get(ENTRY)?, get(HELPER)?))
    };
    let old = plan(root, id, prior.clone())?;
    let before = read(&old)?;
    let original = |store: &Path| -> Result<_> {
        batch_pack::clear_caches();
        let ((_, main), (_, helper)) = &before;
        Ok([
            artifact_contents(store, id, ENTRY, &main.artifact.artifact_id)?,
            artifact_contents(store, id, HELPER, &helper.artifact.artifact_id)?,
        ])
    };
    let saved = original(root)?;
    // The plan new sweeps made under v70 (v206 now).
    let fresh = plan(root, id, current.clone())?;
    assert_eq!(
        fresh.sweep_id,
        profile_id_for(DiscoveryLimits::default(), &current)?
    );
    assert_ne!(fresh.sweep_id, old.sweep_id);
    let after = read(&fresh)?;
    // The ret-only helper bypasses the scalar dispatcher under both plans.
    let ((old_id, earlier), (helper_id, _)) = &before;
    let ((new_id, later), _) = &after;
    assert_eq!(semantic_profiles::base_profile_id(*helper_id), 39);
    assert_eq!(helper_id & ((1 << 118) | (1 << 105)), 0);
    assert_eq!(
        serde_json::to_vec(&before.1)?,
        serde_json::to_vec(&after.1)?
    );
    assert_eq!(
        earlier.artifact.graph_artifact_id,
        later.artifact.graph_artifact_id
    );
    assert_ne!(earlier.artifact.artifact_id, later.artifact.artifact_id);
    assert_eq!(old_id & (1 << 105), 0);
    assert_eq!(old_id ^ new_id, 1 << 105);

    // Compare with a render using the image directly. The graph knows the
    // address the load reads, but only the image supplies the folded value.
    let path = open_snapshot(root, id)?;
    let image = Image::open_snapshot_bytes(&path, bytes.into())?;
    let names = callees::CalleeNames::build(&image, Some((root, &path)));
    let (graph, _) = crate::store::load_function_graph(
        root,
        id,
        ENTRY,
        Some(&later.artifact.graph_artifact_id),
        4,
        1,
    )?;
    let render = |key: &ProfileKey| {
        let context = pipeline::Context::for_profile(semantic_profile_of(Some(key)));
        pipeline::run_with(&graph, &context, &names)
    };
    let previous = render(&prior);
    let expected = render(&current);
    let body = expected.decompilation.text();
    assert!(body.contains("0x1122334404000100"), "{body}");
    assert_eq!(previous.decompilation.text(), body);
    for (selected, page, output) in [(*old_id, earlier, &previous), (*new_id, later, &expected)] {
        assert_eq!(semantic_profiles::base_profile_id(selected), 83);
        assert_ne!(selected & (1 << 118), 0);
        assert_eq!(selected, output.profile.id);
        assert!(output.profile.renders_constant_literals());
        assert_eq!(page.artifact.ir_schema_version, 60);
        assert_eq!(page.artifact.ssa_schema_version, 9);
        assert_eq!(page.artifact.status, output.decompilation.status);
        assert_eq!(page.artifact.ssa_status, output.ssa.status());
        assert_eq!(
            serde_json::to_vec(&page.lines)?,
            serde_json::to_vec(&output.decompilation.lines)?
        );
    }

    // Only the old main lacks the answer needed to verify its provenance.
    // Even an IR request checks that SSA document before returning bytes.
    let [legacy, helper] = &saved;
    assert_eq!(callee_tag(legacy)?, 4);
    let recorded = serde_json::to_vec(&previous.provenance)?.len();
    for kind in ["ir", "ssa"] {
        let error = legacy["documents"][kind][0]["error"]
            .as_str()
            .context("missing v4 refusal")?;
        assert!(
            error.starts_with("the derived SSA document has ")
                && error.contains(&format!(" bytes where {recorded} are recorded")),
            "{error}"
        );
        assert!(helper["documents"][kind][0]["data_base64"].is_string());
    }

    // Move just the fixture's packs, in either layout, to a separate
    // store with neither the snapshot nor cached names for this binary.
    let cold = root.join("cold");
    let live = crate::store::object_directory(root, id, false)?;
    let detached = crate::store::object_directory(&cold, id, true)?;
    let transfer = |from: &Path, to: &Path| -> Result<()> {
        batch_pack::clear_caches();
        for name in ["functions", "packs"] {
            let directory = from.join(name);
            if directory.try_exists()? {
                fs::rename(directory, to.join(name))?;
            }
        }
        Ok(())
    };
    transfer(&live, &detached)?;
    assert!(open_snapshot(&cold, id).is_err());

    // Either first read must reconstruct and verify the recorded provenance.
    // A successful read also caches the other document, so start cold twice.
    let pin = &later.artifact.artifact_id;
    let provenance = expected
        .provenance
        .as_deref()
        .context("missing provenance")?;
    for (kind, schema, want) in [
        (Ssa, 9, serde_json::to_vec(provenance)?),
        (Ir, 60, serde_json::to_vec(&expected.ir)?),
    ] {
        batch_pack::clear_caches();
        let first = read_semantic_document_page(&cold, id, ENTRY, pin, kind, 0, 1)?;
        assert_eq!(first.artifact_id, *pin);
        assert_eq!(first.schema_version, schema);
        assert_eq!(first.next_offset, Some(1));
        assert_eq!(STANDARD.decode(first.data_base64)?, want[..1]);
        let page =
            read_semantic_document_page(&cold, id, ENTRY, pin, kind, 0, MAX_SEMANTIC_PAGE_BYTES)?;
        assert_eq!(page.next_offset, None);
        assert_eq!(page.document_bytes, want.len() as u64);
        assert_eq!(page.document_sha256, first.document_sha256);
        assert_eq!(page.document_sha256, format!("{:x}", Sha256::digest(&want)));
        assert_eq!(STANDARD.decode(page.data_base64)?, want);
    }
    check_documents(&cold, id, ENTRY, pin, 60)?;
    assert_eq!(callee_tag(&artifact_contents(&cold, id, ENTRY, pin)?)?, 12);
    assert_eq!(original(&cold)?, saved);
    transfer(&detached, &live)?;
    assert_eq!(original(root)?, saved);
    check_documents(root, id, ENTRY, pin, 60)?;
    batch_pack::clear_caches();
    assert_eq!(
        serde_json::to_vec(&read(&old)?)?,
        serde_json::to_vec(&before)?
    );
    assert_eq!(
        serde_json::to_vec(&read(&fresh)?)?,
        serde_json::to_vec(&after)?
    );
    Ok(())
}

#[test]
fn macho_scalar_dispatch_keeps_non_candidate_pins() -> Result<()> {
    for code in [
        // test edi, edi; je ret; mulsd xmm0, xmm1; ret (multiple blocks)
        &[0x85, 0xff, 0x74, 4, 0xf2, 0x0f, 0x59, 0xc1, 0xc3][..],
        &[0xc5, 0xf9, 0x7e, 0xc0, 0xc3], // vmovd eax, xmm0; ret
        &[0xe9, 0x0b, 0, 0, 0],          // direct tail jump to the next function
    ] {
        let mut thin = UNIVERSAL[x64_slice()].to_vec();
        thin[0x3d0..0x3d0 + code.len()].copy_from_slice(code);
        let fixture = Fixture::build_with_bytes(&thin);
        let (root, id) = (&fixture.root, &fixture.binary_id);
        let [current, _, prior, _] = scalar_keys(SWEEP_PROFILE);
        let old = plan(root, id, prior)?;
        let pin = |sweep_id: &str| -> Result<_> {
            let row = read_rows(root, id, sweep_id)?.remove(0);
            assert_eq!(row.address, ADD_ONE);
            Ok((
                row.status,
                row.graph_artifact_id.context("missing graph")?,
                row.decompilation_artifact_id.context("missing text")?,
            ))
        };
        // Old first, so the fresh dispatcher must also work on a saved graph.
        let before = pin(&old.sweep_id)?;
        // The plan new sweeps made under v70 (v206 now, which selects
        // these functions from row 83's dispatcher as `decompile` does).
        let fresh = plan(root, id, current)?;
        assert_ne!(old.sweep_id, fresh.sweep_id);
        assert_eq!(pin(&fresh.sweep_id)?, before, "{code:x?}");
    }
    Ok(())
}
