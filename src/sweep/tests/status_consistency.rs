//! Plan and artifact identities around the SSA provenance change.

use super::*;
use crate::decomp_store::{self, MAX_SEMANTIC_PAGE_BYTES, SemanticDocument};
use base64::{Engine, engine::general_purpose::STANDARD};

const STATUS: u128 = 1 << 105;

#[test]
fn only_eligible_dispatchers_gain_a_successor_before_the_prior_key() -> Result<()> {
    use SnapshotCpu::{I386, Other, X64};

    for (cpu, name) in [
        (X64, ELF_X64_UNGUARDED_TABLES_SWEEP_PROFILE),
        (X64, PE_X64_SIGNED_DISPATCH_SWEEP_PROFILE),
        (Other, ELF_AARCH64_LINUX_SYSCALLS_SWEEP_PROFILE),
        (Other, ARM32_ELF_CORE_SWEEP_PROFILE),
        (X64, SWEEP_PROFILE),
        (X64, MACHO_EARLY_STACK_FAILURE_SWEEP_PROFILE),
        (X64, MACHO_VIEW_SWEEP_PROFILE),
        (X64, MACHO_SLICE_SWEEP_PROFILE),
    ] {
        let old = before_ssa_provenance(cpu.newest_key(name));
        let fresh = cpu.outputs_026_rendering_key(name);
        let mut expected = old.clone();
        expected.semantic_profile |= STATUS;
        let status = before_individual_frame_declarations(cpu.newest_key(name));
        assert_eq!(status, expected);
        assert!(semantic_profile_of(Some(&fresh)).has_ssa_provenance());
        let listed = detached_semantic_keys(profile(name)).collect::<Vec<_>>();
        assert_eq!(listed[0], fresh);
        // Bit 89 heads the lists of the x86-64 names. Bit 60 heads the rest of
        // every list, over bit 99 where the key has it, with one key for each
        // CPU whose plans take the name.
        let x64 = usize::from(cpu == X64);
        let marked = |key: &&ProfileKey| key.semantic_profile & (1 << 89) != 0;
        assert_eq!(listed.iter().filter(marked).count(), x64);
        assert_eq!(listed[..x64].iter().filter(marked).count(), x64);
        let outputs = outputs_025_cpus(name).len() + x64;
        assert_eq!(
            listed
                .iter()
                .filter(|key| key.semantic_profile & (1 << 60) != 0)
                .count(),
            outputs
        );
        // Bit 99 heads the lists of the ARM32 ELF and ELF AArch64 keys and
        // no other.
        let returned = semantic_profile_of(Some(&fresh)).has_explicit_returns();
        assert_eq!(
            returned,
            matches!(
                name,
                ELF_AARCH64_LINUX_SYSCALLS_SWEEP_PROFILE | ARM32_ELF_CORE_SWEEP_PROFILE
            ),
            "{name}"
        );
        assert_eq!(
            listed
                .iter()
                .filter(|key| key.semantic_profile & (1 << 99) != 0)
                .count(),
            if returned { 1 + outputs } else { 0 }
        );
        let all = keys_before_itanium_names(profile(name)).collect::<Vec<_>>();
        assert_eq!(before_outputs_027(all[0].clone()), fresh);
        // The list comes back below its bit 60 keys, but for the ARM32 ELF
        // one, and below the key that takes bit 98: those were checked. The
        // bit 99 key, where there is one, is checked here.
        let all = if name == ELF_X64_UNGUARDED_TABLES_SWEEP_PROFILE {
            assert_eq!(all[..], listed[outputs + 1..]);
            &all[..]
        } else {
            if name == ARM32_ELF_CORE_SWEEP_PROFILE {
                assert_eq!(all, listed);
            } else {
                assert_eq!(all[..], listed[outputs..]);
            }
            if returned {
                check_explicit_return_prefix(&all)
            } else {
                &all[..]
            }
        };
        let prior = if name == ELF_X64_UNGUARDED_TABLES_SWEEP_PROFILE {
            check_frame_declaration_prefix(check_wrapper_prefix(check_caller_struct_prefix(
                check_loop_counter_prefix(check_pointer_evidence_prefix(
                    check_forwarded_pointer_prefix(all),
                )),
            )))
        } else if name == ARM32_ELF_CORE_SWEEP_PROFILE {
            let prior = check_caller_width_prefix(check_apcs_frame_prefix(all));
            assert_eq!(prior[0], expected);
            prior
        } else {
            assert_eq!(all[0], expected);
            let below = if returned {
                with_explicit_returns(expected.clone())
            } else {
                expected.clone()
            };
            let mut released = with_outputs_025(below);
            if cpu == X64 {
                released = with_outputs_026(released);
            }
            assert_eq!(fresh, released);
            all
        };
        let mut keys = prior.iter().cloned();
        assert_eq!(keys.next(), Some(status.clone()));
        assert_eq!(keys.next(), Some(old.clone()));
        assert!(keys.all(|key| key.semantic_profile & STATUS == 0));
        let limits = plan_limits(DiscoveryLimits::default(), &old);
        assert_eq!(limits, plan_limits(DiscoveryLimits::default(), &status));
        assert_ne!(
            profile_id_for(limits, &status)?,
            profile_id_for(limits, &old)?
        );
        assert_eq!(limits, plan_limits(DiscoveryLimits::default(), &fresh));
        assert_ne!(
            profile_id_for(limits, &fresh)?,
            profile_id_for(limits, &old)?
        );
    }
    for (cpu, name) in [
        (I386, SWEEP_PROFILE),
        (Other, SWEEP_PROFILE),
        (Other, MACHO_SLICE_SWEEP_PROFILE),
        (Other, PE_X64_SIGNED_DISPATCH_SWEEP_PROFILE),
        (X64, PE_X64_NORETURN_CLOSURE_SWEEP_PROFILE),
        (X64, ELF_X64_SIGNED_DISPATCH_SWEEP_PROFILE),
        (Other, PE_AARCH64_SWEEP_PROFILE),
        (Other, MACHO_AARCH64_OBJC_MESSAGES_SWEEP_PROFILE),
        (Other, RAW_ARM32_LITERAL_POOL_SWEEP_PROFILE),
        (Other, RAW_ARM32_INDIRECT_SWEEP_PROFILE),
        (Other, GBA_SWEEP_PROFILE),
        (
            SnapshotCpu::FilesetX1,
            MACHO_AARCH64_OBJC_MESSAGES_SWEEP_PROFILE,
        ),
    ] {
        let input = cpu.newest_key(name);
        assert_eq!(
            before_itanium_names(input.clone()),
            before_ssa_provenance(input)
        );
        assert_eq!(
            cpu.outputs_026_rendering_key(name).semantic_profile & STATUS,
            0
        );
    }
    Ok(())
}

fn prepare_prior(fixture: &Fixture, key: ProfileKey) -> Result<SweepProgress> {
    let (root, id) = (&fixture.root, &fixture.binary_id);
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

#[test]
fn detached_pe_x64_plans_keep_leaf_pins_without_the_call_layer() -> Result<()> {
    // lea rax, [rip + 0xff9] points into .rdata, followed by ret.
    let code = [0x48, 0x8d, 0x05, 0xf9, 0x0f, 0, 0, 0xc3];
    let bytes = crate::strings::fixtures::pe64_sections(&code, b"literal\0");
    let fixture = Fixture::build_with_bytes(&bytes);
    let (root, id) = (&fixture.root, &fixture.binary_id);
    let detached = || {
        prepare_sweep_without_snapshot(root, id, DiscoveryLimits::default(), || {
            panic!("sealed PE plan")
        })
    };
    let entry = 0x1_4000_1000;
    let read = |plan: &SweepProgress| -> Result<_> {
        assert_eq!(run_sweep_slice(root, id, &plan.sweep_id, 8)?.pending, 0);
        let row = read_sweep_page(root, id, &plan.sweep_id, 0, 8)?
            .entries
            .into_iter()
            .find(|e| e.candidate.address == entry)
            .and_then(|e| e.result)
            .context("missing PE leaf")?;
        let pin = row
            .decompilation_artifact_id
            .context("missing PE leaf text")?;
        let selected = decomp_store::stored_semantic_profile(root, id, entry, &pin)?;
        assert_eq!(semantic_profiles::base_profile_id(selected), 39);
        assert_eq!(selected & (1 << 119), 0);
        Ok((row.graph_artifact_id.unwrap(), pin, selected))
    };
    let base = SnapshotCpu::X64.newest_key(PE_X64_SIGNED_DISPATCH_SWEEP_PROFILE);
    let prior = before_ssa_provenance(base);
    assert_ne!(prior.semantic_profile & (1 << 119), 0);
    let old = prepare_prior(&fixture, prior)?;
    assert_eq!(detached()?.sweep_id, old.sweep_id);
    let before = read(&old)?;
    // An older plan keeps the pin from before the analyzer of call cycles.
    assert_eq!(
        before.0,
        "a4caf157ecaaa680d4abbee1d89808009c2afacbe4658d996a7f5f8ccd486ea3"
    );
    assert_eq!(before.2 & STATUS, 0);
    let fresh = fixture.prepare();
    assert_ne!(old.sweep_id, fresh.sweep_id);
    assert_eq!(detached()?.sweep_id, fresh.sweep_id);
    let after = read(&fresh)?;
    fixture.assert_only_the_analyzer_differs(entry, &before.0, &after.0)?;
    assert_ne!(after.1, before.1);
    // Bits 12, 60, 88 and 89 stand over the status bit.
    let outputs = (1 << 12) | (1 << 60) | (1 << 88) | (1 << 89);
    assert_eq!(after.2, before.2 | STATUS | outputs);
    assert_eq!(read(&old)?, before);
    Ok(())
}

#[test]
fn detached_thumb_plans_resume_with_their_own_rendering() -> Result<()> {
    let fixture = Fixture::build_with_bytes(&crate::discovery::thumb_call_fixture());
    let (root, id) = (&fixture.root, &fixture.binary_id);
    let detached = || {
        prepare_sweep_without_snapshot(root, id, DiscoveryLimits::default(), || {
            panic!("sealed plan")
        })
    };
    let name = ARM32_ELF_CORE_SWEEP_PROFILE;
    let prior = before_ssa_provenance(newest_key(profile(name)));
    let ordinary = prepare_prior(&fixture, prior.clone())?;
    assert_eq!(detached()?.sweep_id, ordinary.sweep_id);
    let mut marked = prior;
    marked.discovery = Some(ARM32_THUMB_CALLS_DISCOVERY.to_owned());
    assert_eq!(marked, prior_thumb_calls_key());
    assert_eq!(ordinary.candidate_count, 1);
    // The v197 scan needs the same captured bytes as a fresh Thumb plan.
    // A file-backed image alone cannot corroborate the two extra starts.
    let path = open_snapshot(root, id)?;
    let old = prepare_sweep_profile(
        root,
        id,
        DiscoveryLimits::default(),
        marked.clone(),
        Some(&path),
        || {
            let image = thumb_calls_snapshot(&path, id)?.context("verified Thumb image")?;
            Ok(SweepPlanImage::Verified(image))
        },
    )?;
    assert_eq!(old.candidate_count, 3);
    let inventory = |plan: &SweepProgress| -> Result<_> {
        let page = read_sweep_page(root, id, &plan.sweep_id, 0, 8)?;
        assert_eq!(page.entries.len(), 3);
        assert!(page.entries.iter().all(|entry| entry.result.is_none()));
        Ok(serde_json::to_vec(&page.entries)?)
    };
    let original = inventory(&old)?;
    assert_eq!(detached()?.sweep_id, old.sweep_id);
    assert_eq!(run_sweep_slice(root, id, &old.sweep_id, 1)?.pending, 2);
    marked.semantic_profile |= STATUS;
    assert_eq!(marked, status_thumb_calls_key());
    // New plans take the caller widths of bit 95 over the status key.
    let marked = with_arm32_caller_widths(marked);
    assert_eq!(marked, widths_thumb_calls_key());
    // And the APCS frames of bit 97 over those.
    let marked = with_arm32_apcs_frames(marked);
    assert_eq!(marked, frames_thumb_calls_key());
    // And the explicit returns of bit 99 over those.
    let marked = with_explicit_returns(marked);
    assert_eq!(marked, returns_thumb_calls_key());
    // And the 0.2.5 outputs of bit 60 over those.
    let marked = with_outputs_025(marked);
    assert_eq!(marked, outputs_025_thumb_calls_key());
    let fresh = fixture.prepare();
    assert_eq!(fresh.candidate_count, 3);
    assert_eq!(original, inventory(&fresh)?);
    assert_eq!(
        fresh.sweep_id,
        profile_id_for(DiscoveryLimits::default(), &thumb_calls_key())?
    );
    assert_eq!(detached()?.sweep_id, fresh.sweep_id);
    for plan in [&fresh, &old, &ordinary] {
        let done = run_sweep_slice(root, id, &plan.sweep_id, 8)?;
        assert_eq!(done.failed + done.pending + done.unsupported, 0);
        assert_eq!(done.complete + done.partial, plan.candidate_count);
    }
    assert_eq!(detached()?.sweep_id, fresh.sweep_id);
    Ok(())
}

#[test]
fn mixed_sweep_pins_replay_their_original_ssa_in_both_cache_orders() -> Result<()> {
    use SemanticDocument::{Ir, Ssa};
    for old_first in [true, false] {
        // cvtsi2sd xmm1, edi; mulsd xmm0, xmm1; ret
        let code = [0xf2, 0x0f, 0x2a, 0xcf, 0xf2, 0x0f, 0x59, 0xc1, 0xc3];
        let fixture = Fixture::build_with_code(62, &code);
        let (root, id) = (&fixture.root, &fixture.binary_id);
        let prior = SnapshotCpu::X64.newest_key(ELF_X64_UNGUARDED_TABLES_SWEEP_PROFILE);
        let status_plan = prepare_prior(
            &fixture,
            before_individual_frame_declarations(prior.clone()),
        )?;
        let old = prepare_prior(&fixture, before_ssa_provenance(prior))?;
        let fresh = fixture.prepare();
        assert_ne!(fresh.sweep_id, old.sweep_id);
        let run = |plan: &SweepProgress| -> Result<_> {
            assert_eq!(run_sweep_slice(root, id, &plan.sweep_id, 8)?.pending, 0);
            let row = read_sweep_page(root, id, &plan.sweep_id, 0, 8)?
                .entries
                .into_iter()
                .find(|e| e.candidate.address == 0x1000)
                .and_then(|e| e.result)
                .context("missing mixed entry")?;
            assert_eq!(row.status, SweepResultStatus::Partial);
            Ok((
                row.graph_artifact_id.unwrap(),
                row.decompilation_artifact_id.unwrap(),
            ))
        };
        let cached = |graph: &str| pipeline::cached_current_for_pin(root, id, 0x1000, graph);
        let (before, after) = if old_first {
            let before = run(&old)?;
            assert!(cached(&before.0)?.is_none());
            (before, run(&fresh)?)
        } else {
            let after = run(&fresh)?;
            (run(&old)?, after)
        };
        fixture.assert_only_the_analyzer_differs(0x1000, &before.0, &after.0)?;
        assert_ne!(before.1, after.1);
        assert_eq!(cached(&after.0)?.unwrap().artifact_id, after.1);
        let stored = |pin| decomp_store::stored_semantic_profile(root, id, 0x1000, pin);
        let status = run(&status_plan)?;
        assert_eq!(status.0, before.0);
        // An older plan keeps the pin from before the analyzer of call cycles.
        assert_eq!(
            before.0,
            "0d25743e8fb943733616e9f080b4af33f93358910ed84401cd885bf08e230733"
        );
        assert_ne!(status.1, before.1);
        assert_ne!(status.1, after.1);
        assert_eq!(stored(&before.1)? ^ stored(&status.1)?, STATUS);
        assert_eq!(
            stored(&status.1)? ^ stored(&after.1)?,
            (1 << 12)
                | (1 << 60)
                | (1 << 88)
                | (1 << 89)
                | (1 << 93)
                | (1 << 94)
                | (1 << 96)
                | (1 << 98)
                | (1 << 106)
                | (1 << 107)
                | (1 << 108)
        );
        assert_eq!(cached(&after.0)?.unwrap().artifact_id, after.1);
        let read = |pin: &str, doc| -> Result<_> {
            let page = decomp_store::read_semantic_document_page(
                root,
                id,
                0x1000,
                pin,
                doc,
                0,
                MAX_SEMANTIC_PAGE_BYTES,
            )?;
            assert_eq!(page.next_offset, None);
            Ok(STANDARD.decode(page.data_base64)?)
        };
        assert_eq!(read(&status.1, Ir)?, read(&after.1, Ir)?);
        // The outputs of bit 60 have a value of their own for the result.
        let counted = |pin| -> Result<_> {
            let ssa = String::from_utf8(read(pin, Ssa)?)?;
            assert!(ssa.contains(r#""values":8,"#) || ssa.contains(r#""values":9,"#));
            Ok(ssa.replacen(r#""values":9,"#, r#""values":8,"#, 1))
        };
        assert_eq!(counted(&status.1)?, counted(&after.1)?);
        assert_eq!(read(&before.1, Ir)?, read(&after.1, Ir)?);
        let previous = String::from_utf8(read(&before.1, Ssa)?)?;
        let expected = previous.replacen(r#""status":"complete""#, r#""status":"partial""#, 1);
        assert_ne!(previous, expected);
        assert_eq!(counted(&after.1)?, expected);
        // From bit 60 on the upper half of XMM1, which the conversion keeps
        // and nothing reads, is no entry value; the tokens behind it move.
        let text = |pin: &str| -> Result<_> {
            let mut page = decomp_store::read_decompilation_page(root, id, 0x1000, pin, 0, 128)?;
            let line = page.lines[1].text.replace("xmm1=xmm1", "xmm1=0");
            assert_eq!(line != page.lines[1].text, pin != after.1);
            page.lines[1].text = line;
            page.lines[1].tokens = Default::default();
            // New plans record the instruction of a call beside its line, which
            // has a schema of its own.
            let schema = if pin == after.1 { 12 } else { 11 };
            assert_eq!(page.artifact.schema_version, schema);
            page.artifact.schema_version = 12;
            Ok(page)
        };
        let mut old_text = text(&before.1)?;
        let new_text = text(&after.1)?;
        let mut intermediate = text(&status.1)?;
        intermediate.artifact.artifact_id.clone_from(&after.1);
        intermediate.artifact.graph_artifact_id.clone_from(&after.0);
        assert_eq!(
            serde_json::to_value(intermediate)?,
            serde_json::to_value(&new_text)?
        );
        assert_eq!(old_text.next_offset, None);
        assert_eq!(old_text.artifact.ssa_status, crate::ssa::SsaStatus::Partial);
        old_text.artifact.artifact_id = after.1;
        old_text.artifact.graph_artifact_id = after.0;
        assert_eq!(
            serde_json::to_value(old_text)?,
            serde_json::to_value(new_text)?
        );
    }
    Ok(())
}
