//! Which sweep keys carry the 0.2.6 output generation (semantic bit 89), and
//! that a plan 0.2.5 made is found under its own key and keeps its graphs.

use std::collections::BTreeSet;

use super::*;

const BIT: semantic_profiles::ProfileId = semantic_profiles::OUTPUTS_026_PROFILE_OFFSET;

/// Plans of x86-64 code alone carry the bit, in the names that they share with
/// other CPUs too. The key 0.2.5 planned with differs in nothing else. New plans
/// have another request (`outputs_027_keys`).
#[test]
fn plans_of_x86_64_code_carry_the_outputs_over_their_025_key() {
    assert_eq!(BIT, 1 << 89);
    let mut carried = 0;
    for name in [
        SWEEP_PROFILE,
        MACHO_SLICE_SWEEP_PROFILE,
        PE_X64_SIGNED_DISPATCH_SWEEP_PROFILE,
        COFF_X64_OBJECT_SWEEP_PROFILE,
        ELF_X64_UNGUARDED_TABLES_SWEEP_PROFILE,
        ORBIS_SWEEP_PROFILE,
        MACHO_X64_DISPATCH_SWEEP_PROFILE,
        MACHO_EARLY_STACK_FAILURE_SWEEP_PROFILE,
        MACHO_VIEW_SWEEP_PROFILE,
    ] {
        let mut new = Vec::new();
        let expressions: Vec<_> = expression_keys(&profile(name)).collect();
        let detached: Vec<_> = detached_semantic_keys(profile(name)).collect();
        for &cpu in outputs_025_cpus(name) {
            let at = format!("{name} {cpu:?}");
            let fresh = cpu.outputs_026_rendering_key(name);
            let prior = cpu.outputs_025_rendering_key(name);
            assert!(made_with_outputs_025(Some(&prior)), "{at}");
            if cpu != SnapshotCpu::X64 {
                assert_eq!(fresh, prior, "{at}");
                continue;
            }
            assert_eq!(fresh, with_outputs_026(prior.clone()), "{at}");
            assert_eq!(fresh.semantic_profile ^ prior.semantic_profile, BIT);
            for keys in [&expressions, &detached] {
                assert!(keys.contains(&prior), "{at}");
                check_outputs_026_prefix(keys);
            }
            new.push(fresh);
        }
        carried += new.len();
        for keys in [expressions, detached] {
            let marked = keys.iter().filter(|key| key.semantic_profile & BIT != 0);
            assert!(marked.eq(&new), "{name}");
        }
    }
    assert_eq!(carried, 9);
    let name = PE_X64_SIGNED_DISPATCH_SWEEP_PROFILE;
    let large = detached_large_pe_import_keys();
    for key in [
        SnapshotCpu::X64.outputs_026_rendering_key(name),
        SnapshotCpu::X64.outputs_025_rendering_key(name),
    ] {
        let marked = ProfileKey {
            pe_imports: Some(LARGE_PE_IMPORTS.to_owned()),
            ..key
        };
        assert!(large.contains(&marked));
    }
    for name in [
        PE_I386_CALLER_CLEANUP_SWEEP_PROFILE,
        PE_I386_RET_SWEEP_PROFILE,
        XBE_SWEEP_PROFILE,
        PE_AARCH64_FLOAT_CHECKS_SWEEP_PROFILE,
        ELF_AARCH64_LINUX_SYSCALLS_SWEEP_PROFILE,
        ARM32_ELF_CORE_SWEEP_PROFILE,
        MACHO_FLOAT_CHECKS_SWEEP_PROFILE,
    ] {
        for cpu in outputs_025_cpus(name) {
            let fresh = cpu.outputs_026_rendering_key(name);
            assert_eq!(fresh, cpu.outputs_025_rendering_key(name), "{name}");
        }
        let mut keys = detached_semantic_keys(profile(name));
        assert!(keys.all(|key| key.semantic_profile & BIT == 0), "{name}");
    }
}

/// `calls_dies` of `tests/fixtures/noreturn/mac-x64.cpp` calls a function
/// that ends in `abort`, and nothing at the call says so. A plan 0.2.5 made
/// goes on with a graph and a text that run on behind the call, under the name
/// they had, beside the new plan of the same image and one 0.2.6 made. So does
/// the code of a landing pad, which is read apart from the plan's own graphs.
#[test]
fn a_plan_of_025_keeps_the_graphs_of_intel_mac_code() -> Result<()> {
    const CALLS_DIES: u64 = 0x1_0000_0a00;
    let bytes = include_bytes!("../../../tests/fixtures/noreturn/mac-x64-clang-O1.macho");
    let fixture = Fixture::build_with_bytes(bytes);
    let (root, binary) = (&fixture.root, &fixture.binary_id);
    let snapshot = open_snapshot(root, binary)?;
    let plan = |key: ProfileKey| {
        prepare_sweep_profile(
            root,
            binary,
            plan_limits(DiscoveryLimits::default(), &key),
            key,
            Some(&snapshot),
            || ImageSource::resolve_in_store(root, &snapshot).map(SweepPlanImage::Stored),
        )
    };
    let name = MACHO_X64_DISPATCH_SWEEP_PROFILE;
    let old = plan(SnapshotCpu::X64.outputs_025_rendering_key(name))?;
    let later = plan(SnapshotCpu::X64.outputs_026_rendering_key(name))?;
    let new = fixture.prepare();
    let plans = BTreeSet::from([&old.sweep_id, &later.sweep_id, &new.sweep_id]);
    assert_eq!(plans.len(), 3);
    for (id, analyzer, ends) in [
        (&old.sweep_id, "outputs-025-v1", false),
        (&new.sweep_id, "outputs-027-v1", true),
        (&later.sweep_id, "outputs-026-v1", true),
        (&old.sweep_id, "outputs-025-v1", false),
    ] {
        let (name, text) = outputs_025_keys::swept(&fixture, id, CALLS_DIES)?;
        assert!(name.ends_with(analyzer), "{name}");
        assert_eq!(text.contains("__no_fallthrough()"), ends, "{text}");
        assert_eq!(text.contains("sink"), !ends, "{text}");
        assert!(text.contains("+ 3"), "{text}");
    }
    Ok(())
}
