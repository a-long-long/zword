//! Which sweep keys carry the 0.2.6 output generation (semantic bit 89), and
//! that a plan 0.2.5 made is found under its own key and keeps its graphs.

use super::*;

const BIT: semantic_profiles::ProfileId = semantic_profiles::OUTPUTS_026_PROFILE_OFFSET;

/// Plans of x86-64 code alone carry the bit, in the names that they share with
/// other CPUs too. The key 0.2.5 planned with differs in nothing else.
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
            let fresh = cpu.own_rendering_key(name);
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
        SnapshotCpu::X64.rendering_key(name),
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
            let fresh = cpu.rendering_key(name);
            assert_eq!(fresh, cpu.outputs_025_rendering_key(name), "{name}");
        }
        let mut keys = detached_semantic_keys(profile(name));
        assert!(keys.all(|key| key.semantic_profile & BIT == 0), "{name}");
    }
}

/// Under nine names, new plans of some CPUs share the rules of one-function
/// commands since 0.2.6. Their key differs from the one such a plan had before
/// in nothing but the request, and no key of an earlier plan has that request:
/// it alone tells the two apart.
#[test]
fn plans_that_share_the_rules_carry_the_request_of_one_function() -> Result<()> {
    let now = rules::current().text;
    let limits = DiscoveryLimits::default();
    for name in [
        SWEEP_PROFILE,
        MACHO_EARLY_STACK_FAILURE_SWEEP_PROFILE,
        MACHO_SLICE_SWEEP_PROFILE,
        MACHO_VIEW_SWEEP_PROFILE,
        ORBIS_SWEEP_PROFILE,
        AARCH64_VECTOR_COMPARE_ADD_SWEEP_PROFILE,
        MACHO_AARCH64_OBJC_MESSAGES_SWEEP_PROFILE,
        MACHO_ARM64E_X1_SWEEP_PROFILE,
        MACHO_BRANCH_PROOFS_SWEEP_PROFILE,
    ] {
        let earlier: Vec<_> = expression_keys(&profile(name))
            .chain(detached_semantic_keys(profile(name)))
            .collect();
        assert!(
            earlier.iter().all(|key| common_rules(key).is_none()),
            "{name}"
        );
        assert!(!common_rules_cpus(name).is_empty(), "{name}");
        for &cpu in common_rules_cpus(name) {
            let at = format!("{name} {cpu:?}");
            // v200 asks for the tag reads of arm64e.x1 kernels as well.
            let tags = if cpu == SnapshotCpu::FilesetX1 {
                semantic_profiles::AARCH64_LDG_PROFILE_OFFSET
            } else {
                0
            };
            let (key, before) = (cpu.rendering_key(name), cpu.own_rendering_key(name));
            assert_eq!(key.semantic_profile, now.id | tags, "{at}");
            assert_ne!(before.semantic_profile, key.semantic_profile, "{at}");
            assert_eq!(before.semantic_profile & tags, tags, "{at}");
            assert!(common_rules(&before).is_none(), "{at}");
            assert!(earlier.contains(&before) || writable_kernel_key(&before));
            let rules = common_rules(&key).context("no rules")?;
            assert!(rules.graph == AnalysisProfile::Current, "{at}");
            assert!(valid_fileset_x1_key(&key) && valid_fileset_x1_key(&before));
            assert_eq!(plan_limits(limits, &key), plan_limits(limits, &before));
            assert_ne!(
                profile_id_for(limits, &key)?,
                profile_id_for(limits, &before)?
            );
            let mut other = key.clone();
            other.semantic_profile ^= semantic_profiles::AARCH64_LDG_PROFILE_OFFSET;
            assert!(common_rules(&other).is_none(), "{at}");
            other = key.clone();
            other.callee_sources.clone_from(&before.callee_sources);
            assert!(common_rules(&other).is_none(), "{at}");
            other.semantic_profile = before.semantic_profile;
            other.ir_schema_version = before.ir_schema_version;
            assert_eq!(other, before, "{at}");
        }
        for cpu in outputs_025_cpus(name) {
            if !common_rules_cpus(name).contains(cpu) {
                assert_eq!(cpu.rendering_key(name), cpu.own_rendering_key(name));
            }
        }
    }
    Ok(())
}

/// `calls_dies` of `tests/fixtures/noreturn/mac-x64.cpp` calls a function
/// that ends in `abort`, and nothing at the call says so. A plan 0.2.5 made
/// goes on with a graph and a text that run on behind the call, under the name
/// they had, beside the new plan of the same image. So does the code of a
/// landing pad, which is read apart from the plan's own graphs.
#[test]
fn a_plan_of_025_keeps_the_graphs_of_intel_mac_code() -> Result<()> {
    const CALLS_DIES: u64 = 0x1_0000_0a00;
    let bytes = include_bytes!("../../../tests/fixtures/noreturn/mac-x64-clang-O1.macho");
    let fixture = Fixture::build_with_bytes(bytes);
    let (root, binary) = (&fixture.root, &fixture.binary_id);
    let snapshot = open_snapshot(root, binary)?;
    let key = SnapshotCpu::X64.outputs_025_rendering_key(MACHO_X64_DISPATCH_SWEEP_PROFILE);
    let old = prepare_sweep_profile(
        root,
        binary,
        plan_limits(DiscoveryLimits::default(), &key),
        key,
        Some(&snapshot),
        || ImageSource::resolve_in_store(root, &snapshot).map(SweepPlanImage::Stored),
    )?;
    let new = fixture.prepare();
    assert_ne!(old.sweep_id, new.sweep_id);
    for (id, analyzer, ends) in [
        (&old.sweep_id, "outputs-025-v1", false),
        (&new.sweep_id, "outputs-026-v1", true),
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
