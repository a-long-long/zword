//! That every new plan carries the request of one-function commands, and with it
//! the 0.2.7 output generation (semantic bit 88), and that a plan 0.2.6 made is
//! found under its own key and keeps its texts.

use super::*;

const BIT: semantic_profiles::ProfileId = semantic_profiles::OUTPUTS_027_PROFILE_OFFSET;

/// The key of a new plan differs from the one such a plan had before it shared
/// the rules in nothing but the request, and no key of an earlier plan has that
/// request: it alone tells the two apart.
#[test]
fn every_new_plan_carries_the_request_of_one_function() -> Result<()> {
    let now = rules::current().text;
    assert_eq!(BIT, 1 << 88);
    assert_ne!(now.id & BIT, 0);
    let limits = DiscoveryLimits::default();
    for name in every_kind::PLAN_NAMES {
        let earlier: Vec<_> = expression_keys(&profile(name))
            .chain(detached_semantic_keys(profile(name)))
            .collect();
        for key in &earlier {
            assert!(common_rules(key).is_none(), "{name}");
            assert_eq!(key.semantic_profile & BIT, 0, "{name}");
        }
        assert!(common_rules_cpus(name).count() > 0, "{name}");
        for cpu in common_rules_cpus(name) {
            let at = format!("{name} {cpu:?}");
            // v200 asked for the tag reads of arm64e.x1 kernels before.
            let tags = if cpu == SnapshotCpu::FilesetX1 {
                semantic_profiles::AARCH64_LDG_PROFILE_OFFSET
            } else {
                0
            };
            let key = cpu.rendering_key(name);
            let before = cpu.outputs_026_rendering_key(name);
            assert_eq!(key.semantic_profile, now.id, "{at}");
            assert_ne!(before.semantic_profile, key.semantic_profile, "{at}");
            assert_eq!(before.semantic_profile & tags, tags, "{at}");
            assert!(common_rules(&before).is_none(), "{at}");
            assert!(
                earlier.contains(&before)
                    || writable_kernel_key(&before)
                    || before == outputs_025_thumb_calls_key(),
                "{at}"
            );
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
            // Builds between 0.2.6 and 0.2.7 made plans with the outputs over
            // a request of their own. They can be read, and are not listed.
            other.semantic_profile |= BIT;
            let digest = crate::decompile::callees::source_digest_for_profile;
            other.callee_sources = Some(digest(other.semantic_profile).to_owned());
            assert!(common_rules(&other).is_none(), "{at}");
        }
    }
    Ok(())
}

/// The kinds that shared the rules in 0.2.6 had the same request without the
/// bit, and all but v200 without that of tag reads. The graphs of that release
/// belong to it.
#[test]
fn plans_that_shared_the_rules_in_026_have_the_rules_of_026() -> Result<()> {
    let mut shared = 0;
    for name in every_kind::PLAN_NAMES {
        for &cpu in common_rules_cpus_026(name) {
            let at = format!("{name} {cpu:?}");
            let prior = cpu.common_key(name, rules::releases()[1]);
            let mut key = cpu.rendering_key(name);
            assert_ne!(prior.callee_sources, key.callee_sources, "{at}");
            let rules = common_rules(&prior).context("no rules")?;
            assert!(rules.graph == AnalysisProfile::PreOutputs027, "{at}");
            assert!(valid_fileset_x1_key(&prior), "{at}");
            key.semantic_profile ^= BIT;
            if cpu != SnapshotCpu::FilesetX1 {
                key.semantic_profile ^= semantic_profiles::AARCH64_LDG_PROFILE_OFFSET;
            }
            key.callee_sources.clone_from(&prior.callee_sources);
            assert_eq!(prior, key, "{at}");
            shared += 1;
        }
    }
    assert_eq!(shared, 11);
    Ok(())
}

/// The plans of PE images with large import tables have a marker beside the
/// request, and are found without their image.
#[test]
fn plans_of_large_import_tables_share_the_rules() -> Result<()> {
    let large = detached_large_pe_import_keys();
    for (cpu, name) in [
        (SnapshotCpu::X64, PE_X64_SIGNED_DISPATCH_SWEEP_PROFILE),
        (SnapshotCpu::I386, PE_I386_CALLER_CLEANUP_SWEEP_PROFILE),
        (SnapshotCpu::Other, PE_AARCH64_FLOAT_CHECKS_SWEEP_PROFILE),
    ] {
        let marked = |key: ProfileKey| ProfileKey {
            pe_imports: Some(LARGE_PE_IMPORTS.to_owned()),
            ..key
        };
        let new = marked(cpu.rendering_key(name));
        let prior = marked(cpu.outputs_026_rendering_key(name));
        let position = |key| large.iter().position(|listed| listed == key);
        assert!(position(&new).is_some() && position(&new) < position(&prior));
        let rules = common_rules(&new).context("no rules")?;
        assert!(rules.graph == AnalysisProfile::Current, "{name}");
        assert!(common_rules(&prior).is_none(), "{name}");
        assert!(valid_fileset_x1_key(&new) && valid_fileset_x1_key(&prior));
        let mut other = new;
        other.pe_imports = Some("another marker".to_owned());
        assert!(common_rules(&other).is_none(), "{name}");
    }
    Ok(())
}

/// A graph does not say which byte order or ELF class its image has. For every
/// ELF header of an AArch64 or ARM32 image, a function decompiled alone selects
/// the bit exactly where the sweep of the image does.
#[test]
fn a_one_function_request_selects_the_outputs_where_the_sweep_does() -> Result<()> {
    let scratch = crate::strings::fixtures::Scratch::new("outputs-027-elf");
    let path = scratch.0.join("image.elf");
    let mut selected = Vec::new();
    // ret, and bx lr
    for (machine, word) in [(183_u16, 0xd65f_03c0_u32), (40, 0xe12f_ff1e)] {
        for (class, data) in [(1_u8, 1_u8), (1, 2), (2, 1), (2, 2)] {
            let at = format!("machine {machine} class {class} data {data}");
            let bytes = explicit_returns_keys::elf(class, data, machine, 2, &word.to_le_bytes());
            fs::write(&path, &bytes)?;
            let (name, _, cpu) = snapshot_sweep_profile(&scratch.0, &path)?;
            let Ok(image) = Image::open_snapshot_bytes(&path, bytes.into()) else {
                continue;
            };
            let limits = Limits {
                max_instructions: 64,
                max_blocks: 16,
            };
            let current = AnalysisProfile::Current;
            let Ok(graph) = analyze_function_with_profile(&image, 0x1000, limits, current, None)
            else {
                continue;
            };
            let taken = |request| semantic_profiles::for_graph(request, &graph).has_outputs_027();
            let alone = taken(semantic_profiles::current());
            let key = cpu.rendering_key(name);
            assert_eq!(alone, taken(semantic_profile_of(Some(&key))), "{at}");
            if alone {
                selected.push((machine, class, data));
            }
        }
    }
    for image in [(183, 2, 1), (40, 1, 1)] {
        assert!(selected.contains(&image), "{image:?}: {selected:?}");
    }
    Ok(())
}

/// `calls_dies_guarded` of `tests/fixtures/noreturn/mac-x64.cpp`, built for
/// AArch64, calls a function that ends in `abort` and has a landing pad; the one
/// `calls_dies` calls has none. Nothing at either call says that the code behind
/// it is not reached. A plan 0.2.6 made ends the second at the call and goes on
/// with a graph and a text of the first that run on, under the name they had,
/// beside the new plan of the same image.
#[test]
fn a_plan_of_026_keeps_the_graphs_of_arm64_mac_code() -> Result<()> {
    const CALLS_DIES: u64 = 0x1_0000_09f8;
    const CALLS_DIES_GUARDED: u64 = 0x1_0000_0ae0;
    let bytes = include_bytes!("../../../tests/fixtures/noreturn/mac-a64-clang-O1.macho");
    let fixture = Fixture::build_with_bytes(bytes);
    let (root, binary) = (&fixture.root, &fixture.binary_id);
    let snapshot = open_snapshot(root, binary)?;
    let key = SnapshotCpu::Other.outputs_026_rendering_key(MACHO_FLOAT_CHECKS_SWEEP_PROFILE);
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
    for (id, analyzer, guarded_ends) in [
        (&old.sweep_id, "call-cycles-v1", false),
        (&new.sweep_id, "outputs-027-v1", true),
        (&old.sweep_id, "call-cycles-v1", false),
    ] {
        for (caller, ends) in [(CALLS_DIES, true), (CALLS_DIES_GUARDED, guarded_ends)] {
            let (name, text) = outputs_025_keys::swept(&fixture, id, caller)?;
            assert!(name.ends_with(analyzer), "{name}");
            assert_eq!(text.contains("__no_fallthrough()"), ends, "{text}");
            assert_eq!(text.contains("sink"), !ends, "{text}");
            assert!(text.contains("+ 3"), "{text}");
        }
    }
    Ok(())
}

/// A plan 0.2.6 made goes on under its own key, with texts that name the profile
/// they were made with, beside the new plan of the same image. Both read the
/// same graphs.
#[test]
fn a_plan_of_026_keeps_its_profile_beside_the_new_one() -> Result<()> {
    for (machine, code) in [
        // mov eax, edi; ret
        (62_u16, &[0x89_u8, 0xf8, 0xc3][..]),
        // add x0, x0, x1; ret
        (183, &[0x00, 0x00, 0x01, 0x8b, 0xc0, 0x03, 0x5f, 0xd6]),
    ] {
        let fixture = Fixture::build_with_code(machine, code);
        let (root, binary) = (&fixture.root, &fixture.binary_id);
        let snapshot = open_snapshot(root, binary)?;
        let (name, _, cpu) = snapshot_sweep_profile(root, &snapshot)?;
        let detached = || {
            prepare_sweep_without_snapshot(root, binary, DiscoveryLimits::default(), || {
                panic!("a saved plan must not need its image")
            })
        };
        let key = cpu.outputs_026_rendering_key(name);
        let old = prepare_sweep_profile(
            root,
            binary,
            plan_limits(DiscoveryLimits::default(), &key),
            key.clone(),
            Some(&snapshot),
            || ImageSource::resolve_in_store(root, &snapshot).map(SweepPlanImage::Stored),
        )?;
        assert_eq!(detached()?.sweep_id, old.sweep_id);
        let read = |id: &str| -> Result<(String, u128)> {
            assert_eq!(run_sweep_slice(root, binary, id, 8)?.pending, 0);
            let row = read_sweep_page(root, binary, id, 0, 8)?
                .entries
                .into_iter()
                .find(|entry| entry.candidate.address == 0x1000)
                .and_then(|entry| entry.result)
                .context("no row")?;
            let pin = row.decompilation_artifact_id.context("no text")?;
            let made = crate::decomp_store::stored_semantic_profile(root, binary, 0x1000, &pin)?;
            Ok((row.graph_artifact_id.context("no graph")?, made))
        };
        let before = read(&old.sweep_id)?;
        let new = fixture.prepare();
        assert_ne!(old.sweep_id, new.sweep_id);
        assert_eq!(detached()?.sweep_id, new.sweep_id);
        let after = read(&new.sweep_id)?;
        assert_eq!(after.0, before.0, "machine {machine}");
        assert_eq!(before.1 & BIT, 0, "machine {machine}");
        // Bit 12 is the record of the instruction of a call beside its line.
        assert_eq!(after.1, before.1 | BIT | 1 << 12, "machine {machine}");
        assert_eq!(read(&old.sweep_id)?, before);
        assert_eq!(open_plan(root, binary, &old.sweep_id)?.1.profile, Some(key));
    }
    Ok(())
}

/// 0.2.7 changes graphs of Mach-O arm64 and x86-64 code, and has one analyzer
/// name for them. A plan 0.2.6 made goes on with the names it gave its graphs,
/// beside the new plan of the same image. The functions here are those that
/// nothing of the release changes: their graphs differ in the name alone, and
/// their texts not at all.
#[test]
fn a_plan_of_026_keeps_the_analyzer_of_its_mac_graphs() -> Result<()> {
    let arm64 = &include_bytes!("../../../tests/fixtures/noreturn/handlers-clang-O1.macho")[..];
    let intel = &include_bytes!("../../../tests/fixtures/noreturn/mac-x64-clang-O1.macho")[..];
    let other = SnapshotCpu::Other;
    for (bytes, cpu, profile, analyzer) in [
        (
            arm64,
            other,
            MACHO_FLOAT_CHECKS_SWEEP_PROFILE,
            "call-cycles-v1",
        ),
        (
            intel,
            SnapshotCpu::X64,
            MACHO_X64_DISPATCH_SWEEP_PROFILE,
            "outputs-026-v1",
        ),
    ] {
        let fixture = Fixture::build_with_bytes(bytes);
        let (root, binary) = (&fixture.root, &fixture.binary_id);
        let snapshot = open_snapshot(root, binary)?;
        assert_eq!(snapshot_sweep_profile(root, &snapshot)?.0, profile);
        let key = cpu.outputs_026_rendering_key(profile);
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
        let graphs = |id: &str| -> Result<Vec<(u64, String)>> {
            while run_sweep_slice(root, binary, id, 32)?.pending > 0 {}
            let page = read_sweep_page(root, binary, id, 0, 64)?;
            let row = |entry: SweepEntry| {
                let graph = entry.result.and_then(|row| row.graph_artifact_id);
                Ok((entry.candidate.address, graph.context("no graph")?))
            };
            page.entries.into_iter().map(row).collect()
        };
        let before = graphs(&old.sweep_id)?;
        let after = graphs(&new.sweep_id)?;
        assert!(before.len() > 5 && before.len() == after.len(), "{profile}");
        for ((address, was), (same, is)) in before.iter().zip(&after) {
            assert_eq!(address, same);
            fixture.assert_only_the_analyzer_differs(*address, was, is)?;
            let (named, text) = outputs_025_keys::swept(&fixture, &old.sweep_id, *address)?;
            assert!(named.ends_with(analyzer), "0x{address:x}: {named}");
            let (_, new_text) = outputs_025_keys::swept(&fixture, &new.sweep_id, *address)?;
            assert_eq!(text, new_text, "0x{address:x}");
        }
        assert_eq!(graphs(&old.sweep_id)?, before);
    }
    Ok(())
}

/// Nothing of an AArch64 Mach-O file whose compact index lists an exception
/// table without the flag was `complete` in 0.2.6. A plan of that release goes on
/// so beside a new one, which knows the tables.
#[test]
fn a_plan_of_026_keeps_the_doubt_about_every_table_of_a_file() -> Result<()> {
    const CALLS_GUARDED: u64 = 0x5e0;
    let bytes = include_bytes!("../../../tests/fixtures/noreturn/mac-a64-rust-O2.dylib");
    let fixture = Fixture::build_with_bytes(bytes);
    let (root, binary) = (&fixture.root, &fixture.binary_id);
    let snapshot = open_snapshot(root, binary)?;
    let key = SnapshotCpu::Other.outputs_026_rendering_key(MACHO_FLOAT_CHECKS_SWEEP_PROFILE);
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
    for (id, status) in [
        (&old.sweep_id, SweepResultStatus::Partial),
        (&new.sweep_id, SweepResultStatus::Complete),
        (&old.sweep_id, SweepResultStatus::Partial),
    ] {
        while run_sweep_slice(root, binary, id, 32)?.pending > 0 {}
        let page = read_sweep_page(root, binary, id, 0, 64)?;
        let row = page
            .entries
            .into_iter()
            .find(|entry| entry.candidate.address == CALLS_GUARDED)
            .and_then(|entry| entry.result)
            .context("no row")?;
        assert_eq!(row.status, status);
    }
    Ok(())
}
