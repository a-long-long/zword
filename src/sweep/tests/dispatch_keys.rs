//! The sweep profiles that give new plans the dispatcher of a one-function
//! command, and the plans made before them: Mach-O arm64 (v201, v202), raw
//! ARM32 (v203), PE AArch64 and AArch64 COFF objects (v204), x86-64 COFF
//! objects (v205), thin Mach-O x86-64 (v206) and PlayStation Vita modules (v210).

use super::*;
use crate::decomp_store::read_decompilation_page;

const HIER: &[u8] = include_bytes!("../../../tests/fixtures/classes/hier-macho-O2.dylib");
const FLASH: &[u8] = include_bytes!("../../../tests/fixtures/arm32_semantics/cortexm-O2.bin");
const STATUS: u128 = 1 << 105;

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

/// Every row of a finished sweep: address, status, graph and text pins and
/// the text.
type Row = (
    u64,
    SweepResultStatus,
    Option<String>,
    Option<String>,
    String,
);

fn rows(root: &Path, id: &str, sweep_id: &str) -> Result<Vec<Row>> {
    while run_sweep_slice(root, id, sweep_id, 32)?.pending > 0 {}
    let mut entries = Vec::new();
    let mut offset = Some(0);
    while let Some(at) = offset {
        let page = read_sweep_page(root, id, sweep_id, at, 32)?;
        entries.extend(page.entries);
        offset = page.next_offset;
    }
    entries
        .into_iter()
        .map(|entry| {
            let row = entry.result.context("missing result")?;
            let text = match &row.decompilation_artifact_id {
                Some(pin) => {
                    let mut lines = Vec::new();
                    let mut offset = Some(0);
                    while let Some(at) = offset {
                        let page = read_decompilation_page(root, id, row.address, pin, at, 128)?;
                        lines.extend(page.lines.into_iter().map(|line| line.text));
                        offset = page.next_offset;
                    }
                    lines.join("\n")
                }
                None => String::new(),
            };
            Ok((
                row.address,
                row.status,
                row.graph_artifact_id,
                row.decompilation_artifact_id,
                text,
            ))
        })
        .collect()
}

/// The semantic ids of every key the lists of `name` hold.
fn listed_semantics(name: &str) -> Vec<(String, u128)> {
    expression_keys(&profile(name))
        .chain(prior_expression_keys(profile(name)))
        .map(|key| (key.name, key.semantic_profile))
        .collect()
}

#[test]
fn v201_and_v202_take_row_83_over_the_layers_of_v183_and_v184() -> Result<()> {
    assert!(MACHO_FLOAT_CHECKS_SWEEP_PROFILE.ends_with("+image-sweep-v201"));
    assert!(MACHO_ARM64E_X1_FLOAT_CHECKS_SWEEP_PROFILE.ends_with("+image-sweep-v202"));
    let limits = DiscoveryLimits::default();
    let row = semantic_profiles::system_float_values();
    assert_eq!((row.id, row.ir_schema), (83, 60));
    for (x1, earlier, successor) in [
        (
            false,
            MACHO_BRANCH_PROOFS_SWEEP_PROFILE,
            MACHO_FLOAT_CHECKS_SWEEP_PROFILE,
        ),
        (
            true,
            MACHO_ARM64E_X1_BRANCH_PROOFS_SWEEP_PROFILE,
            MACHO_ARM64E_X1_FLOAT_CHECKS_SWEEP_PROFILE,
        ),
    ] {
        assert!(is_sealed_profile(successor));
        assert_eq!(macho_successor(successor), Some(successor));
        assert_eq!(plans_arm64e_x1(successor), x1);
        assert_eq!(newest_macho_profile(x1), successor);
        assert!(macho_float_checks(successor) && !macho_float_checks(earlier));
        // Analyzer, discovery, limits and every layer below the dispatcher
        // are the earlier profile's: the keys differ only by name there.
        let keys: [fn(&str) -> ProfileKey; 2] = [
            |name| newest_key(profile(name)),
            |name| latest_semantic_key(profile(name)),
        ];
        for key in keys {
            let mut renamed = key(successor);
            renamed.name = earlier.to_owned();
            assert_eq!(renamed, key(earlier));
        }
        // The key of a v183 or v184 plan, as the builds before v201 planned
        // it (with the call arguments of bit 117, which 0.2.3 does not
        // have), is what it was.
        let released = SnapshotCpu::Other.rendering_key(earlier);
        assert_eq!(
            released,
            with_arm_call_arguments(with_slot_types(with_tail_jumps(with_arm_operands(
                with_expressions(newest_key(profile(earlier)))
            ))))
        );
        assert_eq!(released.ir_schema_version, 47);
        assert_eq!(
            semantic_profiles::base_profile_id(released.semantic_profile),
            70
        );
        assert_eq!(released.semantic_profile & STATUS, 0);
        assert_eq!(macho_arm64_float_dispatch(&released), None);
        // The new key: the same layers over row 83, with its schema, its
        // callee source digest and the status layer.
        // Plans of 0.2.5 and 0.2.6 took bit 60 over the key the profile began
        // with.
        let fresh = SnapshotCpu::Other.prior_rendering_key(successor);
        let outputs = with_outputs_025(fresh.clone());
        assert_eq!(
            SnapshotCpu::Other.outputs_026_rendering_key(successor),
            outputs
        );
        let newest = SnapshotCpu::Other.rendering_key(successor);
        let mut expected = released.clone();
        expected.name = successor.to_owned();
        expected.semantic_profile = (released.semantic_profile ^ 70) | 83;
        expected.ir_schema_version = 60;
        expected.callee_sources = Some(
            crate::decompile::callees::source_digest_for_profile(expected.semantic_profile)
                .to_owned(),
        );
        assert_eq!(
            before_ssa_provenance(newest_key(profile(successor))),
            expected
        );
        expected.semantic_profile |= STATUS;
        // The key 0.2.4 planned with; new plans add the 0.2.5 outputs.
        assert_eq!(before_outputs_025(newest_key(profile(successor))), expected);
        assert_eq!(fresh, expected);
        let semantic = semantic_profile_of(Some(&fresh));
        assert_eq!(semantic.id, fresh.semantic_profile);
        assert_eq!(semantic.ir_schema, 60);
        assert!(semantic.reports_unrendered_xmm_results() && semantic.has_ssa_provenance());
        assert!(!semantic_profile_of(Some(&released)).reports_unrendered_xmm_results());
        // No Mach-O key takes bit 98 or bit 99; bit 63 is the x1 profile's.
        assert_eq!(fresh.semantic_profile & (3 << 98), 0);
        assert_eq!(fresh.semantic_profile & (1 << 63) != 0, x1);
        assert_eq!(fresh.discovery, released.discovery);
        assert_eq!(fresh.function_limits, released.function_limits);
        assert_eq!(plan_limits(limits, &fresh), plan_limits(limits, &released));
        assert_ne!(
            profile_id_for(limits, &fresh)?,
            profile_id_for(limits, &released)?
        );
        // One key began the name, and a detached lookup probes it after
        // the one of 0.2.5 and 0.2.6, and no other of a request of its own.
        let known = [outputs.clone(), fresh.clone()];
        assert_eq!(
            detached_semantic_keys(profile(successor)).collect::<Vec<_>>(),
            known
        );
        assert_eq!(
            expression_keys(&profile(successor))
                .take(2)
                .collect::<Vec<_>>(),
            known
        );
        // The requested semantic id is no other listed key's.
        for name in [
            earlier,
            MACHO_AARCH64_OBJC_MESSAGES_SWEEP_PROFILE,
            ELF_AARCH64_LINUX_SYSCALLS_SWEEP_PROFILE,
            ELF_X64_UNGUARDED_TABLES_SWEEP_PROFILE,
            ARM32_ELF_CORE_SWEEP_PROFILE,
            SWEEP_PROFILE,
            MACHO_SLICE_SWEEP_PROFILE,
            if x1 {
                MACHO_FLOAT_CHECKS_SWEEP_PROFILE
            } else {
                MACHO_ARM64E_X1_FLOAT_CHECKS_SWEEP_PROFILE
            },
        ] {
            for (listed, id) in listed_semantics(name) {
                assert_ne!(id, fresh.semantic_profile, "{listed}");
                assert_ne!(id, outputs.semantic_profile, "{listed}");
                assert_ne!(id, newest.semantic_profile, "{listed}");
            }
        }
    }
    // The ids 0.2.4 planned with stay those of its keys, without bit 60.
    assert_eq!(
        profile_id_for(
            limits,
            &SnapshotCpu::Other.prior_rendering_key(MACHO_FLOAT_CHECKS_SWEEP_PROFILE)
        )?,
        V201_ID
    );
    assert_eq!(
        profile_id_for(
            limits,
            &SnapshotCpu::Other.prior_rendering_key(MACHO_ARM64E_X1_FLOAT_CHECKS_SWEEP_PROFILE)
        )?,
        V202_ID
    );
    Ok(())
}

const V201_ID: &str = "22c7a3e7fda034a854ad1eb534e425b854d12b5e35ed0aec6c0dc9a2a0128204";
const V202_ID: &str = "edaef13f0cfa13bbf81789dcb8e57885a7f5b41e715fda7b22e47bac9e9b36db";
const V203_ID: &str = "e7c826e05023425e74b5d96bdee72fcfbae8ff4bb0221aa82580dcbdf86a4869";

/// A v183 plan made before v201 keeps its id, rows and text, in either
/// order of running, and its sweep still reports the functions row 83
/// calls `partial` as `complete`.
#[test]
fn a_v183_plan_resumes_with_its_rows_beside_a_v201_plan() -> Result<()> {
    let mut seen = Vec::new();
    for old_first in [true, false] {
        let fixture = Fixture::build_with_bytes(HIER);
        let (root, id) = (&fixture.root, &fixture.binary_id);
        let released = SnapshotCpu::Other.rendering_key(MACHO_BRANCH_PROOFS_SWEEP_PROFILE);
        let old = plan(root, id, released.clone())?;
        assert_eq!(
            old.sweep_id,
            profile_id_for(DiscoveryLimits::default(), &released)?
        );
        let fresh = fixture.prepare();
        assert_eq!(
            fresh.sweep_id,
            profile_id_for(
                DiscoveryLimits::default(),
                &SnapshotCpu::Other.rendering_key(MACHO_FLOAT_CHECKS_SWEEP_PROFILE)
            )?
        );
        assert_ne!(fresh.sweep_id, old.sweep_id);
        assert_eq!(fresh.candidate_count, old.candidate_count);
        let (before, after) = if old_first {
            let before = rows(root, id, &old.sweep_id)?;
            (before, rows(root, id, &fresh.sweep_id)?)
        } else {
            let after = rows(root, id, &fresh.sweep_id)?;
            (rows(root, id, &old.sweep_id)?, after)
        };
        // Reading the old plan again changes nothing.
        assert_eq!(rows(root, id, &old.sweep_id)?, before);
        assert_eq!(before.len(), 49);
        assert_eq!(before.len(), after.len());
        // An older plan keeps the pin from before the analyzer of call cycles.
        assert_eq!(
            before[0].2.as_deref().unwrap(),
            "7b3fb2ca57f1d7a977f2833849316fb4ffe47683b6347716b9a6d7ae555dfafc"
        );
        let partial = |rows: &[Row]| {
            rows.iter()
                .filter(|row| row.1 == SweepResultStatus::Partial)
                .count()
        };
        assert_eq!((partial(&before), partial(&after)), (0, 17));
        for (earlier, later) in before.iter().zip(&after) {
            assert_eq!(earlier.0, later.0);
            // The analyzer has a new name, and the graphs are the same.
            let [was, is] = [&earlier.2, &later.2].map(|pin| pin.as_deref().unwrap());
            fixture.assert_only_the_analyzer_differs(earlier.0, was, is)?;
            assert_ne!(earlier.3, later.3);
        }
        // Beside the v201 plan as 0.2.4 made it: one analyzer, shared graphs.
        let v201 = SnapshotCpu::Other.prior_rendering_key(MACHO_FLOAT_CHECKS_SWEEP_PROFILE);
        let v201 = plan(root, id, v201)?;
        assert_eq!(v201.sweep_id, V201_ID);
        let shared = rows(root, id, &v201.sweep_id)?;
        assert_eq!(shared.len(), before.len());
        for (earlier, later) in before.iter().zip(&shared) {
            assert_eq!((earlier.0, &earlier.2), (later.0, &later.2));
            assert_ne!(earlier.3, later.3);
        }
        // The plan a detached store resumes is the newest.
        let detached =
            prepare_sweep_without_snapshot(root, id, DiscoveryLimits::default(), || {
                panic!("sealed plan")
            })?;
        assert_eq!(detached.sweep_id, fresh.sweep_id);
        seen.push((before, after));
    }
    assert_eq!(seen[0], seen[1]);
    Ok(())
}

#[test]
fn v203_takes_row_85_with_the_layers_of_a_raw_arm32_graph() -> Result<()> {
    let name = RAW_ARM32_INDIRECT_SWEEP_PROFILE;
    assert!(name.ends_with("+image-sweep-v203") && is_sealed_profile(name));
    let limits = DiscoveryLimits::default();
    // The key of 0.2.4 plans, below the 0.2.5 outputs of bit 60 that those of
    // 0.2.5 and 0.2.6 took (`outputs_025_keys`).
    let newest = SnapshotCpu::Other.outputs_026_rendering_key(name);
    let fresh = before_outputs_025(newest_key(profile(name)));
    assert_eq!(newest, with_outputs_025(fresh.clone()));
    assert_eq!(newest.semantic_profile ^ fresh.semantic_profile, 1 << 60);
    let semantic = semantic_profile_of(Some(&fresh));
    assert_eq!(semantic.id, fresh.semantic_profile);
    assert_eq!(semantic_profiles::base_profile_id(semantic.id), 85);
    assert_eq!((fresh.ir_schema_version, semantic.ir_schema), (61, 61));
    assert!(semantic.is_readable() && semantic.has_byte_runs());
    // The layers that read an ELF image's call index, frames and returns
    // stay with v134: bits 95, 97, 99, 105 and 116.
    for bit in [95, 97, 99, 105, 116] {
        assert_eq!(fresh.semantic_profile & (1 << bit), 0, "bit {bit}");
    }
    assert_eq!(fresh, before_ssa_provenance(newest_key(profile(name))));
    // Every layer but those five is the linked ARM32 ELF key's.
    let elf = before_outputs_025(newest_key(profile(ARM32_ELF_CORE_SWEEP_PROFILE)));
    let elf_only = (1 << 95) | (1 << 97) | (1 << 99) | (1 << 105) | (1 << 116);
    assert_eq!(elf.semantic_profile & !elf_only, fresh.semantic_profile);
    assert_eq!(elf.semantic_profile & elf_only, elf_only);
    // Limits and discovery are v192's.
    let v192 = SnapshotCpu::Other.rendering_key(RAW_ARM32_TABLES_SWEEP_PROFILE);
    assert_eq!(fresh.function_limits, v192.function_limits);
    assert_eq!(
        fresh.large_pe_x64_function_limits,
        v192.large_pe_x64_function_limits
    );
    assert_eq!(fresh.discovery, v192.discovery);
    assert_eq!(plan_limits(limits, &fresh), plan_limits(limits, &v192));
    assert_eq!(semantic_profile_of(Some(&v192)).ir_schema, 38);
    assert_eq!(
        detached_semantic_keys(profile(name)).collect::<Vec<_>>(),
        [newest.clone(), fresh.clone()]
    );
    // The request is the one linked ARM32 ELF plans made before the call
    // arguments of bit 116: the same dispatcher and layers, under another
    // name, so the sweep ids differ and the artifacts of a function are
    // the ones that request makes.
    let mut before_calls = with_slot_types(with_argument_slots(with_byte_runs(with_tail_jumps(
        with_arm_operands(with_expressions(newest_key(profile(
            ARM32_ELF_CORE_SWEEP_PROFILE,
        )))),
    ))));
    assert_ne!(
        profile_id_for(limits, &before_calls)?,
        profile_id_for(limits, &fresh)?
    );
    before_calls.name = name.to_owned();
    assert_eq!(before_calls, fresh);
    for other in [
        RAW_ARM32_TABLES_SWEEP_PROFILE,
        RAW_ARM32_LITERAL_POOL_SWEEP_PROFILE,
        SWEEP_PROFILE,
    ] {
        for (listed, id) in listed_semantics(other) {
            assert_ne!(id, fresh.semantic_profile, "{listed}");
        }
    }
    assert_eq!(profile_id_for(limits, &fresh)?, V203_ID);
    assert_ne!(profile_id_for(limits, &newest)?, V203_ID);
    Ok(())
}

/// v208 is v203 under its own name with the explicit-returns layer: the
/// image's format selects what else differs.
#[test]
fn v208_is_the_key_of_v203_with_explicit_returns_for_game_boy_advance_roms() -> Result<()> {
    let name = GBA_SWEEP_PROFILE;
    assert!(name.ends_with("+image-sweep-v208") && is_sealed_profile(name));
    let limits = DiscoveryLimits::default();
    let fresh = SnapshotCpu::Other.outputs_026_rendering_key(name);
    let mut raw = SnapshotCpu::Other.outputs_026_rendering_key(RAW_ARM32_INDIRECT_SWEEP_PROFILE);
    assert_eq!(plan_limits(limits, &fresh), plan_limits(limits, &raw));
    assert_ne!(
        profile_id_for(limits, &fresh)?,
        profile_id_for(limits, &raw)?
    );
    let returns = semantic_profiles::EXPLICIT_RETURNS_PROFILE_OFFSET;
    assert_eq!(raw.semantic_profile & returns, 0);
    raw.name = name.to_owned();
    raw.semantic_profile |= returns;
    assert_eq!(raw, fresh);
    assert_ne!(
        fresh.semantic_profile & semantic_profiles::OUTPUTS_025_PROFILE_OFFSET,
        0
    );
    assert_eq!(
        detached_semantic_keys(profile(name)).collect::<Vec<_>>(),
        [fresh]
    );

    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/gba");
    let (profile, _, cpu) = snapshot_sweep_profile(&folder, &folder.join("mixed.gba"))?;
    assert_eq!((profile, cpu), (name, SnapshotCpu::Other));
    // An ARM branch alone does not make a ROM.
    let scratch = std::env::temp_dir().join(format!("zword-gba-key-{}", std::process::id()));
    std::fs::create_dir_all(&scratch)?;
    let other = scratch.join("other.gba");
    let mut bytes = std::fs::read(folder.join("mixed.gba"))?;
    bytes[0xb2] = 0;
    std::fs::write(&other, bytes)?;
    assert_ne!(snapshot_sweep_profile(&scratch, &other)?.0, name);
    std::fs::remove_dir_all(&scratch)?;
    Ok(())
}

/// A v192 plan of a raw Cortex-M view keeps its candidates, rows and text
/// beside the v203 plan new sweeps make, which has the same candidates.
#[test]
fn a_v192_plan_resumes_with_its_rows_beside_a_v203_plan() -> Result<()> {
    const BASE: u64 = 0x0800_0000;
    let mut seen = Vec::new();
    for old_first in [true, false] {
        let input = Fixture::build_with_bytes(FLASH);
        let root = &input.root;
        let view = crate::raw_firmware::cortex_m(FLASH, BASE, Some((root, &input.binary_id)))?;
        let id = view["binary_id"].as_str().unwrap();
        let released = SnapshotCpu::Other.rendering_key(RAW_ARM32_TABLES_SWEEP_PROFILE);
        let old = plan(root, id, released)?;
        let fresh = prepare_sweep(root, id, DiscoveryLimits::default())?;
        let newest = SnapshotCpu::Other.rendering_key(RAW_ARM32_INDIRECT_SWEEP_PROFILE);
        assert_eq!(
            fresh.sweep_id,
            profile_id_for(DiscoveryLimits::default(), &newest)?
        );
        assert_ne!(fresh.sweep_id, V203_ID);
        assert_ne!(fresh.sweep_id, old.sweep_id);
        let starts = |sweep: &str| -> Result<Vec<u8>> {
            let page = read_sweep_page(root, id, sweep, 0, 32)?;
            Ok(serde_json::to_vec(
                &page
                    .entries
                    .iter()
                    .map(|entry| &entry.candidate)
                    .collect::<Vec<_>>(),
            )?)
        };
        assert_eq!(starts(&old.sweep_id)?, starts(&fresh.sweep_id)?);
        let (before, after) = if old_first {
            let before = rows(root, id, &old.sweep_id)?;
            (before, rows(root, id, &fresh.sweep_id)?)
        } else {
            let after = rows(root, id, &fresh.sweep_id)?;
            (rows(root, id, &old.sweep_id)?, after)
        };
        assert_eq!(rows(root, id, &old.sweep_id)?, before);
        assert_eq!(before.len(), 11);
        assert_eq!(before.len(), after.len());
        // `classify`: the v192 row declares no parameter over a body that
        // reads r0; the v203 row is the one-function answer.
        let classify = |rows: &[Row]| {
            rows.iter()
                .find(|row| row.0 == BASE + 0x104)
                .map(|row| row.4.clone())
                .unwrap()
        };
        assert!(classify(&before).contains("uint64_t sub_8000104()"));
        assert!(classify(&after).contains("uint32_t sub_8000104(uint32_t arm_r0)"));
        let detached =
            prepare_sweep_without_snapshot(root, id, DiscoveryLimits::default(), || {
                panic!("sealed plan")
            })?;
        assert_eq!(detached.sweep_id, fresh.sweep_id);
        seen.push((before, after));
    }
    assert_eq!(seen[0], seen[1]);
    Ok(())
}

const TA64: &[u8] = include_bytes!("../../../tests/fixtures/types/pdb/ta64.exe");
const COFF_X64: &[u8] = include_bytes!("../../../tests/fixtures/relocatable/demo-msvc-x86_64.obj");
const COFF_A64: &[u8] = include_bytes!("../../../tests/fixtures/relocatable/demo-msvc-arm64.obj");
const STACK: &[u8] = include_bytes!("../../../tests/fixtures/macho_scalar/stack.macho");
const READABLE: u128 = 0x2000;
const OBJC_MESSAGES: u128 = 0x20_0000;

const V204_ID: &str = "56ecf9790c67fc2a4d659be633b45a23a01fb038123f466bac654e5d2f3093f8";
const V205_ID: &str = "ad466924cd1685def9557bb6e642540a412f1184c35ad5db20d8e5b6a99b2cef";
const V206_ID: &str = "da6a2bbf11ecaca77b6153b90ed661ca4faea2ab3394901c29a4389f0bc9d144";

/// What every one of v204 to v206, v209 and v210 holds: the one key it began
/// with, under a sealed name of its own, and over it the bit 60 key of 0.2.5.
/// Over that a name of x86-64 code has the bit 89 key of 0.2.6. New plans have
/// none of these keys, but the request of one-function commands.
fn assert_one_key(name: &str, model: &str, fresh: &ProfileKey) -> Result<()> {
    let limits = DiscoveryLimits::default();
    assert!(is_sealed_profile(name));
    assert_eq!(one_function_model(name), Some(model));
    assert_eq!(one_function_model(model), None);
    let mut renamed = profile(name);
    assert_eq!(renamed.name, name);
    renamed.name = model.to_owned();
    assert_eq!(renamed, profile(model));
    let outputs = with_outputs_025(fresh.clone());
    let x64 = [
        COFF_X64_OBJECT_SWEEP_PROFILE,
        MACHO_X64_DISPATCH_SWEEP_PROFILE,
    ];
    let mut keys = vec![outputs.clone(), fresh.clone()];
    if x64.contains(&name) {
        keys.insert(0, with_outputs_026(outputs.clone()));
    }
    let released = keys[0].clone();
    // The input's CPU is the name's own.
    for cpu in [SnapshotCpu::Other, SnapshotCpu::X64, SnapshotCpu::I386] {
        assert_eq!(&cpu.prior_rendering_key(name), fresh);
        assert_eq!(cpu.outputs_025_rendering_key(name), outputs);
        assert_eq!(cpu.outputs_026_rendering_key(name), released);
    }
    assert_eq!(one_function_key(name).as_ref(), Some(fresh));
    let semantic = semantic_profile_of(Some(fresh));
    assert_eq!(semantic.id, fresh.semantic_profile);
    assert_eq!(semantic.ir_schema, fresh.ir_schema_version);
    assert_eq!(expression_keys(&profile(name)).collect::<Vec<_>>(), keys);
    assert_eq!(
        detached_semantic_keys(profile(name)).collect::<Vec<_>>(),
        keys
    );
    // No key another name lists has this sweep id, and none of them is
    // this key under another spelling.
    let id = profile_id_for(limits, fresh)?;
    for other in [
        SWEEP_PROFILE,
        PE_AARCH64_SWEEP_PROFILE,
        PE_X64_SIGNED_DISPATCH_SWEEP_PROFILE,
        PE_X64_NORETURN_CLOSURE_SWEEP_PROFILE,
        PE_I386_CALLER_CLEANUP_SWEEP_PROFILE,
        MACHO_EARLY_STACK_FAILURE_SWEEP_PROFILE,
        MACHO_VIEW_SWEEP_PROFILE,
        MACHO_SLICE_SWEEP_PROFILE,
        MACHO_FLOAT_CHECKS_SWEEP_PROFILE,
        MACHO_ARM64E_X1_FLOAT_CHECKS_SWEEP_PROFILE,
        ELF_AARCH64_LINUX_SYSCALLS_SWEEP_PROFILE,
        ELF_X64_UNGUARDED_TABLES_SWEEP_PROFILE,
        ARM32_ELF_CORE_SWEEP_PROFILE,
        RAW_ARM32_INDIRECT_SWEEP_PROFILE,
        PE_AARCH64_FLOAT_CHECKS_SWEEP_PROFILE,
        COFF_X64_OBJECT_SWEEP_PROFILE,
        MACHO_X64_DISPATCH_SWEEP_PROFILE,
        VITA_SWEEP_PROFILE,
    ] {
        if other == name {
            continue;
        }
        for key in expression_keys(&profile(other)).chain(prior_expression_keys(profile(other))) {
            assert_ne!(&key, fresh, "{other}");
            assert_ne!(profile_id_for(limits, &key)?, id, "{other}");
        }
    }
    Ok(())
}

#[test]
fn v204_takes_row_83_and_the_status_layer_over_the_key_of_v121() -> Result<()> {
    let name = PE_AARCH64_FLOAT_CHECKS_SWEEP_PROFILE;
    assert!(name.ends_with("+image-sweep-v204"));
    let limits = DiscoveryLimits::default();
    let released = SnapshotCpu::Other.rendering_key(PE_AARCH64_SWEEP_PROFILE);
    assert_eq!(
        released,
        before_outputs_025(newest_key(profile(PE_AARCH64_SWEEP_PROFILE)))
    );
    assert_eq!(
        semantic_profiles::base_profile_id(released.semantic_profile),
        80
    );
    assert_eq!(released.ir_schema_version, 60);
    assert_eq!(released.semantic_profile & STATUS, 0);
    assert!(!semantic_profile_of(Some(&released)).reports_unrendered_xmm_results());
    let fresh = SnapshotCpu::Other.prior_rendering_key(name);
    let mut expected = released.clone();
    expected.name = name.to_owned();
    expected.semantic_profile = ((released.semantic_profile ^ 80) | 83) | STATUS;
    expected.callee_sources = Some(
        crate::decompile::callees::source_digest_for_profile(expected.semantic_profile ^ STATUS)
            .to_owned(),
    );
    assert_eq!(fresh, expected);
    let semantic = semantic_profile_of(Some(&fresh));
    assert!(semantic.reports_unrendered_xmm_results() && semantic.has_ssa_provenance());
    assert!(semantic.is_readable());
    // The layers of ELF and Mach-O images stay with their keys: the call
    // arguments of bit 117 and the explicit returns of bit 99.
    assert_eq!(fresh.semantic_profile & ((1 << 117) | (1 << 99)), 0);
    assert_eq!(fresh.discovery, released.discovery);
    assert_eq!(fresh.function_limits, released.function_limits);
    assert_eq!(
        fresh.large_pe_x64_function_limits,
        released.large_pe_x64_function_limits
    );
    assert_eq!(plan_limits(limits, &fresh), plan_limits(limits, &released));
    assert_one_key(name, PE_AARCH64_SWEEP_PROFILE, &fresh)?;
    assert_eq!(profile_id_for(limits, &fresh)?, V204_ID);
    Ok(())
}

#[test]
fn v205_takes_the_key_of_pe_x64_plans_with_the_candidates_of_v70() -> Result<()> {
    let name = COFF_X64_OBJECT_SWEEP_PROFILE;
    assert!(name.ends_with("+image-sweep-v205"));
    let limits = DiscoveryLimits::default();
    let image = SnapshotCpu::X64.prior_rendering_key(PE_X64_SIGNED_DISPATCH_SWEEP_PROFILE);
    let released = SnapshotCpu::Other.prior_rendering_key(SWEEP_PROFILE);
    let fresh = SnapshotCpu::X64.prior_rendering_key(name);
    let mut expected = image.clone();
    expected.name = name.to_owned();
    expected.discovery = None;
    assert_eq!(fresh, expected);
    assert!(image.discovery.is_some());
    // Candidates and limits are those of the v70 plan of an object.
    assert_eq!(fresh.discovery, released.discovery);
    assert_eq!(fresh.function_limits, released.function_limits);
    assert_eq!(
        fresh.large_pe_x64_function_limits,
        released.large_pe_x64_function_limits
    );
    assert_eq!(plan_limits(limits, &fresh), limits);
    assert_ne!(plan_limits(limits, &image), limits);
    let semantic = semantic_profile_of(Some(&fresh));
    assert_eq!(semantic_profiles::base_profile_id(semantic.id), 82);
    assert!(semantic.is_readable() && semantic.has_x64_call_evidence());
    assert!(!semantic_profile_of(Some(&released)).has_x64_call_evidence());
    assert_one_key(name, PE_X64_SIGNED_DISPATCH_SWEEP_PROFILE, &fresh)?;
    assert_eq!(profile_id_for(limits, &fresh)?, V205_ID);
    Ok(())
}

#[test]
fn v206_takes_the_readable_row_83_request_over_the_x64_key_of_v70() -> Result<()> {
    let name = MACHO_X64_DISPATCH_SWEEP_PROFILE;
    assert!(name.ends_with("+image-sweep-v206"));
    let limits = DiscoveryLimits::default();
    let released = SnapshotCpu::X64.prior_rendering_key(SWEEP_PROFILE);
    assert_eq!(
        semantic_profiles::base_profile_id(released.semantic_profile),
        83
    );
    assert_eq!(released.ir_schema_version, 60);
    assert_eq!(released.semantic_profile & (READABLE | OBJC_MESSAGES), 0);
    assert_ne!(released.semantic_profile & STATUS, 0);
    let fresh = SnapshotCpu::X64.prior_rendering_key(name);
    let mut expected = released.clone();
    expected.name = name.to_owned();
    expected.semantic_profile |= READABLE | OBJC_MESSAGES;
    expected.callee_sources = Some(
        crate::decompile::callees::source_digest_for_profile(expected.semantic_profile).to_owned(),
    );
    assert_eq!(fresh, expected);
    let semantic = semantic_profile_of(Some(&fresh));
    assert!(semantic.is_readable() && semantic.renders_objc_messages());
    assert!(semantic.has_scalar_floats() && semantic.has_ssa_provenance());
    assert_eq!(fresh.discovery, released.discovery);
    assert_eq!(fresh.function_limits, released.function_limits);
    assert_eq!(
        fresh.large_pe_x64_function_limits,
        released.large_pe_x64_function_limits
    );
    assert_eq!(plan_limits(limits, &fresh), plan_limits(limits, &released));
    assert_one_key(name, SWEEP_PROFILE, &fresh)?;
    assert_eq!(profile_id_for(limits, &fresh)?, V206_ID);
    Ok(())
}

/// A Vita module takes the key of new linked ARM32 ELF plans under a name of
/// its own, whichever of its forms is stored; the ELF of the same machine
/// that is no module keeps v134.
#[test]
fn v210_takes_the_key_of_arm32_elf_plans() -> Result<()> {
    const V210_ID: &str = "a4c52651842496aa7a5c45722e5bc9e4d8305533ce8dd0e40749dda27b98410f";
    let name = VITA_SWEEP_PROFILE;
    assert!(name.ends_with("+image-sweep-v210"));
    let limits = DiscoveryLimits::default();
    let mut expected = SnapshotCpu::Other.rendering_key(ARM32_ELF_CORE_SWEEP_PROFILE);
    expected.name = name.to_owned();
    let fresh = SnapshotCpu::Other.rendering_key(name);
    assert_eq!(fresh, expected);
    // So did the plans of 0.2.6, with the 0.2.5 outputs of those.
    let released = SnapshotCpu::Other.outputs_026_rendering_key(name);
    let mut expected = SnapshotCpu::Other.outputs_026_rendering_key(ARM32_ELF_CORE_SWEEP_PROFILE);
    expected.name = name.to_owned();
    assert_eq!(released, expected);
    assert!(semantic_profile_of(Some(&released)).has_arm32_predicated_effects());
    let prior = SnapshotCpu::Other.prior_rendering_key(name);
    let outputs = semantic_profiles::OUTPUTS_025_PROFILE_OFFSET;
    assert_eq!(prior.semantic_profile, released.semantic_profile ^ outputs);
    assert_one_key(name, ARM32_ELF_CORE_SWEEP_PROFILE, &prior)?;
    for bytes in [
        &include_bytes!("../../../tests/fixtures/vita/module.velf")[..],
        &include_bytes!("../../../tests/fixtures/vita/module.self")[..],
    ] {
        let fixture = Fixture::build_with_bytes(bytes);
        let snapshot = open_snapshot(&fixture.root, &fixture.binary_id)?;
        assert_eq!(snapshot_sweep_profile(&fixture.root, &snapshot)?.0, name);
        let plan = fixture.prepare();
        assert_eq!(plan.sweep_id, profile_id_for(limits, &fresh)?);
        assert!(plan.candidate_count > 15, "{}", plan.candidate_count);
        // The plan is found again under the same name.
        assert_eq!(fixture.prepare().sweep_id, plan.sweep_id);
    }
    // A plan of 0.2.5 or 0.2.6.
    assert_eq!(profile_id_for(limits, &released)?, V210_ID);
    Ok(())
}

#[test]
fn v209_takes_the_readable_request_over_the_key_of_v104() -> Result<()> {
    let name = WIIU_RPX_SWEEP_PROFILE;
    assert!(name.ends_with("+image-sweep-v209"));
    let limits = DiscoveryLimits::default();
    let released = SnapshotCpu::Other.prior_rendering_key(POWER_SWEEP_PROFILE);
    let fresh = SnapshotCpu::Other.prior_rendering_key(name);
    let semantic = semantic_profile_of(Some(&fresh));
    assert_eq!(semantic_profiles::base_profile_id(semantic.id), 83);
    assert!(semantic.is_readable());
    assert_eq!(fresh.discovery, released.discovery);
    assert_eq!(fresh.function_limits, released.function_limits);
    assert_eq!(plan_limits(limits, &fresh), plan_limits(limits, &released));
    assert_one_key(name, POWER_SWEEP_PROFILE, &fresh)?;
    assert_eq!(
        profile_id_for(limits, &fresh)?,
        "aaf2c8a7217785028bd81be8157d9969a527e86a3558b7de2c7466de5171158e"
    );
    Ok(())
}

/// The plan new sweeps of `bytes` made under `released`, and the plan they
/// make now under `name`, run in either order: the rows of both, which do
/// not depend on the order. The earlier plan keeps its id and its rows,
/// both plans have the same candidates, and a detached store resumes the
/// new one.
fn beside(
    bytes: &[u8],
    released: &ProfileKey,
    name: &str,
    id: &str,
) -> Result<(Vec<Row>, Vec<Row>)> {
    let limits = DiscoveryLimits::default();
    let mut seen = Vec::new();
    for old_first in [true, false] {
        let fixture = Fixture::build_with_bytes(bytes);
        let (root, binary) = (&fixture.root, &fixture.binary_id);
        let snapshot = open_snapshot(root, binary)?;
        assert_eq!(snapshot_sweep_profile(root, &snapshot)?.0, name);
        let old = plan(root, binary, released.clone())?;
        assert_eq!(old.sweep_id, profile_id_for(limits, released)?);
        let fresh = fixture.prepare();
        // The plan of 0.2.4 has the id `id`.
        let cpu = snapshot_sweep_profile(root, &snapshot)?.2;
        assert_eq!(profile_id_for(limits, &cpu.prior_rendering_key(name))?, id);
        let expected = cpu.rendering_key(name);
        assert_eq!(fresh.sweep_id, profile_id_for(limits, &expected)?);
        let (_, manifest) = open_sweep_page_manifest(root, binary, &fresh.sweep_id)?;
        assert_eq!(manifest.profile_version.as_deref(), Some(name));
        assert_eq!(fresh.discovery_status, old.discovery_status);
        let starts = |sweep: &str| -> Result<Vec<u8>> {
            let page = read_sweep_page(root, binary, sweep, 0, 64)?;
            assert!(page.next_offset.is_none());
            Ok(serde_json::to_vec(
                &page
                    .entries
                    .iter()
                    .map(|entry| &entry.candidate)
                    .collect::<Vec<_>>(),
            )?)
        };
        assert_eq!(starts(&old.sweep_id)?, starts(&fresh.sweep_id)?);
        let (before, after) = if old_first {
            let before = rows(root, binary, &old.sweep_id)?;
            (before, rows(root, binary, &fresh.sweep_id)?)
        } else {
            let after = rows(root, binary, &fresh.sweep_id)?;
            (rows(root, binary, &old.sweep_id)?, after)
        };
        assert_eq!(rows(root, binary, &old.sweep_id)?, before);
        assert_eq!(before.len(), after.len());
        let detached =
            prepare_sweep_without_snapshot(root, binary, limits, || panic!("sealed plan"))?;
        assert_eq!(detached.sweep_id, fresh.sweep_id);
        seen.push((before, after));
    }
    assert_eq!(seen[0], seen[1]);
    Ok(seen.pop().unwrap())
}

fn partial(rows: &[Row]) -> usize {
    rows.iter()
        .filter(|row| row.1 == SweepResultStatus::Partial)
        .count()
}

fn text_at(rows: &[Row], address: u64) -> &str {
    &rows.iter().find(|row| row.0 == address).unwrap().4
}

/// A v121 plan of a PE AArch64 image calls a function that leaves a
/// `double` in `v0` `complete`; the v204 plan reports it as a one-function
/// command does, and shows the `double` its caller passes.
#[test]
fn a_v121_plan_resumes_with_its_rows_beside_a_v204_plan() -> Result<()> {
    let released = SnapshotCpu::Other.rendering_key(PE_AARCH64_SWEEP_PROFILE);
    let (before, after) = beside(
        TA64,
        &released,
        PE_AARCH64_FLOAT_CHECKS_SWEEP_PROFILE,
        V204_ID,
    )?;
    assert_eq!(before.len(), 4);
    assert_eq!((partial(&before), partial(&after)), (0, 1));
    assert!(
        text_at(&before, 0x1_4000_1028).contains("void sub_140001028(uint32_t x0, uint64_t x1)")
    );
    assert!(
        text_at(&after, 0x1_4000_1028)
            .contains("/*double*/ uint64_t sub_140001028(uint32_t x0, uint64_t x1, uint128_t v0)")
    );
    // The caller passes 2.0 in `v0` behind the two integers.
    let call = |rows: &[Row]| {
        let text = text_at(rows, 0x1_4000_10b0);
        let line = text.lines().find(|line| line.contains("sub_140001028("));
        line.expect(text).to_owned()
    };
    let (before, after) = (call(&before), call(&after));
    assert!(!before.contains("/*double*/"), "{before}");
    assert!(after.contains(", /*double*/ "), "{after}");
    Ok(())
}

/// A v70 plan of an x86-64 COFF object leaves the jump table of `apply`
/// unresolved; the v205 plan has the graph and text of a one-function
/// command. An AArch64 COFF object plans v204 with the candidates of its
/// v70 plan.
#[test]
fn a_v70_plan_of_a_coff_object_resumes_beside_a_v205_or_v204_plan() -> Result<()> {
    let released = SnapshotCpu::Other.prior_rendering_key(SWEEP_PROFILE);
    let (before, after) = beside(COFF_X64, &released, COFF_X64_OBJECT_SWEEP_PROFILE, V205_ID)?;
    assert_eq!(before.len(), 10);
    assert_eq!((partial(&before), partial(&after)), (1, 0));
    assert!(text_at(&before, 0x1000_1050).contains("__jump_indirect("));
    assert!(text_at(&after, 0x1000_1050).contains("switch (rcx & 1) {"));
    let (before, after) = beside(
        COFF_A64,
        &released,
        PE_AARCH64_FLOAT_CHECKS_SWEEP_PROFILE,
        V204_ID,
    )?;
    assert_eq!(partial(&before), partial(&after));
    Ok(())
}

/// A v70 plan of a thin Mach-O x86-64 image keeps the v70 dispatcher for a
/// function without a scalar floating-point candidate; the v206 plan
/// selects every function from the dispatcher of a one-function command.
#[test]
fn a_v70_plan_of_a_macho_x64_image_resumes_beside_a_v206_plan() -> Result<()> {
    let released = SnapshotCpu::X64.prior_rendering_key(SWEEP_PROFILE);
    let (before, after) = beside(STACK, &released, MACHO_X64_DISPATCH_SWEEP_PROFILE, V206_ID)?;
    assert_eq!(before.len(), 4);
    assert_eq!((partial(&before), partial(&after)), (0, 0));
    assert!(text_at(&before, 0x1_0000_03a0).contains("if (rdi == 0) return 0;"));
    assert!(text_at(&after, 0x1_0000_03a0).contains("if (rdi != 0) {"));
    assert!(text_at(&after, 0x1_0000_03bc).contains("/* tail call: thunk;"));
    Ok(())
}

/// A compact-capture draft plans the profile a stored snapshot of the same
/// thin Mach-O arm64 bytes plans: v202 for the arm64e.x1 subtype, whose
/// image a v201 plan would refuse.
#[test]
fn a_captured_draft_plans_the_profile_of_its_subtype() -> Result<()> {
    let mut x1 = HIER.to_vec();
    x1[8..12].copy_from_slice(&0x8000_000c_u32.to_le_bytes());
    for (bytes, expected) in [
        (HIER, MACHO_FLOAT_CHECKS_SWEEP_PROFILE),
        (&x1[..], MACHO_ARM64E_X1_FLOAT_CHECKS_SWEEP_PROFILE),
    ] {
        assert_eq!(captured_draft_profile(bytes), expected);
        assert_eq!(
            plans_arm64e_x1(expected),
            expected == MACHO_ARM64E_X1_FLOAT_CHECKS_SWEEP_PROFILE
        );
        let fixture = Fixture::build_with_bytes(bytes);
        let snapshot = open_snapshot(&fixture.root, &fixture.binary_id)?;
        assert_eq!(
            snapshot_sweep_profile(&fixture.root, &snapshot)?.0,
            expected
        );
    }
    Ok(())
}
