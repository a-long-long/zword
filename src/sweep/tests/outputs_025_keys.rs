//! Which sweep keys carry the 0.2.5 output generation (semantic bit 60),
//! and that a plan 0.2.4 made is still found under its own key.

use super::*;

const BIT: semantic_profiles::ProfileId = semantic_profiles::OUTPUTS_025_PROFILE_OFFSET;

/// The keys of new plans of linked ARM32 ELF images (v134, and v197 for a
/// Thumb entry), raw ARM32 views (v203) and Mach-O arm64 images (v201 and
/// v202) carry the bit over the key 0.2.4 planned with, which is listed
/// right after it and differs in nothing else.
#[test]
fn plans_that_need_the_outputs_carry_them_over_their_024_key() {
    assert_eq!(BIT, 1 << 60);
    let limits = DiscoveryLimits::default();
    for name in [
        ARM32_ELF_CORE_SWEEP_PROFILE,
        RAW_ARM32_INDIRECT_SWEEP_PROFILE,
        MACHO_FLOAT_CHECKS_SWEEP_PROFILE,
        MACHO_ARM64E_X1_FLOAT_CHECKS_SWEEP_PROFILE,
    ] {
        let fresh = SnapshotCpu::Other.outputs_026_rendering_key(name);
        assert_ne!(fresh.semantic_profile & BIT, 0, "{name}");
        let mut prior = fresh.clone();
        prior.semantic_profile &= !BIT;
        // Only the new key of ELF images asks the callee source for import
        // stubs.
        let elf = name == ARM32_ELF_CORE_SWEEP_PROFILE;
        if elf {
            let digest = crate::decompile::callees::source_digest_for_profile;
            assert_eq!(
                fresh.callee_sources.as_deref(),
                Some(digest(fresh.semantic_profile))
            );
            prior.callee_sources = Some(digest(prior.semantic_profile).to_owned());
            assert_ne!(fresh.callee_sources, prior.callee_sources, "{name}");
        }
        assert_eq!(prior, before_outputs_025(newest_key(profile(name))));
        assert_eq!(fresh, with_outputs_025(prior.clone()));
        assert_eq!(fresh, before_outputs_027(newest_key(profile(name))));
        assert_eq!(plan_limits(limits, &fresh), plan_limits(limits, &prior));
        assert_ne!(
            profile_id_for(limits, &fresh).unwrap(),
            profile_id_for(limits, &prior).unwrap()
        );
        assert_eq!(
            semantic_profile_of(Some(&fresh)).names_arm32_import_stubs(),
            elf
        );
        assert!(!semantic_profile_of(Some(&prior)).names_arm32_import_stubs());
        assert!(semantic_profile_of(Some(&fresh)).has_arm32_predicated_effects());
        assert!(!semantic_profile_of(Some(&prior)).has_arm32_predicated_effects());
        for keys in [
            expression_keys(&profile(name)).collect::<Vec<_>>(),
            detached_semantic_keys(profile(name)).collect::<Vec<_>>(),
        ] {
            let bits: Vec<_> = keys
                .iter()
                .map(|key| key.semantic_profile & BIT != 0)
                .collect();
            assert!(bits[0] && !bits[1..].contains(&true), "{name}: {bits:?}");
            assert_eq!(keys[0], fresh, "{name}");
            assert!(keys.contains(&prior), "{name}");
        }
    }
    let thumb = outputs_025_thumb_calls_key();
    assert_eq!(thumb, with_outputs_025(returns_thumb_calls_key()));
    assert_ne!(thumb.semantic_profile & BIT, 0);
    assert_eq!(returns_thumb_calls_key().semantic_profile & BIT, 0);
}

/// What a sealed plan of `fixture` analyzes under, by its key.
fn plan_analyzer(fixture: &Fixture) -> Result<impl Fn(ProfileKey) -> Result<AnalysisProfile>> {
    let limits = DiscoveryLimits::default();
    let (root, binary_id) = (fixture.root.clone(), fixture.binary_id.clone());
    let ordinary = fixture.prepare_profile(SWEEP_PROFILE);
    let (_, ordinary) = open_sweep(&root, &binary_id, &ordinary.sweep_id)?;
    Ok(move |key: ProfileKey| {
        let id = profile_id_for(limits, &key)?;
        let directory = sweep_dir(&root, &binary_id, &id)?;
        let manifest = directory.join("manifest.json");
        if !manifest.exists() {
            fs::create_dir_all(directory.join("results"))?;
            fs::create_dir_all(directory.join("claims"))?;
            link_sealed_plan(
                &directory,
                &manifest,
                &binary_id,
                &id,
                key,
                ordinary.discovery.clone(),
                false,
            )?;
        }
        Ok(SweepRunner::open(&root, &binary_id, &id)?
            .context
            .analysis_profile)
    })
}

/// The names whose plans 0.2.4 analyzed as its one-function commands did,
/// under the `AnalysisProfile::Current` of that release: all of them, as its
/// `SweepRunner::open` lists them.
const CURRENT_IN_024: [&str; 29] = [
    LEGACY_V71_SWEEP_PROFILE,
    XBE_SWEEP_PROFILE,
    R5900_SWEEP_PROFILE,
    CELL_SWEEP_PROFILE,
    PPU_SWEEP_PROFILE,
    SPU_SWEEP_PROFILE,
    R5900_FRAME_SWEEP_PROFILE,
    R5900_CONDITIONAL_MOVE_SWEEP_PROFILE,
    R5900_FLOAT_MEMORY_SWEEP_PROFILE,
    R5900_QUADWORD_MEMORY_SWEEP_PROFILE,
    RISCV_SWEEP_PROFILE,
    POWER_SWEEP_PROFILE,
    MIPS_SWEEP_PROFILE,
    SPARC_SWEEP_PROFILE,
    AVR_SWEEP_PROFILE,
    XTENSA_SWEEP_PROFILE,
    ARM32_ELF_CORE_SWEEP_PROFILE,
    ELF_AARCH64_LINUX_SYSCALLS_SWEEP_PROFILE,
    MACHO_BRANCH_PROOFS_SWEEP_PROFILE,
    MACHO_ARM64E_X1_BRANCH_PROOFS_SWEEP_PROFILE,
    PE_X64_SIGNED_DISPATCH_SWEEP_PROFILE,
    M68K_SWEEP_PROFILE,
    ELF_X64_UNGUARDED_TABLES_SWEEP_PROFILE,
    MACHO_FLOAT_CHECKS_SWEEP_PROFILE,
    MACHO_ARM64E_X1_FLOAT_CHECKS_SWEEP_PROFILE,
    RAW_ARM32_INDIRECT_SWEEP_PROFILE,
    PE_AARCH64_FLOAT_CHECKS_SWEEP_PROFILE,
    COFF_X64_OBJECT_SWEEP_PROFILE,
    MACHO_X64_DISPATCH_SWEEP_PROFILE,
];

/// The names of 0.2.5 that analyze under `Current`. No release made a plan
/// of one without the bit; it would be read as 0.2.4's are.
const CURRENT_SINCE_024: [&str; 5] = [
    GBA_SWEEP_PROFILE,
    WIIU_RPX_SWEEP_PROFILE,
    VITA_SWEEP_PROFILE,
    RAW_AARCH64_SWEEP_PROFILE,
    DOS_SWEEP_PROFILE,
];

/// The names whose plans analyze as one-function commands do since 0.2.5
/// only: with semantic bit 60. 0.2.4 analyzed them under an earlier profile.
/// A plan of 0.2.5 has that of its release (`PreOutputs026`).
const CURRENT_WITH_THE_OUTPUTS: [&str; 3] = [
    MACHO_VIEW_SWEEP_PROFILE,
    MACHO_SLICE_SWEEP_PROFILE,
    PE_I386_CALLER_CLEANUP_SWEEP_PROFILE,
];

/// The name whose plans do so since 0.2.6 only: with semantic bit 89.
const CURRENT_WITH_THE_LATER_OUTPUTS: &str = MACHO_EARLY_STACK_FAILURE_SWEEP_PROFILE;

/// Every sweep version from v46 on, and what its plans analyze under. A plan
/// without semantic bit 60 never analyzes under `Current`, which has moved
/// since it was made: the names 0.2.4 analyzed under its own keep that one
/// (`PreOutputs025`), and the others the earlier analyzer they name. Nor does
/// one of 0.2.5 or 0.2.6 that has bit 60 and not bit 89 (`PreOutputs026`), or
/// one of 0.2.6 with bit 89 (`PreOutputs027`).
///
/// The names are read from the source, so a version added later fails here
/// until it is decided what its plans analyze under. One that the match in
/// `SweepRunner::open` forgets would get `Direct`, the analyzer of the first
/// sweeps.
#[test]
fn no_plan_of_an_earlier_release_moves_with_current() -> Result<()> {
    let fixture = Fixture::build(62);
    let analysis = plan_analyzer(&fixture)?;
    let mut undecided: Vec<&str> = CURRENT_IN_024
        .into_iter()
        .chain(CURRENT_SINCE_024)
        .collect();
    let mut seen = 0;
    for declaration in include_str!("../../sweep.rs").split("\nconst ").skip(1) {
        let (declaration, _) = declaration.split_once(';').unwrap();
        let (constant, value) = declaration.split_once(':').unwrap();
        let Some((_, version)) = value.split_once("+image-sweep-v") else {
            continue;
        };
        let version: u32 = version.split_once('"').unwrap().0.parse()?;
        // The other constants mark the discovery of a plan, not its name.
        if version <= 45 || !constant.ends_with("SWEEP_PROFILE") {
            continue;
        }
        let name = format!("{}+image-sweep-v{version}", identity_version!());
        let at = format!("v{version} ({constant})");
        assert!(is_sealed_profile(&name), "{at} is not a sealed profile");
        seen += 1;
        let decided = undecided.iter().position(|&current| current == name);
        if let Some(index) = decided {
            undecided.remove(index);
        }
        let prior = analysis(SnapshotCpu::Other.prior_rendering_key(&name))?;
        let plain = analysis(profile(&name))?;
        for old in [prior, plain] {
            assert!(old != AnalysisProfile::Direct, "{at} names no analyzer");
            assert!(old != AnalysisProfile::Current, "{at} moves with `Current`");
        }
        assert_eq!(
            prior == AnalysisProfile::PreOutputs025,
            decided.is_some(),
            "{at}: decide what its plans keep when `Current` moves, and list it here. If \
             `Current` has moved since 0.2.7, `callee_reads::landing_pad_analysis_profile` \
             needs a step of its own: it reads the landing pads of every plan"
        );
        // Only the v134 name has plans of two analyzers without the bit.
        let expected = if name == ARM32_ELF_CORE_SWEEP_PROFILE {
            AnalysisProfile::PreArm32ApcsFrames
        } else {
            prior
        };
        assert!(plain == expected, "{at}");
        // With the bit, as new plans have it.
        for cpu in outputs_025_cpus(&name) {
            // Of the plans under the v70 name only those of ELF i386 images
            // read `Current`: the one CPU whose keys have bit 104.
            let i386 = name == SWEEP_PROFILE && *cpu == SnapshotCpu::I386;
            let current = decided.is_some() || i386 || CURRENT_WITH_THE_OUTPUTS.contains(&&*name);
            let at_025 = if current {
                AnalysisProfile::PreOutputs026
            } else {
                prior
            };
            let released = cpu.outputs_025_rendering_key(&name);
            let marked = takes_outputs_026(&released);
            let latest = cpu.outputs_026_rendering_key(&name);
            assert_eq!(marked, latest != released, "{at}");
            assert!(
                analysis(released)? == at_025,
                "{at} {cpu:?}: a plan of 0.2.5 moves with `Current`"
            );
            let later = name == CURRENT_WITH_THE_LATER_OUTPUTS;
            assert!(marked || !later);
            let at_026 = if marked && (current || later) {
                AnalysisProfile::PreOutputs027
            } else {
                at_025
            };
            assert!(
                analysis(latest)? == at_026,
                "{at} {cpu:?}: a plan of 0.2.6 moves with `Current`"
            );
            if i386 {
                let without = analysis(cpu.prior_rendering_key(&name))?;
                assert!(without == prior, "{at} moves without bit 60");
            }
        }
        // New plans share the rules of one-function commands.
        for cpu in common_rules_cpus(&name) {
            assert!(analysis(cpu.rendering_key(&name))? == AnalysisProfile::Current);
        }
    }
    assert!(undecided.is_empty(), "not declared: {undecided:?}");
    // The declarations are found: v46 to v212 without the reserved numbers.
    assert!(seen > 140, "{seen}");
    Ok(())
}

/// An ELF x86-64 image whose `guarded` (0x401000) calls, from its landing
/// pad (0x401008), a function of a cycle of twelve at 0x401060: the first is
/// `je +5; call LAST; call STOP`, every other one `call` the one before;
/// `int3`, and STOP, behind them, is `ud2`. None returns, whatever stands
/// behind a call of it, and 0.2.4 gave a cycle of that length up. The code
/// behind the pad's call returns, and nothing at the call says that it is not
/// reached: only the proof for the cycle ends the path.
fn elf_with_a_cycle_behind_a_pad() -> Vec<u8> {
    use crate::decompile::unwind_parts::tests::elf_with_parts;
    const TEXT: usize = 0x1000;
    const CYCLE: usize = 0x60;
    const LENGTH: usize = 12;
    let mut bytes = elf_with_parts();
    let call = |bytes: &mut Vec<u8>, at: usize, to: usize| {
        bytes[TEXT + at] = 0xe8;
        let relative = to as i32 - (at as i32 + 5);
        bytes[TEXT + at + 1..TEXT + at + 5].copy_from_slice(&relative.to_le_bytes());
    };
    // The pad was mov rdi, rax; call; int3. Now, in the same nine bytes:
    // call; xor eax, eax; pop rbx; ret.
    assert_eq!(bytes[TEXT + 8..TEXT + 12], [0x48, 0x89, 0xc7, 0xe8]);
    assert_eq!(bytes[TEXT + 0x10], 0xcc);
    call(&mut bytes, 8, CYCLE + 5 * 16);
    bytes[TEXT + 0x0d..TEXT + 0x11].copy_from_slice(&[0x31, 0xc0, 0x5b, 0xc3]);
    const STOP: usize = CYCLE + LENGTH * 16;
    bytes[TEXT + CYCLE..TEXT + STOP + 16].fill(0xcc);
    bytes[TEXT + CYCLE..TEXT + CYCLE + 2].copy_from_slice(&[0x74, 0x05]);
    call(&mut bytes, CYCLE + 2, CYCLE + (LENGTH - 1) * 16);
    call(&mut bytes, CYCLE + 7, STOP);
    bytes[TEXT + STOP..TEXT + STOP + 2].copy_from_slice(&[0x0f, 0x0b]);
    for index in 1..LENGTH {
        call(&mut bytes, CYCLE + index * 16, CYCLE + (index - 1) * 16);
    }
    // The first PT_LOAD (p_filesz, p_memsz) and `.text` (sh_size) hold it.
    let size = STOP + 16;
    for (at, size) in [
        (0x40 + 32, TEXT + size),
        (0x40 + 40, TEXT + size),
        (0x2600 + 64 + 32, size),
    ] {
        bytes[at..at + 8].copy_from_slice(&(size as u64).to_le_bytes());
    }
    bytes
}

/// [`elf_with_a_cycle_behind_a_pad`] as an Orbis image: with a writable
/// segment and section `.data.sce_process_param` that hold the marker.
fn orbis_with_a_cycle_behind_a_pad() -> Vec<u8> {
    const SEGMENT: usize = 0x40 + 3 * 56;
    const SECTIONS: usize = 0x2600;
    const NAMES: usize = 0x2580;
    const PARAMETERS: usize = 0x2900;
    const ADDRESS: u64 = 0x40_3900;
    const SIZE: u64 = 0x38;
    let mut bytes = elf_with_a_cycle_behind_a_pad();
    assert_eq!(bytes.len(), SECTIONS + 8 * 64);
    bytes.resize(PARAMETERS + SIZE as usize, 0);
    let mut put = |at: usize, value: &[u8]| bytes[at..at + value.len()].copy_from_slice(value);
    put(56, &4_u16.to_le_bytes()); // e_phnum
    put(60, &9_u16.to_le_bytes()); // e_shnum
    // PT_LOAD R+W.
    put(SEGMENT, &1_u32.to_le_bytes());
    put(SEGMENT + 4, &6_u32.to_le_bytes());
    for (field, value) in [PARAMETERS as u64, ADDRESS, ADDRESS, SIZE, SIZE, 0x1000]
        .into_iter()
        .enumerate()
    {
        put(SEGMENT + 8 + field * 8, &value.to_le_bytes());
    }
    put(PARAMETERS, &SIZE.to_le_bytes());
    put(PARAMETERS + 8, b"ORBI");
    // The section's name goes behind the others, and `.shstrtab` holds it.
    let name = b".data.sce_process_param\0";
    let size = SECTIONS + 7 * 64 + 32;
    let used = u64::from_le_bytes(bytes[size..size + 8].try_into().unwrap()) as usize;
    assert!(NAMES + used + name.len() <= SECTIONS);
    let mut put = |at: usize, value: &[u8]| bytes[at..at + value.len()].copy_from_slice(value);
    put(NAMES + used, name);
    put(size, &((used + name.len()) as u64).to_le_bytes());
    // SHT_PROGBITS, SHF_ALLOC | SHF_WRITE.
    let section = SECTIONS + 8 * 64;
    put(section, &(used as u32).to_le_bytes());
    put(section + 4, &1_u32.to_le_bytes());
    for (field, value) in [3, ADDRESS, PARAMETERS as u64, SIZE]
        .into_iter()
        .enumerate()
    {
        put(section + 8 + field * 8, &value.to_le_bytes());
    }
    put(section + 48, &1_u64.to_le_bytes());
    bytes
}

/// The routine of the landing pad 0x401008 in the text of `guarded`, which
/// stands after the body, and whether its code returns.
fn pad_of(text: &str) -> (String, bool) {
    let (_, pad) = text
        .split_once("// landing pad 0x401008: ")
        .unwrap_or_else(|| panic!("no routine:\n{text}"));
    let pad = pad.trim_end();
    assert!(pad.contains("sub_4010b0("), "{pad}");
    let returns = pad
        .lines()
        .skip(1)
        .any(|line| !line.starts_with("//") && line.contains("return"));
    (pad.to_owned(), returns)
}

/// The analyzer version and the text of the function at `address` in the
/// sweep `id`, which is run to its end.
pub(super) fn swept(fixture: &Fixture, id: &str, address: u64) -> Result<(String, String)> {
    let (root, binary_id) = (&fixture.root, &fixture.binary_id);
    while run_sweep_slice(root, binary_id, id, 32)?.pending > 0 {}
    let row = read_sweep_page(root, binary_id, id, 0, 64)?
        .entries
        .into_iter()
        .find(|row| row.candidate.address == address)
        .and_then(|row| row.result)
        .context("no row")?;
    let graph = row.graph_artifact_id.context("no graph")?;
    let graph =
        crate::store::read_function_page_artifact(root, binary_id, address, 0, 1, Some(&graph))?;
    let pin = row.decompilation_artifact_id.context("no text")?;
    let page =
        crate::decomp_store::read_decompilation_page(root, binary_id, address, &pin, 0, 128)?;
    let lines: Vec<String> = page.lines.into_iter().map(|line| line.text).collect();
    Ok((graph.analyzer_version, lines.join("\n")))
}

/// A sweep whose own analyzer is an earlier one shows the same code at a
/// landing pad as one function decompiled alone. An Orbis image plans v74:
/// until 0.2.6 the graphs of its functions did not settle calls over the call
/// graph, but its landing pads have always been read with `Current`.
#[test]
fn an_orbis_sweep_and_one_function_alone_show_the_same_code_at_a_landing_pad() -> Result<()> {
    use crate::onecall::{DecompileOptions, Session, Subject, answered, decompile};
    const GUARDED: u64 = 0x40_1000;
    let bytes = orbis_with_a_cycle_behind_a_pad();
    let fixture = Fixture::build_with_bytes(&bytes);
    let new = fixture.prepare();
    let (_, manifest) = open_sweep(&fixture.root, &fixture.binary_id, &new.sweep_id)?;
    let key = manifest.profile.context("no key")?;
    assert_eq!(key, SnapshotCpu::X64.rendering_key(ORBIS_SWEEP_PROFILE));
    let snapshot = open_snapshot(&fixture.root, &fixture.binary_id)?;
    let key = SnapshotCpu::X64.outputs_026_rendering_key(ORBIS_SWEEP_PROFILE);
    assert!(made_with_outputs_025(Some(&key)));
    let plan = prepare_sweep_profile(
        &fixture.root,
        &fixture.binary_id,
        DiscoveryLimits::default(),
        key,
        Some(&snapshot),
        || ImageSource::resolve_in_store(&fixture.root, &snapshot).map(SweepPlanImage::Stored),
    )?;
    let runner = SweepRunner::open(&fixture.root, &fixture.binary_id, &plan.sweep_id)?;
    assert!(runner.context.analysis_profile == AnalysisProfile::PreXbeKernelImports);
    drop(runner);
    let (_, swept) = swept(&fixture, &plan.sweep_id, GUARDED)?;

    // Alone, from a store that holds nothing of the sweep.
    let fixture = Fixture::build_with_bytes(&bytes);
    let (root, binary_id) = (&fixture.root, &fixture.binary_id);
    let open = || -> Result<(PathBuf, crate::lookup::OpenedImage)> {
        let snapshot = open_snapshot(root, binary_id)?;
        let image =
            crate::lookup::open_image(&snapshot, |path| ImageSource::resolve_in_store(root, path))?;
        Ok((snapshot, image))
    };
    let session = Session::new(root, binary_id, &open);
    let reply = answered(&session, |session| {
        decompile(
            session,
            &Subject::Address(GUARDED),
            DecompileOptions::default(),
        )
    });
    let alone = reply["pseudocode"].as_str().context("no text")?;

    let (pad, returns) = pad_of(&swept);
    assert!(!returns, "{pad}");
    assert_eq!(pad, pad_of(alone).0);
    Ok(())
}

/// A plan 0.2.4 made for an ELF x86-64 image and this build finishes keeps
/// its graphs and its text, that of the code at a landing pad included: the
/// pad's graph is made anew for the text and is no artifact of the plan. The
/// new plan of the same image ends the pad's path at the call.
#[test]
fn a_plan_of_024_keeps_the_code_it_shows_at_a_landing_pad() -> Result<()> {
    let fixture = Fixture::build_with_bytes(&elf_with_a_cycle_behind_a_pad());
    let (root, binary_id) = (&fixture.root, &fixture.binary_id);
    let snapshot = open_snapshot(root, binary_id)?;
    let key = SnapshotCpu::X64.prior_rendering_key(ELF_X64_UNGUARDED_TABLES_SWEEP_PROFILE);
    let prior = prepare_sweep_profile(
        root,
        binary_id,
        plan_limits(DiscoveryLimits::default(), &key),
        key,
        Some(&snapshot),
        || ImageSource::resolve_in_store(root, &snapshot).map(SweepPlanImage::Stored),
    )?;
    let fresh = fixture.prepare();
    assert_ne!(prior.sweep_id, fresh.sweep_id);
    let guarded = 0x40_1000;
    let (new_analyzer, new) = swept(&fixture, &fresh.sweep_id, guarded)?;
    let (old_analyzer, old) = swept(&fixture, &prior.sweep_id, guarded)?;
    assert!(new_analyzer.ends_with("+reachable-disassembly-call-cycles-v1"));
    assert_ne!(old_analyzer, new_analyzer);
    assert!(!pad_of(&new).1, "{new}");
    assert!(pad_of(&old).1, "{old}");
    Ok(())
}

/// Where the no-return closure settles calls, a plan with the bit analyzes
/// as one-function commands do, and the plan 0.2.4 made under the same name
/// keeps its graphs: call cycles are settled to the end only with the bit.
#[test]
fn closure_plans_settle_call_cycles_with_the_bit_alone() -> Result<()> {
    let fixture = Fixture::build(8);
    let analysis = plan_analyzer(&fixture)?;
    for (name, cpu) in [
        (ELF_X64_UNGUARDED_TABLES_SWEEP_PROFILE, SnapshotCpu::X64),
        (PE_X64_SIGNED_DISPATCH_SWEEP_PROFILE, SnapshotCpu::X64),
        (COFF_X64_OBJECT_SWEEP_PROFILE, SnapshotCpu::X64),
        (ELF_AARCH64_LINUX_SYSCALLS_SWEEP_PROFILE, SnapshotCpu::Other),
        (MACHO_FLOAT_CHECKS_SWEEP_PROFILE, SnapshotCpu::Other),
        (
            MACHO_ARM64E_X1_FLOAT_CHECKS_SWEEP_PROFILE,
            SnapshotCpu::Other,
        ),
    ] {
        let fresh = cpu.rendering_key(name);
        assert_ne!(fresh.semantic_profile & BIT, 0, "{name}");
        assert!(analysis(fresh)? == AnalysisProfile::Current, "{name}");
        assert!(
            analysis(cpu.prior_rendering_key(name))? == AnalysisProfile::PreOutputs025,
            "{name}"
        );
    }
    Ok(())
}

/// Raw AArch64 views have one key of their own (v212): every layer a
/// one-function request selects for a graph of one is selected by the key.
#[test]
fn raw_aarch64_views_plan_a_key_of_their_own() -> Result<()> {
    let name = RAW_AARCH64_SWEEP_PROFILE;
    assert!(is_sealed_profile(name));
    assert_eq!(one_function_model(name), Some(SWEEP_PROFILE));
    let prior = SnapshotCpu::Other.prior_rendering_key(name);
    assert_eq!(one_function_key(name).as_ref(), Some(&prior));
    let released = with_outputs_025(prior.clone());
    assert_eq!(SnapshotCpu::Other.outputs_026_rendering_key(name), released);
    assert_eq!(
        expression_keys(&profile(name)).collect::<Vec<_>>(),
        [released, prior]
    );
    let key = SnapshotCpu::Other.rendering_key(name);
    let requested = semantic_profile_of(Some(&key));
    assert!(requested.has_shared_results());
    assert_eq!(requested.ir_schema, key.ir_schema_version);
    // The key 0.2.6 planned with, and the v70 one, which selected another text.
    let [released, v70] = [name, SWEEP_PROFILE]
        .map(|name| semantic_profile_of(Some(&SnapshotCpu::Other.outputs_026_rendering_key(name))));
    // cbz x0, out; ldr x0, [x0]; out: ret, and a leaf that adds.
    for code in [
        &[0xb400_0040_u32, 0xf940_0000, 0xd65f_03c0][..],
        &[0x8b01_0000, 0xd65f_03c0],
    ] {
        let bytes: Vec<u8> = code.iter().flat_map(|word| word.to_le_bytes()).collect();
        let image = Image::open_snapshot_bytes(
            "raw.elf".as_ref(),
            explicit_returns_keys::elf(2, 1, 183, 2, &bytes).into(),
        )?;
        let limits = Limits {
            max_instructions: 64,
            max_blocks: 16,
        };
        let mut graph = crate::analysis::analyze_function_with_profile(
            &image,
            0x1000,
            limits,
            AnalysisProfile::Current,
            None,
        )?;
        graph.format = "raw_firmware".to_owned();
        let selected = |request| semantic_profiles::for_graph(request, &graph).id;
        let one = selected(semantic_profiles::current());
        assert_eq!(selected(requested), one);
        // The plan of 0.2.6 did not ask for the call-site evidence of a
        // one-function answer (bit 12), which is not part of the text.
        let one = one & !(0x1000 | semantic_profiles::OUTPUTS_027_PROFILE_OFFSET);
        assert_eq!(selected(released), one);
        assert_ne!(selected(v70), one);
    }
    Ok(())
}

/// Every name new plans are made under, with its CPUs: an overwritten store
/// can stand in a graph of any instruction set. The key 0.2.4 planned with
/// differs in the bit alone, and for PE and COFF x86-64 in the source digest
/// of the declarations the bit asks for, and is listed after it.
#[test]
fn every_new_plan_carries_the_outputs_over_its_024_key() {
    let limits = DiscoveryLimits::default();
    for name in [
        SWEEP_PROFILE,
        XBE_SWEEP_PROFILE,
        PE_I386_CALLER_CLEANUP_SWEEP_PROFILE,
        PE_X64_SIGNED_DISPATCH_SWEEP_PROFILE,
        PE_AARCH64_FLOAT_CHECKS_SWEEP_PROFILE,
        COFF_X64_OBJECT_SWEEP_PROFILE,
        RAW_AARCH64_SWEEP_PROFILE,
        DOS_SWEEP_PROFILE,
        ELF_X64_UNGUARDED_TABLES_SWEEP_PROFILE,
        ELF_AARCH64_LINUX_SYSCALLS_SWEEP_PROFILE,
        AARCH64_VECTOR_COMPARE_ADD_SWEEP_PROFILE,
        ORBIS_SWEEP_PROFILE,
        ARM32_ELF_CORE_SWEEP_PROFILE,
        RAW_ARM32_INDIRECT_SWEEP_PROFILE,
        M68K_SWEEP_PROFILE,
        PPU_SWEEP_PROFILE,
        SPU_SWEEP_PROFILE,
        R5900_QUADWORD_MEMORY_SWEEP_PROFILE,
        RISCV_SWEEP_PROFILE,
        POWER_SWEEP_PROFILE,
        WIIU_RPX_SWEEP_PROFILE,
        VITA_SWEEP_PROFILE,
        MIPS_SWEEP_PROFILE,
        SPARC_SWEEP_PROFILE,
        AVR_SWEEP_PROFILE,
        XTENSA_SWEEP_PROFILE,
        MACHO_X64_DISPATCH_SWEEP_PROFILE,
        MACHO_EARLY_STACK_FAILURE_SWEEP_PROFILE,
        MACHO_VIEW_SWEEP_PROFILE,
        MACHO_SLICE_SWEEP_PROFILE,
        MACHO_AARCH64_OBJC_MESSAGES_SWEEP_PROFILE,
        MACHO_ARM64E_X1_SWEEP_PROFILE,
        MACHO_FLOAT_CHECKS_SWEEP_PROFILE,
        MACHO_ARM64E_X1_FLOAT_CHECKS_SWEEP_PROFILE,
    ] {
        let cpus = outputs_025_cpus(name);
        assert!(!cpus.is_empty(), "{name}");
        for cpu in cpus {
            let at = format!("{name} {cpu:?}");
            // Bit 89 stands over the bit where a plan has it
            // (`outputs_026_keys`).
            let fresh = cpu.outputs_025_rendering_key(name);
            let prior = cpu.prior_rendering_key(name);
            assert_eq!(prior.semantic_profile & BIT, 0, "{at}");
            // The key of i386 ELF plans takes the readable layout as well.
            let i386_elf = name == SWEEP_PROFILE && cpu == &SnapshotCpu::I386;
            let below = if i386_elf {
                with_readable_layout(prior.clone())
            } else {
                prior.clone()
            };
            assert_eq!(fresh, with_outputs_025(below), "{at}");
            assert!(semantic_profile_of(Some(&fresh)).has_shown_stores());
            assert!(!semantic_profile_of(Some(&prior)).has_shown_stores());
            assert!(semantic_profile_of(Some(&fresh)).has_shared_results());
            assert!(!semantic_profile_of(Some(&prior)).has_shared_results());
            assert_eq!(plan_limits(limits, &fresh), plan_limits(limits, &prior));
            assert_ne!(
                profile_id_for(limits, &fresh).unwrap(),
                profile_id_for(limits, &prior).unwrap()
            );
            // The key keeps its callee sources: they answer as before. Only
            // a PE x86-64 or an ARM32 ELF image is asked for more under the
            // bit.
            let mut expected = prior.clone();
            expected.semantic_profile |= BIT;
            if i386_elf {
                expected.semantic_profile |= 0x2000;
            }
            if matches!(
                name,
                PE_X64_SIGNED_DISPATCH_SWEEP_PROFILE | COFF_X64_OBJECT_SWEEP_PROFILE
            ) {
                let digest = crate::decompile::callees::source_digest_for_profile;
                expected.callee_sources = Some(digest(expected.semantic_profile).to_owned());
                assert_ne!(fresh.callee_sources, prior.callee_sources, "{at}");
                assert!(semantic_profile_of(Some(&fresh)).has_win64_declared_floats());
                assert!(semantic_profile_of(Some(&fresh)).has_win64_xmm0_joins());
            }
            let arm32 = matches!(name, ARM32_ELF_CORE_SWEEP_PROFILE | VITA_SWEEP_PROFILE);
            assert_eq!(
                semantic_profile_of(Some(&fresh)).names_arm32_import_stubs(),
                arm32,
                "{at}"
            );
            if arm32 {
                let digest = crate::decompile::callees::source_digest_for_profile;
                expected.callee_sources = Some(digest(expected.semantic_profile).to_owned());
                assert_ne!(fresh.callee_sources, prior.callee_sources, "{at}");
            }
            assert_eq!(fresh, expected, "{at}");
            for keys in [
                expression_keys(&profile(name)).collect::<Vec<_>>(),
                detached_semantic_keys(profile(name)).collect::<Vec<_>>(),
            ] {
                let new = keys.iter().position(|key| *key == fresh);
                let old = keys.iter().position(|key| *key == prior);
                assert!(new.is_some() && new < old, "{at}: {new:?} {old:?}");
                // Every key with the bit comes before every key without.
                let first_old = keys
                    .iter()
                    .position(|key| key.semantic_profile & BIT == 0)
                    .unwrap();
                let newer =
                    |cpu: &&SnapshotCpu| takes_outputs_026(&cpu.outputs_025_rendering_key(name));
                let later = cpus.iter().filter(newer).count();
                assert_eq!(first_old, cpus.len() + later, "{at}");
                assert!(
                    keys[first_old..]
                        .iter()
                        .all(|key| key.semantic_profile & BIT == 0),
                    "{at}"
                );
            }
        }
    }
    // The marked kernel plans.
    for (fresh, prior) in [
        (
            before_outputs_027(prelinked_key()),
            before_outputs_025(prelinked_key()),
        ),
        (
            before_outputs_027(fileset_starts_key()),
            before_outputs_025(fileset_starts_key()),
        ),
        (fileset_x1_ldg_key(), prior_fileset_x1_ldg_key()),
    ] {
        assert_eq!(fresh, with_outputs_025(prior.clone()));
        assert_ne!(fresh, prior);
        assert!(writable_kernel_key(&fresh) && writable_kernel_key(&prior));
    }
}

/// A name no new plan takes keeps its keys, and so do the v198 plans that
/// v200 replaced.
#[test]
fn retired_plans_keep_their_keys() {
    for name in [
        PE_X64_NORETURN_CLOSURE_SWEEP_PROFILE,
        PE_AARCH64_SWEEP_PROFILE,
        PE_I386_RET_SWEEP_PROFILE,
        ELF_X64_SIGNED_DISPATCH_SWEEP_PROFILE,
        ELF_AARCH64_PLT_EXPORTS_SWEEP_PROFILE,
        RAW_ARM32_TABLES_SWEEP_PROFILE,
        MACHO_BRANCH_PROOFS_SWEEP_PROFILE,
        MACHO_ARM64E_X1_BRANCH_PROOFS_SWEEP_PROFILE,
    ] {
        let key = SnapshotCpu::Other.rendering_key(name);
        assert_eq!(key.semantic_profile & BIT, 0, "{name}");
        assert!(
            detached_semantic_keys(profile(name)).all(|key| key.semantic_profile & BIT == 0),
            "{name}"
        );
    }
    let v198 = before_outputs_027(fileset_x1_key());
    assert_eq!(v198.semantic_profile & BIT, 0);
    assert!(writable_kernel_key(&v198));
    assert!(!writable_kernel_key(&with_outputs_025(v198)));
}

/// A thin Mach-O x86-64 file and the same image as the only slice of a
/// universal one: the sweep reads the jump tables of its code, and its text is
/// that of each function decompiled alone.
#[test]
fn sweeps_of_intel_macho_files_show_the_switches_of_one_function_alone() -> Result<()> {
    use crate::jump_table::macho_tests::{GUARDED, MASKED, macho_fixture};
    use crate::onecall::{DecompileOptions, Session, Subject, answered, decompile};
    let thin = macho_fixture();
    // `fat_header` and one `fat_arch`: x86-64, at 0x1000.
    let mut universal = Vec::new();
    for field in [0xcafe_babe_u32, 1, 0x0100_0007, 3, 0x1000, 0, 12] {
        universal.extend_from_slice(&field.to_be_bytes());
    }
    universal[20..24].copy_from_slice(&(thin.len() as u32).to_be_bytes());
    universal.resize(0x1000, 0);
    universal.extend_from_slice(&thin);
    for (bytes, name) in [
        (&thin, MACHO_X64_DISPATCH_SWEEP_PROFILE),
        (&universal, MACHO_SLICE_SWEEP_PROFILE),
    ] {
        let open_input = || -> Result<(Fixture, String)> {
            let fixture = Fixture::build_with_bytes(bytes);
            let mut id = fixture.binary_id.clone();
            if name == MACHO_SLICE_SWEEP_PROFILE {
                let parent = open_snapshot(&fixture.root, &id)?;
                let (view, _) = crate::macho_slice_view::select(&fixture.root, &parent, &id, 0)?;
                id = view.binary_id;
            }
            Ok((fixture, id))
        };
        let (mut fixture, id) = open_input()?;
        let plan = prepare_sweep(&fixture.root, &id, DiscoveryLimits::default())?;
        let (_, manifest) = open_sweep(&fixture.root, &id, &plan.sweep_id)?;
        let key = manifest.profile.context("no key")?;
        assert_eq!(key, SnapshotCpu::X64.rendering_key(name));
        let runner = SweepRunner::open(&fixture.root, &id, &plan.sweep_id)?;
        assert!(runner.context.analysis_profile == AnalysisProfile::Current);
        drop(runner);
        fixture.binary_id = id;
        for entry in [GUARDED, MASKED] {
            let (analyzer, swept) = swept(&fixture, &plan.sweep_id, entry)?;
            assert!(analyzer.ends_with("+reachable-disassembly-outputs-027-v1"));
            assert_eq!(swept.matches("switch (").count(), 1, "{swept}");
            assert_eq!(swept.matches("case ").count(), 4, "{swept}");
            assert!(!swept.contains("__jump_indirect"), "{swept}");

            // Alone, from a store that holds nothing of the sweep.
            let (other, id) = open_input()?;
            let root = &other.root;
            let open = || -> Result<(PathBuf, crate::lookup::OpenedImage)> {
                let snapshot = open_snapshot(root, &id)?;
                let image = crate::lookup::open_image(&snapshot, |path| {
                    ImageSource::resolve_in_store(root, path)
                })?;
                Ok((snapshot, image))
            };
            let session = Session::new(root, &id, &open);
            let reply = answered(&session, |session| {
                decompile(
                    session,
                    &Subject::Address(entry),
                    DecompileOptions::default(),
                )
            });
            assert_eq!(reply["status"], "complete", "{reply}");
            let single = reply["pseudocode"].as_str().map(str::trim_end);
            assert_eq!(single, Some(swept.trim_end()));
        }
    }
    Ok(())
}
