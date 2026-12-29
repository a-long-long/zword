//! Which sweep keys carry the explicit-returns layer (semantic bit 99), and
//! that a one-function request selects the bit for the graphs of exactly
//! the images whose sweep plans such a key.
//!
//! The selection of a one-function request reads a graph
//! (`profile::select_rendering`), the sweep's key is chosen from the
//! image's header (`snapshot_sweep_profile_for_id`), and a graph says
//! `elf` and `aarch64` whatever the byte order and the ELF class of its
//! image. A big-endian AArch64 image plans a key without the bit, and its
//! `decompile` once printed `return x0;` where its sweep printed `return;`.

use super::*;

const BIT: semantic_profiles::ProfileId = semantic_profiles::EXPLICIT_RETURNS_PROFILE_OFFSET;

/// Every `+image-sweep-v<N>` the sweep's source names: the versions of its
/// profile names and discovery markers.
fn versions() -> Vec<u32> {
    let source = include_str!("../../sweep.rs");
    let mark = "+image-sweep-v";
    let mut versions: Vec<u32> = source
        .match_indices(mark)
        .filter_map(|(at, _)| {
            let digits: String = source[at + mark.len()..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            digits.parse().ok()
        })
        .collect();
    versions.sort_unstable();
    versions.dedup();
    versions
}

/// Of every key new plans can take, under every name the code defines,
/// only those named for linked ELF AArch64 (v180), ARM32 ELF (v134), Game
/// Boy Advance ROMs (v208) and PlayStation Vita modules (v210, the key of
/// v134) carry bit 99, and under the CPUs those names are planned with they
/// always do. The keys that do not come from a name carry it only for the
/// Thumb entry of an ARM32 ELF (v197, planned under the v134 name).
#[test]
fn only_the_elf_arm_and_game_boy_advance_names_carry_explicit_returns() {
    let carrying = [
        ELF_AARCH64_LINUX_SYSCALLS_SWEEP_PROFILE,
        ARM32_ELF_CORE_SWEEP_PROFILE,
        GBA_SWEEP_PROFILE,
        VITA_SWEEP_PROFILE,
    ];
    let versions = versions();
    // The constants of this file are all found, those above among them.
    assert!(versions.len() > 150, "{}", versions.len());
    let mut found = 0;
    for version in versions {
        let name = format!("{}+image-sweep-v{version}", identity_version!());
        let named = carrying.contains(&name.as_str());
        found += usize::from(named);
        for cpu in [
            SnapshotCpu::Other,
            SnapshotCpu::PossibleThumbElf,
            SnapshotCpu::I386,
            SnapshotCpu::X64,
            SnapshotCpu::Narrow,
            SnapshotCpu::SplitArm64,
            SnapshotCpu::FilesetStarts,
            SnapshotCpu::FilesetX1,
        ] {
            // The request of one-function commands, which new plans carry, has
            // every layer and says nothing about a name.
            let key = cpu.outputs_026_rendering_key(&name);
            let carried = key.semantic_profile & BIT != 0;
            assert!(
                !carried || carrying.contains(&key.name.as_str()),
                "{name} {cpu:?}"
            );
            if matches!(cpu, SnapshotCpu::Other | SnapshotCpu::PossibleThumbElf) {
                assert_eq!(carried, named, "{name} {cpu:?}");
                assert_eq!(key.name, name);
            }
            if carried {
                // The bit is one the key's own profile has, and stands over
                // bit 105 but for Game Boy Advance ROMs.
                let semantic = semantic_profile_of(Some(&key));
                assert!(semantic.has_explicit_returns(), "{name} {cpu:?}");
                assert_eq!(
                    semantic.has_ssa_provenance(),
                    name != GBA_SWEEP_PROFILE,
                    "{name} {cpu:?}"
                );
            }
        }
    }
    assert_eq!(found, carrying.len());
    let thumb = outputs_025_thumb_calls_key();
    assert_eq!(thumb.name, ARM32_ELF_CORE_SWEEP_PROFILE);
    assert_ne!(thumb.semantic_profile & BIT, 0);
    for key in [prelinked_key(), fileset_starts_key(), fileset_x1_ldg_key()] {
        assert_eq!(key.semantic_profile & BIT, 0, "{}", key.name);
    }
}

/// A linked ELF image of one loaded, executable segment holding `code` at
/// 0x1000, with the header fields in the byte order `data` names.
pub(super) fn elf(class: u8, data: u8, machine: u16, kind: u16, code: &[u8]) -> Vec<u8> {
    let half = |value: u16| {
        if data == 1 {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        }
    };
    let word = |value: u32| {
        if data == 1 {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        }
    };
    let long = |value: u64| {
        if data == 1 {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        }
    };
    let mut bytes = vec![0_u8; 0x100 + code.len()];
    bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', class, data, 1]);
    bytes[16..18].copy_from_slice(&half(kind));
    bytes[18..20].copy_from_slice(&half(machine));
    bytes[20..24].copy_from_slice(&word(1));
    let size = code.len() as u64;
    if class == 2 {
        bytes[24..32].copy_from_slice(&long(0x1000));
        bytes[32..40].copy_from_slice(&long(64));
        bytes[52..54].copy_from_slice(&half(64));
        bytes[54..56].copy_from_slice(&half(56));
        bytes[56..58].copy_from_slice(&half(1));
        bytes[64..68].copy_from_slice(&word(1));
        bytes[68..72].copy_from_slice(&word(5));
        bytes[72..80].copy_from_slice(&long(0x100));
        bytes[80..88].copy_from_slice(&long(0x1000));
        bytes[88..96].copy_from_slice(&long(0x1000));
        bytes[96..104].copy_from_slice(&long(size));
        bytes[104..112].copy_from_slice(&long(size));
    } else {
        bytes[24..28].copy_from_slice(&word(0x1000));
        bytes[28..32].copy_from_slice(&word(52));
        bytes[40..42].copy_from_slice(&half(52));
        bytes[42..44].copy_from_slice(&half(32));
        bytes[44..46].copy_from_slice(&half(1));
        bytes[52..56].copy_from_slice(&word(1));
        bytes[56..60].copy_from_slice(&word(0x100));
        bytes[60..64].copy_from_slice(&word(0x1000));
        bytes[64..68].copy_from_slice(&word(0x1000));
        bytes[68..72].copy_from_slice(&word(size as u32));
        bytes[72..76].copy_from_slice(&word(size as u32));
        bytes[76..80].copy_from_slice(&word(5));
    }
    bytes[0x100..].copy_from_slice(code);
    bytes
}

/// For every ELF header of an ARM or AArch64 image (both classes, both
/// byte orders, `ET_EXEC` and `ET_DYN`): the key the sweep plans carries
/// bit 99 exactly where the image says so
/// (`Image::elf_sweep_states_returns`), and a one-function request for a
/// function with two returns selects the bit exactly there. Each image
/// holds one function, `if (x == 0) return x; return 1;`, whose first
/// return leaves the result register, the first argument, as it came.
#[test]
fn a_one_function_request_selects_explicit_returns_where_the_sweep_key_carries_them() -> Result<()>
{
    let root = std::env::temp_dir().join(format!(
        "zword-sweep-returns-{}-{}",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&root)?;
    let path = root.join("image.elf");
    // A64 and A32 instruction words are little-endian in memory whatever
    // the byte order of the image's data.
    let words =
        |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|word| word.to_le_bytes()).collect() };
    // cbz x0, 1f; mov x0, #1; ret; 1: ret
    let a64 = words(&[0xb400_0060, 0xd280_0020, 0xd65f_03c0, 0xd65f_03c0]);
    // cmp r0, #0; beq 1f; mov r0, #1; bx lr; 1: bx lr
    let a32 = words(&[
        0xe350_0000,
        0x0a00_0001,
        0xe3a0_0001,
        0xe12f_ff1e,
        0xe12f_ff1e,
    ]);
    let mut selected = Vec::new();
    for machine in [183_u16, 40] {
        for class in [1_u8, 2] {
            for data in [1_u8, 2] {
                for kind in [2_u16, 3] {
                    let at = format!("machine {machine} class {class} data {data} type {kind}");
                    let code = if machine == 183 { &a64 } else { &a32 };
                    let bytes = elf(class, data, machine, kind, code);
                    fs::write(&path, &bytes)?;
                    let (name, _, cpu) = snapshot_sweep_profile(&root, &path)?;
                    let carried = cpu.outputs_026_rendering_key(name).semantic_profile & BIT != 0;
                    let expected = matches!((machine, class, data), (183, 2, 1) | (40, 1, 1));
                    assert_eq!(carried, expected, "{at}: {name}");
                    let Ok(image) = Image::open_snapshot_bytes(&path, bytes.into()) else {
                        // An image the reader refuses has no graph.
                        assert!(!carried, "{at}");
                        continue;
                    };
                    assert_eq!(image.info.format, "elf", "{at}");
                    assert_eq!(image.elf_sweep_states_returns(), carried, "{at}");
                    let Ok(graph) = analyze_function_with_profile(
                        &image,
                        0x1000,
                        Limits {
                            max_instructions: 64,
                            max_blocks: 16,
                        },
                        AnalysisProfile::Current,
                        None,
                    ) else {
                        assert!(!carried, "{at}");
                        continue;
                    };
                    let returns = graph
                        .blocks
                        .iter()
                        .flat_map(|block| &block.instructions)
                        .filter(|record| record.flow == "return")
                        .count();
                    if returns < 2 {
                        // Code the analysis does not decode there.
                        assert!(!carried, "{at}");
                        continue;
                    }
                    let marked = graph
                        .warnings
                        .iter()
                        .any(|warning| warning == crate::analysis::BARE_RETURNS_WARNING);
                    assert_eq!(marked, !carried, "{at}");
                    let profile =
                        semantic_profiles::for_graph(semantic_profiles::current(), &graph);
                    assert_eq!(profile.has_explicit_returns(), carried, "{at}");
                    if carried {
                        selected.push((machine, class, data, kind));
                    }
                }
            }
        }
    }
    let _ = fs::remove_dir_all(&root);
    // Both kinds of image were analyzed and took the bit.
    assert_eq!(
        selected,
        [(183, 2, 1, 2), (183, 2, 1, 3), (40, 1, 1, 2), (40, 1, 1, 3)]
    );
    Ok(())
}

/// A graph of another format never selects the bit, whatever its CPU: no
/// key of a Mach-O, PE or raw image carries it (the test of the names
/// above).
#[test]
fn graphs_of_other_formats_select_no_explicit_returns() -> Result<()> {
    let words: Vec<u8> = [0xb400_0060_u32, 0xd280_0020, 0xd65f_03c0, 0xd65f_03c0]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let bytes = elf(2, 1, 183, 2, &words);
    let image = Image::open_snapshot_bytes("image.elf".as_ref(), bytes.into())?;
    let graph = analyze_function_with_profile(
        &image,
        0x1000,
        Limits {
            max_instructions: 64,
            max_blocks: 16,
        },
        AnalysisProfile::Current,
        None,
    )?;
    let current = semantic_profiles::current();
    assert!(semantic_profiles::for_graph(current, &graph).has_explicit_returns());
    for (format, architecture) in [
        ("macho", "aarch64"),
        ("macho", "aarch64_ilp32"),
        ("pe", "aarch64"),
        ("raw_firmware", "aarch64"),
        ("elf", "x86_64"),
        ("elf", "i386"),
        ("elf", "riscv64"),
        ("pe", "x86_64"),
        ("macho", "x86_64"),
    ] {
        let mut other = graph.clone();
        other.format = format.to_owned();
        other.architecture = architecture.to_owned();
        assert!(
            !semantic_profiles::for_graph(current, &other).has_explicit_returns(),
            "{format} {architecture}"
        );
    }
    Ok(())
}
