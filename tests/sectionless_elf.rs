use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use zword::{
    analysis::{self, AnalysisStatus, Limits},
    discovery::{self, CandidateConfidence, CandidateEvidence, DiscoveryLimits},
    image::Image,
    patch::layout,
    store,
};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn fixture_path() -> PathBuf {
    std::env::temp_dir().join(format!(
        "zword-sectionless-{}-{}.elf",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ))
}

fn sectionless_elf64(code: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0_u8; 0x100 + code.len()];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2; // ELF64
    bytes[5] = 1; // little endian
    bytes[6] = 1; // ELF version
    bytes[7] = 9; // FreeBSD OS ABI, as used by the PS5 sample
    bytes[8] = 2;
    bytes[16..18].copy_from_slice(&0xfe18_u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62_u16.to_le_bytes()); // x86-64
    bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
    bytes[32..40].copy_from_slice(&64_u64.to_le_bytes()); // program header offset
    bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());

    let ph = 64;
    bytes[ph..ph + 4].copy_from_slice(&1_u32.to_le_bytes()); // PT_LOAD
    bytes[ph + 4..ph + 8].copy_from_slice(&5_u32.to_le_bytes()); // R|X
    bytes[ph + 8..ph + 16].copy_from_slice(&0x100_u64.to_le_bytes());
    bytes[ph + 16..ph + 24].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[ph + 32..ph + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());
    bytes[ph + 40..ph + 48].copy_from_slice(&(code.len() as u64).to_le_bytes());
    bytes[ph + 48..ph + 56].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[0x100..].copy_from_slice(code);
    bytes
}

#[test]
fn maps_executable_bytes_without_section_headers() {
    let path = fixture_path();
    let code = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0xc3];
    fs::write(&path, sectionless_elf64(&code)).unwrap();
    let result = (|| {
        let image = Image::open(&path).unwrap();
        assert!(image.is_executable_address(0x1000));
        assert!(!image.is_executable_address(0x1007));
        assert_eq!(image.read_code(0x1000, 64).unwrap(), code);
        assert!(image.read_code(0x1007, 1).is_err());
    })();
    fs::remove_file(path).unwrap();
    result
}

#[test]
fn analyzes_and_retrieves_sectionless_function() {
    let path = fixture_path();
    let store_path = fixture_path().with_extension("store");
    let code = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0xc3];
    fs::write(&path, sectionless_elf64(&code)).unwrap();
    let snapshot = store::snapshot_input(&path, &store_path, 1024 * 1024).unwrap();
    let image = Image::open(&snapshot.path).unwrap();
    let graph = analysis::analyze_function(
        &image,
        0x1000,
        Limits {
            max_instructions: 32,
            max_blocks: 8,
        },
    )
    .unwrap();
    assert_eq!(graph.status, AnalysisStatus::Complete);
    assert_eq!(graph.instruction_count, 4);
    assert_eq!(
        store::open_snapshot(&store_path, &snapshot.binary_id).unwrap(),
        snapshot.path
    );
    store::save_function(&store_path, &snapshot.binary_id, &graph).unwrap();
    let page = store::read_function_page(&store_path, &snapshot.binary_id, 0x1000, 0, 1).unwrap();
    assert_eq!(page.stage, "reachable_disassembly");
    assert_eq!(page.blocks.len(), 1);
    assert_eq!(page.blocks[0].instructions[0].bytes, "55");
    assert_eq!(page.blocks[0].instructions.last().unwrap().flow, "return");
    let (loaded, artifact_id) = store::load_function_graph(
        &store_path,
        &snapshot.binary_id,
        0x1000,
        Some(&page.artifact_id),
        32,
        8,
    )
    .unwrap();
    assert_eq!(artifact_id, page.artifact_id);
    assert_eq!(loaded.instruction_count, graph.instruction_count);
    assert_eq!(loaded.blocks[0].instructions[0].bytes, "55");
    fs::remove_file(path).unwrap();
    fs::remove_dir_all(store_path).unwrap();
}

#[test]
fn discovers_named_unreachable_elf_function_and_rejects_invalid_symbol_extent() {
    let mut bytes = sectionless_elf64(&[0xc3, 0x90, 0xc3]);
    bytes.resize(0x300, 0);
    bytes[16..18].copy_from_slice(&2_u16.to_le_bytes()); // ET_EXEC
    bytes[24..32].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[40..48].copy_from_slice(&0x200_u64.to_le_bytes());
    bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&4_u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&3_u16.to_le_bytes());

    // .text, .symtab, and a string table shared by section and symbol names.
    let strings = b"\0hidden_helper\0bad\0";
    for (index, kind, flags, address, offset, size, link, align, stride) in [
        (
            1, 1_u32, 6_u64, 0x1000_u64, 0x100_u64, 3_u64, 0_u32, 1_u64, 0_u64,
        ),
        (2, 2, 0, 0, 0x120, 72, 3, 8, 24),
        (3, 3, 0, 0, 0x180, strings.len() as u64, 0, 1, 0),
    ] {
        let section = &mut bytes[0x200 + index * 64..0x200 + (index + 1) * 64];
        section[4..8].copy_from_slice(&kind.to_le_bytes());
        section[8..16].copy_from_slice(&flags.to_le_bytes());
        section[16..24].copy_from_slice(&address.to_le_bytes());
        section[24..32].copy_from_slice(&offset.to_le_bytes());
        section[32..40].copy_from_slice(&size.to_le_bytes());
        section[40..44].copy_from_slice(&link.to_le_bytes());
        section[48..56].copy_from_slice(&align.to_le_bytes());
        section[56..64].copy_from_slice(&stride.to_le_bytes());
    }
    for (index, name, address, size) in [(1, 1_u32, 0x1002_u64, 1_u64), (2, 15, 0x1001, 8)] {
        let row = &mut bytes[0x120 + index * 24..0x120 + (index + 1) * 24];
        row[..4].copy_from_slice(&name.to_le_bytes());
        row[4] = 0x12; // STB_GLOBAL | STT_FUNC
        row[6..8].copy_from_slice(&1_u16.to_le_bytes());
        row[8..16].copy_from_slice(&address.to_le_bytes());
        row[16..24].copy_from_slice(&size.to_le_bytes());
    }
    bytes[0x180..0x180 + strings.len()].copy_from_slice(strings);

    let path = fixture_path();
    fs::write(&path, bytes).unwrap();
    let image = Image::open(&path).unwrap();
    let found = discovery::discover(&image, DiscoveryLimits::default());
    drop(image);
    fs::remove_file(path).unwrap();
    assert_eq!(
        found
            .candidates
            .iter()
            .map(|candidate| candidate.address)
            .collect::<Vec<_>>(),
        [0x1000, 0x1002],
        "{found:?}"
    );
    assert_eq!(found.candidates[1].name.as_deref(), Some("hidden_helper"));
    assert_eq!(
        found.candidates[1].confidence,
        CandidateConfidence::SymbolTable
    );
    assert_eq!(
        found.candidates[1].evidence,
        [CandidateEvidence::ElfSymbol {
            declared_size: Some(1),
            dynamic: false,
        }]
    );
    assert_eq!(found.unexplored_ranges[0].start, 0x1001);
    assert!(
        found
            .warnings
            .iter()
            .any(|warning| warning.contains("outside executable section"))
    );
}

/// An executable without section headers: a text segment at 0x1000 whose
/// entry calls the function behind it, and a second segment at 0x3000 with
/// 0x40 bytes of memory.
struct TwoLoads {
    wide: bool,
    /// Flags, file offset and file size of the second segment.
    second: (u32, u64, u64),
}

impl TwoLoads {
    fn callee(&self) -> u64 {
        if self.wide { 0x1006 } else { 0x1008 }
    }

    /// 64-bit little-endian x86-64, or 32-bit big-endian PowerPC.
    fn bytes(&self) -> Vec<u8> {
        let code: &[u8] = if self.wide {
            // call 0x1006; ret; ret
            &[0xe8, 1, 0, 0, 0, 0xc3, 0xc3]
        } else {
            // bl 0x1008; blr; blr
            &[0x48, 0, 0, 9, 0x4e, 0x80, 0, 0x20, 0x4e, 0x80, 0, 0x20]
        };
        let mut file = vec![0_u8; 0x100];
        file[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        if !self.wide {
            file[4..6].copy_from_slice(&[1, 2]);
        }
        let mut put = |at: usize, width: usize, value: u64| {
            if self.wide {
                file[at..at + width].copy_from_slice(&value.to_le_bytes()[..width]);
            } else {
                file[at..at + width].copy_from_slice(&value.to_be_bytes()[8 - width..]);
            }
        };
        let machine = if self.wide { 62 } else { 20 };
        for (at, value) in [(16, 2), (18, machine)] {
            put(at, 2, value);
        }
        put(20, 4, 1);
        let (word, header, row) = if self.wide { (8, 64, 56) } else { (4, 52, 32) };
        put(24, word, 0x1000);
        put(24 + word, word, header as u64);
        put(header - 12, 2, header as u64);
        put(header - 10, 2, row as u64);
        put(header - 8, 2, 2);
        let size = code.len() as u64;
        let (flags, offset, file_size) = self.second;
        for (index, (flags, offset, address, file_size, memory)) in [
            (5, 0x100, 0x1000, size, size),
            (flags, offset, 0x3000, file_size, 0x40),
        ]
        .into_iter()
        .enumerate()
        {
            let at = header + index * row;
            put(at, 4, 1);
            put(at + if self.wide { 4 } else { 24 }, 4, flags.into());
            let first = if self.wide { 8 } else { 4 };
            for (field, value) in [offset, address, address, file_size, memory]
                .into_iter()
                .enumerate()
            {
                put(at + first + field * word, word, value);
            }
        }
        file.extend_from_slice(code);
        file
    }

    fn open(&self) -> anyhow::Result<Image> {
        let path = fixture_path();
        fs::write(&path, self.bytes()).unwrap();
        let image = Image::open(&path);
        // The image keeps the file open; Windows removes it on the last close.
        let _ = fs::remove_file(path);
        image
    }
}

/// Linkers give a data segment that is only `.bss` an offset behind the end
/// of the file. Nothing is read there, so the image is read like one whose
/// offset lies inside the file.
#[test]
fn a_load_segment_without_file_bytes_may_have_any_offset() {
    for wide in [true, false] {
        let last = if wide { u64::MAX } else { u32::MAX.into() };
        let end = TwoLoads {
            wide,
            second: (6, 0, 0),
        }
        .bytes()
        .len() as u64;
        // Readable and writable, and executable as well, as packers write it.
        for flags in [6, 7] {
            let read = |offset: u64| {
                let file = TwoLoads {
                    wide,
                    second: (flags, offset, 0),
                };
                let image = file.open().unwrap();
                let segment = &image.info.segments[1];
                assert_eq!((segment.file_offset, segment.file_size), (offset, 0));
                let found = discovery::discover(&image, DiscoveryLimits::default());
                let starts: Vec<u64> = found.candidates.iter().map(|row| row.address).collect();
                assert_eq!(starts, [0x1000, file.callee()], "{offset:#x}: {found:?}");
                // Its memory has no bytes in the file: neither zeros nor
                // bytes from another place.
                let refused = image.read_mapped_bytes(0x3000, 4).unwrap_err();
                assert!(
                    format!("{refused:#}").contains("without complete file backing"),
                    "{offset:#x}: {refused:#}"
                );
                assert!(image.read_code(0x3000, 4).is_err());
                let layout = layout::parse(&file.bytes()).unwrap();
                assert_eq!(layout.locate(0x1000, 4).unwrap().file_offset, 0x100);
                assert_eq!(layout.locate(0x3000, 4).unwrap_err().0, "unmapped");
                (format!("{refused:#}"), found.warnings)
            };
            let inside = read(0);
            for offset in [end, end + 1, 0x10_0000, last] {
                assert_eq!(read(offset), inside, "{offset:#x}");
            }
        }
    }
}

#[test]
fn a_load_segment_with_one_byte_behind_the_end_is_refused() {
    for wide in [true, false] {
        let last = if wide { u64::MAX } else { u32::MAX.into() };
        for offset in [0x10_0000, last] {
            let file = TwoLoads {
                wide,
                second: (6, offset, 1),
            };
            let refused = file.open().err().expect("the segment has no such byte");
            assert!(
                format!("{refused:#}").contains("ELF LOAD segment 1 extends beyond the file"),
                "{refused:#}"
            );
            let refused = layout::parse(&file.bytes()).unwrap_err();
            assert!(
                refused.contains("load segment 1 lies past the end"),
                "{refused}"
            );
        }
    }
}

/// A small static program from GNU ld (`tests/fixtures/elf_bss`).
#[test]
fn reads_a_linked_program_whose_data_is_only_bss() {
    let file =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/elf_bss/bss_only_a64.elf");
    let image = Image::open(&file).unwrap();
    let data = &image.info.segments[1];
    assert!(data.file_offset > fs::metadata(&file).unwrap().len());
    assert_eq!((data.address, data.memory_size), (0x41_fff0, 0x38));
    let found = discovery::discover(&image, DiscoveryLimits::default());
    let starts: Vec<u64> = found.candidates.iter().map(|row| row.address).collect();
    assert_eq!(starts, [0x40_0150, 0x40_0164], "{found:?}");
    assert!(image.read_mapped_bytes(0x41_fff0, 8).is_err());
    assert_eq!(
        image.read_mapped_bytes(0x40_0150, 4).unwrap().bytes,
        fs::read(&file).unwrap()[0x150..0x154]
    );
}
