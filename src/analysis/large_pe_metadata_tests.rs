//! Jump tables of PE images whose loader metadata was too large for the check
//! of a table up to 0.2.6: an import directory in a section of more than 8 MiB,
//! or more than about a million base relocations.

use super::pe_dispatch_forms_tests::MASKED;
use super::*;
use std::path::Path;

const LIMITS: Limits = Limits {
    max_instructions: 256,
    max_blocks: 64,
};
/// The one function of [`MASKED`], and the RVA of its table of eight rows.
const ENTRY: u64 = 0x1_8000_1000;
const TABLE: u32 = 0x2000;

/// More than one metadata read holds.
const LARGE: usize = (8 << 20) + 0x2000;
const IMPORT: usize = 1;
const RELOCATIONS: usize = 5;
/// Where the rows and the slots of the import directory stand in the section.
const DESCRIPTORS: usize = 0x8000;
const SLOTS: usize = 0x9000;

/// An image with a read-only section of zeros behind its others.
struct Grown {
    bytes: Vec<u8>,
    raw: usize,
    rva: u32,
}

impl Grown {
    fn new(image: &[u8], size: usize) -> Self {
        let mut bytes = image.to_vec();
        let word = |bytes: &[u8], at: usize| {
            u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
        };
        let header = word(&bytes, 0x3c);
        let sections = bytes[header + 6];
        let optional = header + 24;
        let rva = word(&bytes, optional + 56) as u32;
        let raw = bytes.len().next_multiple_of(0x200);
        let row = optional + (word(&bytes, header + 20) & 0xffff) + usize::from(sections) * 40;
        assert_eq!(bytes[row..row + 40], [0; 40]);
        bytes.resize(raw + size, 0);
        bytes[header + 6] = sections + 1;
        bytes[row..row + 4].copy_from_slice(b".big");
        for (field, value) in [
            (8, size as u32),
            (12, rva),
            (16, size as u32),
            (20, raw as u32),
            (36, 0x4000_0040),
        ] {
            bytes[row + field..][..4].copy_from_slice(&value.to_le_bytes());
        }
        let end = rva + (size as u32).next_multiple_of(0x1000);
        bytes[optional + 56..][..4].copy_from_slice(&end.to_le_bytes());
        Self { bytes, raw, rva }
    }

    /// One import descriptor behind another, each with the RVA of its slots.
    fn import(mut self, slots: &[u32]) -> Self {
        for (index, slots) in slots.iter().enumerate() {
            let row = DESCRIPTORS + index * 20;
            self.put(row + 12, &[self.rva + 0x40, *slots]);
        }
        self.directory(IMPORT, self.rva + DESCRIPTORS as u32, 40);
        self
    }

    /// Two slots with a value and the end of the array.
    fn slots(mut self) -> Self {
        self.put(SLOTS, &[0x100, 0, 0x200, 0, 0, 0]);
        let slots = self.rva + SLOTS as u32;
        self.import(&[slots])
    }

    fn put(&mut self, at: usize, words: &[u32]) {
        for (index, word) in words.iter().enumerate() {
            self.bytes[self.raw + at + index * 4..][..4].copy_from_slice(&word.to_le_bytes());
        }
    }

    fn directory(&mut self, index: usize, rva: u32, size: u32) {
        let header = u32::from_le_bytes(self.bytes[0x3c..0x40].try_into().unwrap()) as usize;
        let optional = header + 24;
        let wide = self.bytes[optional..optional + 2] == [0x0b, 2];
        let row = optional + if wide { 112 } else { 96 } + index * 8;
        self.bytes[row..row + 4].copy_from_slice(&rva.to_le_bytes());
        self.bytes[row + 4..row + 8].copy_from_slice(&size.to_le_bytes());
    }

    /// Base relocations at an offset of the section: 512 slots of eight bytes
    /// in each of these pages, and one more at an RVA.
    fn relocations(mut self, at: usize, pages: usize, last: u32) -> Self {
        let mut place = at;
        for page in 0..pages {
            self.put(
                place,
                &[self.rva + (page as u32 % 0x100) * 0x1000, 8 + 1024],
            );
            for row in 0..256 {
                let slot = |index: u32| 0xa000 | (index * 8);
                self.put(
                    place + 8 + row * 4,
                    &[slot(row as u32 * 2) | slot(row as u32 * 2 + 1) << 16],
                );
            }
            place += 8 + 1024;
        }
        self.put(place, &[last & !0xfff, 12, 0xa000 | (last & 0xfff)]);
        self.directory(RELOCATIONS, self.rva + at as u32, (place + 12 - at) as u32);
        self
    }
}

fn graph(image: Grown, profile: AnalysisProfile) -> FunctionGraph {
    let image = Image::open_snapshot_bytes(Path::new("large.dll"), image.bytes.into()).unwrap();
    analyze_function_with_profile(&image, ENTRY, LIMITS, profile, None).unwrap()
}

fn has_table(graph: &FunctionGraph) -> bool {
    let mut records = graph.blocks.iter().flat_map(|block| &block.instructions);
    let found = records.any(|record| record.jump_table.is_some());
    assert_eq!(found, graph.status == AnalysisStatus::Complete);
    found
}

fn is_read(image: Grown) -> bool {
    has_table(&graph(image, AnalysisProfile::Current))
}

/// The graph is the one of the same function in a small image, and earlier
/// releases, which refused the metadata, keep theirs.
#[test]
fn a_table_is_read_beside_imports_in_a_large_section() {
    let small = graph(
        Grown::new(MASKED, 0x1_0000).slots(),
        AnalysisProfile::Current,
    );
    let large = graph(Grown::new(MASKED, LARGE).slots(), AnalysisProfile::Current);
    assert!(has_table(&small));
    assert_eq!(
        serde_json::to_value(&small.blocks).unwrap(),
        serde_json::to_value(&large.blocks).unwrap()
    );
    for (size, read) in [(0x1_0000, true), (LARGE, false)] {
        for profile in [
            AnalysisProfile::PreOutputs027,
            AnalysisProfile::PreOutputs026,
        ] {
            let graph = graph(Grown::new(MASKED, size).slots(), profile);
            assert_eq!(has_table(&graph), read, "{size:#x}");
        }
    }
}

/// A plan of an earlier release reads what it read, whatever it asks for.
#[test]
fn a_plan_without_the_bit_refuses_large_metadata() {
    use crate::decompile::callee_reads::plan_analysis;
    for made in [false, true] {
        let _plan = plan_analysis(AnalysisProfile::Current).made_with_outputs_027(made);
        assert_eq!(is_read(Grown::new(MASKED, LARGE).slots()), made);
        assert!(is_read(Grown::new(MASKED, 0x1_0000).slots()));
    }
}

/// The check is as strict as for a small image: a slot that lies in the table,
/// whichever descriptor names it, a directory without an end, and one that
/// cannot be read each refuse the table.
#[test]
fn a_large_section_does_not_hide_a_write_to_the_table() {
    for size in [0x1_0000, LARGE] {
        let grown = || Grown::new(MASKED, size);
        let slots = |image: Grown, table| {
            let own = image.rva + SLOTS as u32;
            let mut image = image.import(&[own, table]);
            image.put(SLOTS, &[0x100]);
            image
        };
        for (slot, read) in [
            (TABLE, false),
            (TABLE + 28, false),
            // Behind the table.
            (TABLE + 0x100, true),
        ] {
            assert_eq!(is_read(slots(grown(), slot)), read, "{size:#x} {slot:#x}");
        }
        // Every descriptor up to the end of the section names slots.
        let mut endless = grown().slots();
        let from = endless.raw + DESCRIPTORS;
        let filled = endless.bytes.len() - from;
        endless.bytes[from..from + filled].fill(1);
        assert!(!is_read(endless), "{size:#x}");
        let mut outside = grown();
        outside.directory(IMPORT, 0x7000_0000, 40);
        assert!(!is_read(outside), "{size:#x}");
    }
}

/// More than 1,048,576 relocations are read as well, and one of them that lies
/// in the table refuses it.
#[test]
fn a_million_relocations_are_all_compared_with_the_table() {
    let at = 0x10_0000;
    for pages in [16, 2100] {
        for (last, read) in [(TABLE + 24, false), (TABLE + 0x80, true)] {
            let image = Grown::new(MASKED, 0x40_0000).slots();
            let found = is_read(image.relocations(at, pages, last));
            assert_eq!(found, read, "{pages} {last:#x}");
        }
    }
    let image = Grown::new(MASKED, 0x40_0000).relocations(at, 2100, TABLE + 0x80);
    assert!(!has_table(&graph(image, AnalysisProfile::PreOutputs027)));
}

/// A 32-bit image: the bytes of `.text` are a table that nothing writes.
#[test]
fn a_32_bit_image_reads_its_tables_beside_a_large_section() {
    use crate::image::I386TableWords::Bytes;
    use crate::sweep::pe32_fixture::Pe32;
    let read = |image: Grown| {
        let image = Image::open_snapshot_bytes(Path::new("large.dll"), image.bytes.into()).unwrap();
        image.read_i386_table(0x40_2100, 8, Bytes).is_ok()
    };
    for size in [0x1_0000, LARGE] {
        let grown = || Grown::new(&Pe32::new().finish(false), size);
        assert!(read(grown().slots()), "{size:#x}");
        assert!(!read(grown().import(&[0x2104])), "{size:#x}");
        let mut outside = grown();
        outside.directory(IMPORT, 0x7000_0000, 40);
        assert!(!read(outside), "{size:#x}");
    }
    let _earlier = large_pe_metadata::enter(AnalysisProfile::PreOutputs027);
    let grown = |size| Grown::new(&Pe32::new().finish(false), size).slots();
    assert!(read(grown(0x1_0000)) && !read(grown(LARGE)));
}
