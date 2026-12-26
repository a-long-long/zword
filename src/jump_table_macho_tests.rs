//! Jump tables of Mach-O x86-64 code. Compilers put them into `__text`,
//! behind the function that uses them.

use super::JumpTableEvidence;
use super::macho_fixture_builder as builder;
use crate::analysis::{
    AnalysisProfile, AnalysisStatus, FunctionGraph, Limits, analyze_function_with_profile,
};
use crate::image::Image;

const BASE: u64 = 0x1_0000_0000;
/// `switch (x)` behind `cmp edi, 3`, its jump and its table.
pub(crate) const GUARDED: u64 = BASE + 0x1000;
const GUARDED_JUMP: u64 = BASE + 0x1015;
const GUARDED_TABLE: u64 = BASE + 0x1034;
/// `switch (x & 3)`, without a comparison.
pub(crate) const MASKED: u64 = BASE + 0x1100;
const MASKED_JUMP: u64 = BASE + 0x1113;
const MASKED_TABLE: u64 = BASE + 0x1130;

/// Four `mov eax, value; ret`, six bytes each.
fn cases(first: u32) -> Vec<u8> {
    (0..4)
        .flat_map(|case| {
            let mut code = vec![0xb8];
            code.extend_from_slice(&(first + case).to_le_bytes());
            code.push(0xc3);
            code
        })
        .collect()
}

/// The rows of a table at `table` for destinations in the image.
fn rows(table: u64, targets: [u64; 4]) -> Vec<u8> {
    targets
        .iter()
        .flat_map(|&target| (target.wrapping_sub(table) as i32).to_le_bytes())
        .collect()
}

/// The two functions, each followed by its table, and a third that returns.
#[rustfmt::skip]
fn code() -> Vec<builder::Slot> {
    let mut guarded = vec![
        0x83, 0xff, 0x03,                         // 0x1000 cmp edi, 3
        0x77, 0x2a,                               // 0x1003 ja 0x102f
        0x89, 0xf8,                               // 0x1005 mov eax, edi
        0x48, 0x8d, 0x0d, 0x26, 0x00, 0x00, 0x00, // 0x1007 lea rcx, [rip + 0x26]
        0x48, 0x63, 0x14, 0x81,                   // 0x100e movsxd rdx, [rcx + rax*4]
        0x48, 0x01, 0xca,                         // 0x1012 add rdx, rcx
        0xff, 0xe2,                               // 0x1015 jmp rdx
    ];
    guarded.extend(cases(11));                    // 0x1017, 0x101d, 0x1023, 0x1029
    guarded.extend([0x31, 0xc0, 0xc3, 0x90, 0x90]); // 0x102f xor eax, eax; ret
    guarded.extend(rows(GUARDED_TABLE, guarded_cases()));
    let mut masked = vec![
        0x89, 0xf8,                               // 0x1100 mov eax, edi
        0x83, 0xe0, 0x03,                         // 0x1102 and eax, 3
        0x48, 0x8d, 0x0d, 0x24, 0x00, 0x00, 0x00, // 0x1105 lea rcx, [rip + 0x24]
        0x48, 0x63, 0x14, 0x81,                   // 0x110c movsxd rdx, [rcx + rax*4]
        0x48, 0x01, 0xca,                         // 0x1110 add rdx, rcx
        0xff, 0xe2,                               // 0x1113 jmp rdx
    ];
    masked.extend(cases(21));                     // 0x1115, 0x111b, 0x1121, 0x1127
    masked.extend([0x90, 0x90, 0x90]);
    masked.extend(rows(MASKED_TABLE, masked_cases()));
    masked.push(0xc3);                            // 0x1140 ret
    vec![
        builder::Slot { offset: 0x1000, bytes: guarded },
        builder::Slot { offset: 0x1100, bytes: masked },
    ]
}

fn guarded_cases() -> [u64; 4] {
    [0x17, 0x1d, 0x23, 0x29].map(|offset| GUARDED + offset)
}

fn masked_cases() -> [u64; 4] {
    [0x15, 0x1b, 0x21, 0x27].map(|offset| MASKED + offset)
}

fn word(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

/// `bytes` with `LC_FUNCTION_STARTS` for the three functions.
fn with_function_starts(mut bytes: Vec<u8>) -> Vec<u8> {
    // ULEB128 distances: 0x1000 from the segment, 0x100, 0x40, the end.
    let starts = [0x80, 0x20, 0x80, 0x02, 0x40, 0, 0, 0];
    let end = 32 + word(&bytes, 20);
    let mut at = 32;
    while at < end {
        if bytes[at + 8..].starts_with(b"__LINKEDIT\0") {
            let size = (bytes.len() + starts.len() - builder::LINKEDIT as usize) as u64;
            bytes[at + 48..at + 56].copy_from_slice(&size.to_le_bytes());
        }
        at += word(&bytes, at + 4);
    }
    let mut command = Vec::new();
    for value in [0x26, 16, bytes.len() as u32, starts.len() as u32] {
        command.extend_from_slice(&u32::to_le_bytes(value));
    }
    bytes[end..end + 16].copy_from_slice(&command);
    let (count, size) = (word(&bytes, 16) as u32 + 1, (end - 32 + 16) as u32);
    bytes[16..20].copy_from_slice(&count.to_le_bytes());
    bytes[20..24].copy_from_slice(&size.to_le_bytes());
    bytes.extend_from_slice(&starts);
    bytes
}

fn image(fixups: builder::Fixups, change: &[builder::Slot]) -> Vec<u8> {
    let mut slots = code();
    for slot in change {
        slots.push(builder::Slot {
            offset: slot.offset,
            bytes: slot.bytes.clone(),
        });
    }
    with_function_starts(builder::image(
        builder::CPU_TYPE_X86_64,
        3,
        BASE,
        fixups,
        &slots,
    ))
}

/// A thin Mach-O x86-64 library with the two functions.
pub(crate) fn macho_fixture() -> Vec<u8> {
    image(builder::Fixups::None, &[])
}

/// Opcodes of `LC_DYLD_INFO` that rebase the pointer at `offset` of segment
/// `segment`.
fn rebase(segment: u8, offset: u16) -> builder::Fixups {
    let offset = [(offset & 0x7f) as u8 | 0x80, (offset >> 7) as u8 | 0x80, 0];
    let mut stream = vec![0x11, 0x20 | segment];
    stream.extend_from_slice(&offset);
    stream.extend_from_slice(&[0x51, 0, 0]);
    builder::Fixups::DyldInfo([stream, Vec::new(), Vec::new(), Vec::new()])
}

fn open(bytes: &[u8]) -> Image {
    let path = std::env::temp_dir().join(format!(
        "zword-intel-macho-tables-{:?}-{}",
        std::thread::current().id(),
        std::process::id()
    ));
    std::fs::write(&path, bytes).unwrap();
    let image = Image::open(&path);
    std::fs::remove_file(&path).unwrap();
    image.unwrap()
}

/// The graph of the function at `entry` and the table of its jump.
fn analyzed(
    bytes: &[u8],
    entry: u64,
    jump: u64,
    profile: AnalysisProfile,
) -> (FunctionGraph, Option<JumpTableEvidence>) {
    let limits = Limits {
        max_instructions: 256,
        max_blocks: 64,
    };
    let graph = analyze_function_with_profile(&open(bytes), entry, limits, profile, None).unwrap();
    let table = graph
        .blocks
        .iter()
        .filter_map(|block| block.instructions.last())
        .find(|record| record.address == jump)
        .and_then(|record| record.jump_table.as_deref().cloned());
    (graph, table)
}

fn targets(table: &JumpTableEvidence) -> Vec<u64> {
    table.entries.iter().map(|row| row.target_address).collect()
}

fn unresolved(graph: &FunctionGraph) -> bool {
    graph
        .warnings
        .iter()
        .any(|warning| warning.starts_with("unresolved indirect branch at "))
}

/// Both forms, and no code read from a table.
#[test]
fn a_table_behind_its_function_is_read() {
    let bytes = macho_fixture();
    for (entry, jump, table_at, cases, default) in [
        (
            GUARDED,
            GUARDED_JUMP,
            GUARDED_TABLE,
            guarded_cases(),
            Some(GUARDED + 0x2f),
        ),
        (MASKED, MASKED_JUMP, MASKED_TABLE, masked_cases(), None),
    ] {
        let (graph, table) = analyzed(&bytes, entry, jump, AnalysisProfile::Current);
        let table = table.unwrap_or_else(|| panic!("{entry:x}: {:?}", graph.warnings));
        assert_eq!(targets(&table), cases);
        assert_eq!(table.table_address, table_at);
        assert_eq!(table.table_file_offset, table_at - BASE);
        assert_eq!(table.default_address, default);
        assert!(table.assumptions.is_empty(), "{:?}", table.assumptions);
        assert_eq!(graph.status, AnalysisStatus::Complete);
        assert!(!unresolved(&graph));
        let rows = table_at..table_at + 16;
        assert!(
            graph
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .all(|record| !rows.contains(&record.address))
        );
    }
}

/// The analysis of the plans of 0.2.4 and earlier reads none.
#[test]
fn earlier_plans_leave_the_jump_unresolved() {
    let bytes = macho_fixture();
    for profile in [
        AnalysisProfile::PreOutputs025,
        AnalysisProfile::PreXbeKernelImports,
    ] {
        for (entry, jump) in [(GUARDED, GUARDED_JUMP), (MASKED, MASKED_JUMP)] {
            let (graph, table) = analyzed(&bytes, entry, jump, profile);
            assert!(table.is_none());
            assert!(unresolved(&graph));
            assert_eq!(graph.status, AnalysisStatus::Partial);
        }
    }
}

/// A table dyld writes to is not what the file holds.
#[test]
fn a_table_the_loader_writes_to_is_refused() {
    let read = |fixups| {
        let pointer = builder::slot64(builder::DATA + 0x10, BASE + 0x2000);
        let bytes = image(fixups, &[pointer]);
        let (graph, table) = analyzed(&bytes, GUARDED, GUARDED_JUMP, AnalysisProfile::Current);
        assert_eq!(unresolved(&graph), table.is_none());
        table.is_some()
    };
    // A pointer in `__DATA_CONST`, then one over the last row and the bytes
    // behind the table.
    assert!(read(rebase(1, 0x10)));
    assert!(!read(rebase(0, 0x1040)));
}

/// The same code with its table in a segment that can be written.
#[test]
fn a_table_in_writable_memory_is_refused() {
    let at = builder::DATA + 0x100;
    let displacement = (at - 0x100e) as u32;
    let bytes = image(
        builder::Fixups::None,
        &[
            builder::Slot {
                offset: 0x100a,
                bytes: displacement.to_le_bytes().to_vec(),
            },
            builder::Slot {
                offset: at,
                bytes: rows(BASE + at, guarded_cases()),
            },
        ],
    );
    let (graph, table) = analyzed(&bytes, GUARDED, GUARDED_JUMP, AnalysisProfile::Current);
    assert!(table.is_none());
    assert!(unresolved(&graph));
}

/// Rows that lead out of the code, or into an instruction.
#[test]
fn rows_that_lead_to_no_case_refuse_the_table() {
    for (table_at, entry, jump, cases) in [
        (GUARDED_TABLE, GUARDED, GUARDED_JUMP, guarded_cases()),
        (MASKED_TABLE, MASKED, MASKED_JUMP, masked_cases()),
    ] {
        for wrong in [BASE + 0x5000, cases[0] + 1] {
            // Only the form without a comparison looks for instructions a
            // row would enter in their middle.
            if entry == GUARDED && wrong != BASE + 0x5000 {
                continue;
            }
            let change = builder::Slot {
                offset: table_at - BASE,
                bytes: rows(table_at, [cases[0], cases[1], cases[2], wrong]),
            };
            let bytes = image(builder::Fixups::None, &[change]);
            let (graph, table) = analyzed(&bytes, entry, jump, AnalysisProfile::Current);
            assert!(table.is_none(), "{entry:x} {wrong:x}");
            assert!(unresolved(&graph));
        }
    }
}

/// The reads that take no fixups into account refuse x86-64 images as before.
#[test]
fn only_a_dispatch_read_takes_an_x86_64_image() {
    let image = open(&macho_fixture());
    assert!(image.read_static_jump_table(GUARDED_TABLE, 16).is_err());
    let (offset, bytes) = image.read_static_dispatch_table(GUARDED_TABLE, 16).unwrap();
    assert_eq!(offset, 0x1034);
    assert_eq!(bytes, rows(GUARDED_TABLE, guarded_cases()));
    // Not across the end of the section.
    assert!(image.read_static_dispatch_table(BASE + 0x1ff8, 16).is_err());
}
