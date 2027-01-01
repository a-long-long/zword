//! NE modules built from bytes: the parser, the relocation pass, hostile
//! headers and tables, and the analysis path from the image to pseudocode.

use super::*;
use crate::analysis::{InstructionDecoder, InstructionSet, Limits};
use crate::image::Image;
use crate::ir::{Effect, Location};
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

const NE: usize = 0x40;
const SHIFT: u16 = 4;

/// One segment of a built module.
struct Seg {
    flags: u16,
    data: Vec<u8>,
    relocations: Vec<[u8; 8]>,
    memory_size: u16,
}

fn code(data: &[u8], relocations: Vec<[u8; 8]>) -> Seg {
    Seg {
        flags: if relocations.is_empty() { 0 } else { 0x0100 },
        data: data.to_vec(),
        relocations,
        memory_size: 0,
    }
}

/// One data segment (the type bits are non-zero), optionally with the
/// relocation records that patch far pointers stored inside it.
fn data(data: &[u8], relocations: Vec<[u8; 8]>) -> Seg {
    Seg {
        flags: 0x0001 | if relocations.is_empty() { 0 } else { 0x0100 },
        data: data.to_vec(),
        relocations,
        memory_size: 0,
    }
}

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn align(bytes: &mut Vec<u8>) {
    while bytes.len() % (1 << SHIFT) != 0 {
        bytes.push(0);
    }
}

/// An MZ stub, the NE header, the segment table, the module reference and
/// imported names tables, the entry table, then each segment's data and
/// relocation records.
fn module(segments: &[Seg], entry: (u16, u16), modules: &[&str], entry_table: &[u8]) -> Vec<u8> {
    let mut file = vec![0_u8; NE + 0x40];
    file[..2].copy_from_slice(b"MZ");
    file[0x3c..0x40].copy_from_slice(&(NE as u32).to_le_bytes());
    file[NE..NE + 2].copy_from_slice(b"NE");
    file[NE + 2] = 5;
    let segment_table = 0x40;
    file.resize(NE + segment_table + 8 * segments.len(), 0);
    let modref = file.len() - NE;
    file.resize(file.len() + 2 * modules.len(), 0);
    let names = file.len() - NE;
    file.push(0);
    for (index, name) in modules.iter().enumerate() {
        let offset = (file.len() - NE - names) as u16;
        put16(&mut file, NE + modref + index * 2, offset);
        file.push(name.len() as u8);
        file.extend_from_slice(name.as_bytes());
    }
    // A name imported by name, at offset `file.len() - names` of the table.
    let entry_at = file.len() - NE;
    file.extend_from_slice(entry_table);
    put16(&mut file, NE + 0x04, entry_at as u16);
    put16(&mut file, NE + 0x06, entry_table.len() as u16);
    put16(&mut file, NE + 0x14, entry.1);
    put16(&mut file, NE + 0x16, entry.0);
    put16(&mut file, NE + 0x1c, segments.len() as u16);
    put16(&mut file, NE + 0x1e, modules.len() as u16);
    put16(&mut file, NE + 0x22, segment_table as u16);
    put16(&mut file, NE + 0x28, modref as u16);
    put16(&mut file, NE + 0x2a, names as u16);
    put16(&mut file, NE + 0x32, SHIFT);
    file[NE + 0x36] = 2;
    for (index, segment) in segments.iter().enumerate() {
        align(&mut file);
        let sector = (file.len() >> SHIFT) as u16;
        let row = NE + segment_table + index * 8;
        put16(&mut file, row, sector);
        put16(&mut file, row + 2, segment.data.len() as u16);
        put16(&mut file, row + 4, segment.flags);
        put16(&mut file, row + 6, segment.memory_size);
        file.extend_from_slice(&segment.data);
        if segment.flags & 0x0100 != 0 {
            file.extend_from_slice(&(segment.relocations.len() as u16).to_le_bytes());
            for record in &segment.relocations {
                file.extend_from_slice(record);
            }
        }
    }
    file
}

/// A far-pointer record (source type 3).
fn far(kind: u8, place: u16, a: u16, b: u16) -> [u8; 8] {
    let [p0, p1] = place.to_le_bytes();
    let [a0, a1] = a.to_le_bytes();
    let [b0, b1] = b.to_le_bytes();
    [3, kind, p0, p1, a0, a1, b0, b1]
}

fn parsed(file: &[u8]) -> NeModule {
    let mut cursor = Cursor::new(file);
    let offset = probe(&mut cursor).unwrap().expect("an NE module");
    parse_ne(&mut cursor, offset).unwrap()
}

fn open(file: &[u8]) -> Result<Image> {
    Image::open_snapshot_bytes(Path::new("module.exe"), Arc::from(file.to_vec()))
}

/// Segment 1: `push bp; mov bp,sp; mov ax,[bp+6]; call far KERNEL.91;
/// call far 2:0010; jmp short +0; inc ax; pop bp; retf 2` with the two far
/// pointers patched by relocation records.
pub(crate) fn entry_module() -> Vec<u8> {
    let mut one = vec![
        0x55, 0x8b, 0xec, 0x8b, 0x46, 0x06, // push bp; mov bp,sp; mov ax,[bp+6]
        0x9a, 0xff, 0xff, 0x00, 0x00, // call far (KERNEL.91) at 0x06
        0x9a, 0xff, 0xff, 0x00, 0x00, // call far (2:0010) at 0x0b
        0xeb, 0x00, // jmp short next
        0x40, // inc ax
        0x5d, // pop bp
        0xc3, // ret
    ];
    one.resize(0x20, 0x90);
    let two = vec![0x31, 0xc0, 0xcb]; // xor ax,ax; retf
    module(
        &[
            code(&one, vec![far(1, 0x07, 1, 91), far(0, 0x0c, 2, 0x0000)]),
            code(&two, Vec::new()),
        ],
        (1, 0),
        &["KERNEL"],
        &[0, 0],
    )
}

/// A module with three exported ordinals: 1 and 2 are named by the resident
/// name table, and 2 gets a longer name from the non-resident table. Segment
/// 2 has two entry points, 0x0010 and 0x0020; segment 1 has one.
/// A module whose second segment is data and holds a far pointer patched to
/// an address inside the code segment. Used to prove a data pointer never
/// seeds a function start.
pub(crate) fn data_relocation_module() -> Vec<u8> {
    let mut data_bytes = vec![0_u8; 0x10];
    put16(&mut data_bytes, 0x02, 0xffff);
    module(
        &[
            code(&[0xc3; 0x10], Vec::new()),
            data(&data_bytes, vec![far(0, 0x02, 1, 0x0004)]),
        ],
        (1, 0),
        &[],
        &[],
    )
}

pub(crate) fn named_module() -> Vec<u8> {
    let one = vec![0xc3];
    let mut two = vec![0x31, 0xc0, 0xcb]; // xor ax,ax; retf
    two.resize(0x30, 0x90);
    let entry_table = [
        2, 2, 0, 0x10, 0, 0, 0x20, 0, // ordinals 1 and 2 in segment 2
        1, 1, 0, 0x00, 0, // ordinal 3 in segment 1
        0, 0,
    ];
    let mut file = module(
        &[code(&one, Vec::new()), code(&two, Vec::new())],
        (1, 0),
        &[],
        &entry_table,
    );
    put16(&mut file, NE + 0x0c, 0x8002);
    let resident_offset = (file.len() - NE) as u16;
    file.extend_from_slice(&pascal_name("NAMED", 0));
    file.extend_from_slice(&pascal_name("ExportOne", 1));
    file.extend_from_slice(&pascal_name("ExportTwo", 2));
    file.push(0);
    put16(&mut file, NE + 0x26, resident_offset);
    let nonresident_offset = u32::try_from(file.len()).unwrap();
    file.extend_from_slice(&nonresident_name("ExportTwoFull", 2));
    file.extend_from_slice(&[0, 0, 0]);
    file[NE + 0x2c..NE + 0x30].copy_from_slice(&nonresident_offset.to_le_bytes());
    file
}

fn pascal_name(name: &str, ordinal: u16) -> Vec<u8> {
    let mut bytes = vec![u8::try_from(name.len()).unwrap()];
    bytes.extend_from_slice(name.as_bytes());
    bytes.extend_from_slice(&ordinal.to_le_bytes());
    bytes
}

fn nonresident_name(name: &str, ordinal: u16) -> Vec<u8> {
    let mut bytes = ordinal.to_le_bytes().to_vec();
    bytes.push(u8::try_from(name.len()).unwrap());
    bytes.extend_from_slice(name.as_bytes());
    bytes
}

#[test]
fn parses_the_header_segments_and_entry() {
    let file = entry_module();
    let module = parsed(&file);
    assert_eq!(module.segments.len(), 2);
    assert_eq!(module.entry_address(), Some(0x1_0000));
    assert!(module.segments.iter().all(NeSegment::is_code));
    assert_eq!(module.segments[1].address(), 0x2_0000);
    assert!(module.segment_at(0x2_0002).is_some());
    assert!(module.segment_at(0x3_0000).is_none());
    assert!(module.segment_at(0).is_none());
}

#[test]
fn metadata_reads_entry_ordinals_and_both_name_tables() {
    let file = named_module();
    let module = parsed(&file);
    let metadata = read_ne_metadata_from_bytes(&file, &module);

    assert_eq!(metadata.status, "complete");
    assert_eq!(metadata.module_name.as_deref(), Some("NAMED"));
    assert!(metadata.library);
    assert_eq!(metadata.export_count, 3);
    assert_eq!(metadata.exports[0].address, Some(0x2_0010));
    assert_eq!(metadata.exports[0].name.as_deref(), Some("ExportOne"));
    assert_eq!(metadata.exports[0].name_source, Some("resident_name_table"));
    // The non-resident name table overrides a shorter resident name.
    assert_eq!(metadata.exports[1].address, Some(0x2_0020));
    assert_eq!(metadata.exports[1].name.as_deref(), Some("ExportTwoFull"));
    assert_eq!(
        metadata.exports[1].name_source,
        Some("nonresident_name_table")
    );
    assert_eq!(metadata.exports[2].address, Some(0x1_0000));
    assert_eq!(metadata.exports[2].name, None);
    assert!(metadata.imports.is_empty());
    assert!(metadata.resource_table.is_none());
    assert!(metadata.warnings.is_empty());
}

#[test]
fn a_missing_or_foreign_entry_segment_is_no_entry() {
    for entry in [(0, 0), (3, 0), (0xffff, 0x10)] {
        let file = module(&[code(&[0xc3], Vec::new())], entry, &[], &[]);
        let module = parsed(&file);
        assert_eq!(module.entry_address(), None, "{entry:?}");
        let image = open(&file).unwrap();
        assert_eq!(image.info.entry, None, "{entry:?}");
    }
}

#[test]
fn a_segment_is_never_smaller_in_memory_than_in_the_file() {
    let mut segment = code(&[0x90; 0x40], Vec::new());
    segment.memory_size = 0x10;
    let file = module(&[segment], (1, 0), &[], &[]);
    let image = open(&file).unwrap();
    let mapped = &image.info.segments[0];
    assert_eq!((mapped.memory_size, mapped.file_size), (0x40, 0x40));
    assert_eq!(image.info.format, FORMAT);
    assert_eq!(image.info.architecture, ARCHITECTURE);
    assert!(mapped.executable && !mapped.writable);
}

#[test]
fn relocations_resolve_imports_internal_targets_and_chains() {
    let mut data = vec![0_u8; 0x40];
    // A chain: 0x10 links to 0x20, which ends it.
    put16(&mut data, 0x10, 0x20);
    put16(&mut data, 0x20, 0xffff);
    // A cycle: 0x30 links to itself.
    put16(&mut data, 0x30, 0x30);
    // Every other patched place ends its chain.
    for place in [0x02, 0x06, 0x0a, 0x34, 0x38, 0x3c, 0x3e] {
        put16(&mut data, place, 0xffff);
    }
    let records = vec![
        far(1, 0x02, 1, 91),         // import by ordinal
        far(0, 0x06, 2, 0x0004),     // fixed segment 2
        far(0, 0x0a, 0xff, 1),       // movable entry ordinal 1
        far(0, 0x10, 2, 0x0008),     // chained
        far(0, 0x30, 2, 0x000c),     // cyclic chain
        far(0, 0x34, 9, 0x0000),     // segment 9 does not exist
        far(0, 0x38, 2, 0xfff0),     // past segment 2's size in memory
        [2, 1, 0x3c, 0, 1, 0, 1, 0], // selector-only: not a far pointer
        far(3, 0x3e, 1, 1),          // OS fixup
    ];
    let mut two = code(&[0xc3; 0x10], Vec::new());
    two.memory_size = 0x20;
    // Movable bundle of one entry: segment 2 offset 0x0010.
    let entry_table = [1, 0xff, 0x03, 0xcd, 0x3f, 2, 0x10, 0x00, 0, 0];
    let file = module(
        &[code(&data, records), two],
        (1, 0),
        &["KERNEL"],
        &entry_table,
    );
    let module = parsed(&file);
    let map = read_ne_relocations_from_bytes(&file, &module).unwrap();
    let import = NeRelocation::Import {
        library: "KERNEL".to_owned(),
        name: None,
        ordinal: Some(91),
    };
    assert_eq!(map.get(&0x1_0002), Some(&import));
    assert_eq!(
        map.get(&0x1_0006),
        Some(&NeRelocation::Internal { address: 0x2_0004 })
    );
    assert_eq!(
        map.get(&0x1_000a),
        Some(&NeRelocation::Internal { address: 0x2_0010 })
    );
    for place in [0x1_0010, 0x1_0020] {
        assert_eq!(
            map.get(&place),
            Some(&NeRelocation::Internal { address: 0x2_0008 })
        );
    }
    assert_eq!(
        map.get(&0x1_0030),
        Some(&NeRelocation::Internal { address: 0x2_000c })
    );
    for absent in [0x1_0034, 0x1_0038, 0x1_003c, 0x1_003e] {
        assert!(!map.contains_key(&absent), "{absent:#x}: {map:?}");
    }
    assert_eq!(map.len(), 6);
    // The seekable reader gives the same map.
    let mut cursor = Cursor::new(&file[..]);
    assert_eq!(read_ne_relocations(&mut cursor, &module).unwrap(), map);
}

#[test]
fn data_segment_relocations_are_read_and_first_places_are_bounded() {
    let mut data_bytes = vec![0_u8; 0x10];
    put16(&mut data_bytes, 0x02, 0xffff);
    put16(&mut data_bytes, 0x04, 0xffff);
    let records = vec![
        far(0, 0x02, 1, 0x0004), // internal far pointer inside the data segment
        far(1, 0x04, 1, 91),     // import through a data-segment far pointer
        far(0, 0x10, 1, 0x0004), // first place equals the segment length: refused
    ];
    let file = module(
        &[code(&[0xc3; 0x10], Vec::new()), data(&data_bytes, records)],
        (1, 0),
        &["KERNEL"],
        &[],
    );
    let module = parsed(&file);

    let map = read_ne_relocations_from_bytes(&file, &module).unwrap();
    assert_eq!(
        map.get(&0x2_0002),
        Some(&NeRelocation::Internal { address: 0x1_0004 })
    );
    assert!(!map.contains_key(&0x2_0010), "out-of-range place was read");
    let mut cursor = Cursor::new(&file[..]);
    assert_eq!(read_ne_relocations(&mut cursor, &module).unwrap(), map);

    let metadata = read_ne_metadata_from_bytes(&file, &module);
    assert!(
        metadata.imports.iter().any(|import| {
            import.patch_address == 0x2_0004
                && import.library == "KERNEL"
                && import.ordinal == Some(91)
        }),
        "data-segment import was not reported: {:?}",
        metadata.imports
    );
}

#[test]
fn an_import_by_name_reads_the_imported_names_table() {
    // The imported names table holds "USER" at 1 and "Box" at 6.
    let file = module(
        &[code(&[0xff; 8], vec![far(2, 0x02, 1, 6)])],
        (1, 0),
        &["USER", "Box"],
        &[],
    );
    let module_info = parsed(&file);
    let map = read_ne_relocations_from_bytes(&file, &module_info).unwrap();
    assert_eq!(
        map.get(&0x1_0002),
        Some(&NeRelocation::Import {
            library: "USER".to_owned(),
            name: Some("Box".to_owned()),
            ordinal: None,
        })
    );
    // A name offset past the file is not invented.
    let file = module(
        &[code(&[0xff; 8], vec![far(2, 0x02, 1, 0xfff0)])],
        (1, 0),
        &["USER"],
        &[],
    );
    let map = read_ne_relocations_from_bytes(&file, &parsed(&file)).unwrap();
    assert!(matches!(
        map.get(&0x1_0002),
        Some(NeRelocation::Import {
            name: None,
            ordinal: None,
            ..
        })
    ));
}

#[test]
fn truncated_modules_never_panic() {
    let file = entry_module();
    for length in 0..file.len() {
        let bytes = &file[..length];
        let mut cursor = Cursor::new(bytes);
        if let Ok(Some(offset)) = probe(&mut cursor)
            && let Ok(module) = parse_ne(&mut cursor, offset)
        {
            let _ = read_ne_relocations_from_bytes(bytes, &module);
        }
        let _ = open(bytes);
    }
}

#[test]
fn hostile_headers_are_refused() {
    let base = entry_module();
    // A segment count whose table does not fit.
    let mut file = base.clone();
    put16(&mut file, NE + 0x1c, 0xffff);
    assert_eq!(probe(&mut Cursor::new(&file[..])).unwrap(), None);
    assert!(parse_ne(&mut Cursor::new(&file[..]), NE as u64).is_err());
    // An alignment shift past 24.
    let mut file = base.clone();
    put16(&mut file, NE + 0x32, 25);
    assert!(parse_ne(&mut Cursor::new(&file[..]), NE as u64).is_err());
    // A segment table offset past the file.
    let mut file = base.clone();
    put16(&mut file, NE + 0x22, 0xfff0);
    assert!(parse_ne(&mut Cursor::new(&file[..]), NE as u64).is_err());
    // A segment whose data is past the end of the file.
    let mut file = base.clone();
    put16(&mut file, NE + 0x40, 0xfff0);
    assert!(parse_ne(&mut Cursor::new(&file[..]), NE as u64).is_err());
    // e_lfanew past the file, or inside the DOS header.
    for lfanew in [0xffff_fff0_u32, 0x10] {
        let mut file = base.clone();
        file[0x3c..0x40].copy_from_slice(&lfanew.to_le_bytes());
        assert_eq!(probe(&mut Cursor::new(&file[..])).unwrap(), None);
    }
    // The sweep refuses an NE module whose tables do not map.
    let scratch = std::env::temp_dir().join(format!("zword-ne-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).unwrap();
    let mut file = base.clone();
    put16(&mut file, NE + 0x40, 0xfff0);
    let bad = scratch.join("bad.exe");
    std::fs::write(&bad, &file).unwrap();
    assert!(
        crate::sweep::unsupported_input(&bad).is_some_and(|reason| reason.contains("16-bit NE")),
    );
    let good = scratch.join("good.exe");
    std::fs::write(&good, &base).unwrap();
    assert_eq!(crate::sweep::unsupported_input(&good), None);
    let _ = std::fs::remove_dir_all(&scratch);
}

#[test]
fn segments_that_share_their_records_hit_the_record_bound() {
    // 40 segments whose rows all name one sector holding 65,535 records:
    // 2.6 million records to read, past the bound.
    let records = vec![far(0, 0, 1, 0); 0xffff];
    let file = module(&[code(&[0x90; 0x10], records)], (1, 0), &[], &[]);
    let mut module = parsed(&file);
    let first = module.segments[0].clone();
    module.segments = (1..=40)
        .map(|number| NeSegment {
            number,
            ..first.clone()
        })
        .collect();
    let error = read_ne_relocations_from_bytes(&file, &module).unwrap_err();
    assert!(
        error.to_string().contains("relocation records"),
        "{error:#}"
    );
}

#[test]
fn an_entry_table_of_empty_bundles_is_bounded() {
    let mut table = Vec::new();
    while table.len() + 2 <= 0xfffe {
        table.extend_from_slice(&[0xff, 0x00]);
    }
    let mut file = module(&[code(&[0xc3], Vec::new())], (1, 0), &[], &[]);
    let at = file.len();
    file.extend_from_slice(&table);
    let mut header = parsed(&file).header;
    header.entry_table_offset = (at - NE) as u16;
    header.entry_table_size = table.len() as u16;
    let points = entry_table_points(&file, NE, &header);
    assert_eq!(points.len(), MAX_ENTRY_ORDINALS);
}

#[test]
fn near_branches_wrap_in_sixteen_bit_code_only() {
    // jmp rel16 back past the segment start, at 0x10002: 0x10005 - 15 wraps
    // to 0x1fff6.
    let bytes = [0xe9, 0xf1, 0xff];
    let target = InstructionDecoder::new(InstructionSet::X86_16, &bytes, 0x1_0002)
        .decode()
        .direct_target(0x1_0002);
    assert_eq!(target, Some(0x1_fff6));
    // A 0x66 jmp rel32 that leaves the window has no target.
    let bytes = [0x66, 0xe9, 0x00, 0x00, 0x01, 0x00];
    let target = InstructionDecoder::new(InstructionSet::X86_16, &bytes, 0x1_0000)
        .decode()
        .direct_target(0x1_0000);
    assert_eq!(target, None);
    // In 32-bit code a 0x66 jmp rel16 keeps iced's truncated target, as
    // before NE support.
    let bytes = [0x66, 0xe9, 0x10, 0x00];
    let target = InstructionDecoder::new(InstructionSet::X86_32, &bytes, 0x40_1000)
        .decode()
        .direct_target(0x40_1000);
    assert_eq!(target, Some(0x1014));
}

fn decompiled(graph: &crate::analysis::FunctionGraph) -> String {
    crate::decompile::pipeline::run(graph, &crate::decompile::pipeline::Context::current())
        .decompilation
        .lines
        .iter()
        .map(|line| line.text.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_entry_decompiles_with_its_relocated_far_calls() {
    let file = entry_module();
    let image = open(&file).unwrap();
    let entry = image.info.entry.unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        entry,
        Limits {
            max_instructions: 1000,
            max_blocks: 100,
        },
    )
    .unwrap();
    assert_eq!(graph.architecture, ARCHITECTURE);
    let records: Vec<_> = graph.blocks.iter().flat_map(|b| &b.instructions).collect();
    let import = records.iter().find(|r| r.address == 0x1_0006).unwrap();
    let transfer = import.pe_import.as_deref().expect("relocated import");
    assert_eq!(transfer.target.library.text, "KERNEL");
    assert_eq!(transfer.target.ordinal, Some(91));
    assert_eq!(
        transfer.target.table,
        crate::pe_metadata::PeImportTable::NeRelocation
    );
    let internal = records.iter().find(|r| r.address == 0x1_000b).unwrap();
    assert!(internal.pe_import.is_some());

    let ir = crate::ir::lift_function(&graph);
    let lifted: Vec<_> = ir.blocks.iter().flat_map(|b| &b.instructions).collect();
    let call = lifted.iter().find(|i| i.address == 0x1_0006).unwrap();
    assert!(
        matches!(
            call.effects.first(),
            Some(crate::ir::Effect::Call {
                target: crate::ir::ControlTarget::Indirect { .. }
            })
        ),
        "{:?}",
        call.effects
    );
    assert!(call.pe_import.is_some());
    let call = lifted.iter().find(|i| i.address == 0x1_000b).unwrap();
    assert!(
        matches!(
            call.effects.first(),
            Some(crate::ir::Effect::Call {
                target: crate::ir::ControlTarget::Direct { address: 0x2_0000 }
            })
        ),
        "{:?}",
        call.effects
    );
    // An internal target is no import.
    assert!(call.pe_import.is_none());

    let text = decompiled(&graph);
    assert!(text.contains("KERNEL_ordinal_91"), "{text}");
    assert!(text.contains("sub_20000"), "{text}");
    // The instruction-level rendering names the relocation, not a PE table.
    let ssa = crate::ssa::build_ssa(&ir);
    let listing = crate::decompile::render(&ir, &ssa)
        .lines
        .iter()
        .map(|line| line.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(listing.contains("NE import \"KERNEL.91\""), "{listing}");
    assert!(!listing.contains("PE import"), "{listing}");
}

#[test]
fn relocated_far_calls_and_jumps_name_their_graph_targets() {
    // call far 2:0000 (internal); call far KERNEL.91 (import); jmp far 2:0010
    let one = [
        0x9a, 0xff, 0xff, 0x00, 0x00, // 0x00 call far (2:0000)
        0x9a, 0xff, 0xff, 0x00, 0x00, // 0x05 call far (KERNEL.91)
        0xea, 0xff, 0xff, 0x00, 0x00, // 0x0a jmp far (2:0010)
    ];
    let mut two = vec![0xb8, 0x01, 0x00, 0xcb]; // 2:0000 mov ax,1; retf
    two.resize(0x10, 0x90);
    two.extend_from_slice(&[0x31, 0xc0, 0xcb]); // 2:0010 xor ax,ax; retf
    let file = module(
        &[
            code(
                &one,
                vec![
                    far(0, 0x01, 2, 0x0000),
                    far(1, 0x06, 1, 91),
                    far(0, 0x0b, 2, 0x0010),
                ],
            ),
            code(&two, Vec::new()),
        ],
        (1, 0),
        &["KERNEL"],
        &[0, 0],
    );
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let record = |address: u64| {
        graph
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|record| record.address == address)
            .unwrap_or_else(|| panic!("missing instruction at 0x{address:x}"))
    };
    // A relocated internal far call is a call edge of the graph.
    let call = record(0x1_0000);
    assert_eq!(call.flow, "call");
    assert_eq!(call.successors.as_slice(), [0x1_0005]);
    assert!(
        graph.call_targets.contains(&0x2_0000),
        "{:?}",
        graph.call_targets
    );
    assert!(
        !graph
            .warnings
            .iter()
            .any(|warning| warning.starts_with("unrepresentable direct call target")),
        "{:?}",
        graph.warnings
    );
    // A relocated far call to an import is an indirect call, not an
    // unrepresentable direct one.
    let import = record(0x1_0005);
    assert_eq!(import.flow, "call");
    assert_eq!(
        import.pe_import.as_deref().unwrap().target.library.text,
        "KERNEL"
    );
    assert!(
        graph
            .warnings
            .iter()
            .any(|warning| warning == "unresolved indirect call at 0x10005"),
        "{:?}",
        graph.warnings
    );
    assert!(
        !graph
            .warnings
            .iter()
            .any(|warning| warning.starts_with("unrepresentable direct call target")),
        "{:?}",
        graph.warnings
    );
    // A relocated internal far jump keeps its target as the block successor,
    // and the target block is part of the graph.
    let jump = record(0x1_000a);
    assert_eq!(jump.flow, "branch");
    assert_eq!(jump.successors.as_slice(), [0x2_0010]);
    assert!(
        graph.blocks.iter().any(|block| block.start == 0x2_0010),
        "{:?}",
        graph
            .blocks
            .iter()
            .map(|block| block.start)
            .collect::<Vec<_>>()
    );
    assert!(
        !graph
            .warnings
            .iter()
            .any(|warning| warning.starts_with("unrepresentable branch target")),
        "{:?}",
        graph.warnings
    );
    let text = decompiled(&graph);
    assert!(text.contains("sub_20000("), "{text}");
    assert!(text.contains("KERNEL_ordinal_91("), "{text}");
    assert!(!text.contains("unrepresentable"), "{text}");
    // Discovery follows the same direct far targets and no longer reports
    // them as unrepresentable.
    let discovery =
        crate::discovery::discover(&image, crate::discovery::DiscoveryLimits::default());
    assert!(
        discovery.candidates.iter().any(|candidate| {
            candidate.address == 0x2_0000
                && candidate.evidence.iter().any(|item| {
                    matches!(
                        item,
                        crate::discovery::CandidateEvidence::DirectCall { source: 0x1_0000 }
                    )
                })
        }),
        "{:?}",
        discovery.candidates
    );
    assert!(
        !discovery
            .warnings
            .iter()
            .any(|warning| warning.contains("unrepresentable")),
        "{:?}",
        discovery.warnings
    );
}

#[test]
fn a_relocated_far_jump_to_an_import_is_an_unresolved_indirect_branch() {
    let file = module(
        &[code(
            &[0xea, 0xff, 0xff, 0x00, 0x00], // jmp far (KERNEL.91)
            vec![far(1, 0x01, 1, 91)],
        )],
        (1, 0),
        &["KERNEL"],
        &[0, 0],
    );
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    assert!(
        graph
            .warnings
            .iter()
            .any(|warning| warning == "unresolved indirect branch at 0x10000"),
        "{:?}",
        graph.warnings
    );
    assert!(
        !graph
            .warnings
            .iter()
            .any(|warning| warning.starts_with("unrepresentable branch target")),
        "{:?}",
        graph.warnings
    );
    let discovery =
        crate::discovery::discover(&image, crate::discovery::DiscoveryLimits::default());
    assert!(
        !discovery
            .warnings
            .iter()
            .any(|warning| warning.contains("unrepresentable")),
        "{:?}",
        discovery.warnings
    );
}

#[test]
fn a_far_return_is_a_partial_return_not_an_opaque_block() {
    let file = entry_module();
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x2_0000,
        Limits {
            max_instructions: 1000,
            max_blocks: 100,
        },
    )
    .unwrap();
    let selected =
        crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
    assert_eq!(
        crate::decompile::profile::base_profile_id(selected.id),
        crate::decompile::profile::X86_16_CALLEE_PRESERVES_PROFILE
    );
    assert_eq!(
        selected.ir_schema,
        crate::ir::X86_16_CALLEE_PRESERVES_IR_SCHEMA_VERSION
    );
    let ir = crate::ir::lift_function(&graph);
    let ret = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|instruction| instruction.address == 0x2_0002)
        .expect("the far return is lifted");
    assert_eq!(ret.status, crate::ir::LiftStatus::Partial);
    assert!(matches!(
        ret.effects.first(),
        Some(crate::ir::Effect::Return { stack_pop_bytes: 0 })
    ));
    assert!(ret.effects.iter().any(|effect| matches!(
        effect,
        crate::ir::Effect::BoundedOpaque { reason, segment_bases, .. }
            if reason.contains("far return pops CS") && segment_bases.as_slice() == ["cs"]
    )));
    let ssa = crate::ssa::build_ssa(&ir);
    let rendered = crate::decompile::render(&ir, &ssa);
    let direct = rendered
        .lines
        .iter()
        .map(|line| line.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(direct.contains("return_to_caller(0)"), "{direct}");
    let pipeline = decompiled(&graph);
    assert!(
        !pipeline.contains("far return pops CS") && !pipeline.contains("d0 = live_in("),
        "{pipeline}"
    );
}

#[test]
fn one_operand_multiply_and_divide_are_rendered_for_ne() {
    let body = [
        0xb8, 0x05, 0x00, // mov ax, 5
        0xbb, 0x03, 0x00, // mov bx, 3
        0xf7, 0xe3, // mul bx
        0xf7, 0xf3, // div bx
        0xcb, // retf
    ];
    let file = module(&[code(&body, Vec::new())], (1, 0), &[], &[]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 10,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function(&graph);
    let ssa = crate::ssa::build_ssa(&ir);
    let rendered = crate::decompile::render(&ir, &ssa);
    let text = rendered
        .lines
        .iter()
        .map(|line| line.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(text.contains("x86_multiplyU16"), "{text}");
    assert!(text.contains("x86_divideU16"), "{text}");
}

#[test]
fn les_and_lds_write_segment_registers_in_ne() {
    let body = [
        0xc4, 0x1e, 0x34, 0x12, // les bx, [0x1234]
        0xc5, 0x1e, 0x34, 0x12, // lds bx, [0x1234]
        0xcb, // retf
    ];
    let file = module(&[code(&body, Vec::new())], (1, 0), &[], &[]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 10,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function(&graph);
    let writes_segment = |root: &str| {
        ir.blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .any(|insn| {
                insn.effects.iter().any(|effect| {
                    matches!(
                        effect,
                        Effect::Write {
                            destination: Location::Register { slice },
                            ..
                        } if slice.root == root
                    )
                })
            })
    };
    assert!(writes_segment("es"));
    assert!(writes_segment("ds"));
}

#[test]
fn interrupts_and_port_io_have_bounded_boundaries_in_ne() {
    let body = [
        0xe4, 0x60, // in al, 0x60
        0xe6, 0x60, // out 0x60, al
        0xcd, 0x21, // int 21h (the analysis stops at the interrupt)
        0xcb, // retf
    ];
    let file = module(&[code(&body, Vec::new())], (1, 0), &[], &[]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 10,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function(&graph);
    let reasons: Vec<&str> = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .flat_map(|instruction| &instruction.effects)
        .filter_map(|effect| match effect {
            Effect::BoundedOpaque { reason, .. } => Some(reason.as_str()),
            _ => None,
        })
        .collect();
    assert!(
        reasons.iter().any(|reason| reason.contains("int 0x21")),
        "{reasons:?}"
    );
    assert!(
        reasons.iter().any(|reason| reason.contains("in al")),
        "{reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("out imm8 0x60")),
        "{reasons:?}"
    );
}

#[test]
fn rotates_and_enter_are_rendered_in_ne() {
    let body = [
        0xc8, 0x08, 0x00, 0x00, // enter 8, 0
        0xb8, 0x01, 0x00, // mov ax, 1
        0xd1, 0xc0, // rol ax, 1
        0xd1, 0xd8, // rcr ax, 1
        0xc9, // leave
        0xcb, // retf
    ];
    let file = module(&[code(&body, Vec::new())], (1, 0), &[], &[]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 10,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function(&graph);
    let ssa = crate::ssa::build_ssa(&ir);
    // The far return is the only partial instruction; the enter and rotates
    // must not add conflicting writes or malformed effects.
    assert_eq!(ssa.status, crate::ssa::SsaStatus::Partial);
    assert!(
        !ssa.issues
            .contains(&crate::ssa::SsaIssue::ConflictingWrites)
            && !ssa.issues.contains(&crate::ssa::SsaIssue::SourceSchema),
        "{:?}",
        ssa.issues
    );
    let rendered = crate::decompile::render(&ir, &ssa);
    let text = rendered
        .lines
        .iter()
        .map(|line| line.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(text.contains("rol(16"), "{text}");
    assert!(text.contains("x86_rotate_flags"), "{text}");
    assert!(text.contains("x86_rcr16"), "{text}");
    assert!(text.contains("u16(0xa)"), "{text}");
}

#[test]
fn a_sixteen_bit_count_branch_is_lowered_instead_of_degraded() {
    // `loop` and `jcxz` count in the 16-bit `cx`, which is not the `rcx`
    // the 64-bit forms use.
    let body = [
        0xb9, 0x02, 0x00, // mov cx, 2
        0xe2, 0xfe, // loop $0x03
        0xe3, 0x02, // jcxz $0x09
        0x90, 0x90, // nop; nop
        0xcb, // retf
    ];
    let file = module(&[code(&body, Vec::new())], (1, 0), &[], &[]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 10,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function(&graph);
    let counters: Vec<_> = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .flat_map(|instruction| &instruction.effects)
        .filter_map(|effect| match effect {
            Effect::X86CountBranch { counter, .. } => Some(counter.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(counters.len(), 2, "{counters:?}");
    for counter in &counters {
        assert_eq!(counter.root, "cx");
        assert_eq!(counter.bits, 16);
        assert_eq!(counter.low_bit, 0);
    }
    let build = crate::decompile::ssa_build::build(
        &ir,
        &crate::decompile::ssa_build::BuildOptions::default(),
    )
    .unwrap();
    assert!(
        !build
            .function
            .has_issue(crate::decompile::hir::IssueKind::MalformedEffect),
        "{:?}",
        build.function.issues
    );
    let profile =
        crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
    assert_eq!(
        crate::decompile::profile::base_profile_id(profile.id),
        crate::decompile::profile::X86_16_CALLEE_PRESERVES_PROFILE
    );
    let text = crate::decompile::listing::render(&ir, &build.function, profile).text();
    // The count branch is a condition, not an opaque effect.
    assert!(!text.contains("malformed effect"), "{text}");
    assert!(text.contains("subtract16"), "{text}");
    assert!(text.contains("goto L_10003"), "{text}");
}

#[test]
fn rep_string_instructions_have_bounded_segment_boundaries_in_ne() {
    let body = [
        0xbe, 0x00, 0x02, // mov si, 0x200
        0xbf, 0x00, 0x04, // mov di, 0x400
        0xb9, 0x04, 0x00, // mov cx, 4
        0xf3, 0xa4, // rep movsb
        0xcb, // retf
    ];
    let file = module(&[code(&body, Vec::new())], (1, 0), &[], &[]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 10,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function(&graph);
    let string = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|instruction| {
            instruction
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::X86String { .. }))
        })
        .expect("rep movsb is lifted");
    assert_eq!(string.status, crate::ir::LiftStatus::Partial);
    assert!(string.effects.iter().any(|effect| matches!(
        effect,
        Effect::X86String {
            registers: Some(layout),
            ..
        } if layout.address_bits == 16 && layout.source_index == "si" && layout.counter == "cx"
    )));
    assert!(string.effects.iter().any(|effect| matches!(
        effect,
        Effect::BoundedOpaque { segment_bases, .. }
            if segment_bases.as_slice() == ["ds", "es"]
    )));
    let ssa = crate::ssa::build_ssa(&ir);
    assert!(
        !ssa.issues
            .contains(&crate::ssa::SsaIssue::ConflictingWrites)
            && !ssa.issues.contains(&crate::ssa::SsaIssue::SourceSchema),
        "{:?}",
        ssa.issues
    );
    let pipeline = decompiled(&graph);
    assert!(
        pipeline.contains("__x86_string_element_bits8_move_count"),
        "{pipeline}"
    );
    assert!(
        pipeline.contains("ds_base=ds_base") && pipeline.contains("es_base=es_base"),
        "{pipeline}"
    );
    assert!(
        !pipeline.contains("16-bit string operands use DS:SI and ES:DI"),
        "{pipeline}"
    );
}

#[test]
fn flag_control_lock_and_iret_are_lifted_in_ne_profile_86() {
    let body = [
        0xf8, // clc
        0xfc, // cld
        0x9e, // sahf
        0x9f, // lahf
        0xf0, 0xff, 0x07, // lock inc word ptr [bx]
        0xfa, // cli
        0xfb, // sti
        0x9c, // pushf
        0x9d, // popf
        0xcf, // iret
    ];
    let file = module(&[code(&body, Vec::new())], (1, 0), &[], &[]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 10,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION,
    );
    assert!(
        ir.blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .any(|instruction| instruction.effects.contains(&Effect::X86Lock)),
        "{:?}",
        ir.blocks
    );
    let pipeline = decompiled(&graph);
    assert!(pipeline.contains("__opaque(\"cli clears IF"), "{pipeline}");
    assert!(pipeline.contains("__opaque(\"sti sets IF"), "{pipeline}");
    assert!(
        pipeline.contains("__opaque(\"pushf stores FLAGS"),
        "{pipeline}"
    );
    assert!(
        pipeline.contains("__opaque(\"popf loads FLAGS"),
        "{pipeline}"
    );
    assert!(
        pipeline.contains("__opaque(\"iret pops FLAGS"),
        "{pipeline}"
    );
    assert!(!pipeline.contains("d0 = live_in("), "{pipeline}");
}

#[test]
fn nested_enter_is_exact_in_ne_profile_86() {
    let body = [
        0xc8, 0x08, 0x00, 0x02, // enter 8, 2
        0xcb, // retf
    ];
    let file = module(&[code(&body, Vec::new())], (1, 0), &[], &[]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 10,
        },
    )
    .unwrap();
    let pipeline = decompiled(&graph);
    assert!(pipeline.contains("__x86_enter_alloc8_level2"), "{pipeline}");
    assert!(!pipeline.contains("ConflictingWrites"), "{pipeline}");
    assert!(!pipeline.contains("pushes a display chain"), "{pipeline}");
    assert!(!pipeline.contains("d0 = live_in("), "{pipeline}");
}

#[test]
fn indirect_far_transfers_are_modeled_in_ne_profile_86() {
    let body = [
        0xbf, 0x00, 0x02, // mov di, 0x200
        0xff, 0x2f, // jmp far [di]
    ];
    let file = module(&[code(&body, Vec::new())], (1, 0), &[], &[]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 10,
        },
    )
    .unwrap();
    let pipeline = decompiled(&graph);
    assert!(pipeline.contains("__jump_indirect("), "{pipeline}");
    assert!(pipeline.contains("ds_base"), "{pipeline}");
    assert!(!pipeline.contains("indirect far transfer"), "{pipeline}");
    assert!(!pipeline.contains("d0 = live_in("), "{pipeline}");
}

/// A small deterministic generator for the mutation loop.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn mutated_modules_never_panic_from_parse_to_pseudocode() {
    let base = entry_module();
    let mut random = XorShift(0x5eed_0083);
    let limits = Limits {
        max_instructions: 200,
        max_blocks: 40,
    };
    let mut opened = 0;
    let mut decompiled_count = 0;
    for round in 0..3000 {
        let mut file = base.clone();
        let flips = 1 + random.next() % 8;
        for _ in 0..flips {
            let at = (random.next() as usize) % file.len();
            // Header and tables most of the time, anywhere otherwise.
            let at = if random.next() % 4 == 0 {
                at
            } else {
                at % 0x100
            };
            file[at] = random.next() as u8;
        }
        if round % 7 == 0 {
            let length = (random.next() as usize) % file.len();
            file.truncate(length);
        }
        let mut cursor = Cursor::new(&file[..]);
        if let Ok(Some(offset)) = probe(&mut cursor)
            && let Ok(module) = parse_ne(&mut cursor, offset)
        {
            let _ = read_ne_relocations_from_bytes(&file, &module);
            let _ = module.entry_address();
        }
        let Ok(image) = open(&file) else {
            continue;
        };
        opened += 1;
        let _ = image.ne_relocation_index();
        let starts = image
            .info
            .entry
            .into_iter()
            .chain(image.info.segments.iter().map(|segment| segment.address));
        for start in starts.take(3) {
            if let Ok(graph) = crate::analysis::analyze_function(&image, start, limits) {
                let _ = crate::ir::lift_function(&graph);
                let _ = decompiled(&graph);
                decompiled_count += 1;
            }
        }
    }
    assert!(opened > 500, "{opened}");
    assert!(decompiled_count > 500, "{decompiled_count}");
}

/// A module whose code transfers indirectly through two far pointers stored
/// in a data segment: `call far [0x0004]` reaches internal `1:0010`, and
/// `call far [0x0008]` reaches `KERNEL.91`.
pub(crate) fn data_far_table_module() -> Vec<u8> {
    let mut one = vec![
        0xff, 0x1e, 0x04, 0x00, // call far [0x0004]
        0xff, 0x1e, 0x08, 0x00, // call far [0x0008]
        0xcb, // retf
    ];
    one.resize(0x10, 0x90);
    one.extend_from_slice(&[0xb8, 0x01, 0x00, 0xcb]); // 1:0010 mov ax,1; retf
    one.resize(0x20, 0x90);
    let mut data_bytes = vec![0_u8; 0x10];
    put16(&mut data_bytes, 0x04, 0xffff);
    put16(&mut data_bytes, 0x08, 0xffff);
    module(
        &[
            code(&one, Vec::new()),
            data(
                &data_bytes,
                vec![far(0, 0x04, 1, 0x0010), far(1, 0x08, 1, 91)],
            ),
        ],
        (1, 0),
        &["KERNEL"],
        &[0, 0],
    )
}

/// Like `named_module`, but ordinal 3 has no resident or non-resident name.
pub(crate) fn ordinal_only_module() -> Vec<u8> {
    let one = vec![0xc3];
    let mut two = vec![0x31, 0xc0, 0xcb];
    two.resize(0x30, 0x90);
    let entry_table = [
        2, 2, 0, 0x10, 0, 0, 0x20, 0, // ordinals 1 and 2 in segment 2
        1, 1, 0, 0x00, 0, // ordinal 3 in segment 1 (no name)
        1, 1, 0, 0x00, 0, // ordinal 4 in segment 1 (same address, no name)
        0, 0,
    ];
    let mut file = module(
        &[code(&one, Vec::new()), code(&two, Vec::new())],
        (1, 0),
        &[],
        &entry_table,
    );
    put16(&mut file, NE + 0x0c, 0x8002);
    let resident_offset = (file.len() - NE) as u16;
    file.extend_from_slice(&pascal_name("NAMED", 0));
    file.extend_from_slice(&pascal_name("ExportOne", 1));
    file.extend_from_slice(&pascal_name("ExportTwo", 2));
    file.push(0);
    put16(&mut file, NE + 0x26, resident_offset);
    let nonresident_offset = u32::try_from(file.len()).unwrap();
    file.extend_from_slice(&nonresident_name("ExportTwoFull", 2));
    file.extend_from_slice(&[0, 0, 0]);
    file[NE + 0x2c..NE + 0x30].copy_from_slice(&nonresident_offset.to_le_bytes());
    file
}

#[test]
fn ordinal_only_entry_table_exports_get_inferred_names() {
    let file = ordinal_only_module();
    let module = parsed(&file);
    let metadata = crate::ne::read_ne_metadata_from_bytes(&file, &module);
    assert_eq!(metadata.exports.len(), 4);
    assert_eq!(metadata.exports[2].ordinal, 3);
    assert_eq!(metadata.exports[2].name, None);
    assert_eq!(metadata.exports[2].address, Some(0x1_0000));

    let scratch = crate::strings::fixtures::Scratch::new("ne-ordinal-only");
    let root = scratch.0.clone();
    let binary_id = crate::strings::import_fixture(&root, &file);
    let snapshot = crate::store::open_snapshot(&root, &binary_id).unwrap();
    let image = open(&file).unwrap();
    let index = crate::function_index::build(&root, &binary_id, &snapshot, &image).unwrap();
    let names: Vec<_> = (0..index.name_count())
        .map(|ordinal| index.name(ordinal))
        .collect();
    assert!(
        names.iter().any(|name| name.name == "ne_ordinal_3"
            && name.address == 0x1_0000
            && name.kind == crate::function_index::NameKind::Function),
        "missing ordinal-only name: {names:?}"
    );
    assert!(
        index.at_entry(0x1_0000).is_some_and(
            |function| function.has_evidence(crate::function_index::evidence::NE_ENTRY_TABLE)
        ),
        "ordinal-only export did not seed a function"
    );
}

#[test]
fn indirect_far_calls_through_a_data_pointer_table_resolve_imports() {
    let file = data_far_table_module();
    let image = open(&file).unwrap();
    let relocations = image.ne_relocation_index().unwrap().unwrap();
    assert_eq!(
        crate::ne_far_refs::indirect_far_referenced_slots(&image),
        [0x2_0004, 0x2_0008].into_iter().collect()
    );
    assert_eq!(
        relocations.get(&0x2_0004),
        Some(&crate::ne::NeRelocation::Internal { address: 0x1_0010 })
    );
    assert!(matches!(
        relocations.get(&0x2_0008),
        Some(crate::ne::NeRelocation::Import { library, ordinal: Some(91), .. })
            if library == "KERNEL"
    ));
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let import = graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|record| record.address == 0x1_0004)
        .expect("indirect far import call");
    let transfer = import.pe_import.as_deref().expect("annotated import");
    assert_eq!(transfer.use_site.slot_address, 0x2_0008);
    assert_eq!(transfer.use_site.load_address, 0x1_0004);
    assert_eq!(transfer.target.library.text, "KERNEL");
    assert_eq!(transfer.target.ordinal, Some(91));
    let listing = decompiled(&graph);
    assert!(
        listing.contains("// assumes: x86_16_cdecl_far at 2 calls"),
        "{listing}"
    );
    assert!(listing.contains("KERNEL_ordinal_91("), "{listing}");
    assert!(listing.contains("sub_10010("), "{listing}");
    assert!(!listing.contains("d0 = live_in("), "{listing}");
}

/// A module whose entry pushes `pushes`, calls the relocated `KERNEL.91`
/// import, executes `after`, then returns far.
fn import_stack_module(pushes: &[u8], after: &[u8]) -> Vec<u8> {
    let mut one = pushes.to_vec();
    one.extend_from_slice(&[0xff, 0x1e, 0x08, 0x00]); // call far [0x0008]
    one.extend_from_slice(after);
    one.push(0xcb); // retf
    one.resize(0x20, 0x90);
    let mut data_bytes = vec![0_u8; 0x10];
    put16(&mut data_bytes, 0x08, 0xffff);
    module(
        &[
            code(&one, Vec::new()),
            data(&data_bytes, vec![far(1, 0x08, 1, 91)]),
        ],
        (1, 0),
        &["KERNEL"],
        &[0, 0],
    )
}

#[test]
fn relocated_import_calls_infer_pascal_callee_pops_from_pushed_arguments() {
    // push bx; push ax; call far [0x0008] (KERNEL.91); retf
    let file = import_stack_module(&[0x53, 0x50], &[]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let find_call = |schema: u32| {
        crate::ir::lift_function_for_schema(&graph, schema)
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|instruction| {
                instruction
                    .effects
                    .iter()
                    .any(|effect| matches!(effect, Effect::AbiCall { .. }))
            })
            .expect("the import call is lifted")
            .clone()
    };
    let call = find_call(crate::ir::X86_16_IMPORT_STACK_BALANCE_IR_SCHEMA_VERSION);
    assert!(
        call.effects.iter().any(|effect| matches!(
            effect,
            Effect::AbiCall {
                convention: crate::ir::CallConvention::X86_16(conv),
                ..
            } if conv.far && conv.callee_pops == 4
                && conv.basis == crate::ir::X86_16Basis::ImportPascal
        )),
        "{:?}",
        call.effects
    );
    assert!(
        call.effects
            .iter()
            .any(crate::x86_16_abi::is_stack_adjustment)
    );
    let listing = decompiled(&graph);
    assert!(
        listing.contains("// assumes: x86_16_pascal_far at 1 call with inferred arguments"),
        "{listing}"
    );
    assert!(listing.contains("KERNEL_ordinal_91("), "{listing}");
    // The previous schema keeps the assumed caller-cleanup convention.
    let older = find_call(crate::ir::X86_16_SCALAR_EXTENSIONS_IR_SCHEMA_VERSION);
    assert!(
        older.effects.iter().any(|effect| matches!(
            effect,
            Effect::AbiCall {
                convention: crate::ir::CallConvention::X86_16(conv),
                ..
            } if conv.callee_pops == 0 && conv.basis == crate::ir::X86_16Basis::Assumed
        )),
        "{:?}",
        older.effects
    );
}

#[test]
fn relocated_import_with_caller_cleanup_does_not_double_count() {
    // push ax; call far [0x0008] (KERNEL.91); add sp, 2; retf
    let file = import_stack_module(&[0x50], &[0x81, 0xc4, 0x02, 0x00]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_IMPORT_STACK_BALANCE_IR_SCHEMA_VERSION,
    );
    let call = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|instruction| {
            instruction
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::AbiCall { .. }))
        })
        .expect("the import call is lifted");
    assert!(
        call.effects.iter().any(|effect| matches!(
            effect,
            Effect::AbiCall {
                convention: crate::ir::CallConvention::X86_16(conv),
                ..
            } if conv.callee_pops == 0 && conv.basis == crate::ir::X86_16Basis::CallerCleanup
        )),
        "{:?}",
        call.effects
    );
    let listing = decompiled(&graph);
    assert!(
        listing.contains("// assumes: x86_16_cdecl_far at 1 call with inferred arguments"),
        "{listing}"
    );
}

#[test]
fn ne_exports_seed_discovery_candidates() {
    let file = named_module();
    let image = open(&file).unwrap();
    let seeded = |ne_exports: bool| {
        crate::discovery::discover_with_policy(
            &image,
            crate::discovery::DiscoveryLimits::default(),
            crate::discovery::DiscoveryPolicy {
                ne_exports,
                ..crate::discovery::DiscoveryPolicy::CURRENT
            },
        )
    };
    let with = seeded(true);
    let without = seeded(false);
    // The entry table names three ordinals: two in segment 2 and one in
    // segment 1. Every one of them is code, so every one of them starts a
    // function.
    for (address, ordinal) in [(0x2_0010_u64, 1_u16), (0x2_0020, 2), (0x1_0000, 3)] {
        let found = with.candidates.iter().any(|candidate| {
            candidate.address == address
                && candidate.evidence.iter().any(|item| {
                    matches!(
                        item,
                        crate::discovery::CandidateEvidence::NeExport { ordinal: seen }
                            if *seen == ordinal
                    )
                })
        });
        assert!(
            found,
            "the export of ordinal {ordinal} did not seed {address:#x}: {:?}",
            with.candidates
        );
    }
    // The name the resident name table gives the first ordinal names the
    // candidate.
    let named = with
        .candidates
        .iter()
        .find(|candidate| candidate.address == 0x2_0010)
        .expect("the export of ordinal 1");
    assert_eq!(named.name.as_deref(), Some("ExportOne"));
    // Without the marker the exported ordinals are not candidates, except
    // the one the module's own entry point names.
    for address in [0x2_0010_u64, 0x2_0020] {
        assert!(
            !without
                .candidates
                .iter()
                .any(|candidate| candidate.address == address),
            "{address:#x} was a candidate without the export seeds"
        );
    }
}

#[test]
fn indirect_far_calls_through_a_data_pointer_table_record_call_edges() {
    let file = data_far_table_module();
    let image = open(&file).unwrap();
    let discovery =
        crate::discovery::discover(&image, crate::discovery::DiscoveryLimits::default());
    assert!(
        discovery.candidates.iter().any(|candidate| {
            candidate.address == 0x1_0010
                && candidate.evidence.iter().any(|item| {
                    matches!(
                        item,
                        crate::discovery::CandidateEvidence::NeFarCall {
                            patch_address: 0x2_0004
                        }
                    )
                })
        }),
        "data far pointer table did not seed its internal target"
    );
    let rows = crate::quick_refs::ne_far_transfer_rows_for_test(&image);
    assert!(
        rows.iter().any(|row| {
            row.source == 0x1_0000
                && row.target == 0x1_0010
                && row.kind == crate::quick_refs::RefKind::Call
        }),
        "missing internal call edge: {rows:?}"
    );
    assert!(
        rows.iter().any(|row| {
            row.source == 0x1_0000
                && row.target == 0x2_0004
                && row.kind == crate::quick_refs::RefKind::IndirectCallSlot
        }),
        "missing indirect slot xref: {rows:?}"
    );
    assert!(
        rows.iter().any(|row| {
            row.source == 0x1_0004
                && row.target == 0x2_0008
                && row.kind == crate::quick_refs::RefKind::IndirectCallSlot
        }),
        "missing import slot xref: {rows:?}"
    );

    let scratch = crate::strings::fixtures::Scratch::new("ne-data-far-table");
    let root = scratch.0.clone();
    let binary_id = crate::strings::import_fixture(&root, &file);
    let snapshot = crate::store::open_snapshot(&root, &binary_id).unwrap();
    let index = crate::function_index::build(&root, &binary_id, &snapshot, &image).unwrap();
    let import = index.import_at(0x2_0008).expect("named import slot");
    assert_eq!(import.name, "ordinal#91");
    assert_eq!(import.detail.as_deref(), Some("KERNEL"));
}

/// Code loads `bx`/`si` with a far-pointer slot offset and then performs a
/// register-indexed `call far [bx]` / `jmp far [si]`.
pub(crate) fn register_far_module() -> Vec<u8> {
    let mut one = vec![
        0xbb, 0x08, 0x00, // mov bx, 0x0008 (KERNEL.91 import slot)
        0xff, 0x1f, // call far [bx]
        0x8d, 0x36, 0x04, 0x00, // lea si, [0x0004] (internal 1:0010 slot)
        0xff, 0x2c, // jmp far [si]
        0xcb, // retf
    ];
    one.resize(0x10, 0x90);
    one.extend_from_slice(&[0xb8, 0x01, 0x00, 0xcb]); // 1:0010 mov ax,1; retf
    one.resize(0x20, 0x90);
    let mut data_bytes = vec![0_u8; 0x10];
    put16(&mut data_bytes, 0x04, 0xffff);
    put16(&mut data_bytes, 0x08, 0xffff);
    module(
        &[
            code(&one, Vec::new()),
            data(
                &data_bytes,
                vec![far(0, 0x04, 1, 0x0010), far(1, 0x08, 1, 91)],
            ),
        ],
        (1, 0),
        &["KERNEL"],
        &[0, 0],
    )
}

#[test]
fn register_indexed_indirect_far_transfers_resolve_and_annotate_imports() {
    let file = register_far_module();
    let image = open(&file).unwrap();
    assert_eq!(
        crate::ne_far_refs::indirect_far_referenced_slots(&image),
        [0x2_0004, 0x2_0008].into_iter().collect()
    );
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let import = graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|record| record.address == 0x1_0003)
        .expect("call far [bx]");
    let transfer = import.pe_import.as_deref().expect("annotated import");
    assert_eq!(transfer.use_site.slot_address, 0x2_0008);
    assert_eq!(transfer.target.library.text, "KERNEL");
    assert_eq!(transfer.target.ordinal, Some(91));
    let listing = decompiled(&graph);
    assert!(
        listing.contains("// assumes: x86_16_cdecl_far"),
        "{listing}"
    );
    assert!(listing.contains("KERNEL_ordinal_91("), "{listing}");
    assert!(listing.contains("__jump_unrecovered(0x10010)"), "{listing}");
    let rows = crate::quick_refs::ne_far_transfer_rows_for_test(&image);
    assert!(
        rows.iter().any(|row| {
            row.source == 0x1_0009
                && row.target == 0x1_0010
                && row.kind == crate::quick_refs::RefKind::Jump
        }),
        "missing jump edge from jmp far [si]: {rows:?}"
    );
    assert!(
        rows.iter().any(|row| {
            row.source == 0x1_0003
                && row.target == 0x2_0008
                && row.kind == crate::quick_refs::RefKind::IndirectCallSlot
        }),
        "missing indirect slot xref: {rows:?}"
    );
}

/// A data table of split `Offset16` + `Selector16` far pointers, plus a
/// low-byte patch and an 80x87 OS fixup, referenced by `mov bx, 0x0004;
/// call far [bx]`.
pub(crate) fn split_fixup_table_module() -> Vec<u8> {
    let mut one = vec![
        0xbb, 0x04, 0x00, // mov bx, 0x0004
        0xff, 0x1f, // call far [bx]
        0xcb, // retf
    ];
    one.resize(0x10, 0x90);
    one.extend_from_slice(&[0xb8, 0x01, 0x00, 0xcb]); // 1:0010 callback
    one.resize(0x18, 0x90);
    one.extend_from_slice(&[0xb8, 0x02, 0x00, 0xcb]); // 1:0018 callback
    one.resize(0x20, 0x90);
    let mut data_bytes = vec![0_u8; 0x10];
    // offset 0x0004 -> 1:0010, selector 1 at 0x0006
    put16(&mut data_bytes, 0x04, 0xffff);
    put16(&mut data_bytes, 0x06, 0xffff);
    // offset 0x0008 -> 1:0018, selector 1 at 0x000a
    put16(&mut data_bytes, 0x08, 0xffff);
    put16(&mut data_bytes, 0x0a, 0xffff);
    module(
        &[
            code(&one, Vec::new()),
            data(
                &data_bytes,
                vec![
                    [5, 0, 0x04, 0x00, 1, 0, 0x10, 0], // Offset16 internal 1:0010
                    [2, 0, 0x06, 0x00, 1, 0, 0, 0],    // Selector16 segment 1
                    [5, 0, 0x08, 0x00, 1, 0, 0x18, 0], // Offset16 internal 1:0018
                    [2, 0, 0x0a, 0x00, 1, 0, 0, 0],    // Selector16 segment 1
                    [0, 0, 0x0c, 0x00, 1, 0, 0x01, 0], // Offset8 low byte
                    [3, 3, 0x0e, 0x00, 0, 0, 0, 0],    // OS fixup
                ],
            ),
        ],
        (1, 0),
        &[],
        &[0, 0],
    )
}

#[test]
fn split_offset_selector_relocations_reconstruct_callback_tables_and_fixup_counts() {
    let file = split_fixup_table_module();
    let image = open(&file).unwrap();
    let inspection = read_ne_inspection(&mut Cursor::new(&file)).unwrap();
    assert_eq!(inspection.fixup_counts.offset, 2);
    assert_eq!(inspection.fixup_counts.selector, 2);
    assert_eq!(inspection.fixup_counts.low_byte, 1);
    assert_eq!(inspection.fixup_counts.os_fixup, 1);

    let reconstructed = crate::ne_far_refs::reconstructed_far_pointers(&image);
    assert_eq!(
        reconstructed.get(&0x2_0004),
        Some(&crate::ne::NeRelocation::Internal { address: 0x1_0010 })
    );
    assert_eq!(
        reconstructed.get(&0x2_0008),
        Some(&crate::ne::NeRelocation::Internal { address: 0x1_0018 })
    );
    let fixups = image.ne_fixup_index().unwrap().unwrap();
    assert_eq!(
        fixups.get(&0x2_000c).unwrap().source,
        crate::ne::NeFixupSource::LowByte
    );
    assert_eq!(
        fixups.get(&0x2_000e).unwrap().target,
        crate::ne::NeFixupTarget::OsFixup { reference: 0 }
    );

    let callbacks = crate::ne_far_refs::callback_pointer_targets(&image);
    assert_eq!(callbacks, vec![(0x2_0004, 0x1_0010), (0x2_0008, 0x1_0018)]);

    let discovery =
        crate::discovery::discover(&image, crate::discovery::DiscoveryLimits::default());
    for address in [0x1_0010, 0x1_0018] {
        assert!(
            discovery.candidates.iter().any(|candidate| {
                candidate.address == address
                    && candidate.evidence.iter().any(|item| {
                        matches!(item, crate::discovery::CandidateEvidence::NeCallback { .. })
                    })
            }),
            "callback at {address:#x} was not seeded: {:?}",
            discovery.candidates
        );
    }

    let scratch = crate::strings::fixtures::Scratch::new("ne-split-fixups");
    let root = scratch.0.clone();
    let binary_id = crate::strings::import_fixture(&root, &file);
    let snapshot = crate::store::open_snapshot(&root, &binary_id).unwrap();
    let index = crate::function_index::build(&root, &binary_id, &snapshot, &image).unwrap();
    assert!(
        index.at_entry(0x1_0010).is_some_and(
            |function| function.has_evidence(crate::function_index::evidence::NE_CALLBACK)
        ),
        "callback evidence missing from the function index"
    );
    let names: Vec<_> = (0..index.name_count())
        .map(|ordinal| index.name(ordinal))
        .collect();
    assert!(
        names.iter().any(|name| name.name == "ne_callback_1_10"),
        "callback name missing: {names:?}"
    );
}

#[test]
fn persistent_xref_index_records_ne_control_and_import_rows() {
    let file = register_far_module();
    let mut path = std::env::temp_dir();
    path.push(format!("zword-ne-xref-{}.exe", std::process::id()));
    std::fs::write(&path, &file).unwrap();
    let scratch = crate::strings::fixtures::Scratch::new("ne-xref-build");
    let root = scratch.0.clone();
    let binary = crate::store::snapshot_input(&path, &root, 4096)
        .unwrap()
        .binary_id;
    let prepared =
        crate::sweep::prepare_sweep(&root, &binary, crate::discovery::DiscoveryLimits::default())
            .unwrap();
    while crate::sweep::run_sweep_slice(&root, &binary, &prepared.sweep_id, 8)
        .unwrap()
        .pending
        != 0
    {}
    let index = crate::references::build(&root, &binary, &prepared.sweep_id).unwrap();
    let answer =
        crate::references::page(&root, &binary, &index.index_id, 0x2_0008, 0, 100).unwrap();
    assert!(
        answer.references.iter().any(|row| {
            row.source == 0x1_0003 && row.kind == crate::references::ReferenceKind::ImportCall
        }),
        "missing NE import call row: {:?}",
        answer.references
    );
    let internal =
        crate::references::page(&root, &binary, &index.index_id, 0x1_0010, 0, 100).unwrap();
    assert!(
        internal.references.iter().any(|row| {
            row.source == 0x1_0009 && row.kind == crate::references::ReferenceKind::Jump
        }),
        "missing NE indirect jump row: {:?}",
        internal.references
    );
    let _ = std::fs::remove_file(&path);

    // Direct far transfers (`9a`/`ea`) also produce persistent call rows.
    let file = entry_module();
    std::fs::write(&path, &file).unwrap();
    let binary = crate::store::snapshot_input(&path, &root, 4096)
        .unwrap()
        .binary_id;
    let prepared =
        crate::sweep::prepare_sweep(&root, &binary, crate::discovery::DiscoveryLimits::default())
            .unwrap();
    while crate::sweep::run_sweep_slice(&root, &binary, &prepared.sweep_id, 8)
        .unwrap()
        .pending
        != 0
    {}
    let index = crate::references::build(&root, &binary, &prepared.sweep_id).unwrap();
    let direct =
        crate::references::page(&root, &binary, &index.index_id, 0x2_0000, 0, 100).unwrap();
    assert!(
        direct.references.iter().any(|row| {
            row.source == 0x1_000b && row.kind == crate::references::ReferenceKind::Call
        }),
        "missing NE direct far call row: {:?}",
        direct.references
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn sixteen_bit_calls_use_the_assumed_abi_only_from_schema_63() {
    let file = entry_module();
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let calls_at = |schema: u32| {
        crate::ir::lift_function_for_schema(&graph, schema)
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .filter(|instruction| matches!(instruction.address, 0x1_0006 | 0x1_000b))
            .map(|instruction| (instruction.status, instruction.effects.clone()))
            .collect::<Vec<_>>()
    };
    let old = calls_at(crate::ir::X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION);
    assert_eq!(old.len(), 2);
    for (status, effects) in &old {
        assert_eq!(*status, crate::ir::LiftStatus::Partial);
        assert!(matches!(
            effects.as_slice(),
            [
                crate::ir::Effect::Call { .. },
                crate::ir::Effect::Opaque { .. }
            ]
        ));
    }
    let assumed = calls_at(crate::ir::X86_16_CALL_ABI_IR_SCHEMA_VERSION);
    assert_eq!(assumed.len(), 2);
    for (status, effects) in &assumed {
        assert_eq!(*status, crate::ir::LiftStatus::Partial);
        assert!(
            matches!(
                effects.as_slice(),
                [crate::ir::Effect::AbiCall {
                    convention: crate::ir::CallConvention::X86_16Cdecl,
                    link_address: None,
                    go_evidence: None,
                    ..
                }]
            ),
            "unexpected ABI call effects: {effects:?}"
        );
    }
    let inferred = calls_at(crate::ir::X86_16_CALL_CONVENTION_IR_SCHEMA_VERSION);
    assert_eq!(inferred.len(), 2);
    for (status, effects) in &inferred {
        assert_eq!(*status, crate::ir::LiftStatus::Partial);
        assert!(
            matches!(
                effects.as_slice(),
                [crate::ir::Effect::AbiCall {
                    convention: crate::ir::CallConvention::X86_16(crate::ir::X86_16Call {
                        far: true,
                        callee_pops: 0,
                        stack_slots: None,
                        preserves: None,
                        basis: crate::ir::X86_16Basis::Assumed,
                    }),
                    link_address: None,
                    go_evidence: None,
                    ..
                }]
            ),
            "unexpected inferred call effects: {effects:?}"
        );
    }
}

#[test]
fn sixteen_bit_assumed_abi_preserves_callee_saved_registers_and_segment_bases() {
    use crate::ir::CallConvention;
    let convention = CallConvention::X86_16Cdecl;
    assert_eq!(convention.name(), "x86_16_cdecl");
    assert_eq!(convention.input_registers(), &["sp"]);
    for root in ["sp", "bx", "si", "di", "bp"] {
        assert!(convention.preserves_register(root), "{root}");
    }
    for root in ["ax", "cx", "dx", "cs"] {
        assert!(!convention.preserves_register(root), "{root}");
    }
    for segment in ["ds", "es", "ss"] {
        assert!(convention.preserves_segment_base(segment), "{segment}");
    }
    assert!(!convention.preserves_segment_base("cs"));
    assert_eq!(
        crate::decompile::ssa_build::integer_return_register(convention),
        Some("ax")
    );
    assert_eq!(
        crate::decompile::calls::stack_argument_slot_bytes(convention),
        2
    );
    assert_eq!(
        crate::decompile::calls::stack_pointer(convention),
        Some("sp")
    );
    assert_eq!(
        crate::decompile::calls::outgoing_stack_base(convention),
        Some(0)
    );
    assert_eq!(
        crate::decompile::calls::incoming_stack_base(convention),
        Some(2)
    );
}

#[test]
fn profile_87_names_ne_calls_under_the_assumed_abi() {
    let file = entry_module();
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let selected =
        crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
    assert_eq!(
        crate::decompile::profile::base_profile_id(selected.id),
        crate::decompile::profile::X86_16_CALLEE_PRESERVES_PROFILE
    );
    assert_eq!(
        selected.ir_schema,
        crate::ir::X86_16_CALLEE_PRESERVES_IR_SCHEMA_VERSION
    );
    let listing = decompiled(&graph);
    assert!(
        listing.contains("// assumes: x86_16_cdecl_far"),
        "{listing}"
    );
    assert!(
        !listing.contains("16-bit call stack and ABI effects are not modeled"),
        "{listing}"
    );
}

#[test]
fn segment_base_writes_stay_in_the_native_pipeline() {
    // `rep movsb` carries a bounded opaque effect over `ds_base` and
    // `es_base`: renaming must find those variables instead of failing the
    // native SSA build and falling back to the legacy flat listing.
    let body = [
        0xbe, 0x00, 0x02, // mov si, 0x200
        0xbf, 0x00, 0x04, // mov di, 0x400
        0xb9, 0x04, 0x00, // mov cx, 4
        0xf3, 0xa4, // rep movsb
        0xcb, // retf
    ];
    let file = module(&[code(&body, Vec::new())], (1, 0), &[], &[]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 10,
        },
    )
    .unwrap();
    let profile =
        crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
    let ir = crate::ir::lift_function(&graph);
    let build = crate::decompile::ssa_build::build(
        &ir,
        &crate::decompile::pipeline::build_options(profile),
    );
    assert!(build.is_ok(), "{:?}", build.err());
    let listing = decompiled(&graph);
    assert!(listing.contains("es_base=es_base"), "{listing}");
    assert!(!listing.contains("d0 = live_in("), "{listing}");
}

/// A far caller at 1:0000 calling a `__pascal` far callee at 2:0000 whose
/// `retf 4` removes four bytes of stack arguments. The caller does not clean
/// up the stack itself.
fn pascal_module() -> Vec<u8> {
    let mut one = vec![
        0x55, 0x8b, 0xec, // push bp; mov bp,sp
        0x9a, 0xff, 0xff, 0x00, 0x00, // call far 2:0000 at 0x03
        0x5d, 0xcb, // pop bp; retf
    ];
    one.resize(0x20, 0x90);
    let mut two = vec![
        0xb8, 0x01, 0x00, // mov ax,1
        0xca, 0x04, 0x00, // retf 4
    ];
    two.resize(0x10, 0x90);
    module(
        &[
            code(&one, vec![far(0, 0x04, 2, 0x0000)]),
            code(&two, Vec::new()),
        ],
        (1, 0),
        &[],
        &[0, 0],
    )
}

#[test]
fn pascal_callee_pops_its_arguments_and_far_functions_use_a_four_byte_return_address() {
    let file = pascal_module();
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    assert!(
        graph
            .warnings
            .iter()
            .any(|warning| warning.contains("ne callee stack: ")
                && warning.contains("0x20000 far pops4")),
        "missing callee summary: {:?}",
        graph.warnings
    );
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_CALL_CONVENTION_IR_SCHEMA_VERSION,
    );
    let call = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|instruction| instruction.address == 0x1_0003)
        .expect("far call");
    assert_eq!(call.status, crate::ir::LiftStatus::Partial);
    assert!(
        matches!(
            call.effects.as_slice(),
            [
                crate::ir::Effect::AbiCall {
                    convention: crate::ir::CallConvention::X86_16(crate::ir::X86_16Call {
                        far: true,
                        callee_pops: 4,
                        stack_slots: None,
                        preserves: None,
                        basis: crate::ir::X86_16Basis::CalleeReturns,
                    }),
                    ..
                },
                adjustment,
            ] if crate::x86_16_abi::is_stack_adjustment(adjustment)
        ),
        "unexpected pascal call effects: {:?}",
        call.effects
    );
    assert_eq!(
        crate::callee_effects::kept_call(&call.effects),
        Some(crate::ir::CallConvention::X86_16(crate::ir::X86_16Call {
            far: true,
            callee_pops: 4,
            stack_slots: None,
            preserves: None,
            basis: crate::ir::X86_16Basis::CalleeReturns,
        }))
    );
    let convention = crate::x86_16_abi::own_convention(&ir);
    assert_eq!(
        convention,
        crate::ir::CallConvention::X86_16(crate::ir::X86_16Call {
            far: true,
            callee_pops: 0,
            stack_slots: None,
            preserves: None,
            basis: crate::ir::X86_16Basis::OwnReturns,
        })
    );
    assert_eq!(
        crate::decompile::calls::incoming_stack_base(convention),
        Some(4)
    );
    assert_eq!(
        crate::decompile::calls::incoming_stack_base(crate::ir::CallConvention::X86_16Cdecl),
        Some(2)
    );
    let listing = decompiled(&graph);
    assert!(
        listing.contains("// assumes: x86_16_pascal_far"),
        "{listing}"
    );
}

#[test]
fn caller_cleanup_prevents_double_counting_a_pascal_callee() {
    let mut one = vec![
        0x55, 0x8b, 0xec, // push bp; mov bp,sp
        0x9a, 0xff, 0xff, 0x00, 0x00, // call far 2:0000 at 0x03
        0x83, 0xc4, 0x04, // add sp,4
        0x5d, 0xcb, // pop bp; retf
    ];
    one.resize(0x20, 0x90);
    let mut two = vec![0xb8, 0x01, 0x00, 0xca, 0x04, 0x00]; // mov ax,1; retf 4
    two.resize(0x10, 0x90);
    let file = module(
        &[
            code(&one, vec![far(0, 0x04, 2, 0x0000)]),
            code(&two, Vec::new()),
        ],
        (1, 0),
        &[],
        &[0, 0],
    );
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_CALL_CONVENTION_IR_SCHEMA_VERSION,
    );
    let call = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|instruction| instruction.address == 0x1_0003)
        .expect("far call");
    assert!(
        matches!(
            call.effects.as_slice(),
            [crate::ir::Effect::AbiCall {
                convention: crate::ir::CallConvention::X86_16(crate::ir::X86_16Call {
                    far: true,
                    callee_pops: 0,
                    stack_slots: None,
                    preserves: None,
                    basis: crate::ir::X86_16Basis::CallerCleanup,
                }),
                ..
            }]
        ),
        "unexpected caller-cleanup effects: {:?}",
        call.effects
    );
}

#[test]
fn extended_sixteen_bit_scalar_instructions_are_exact_in_ne_profile_89() {
    let mut one = vec![
        0x60, // pusha
        0x0f, 0xa4, 0xc3, 0x04, // shld bx, ax, 4
        0x87, 0x07, // xchg [bx], ax (implicitly locked)
        0xd7, // xlatb
        0x27, // daa
        0x61, // popa
        0xcb, // retf
    ];
    one.resize(0x20, 0x90);
    let file = module(&[code(&one, Vec::new())], (1, 0), &[], &[0, 0]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let selected =
        crate::decompile::profile::for_graph(crate::decompile::profile::current(), &graph);
    assert_eq!(
        crate::decompile::profile::base_profile_id(selected.id),
        crate::decompile::profile::X86_16_CALLEE_PRESERVES_PROFILE
    );
    assert_eq!(
        selected.ir_schema,
        crate::ir::X86_16_CALLEE_PRESERVES_IR_SCHEMA_VERSION
    );
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_CALL_ARGUMENT_RECOVERY_IR_SCHEMA_VERSION,
    );
    assert_eq!(ir.partial_count, 0);
    assert_eq!(ir.opaque_count, 0);
    for instruction in ir.blocks.iter().flat_map(|block| &block.instructions) {
        assert_eq!(
            instruction.status,
            crate::ir::LiftStatus::Exact,
            "at 0x{:x}: {:?}",
            instruction.address,
            instruction.effects
        );
    }
}

/// Same-root 8-bit `xchg` aliases (`xchg al,ah`, `xchg bl,bh`) publish one
/// 16-bit byte swap, so the SSA builder must not downgrade the instruction
/// for writing the same variable twice.
#[test]
fn same_root_byte_xchg_does_not_conflict_in_ssa() {
    let mut one = vec![
        0x86, 0xc4, // xchg al, ah
        0x86, 0xdf, // xchg bl, bh
        0xcb, // retf
    ];
    one.resize(0x20, 0x90);
    let file = module(&[code(&one, Vec::new())], (1, 0), &[], &[0, 0]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_XCHG_BYTE_ALIAS_IR_SCHEMA_VERSION,
    );
    assert_eq!(ir.opaque_count, 0);
    let ssa = crate::ssa::build_ssa(&ir);
    assert!(
        !ssa.issues
            .contains(&crate::ssa::SsaIssue::ConflictingWrites),
        "{:?}",
        ssa.issues
    );
    let listing = decompiled(&graph);
    assert!(!listing.contains("conflicting writes"), "{listing}");
    // Schema 68 keeps the saved text of earlier profiles, where the same
    // instruction downgraded on two writes to the same root variable.
    let earlier = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_STACK_ARGUMENTS_IR_SCHEMA_VERSION,
    );
    assert!(
        crate::ssa::build_ssa(&earlier)
            .issues
            .contains(&crate::ssa::SsaIssue::ConflictingWrites)
    );
}

/// The NE loader zero-fills a segment from `file_size` to `memory_size`,
/// while code reads stop at the file-backed bytes. A `retf imm16` at that
/// edge loses its high immediate byte, and schema 70 completes it with the
/// loader's zero byte.
#[test]
fn zero_filled_segment_tail_completes_truncated_return() {
    let one = vec![
        0x55, // push bp
        0x8b, 0xec, // mov bp, sp
        0x5d, // pop bp
        0xca, 0x04, // retf 4; high immediate byte in the zero-filled tail
    ];
    let mut seg = code(&one, Vec::new());
    seg.memory_size = one.len() as u16 + 2;
    let file = module(&[seg], (1, 0), &[], &[0, 0]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let tail = graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|insn| insn.address == 0x1_0004)
        .expect("the segment-tail instruction");
    assert_eq!(tail.flow.as_str(), "invalid");
    assert_eq!(tail.bytes.as_str(), "ca04");
    fn tail_insn(ir: &crate::ir::FunctionIr) -> &crate::ir::InstructionIr {
        ir.blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find(|insn| insn.address == 0x1_0004)
            .expect("the segment-tail instruction is lifted")
    }
    // Schema 69 keeps the opaque "source bytes do not decode" text.
    let earlier = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_XCHG_BYTE_ALIAS_IR_SCHEMA_VERSION,
    );
    assert_eq!(tail_insn(&earlier).status, crate::ir::LiftStatus::Opaque);
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_ZERO_FILLED_TAIL_IR_SCHEMA_VERSION,
    );
    assert_eq!(tail_insn(&ir).status, crate::ir::LiftStatus::Exact);
    assert!(
        tail_insn(&ir)
            .effects
            .contains(&Effect::Return { stack_pop_bytes: 4 })
    );
    let listing = decompiled(&graph);
    assert!(!listing.contains("source bytes do not decode"), "{listing}");
}

/// `mov bx, 0x0004` followed by harmless instructions before `call far [bx]`:
/// straight-line constant propagation must reach the far transfer.
#[test]
fn indirect_far_resolves_through_straight_line_constant_propagation() {
    let mut one = vec![
        0xbb, 0x04, 0x00, // mov bx, 0x0004
        0x90, // nop
        0x3d, 0x01, 0x00, // cmp ax, 1
        0x51, // push cx
        0xff, 0x1f, // call far [bx] at 0x0008
        0xcb, // retf
    ];
    one.resize(0x20, 0x90);
    let data_bytes = vec![0_u8; 0x10];
    let file = module(
        &[
            code(&one, Vec::new()),
            data(&data_bytes, vec![far(0, 0x04, 1, 0x0010)]),
        ],
        (1, 0),
        &[],
        &[0, 0],
    );
    let image = open(&file).unwrap();
    let sites = crate::ne_far_refs::indirect_far_sites(&image);
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!(sites[0].source, 0x1_0008);
    assert_eq!(sites[0].slot, 0x2_0004);
    assert_eq!(sites[0].target, 0x1_0010);
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let call = graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|record| record.address == 0x1_0008)
        .expect("call far [bx]");
    assert_eq!(
        call.pe_import.as_deref().unwrap().target.slot_address,
        0x1_0010
    );
    let listing = decompiled(&graph);
    assert!(listing.contains("sub_10010("), "{listing}");
}

/// The bytes `ff 1e 04 00` inside `mov ax, 0x1eff; add al, 0` are not an
/// instruction boundary, so the byte-wise scanner must not mistake them for
/// `call far [0x0004]`.
#[test]
fn indirect_far_scan_follows_instruction_boundaries_not_immediates() {
    let mut one = vec![
        0xb8, 0xff, 0x1e, // mov ax, 0x1eff
        0x04, 0x00, // add al, 0
        0xcb, // retf
    ];
    one.resize(0x20, 0x90);
    let data_bytes = vec![0_u8; 0x10];
    let file = module(
        &[
            code(&one, Vec::new()),
            data(&data_bytes, vec![far(0, 0x04, 1, 0x0010)]),
        ],
        (1, 0),
        &[],
        &[0, 0],
    );
    let image = open(&file).unwrap();
    assert!(crate::ne_far_refs::indirect_far_sites(&image).is_empty());
    assert!(crate::ne_far_refs::callback_pointer_targets(&image).is_empty());
}

/// When two data segments expose a far pointer at the same 16-bit offset,
/// `static_slot_candidates` orders data addresses ascending, so resolution is
/// deterministic and does not depend on the order relocation rows were read.
#[test]
fn static_slot_disambiguation_is_deterministic_across_data_segments() {
    let mut one = vec![0xff, 0x1e, 0x04, 0x00, 0xcb]; // call far [0x0004]; retf
    one.resize(0x10, 0x90);
    let low = vec![0_u8; 0x10];
    let high = vec![0_u8; 0x10];
    let file = module(
        &[
            code(&one, Vec::new()),
            data(&high, vec![far(0, 0x04, 1, 0x0018)]),
            data(&low, vec![far(0, 0x04, 1, 0x0010)]),
        ],
        (1, 0),
        &[],
        &[0, 0],
    );
    let image = open(&file).unwrap();
    let candidates = crate::ne_far_refs::static_slot_candidates(&image, 0x0004);
    assert_eq!(candidates, vec![0x2_0004, 0x3_0004, 0x1_0004]);
    let slots = crate::ne_far_refs::far_pointer_slots(&image);
    let (slot, target) =
        crate::ne_far_refs::resolve_static_slot(&image, &slots, 0x0004).expect("resolved slot");
    assert_eq!(slot, 0x2_0004);
    assert_eq!(
        target,
        &crate::ne::NeRelocation::Internal { address: 0x1_0018 }
    );
}

/// A module whose entry calls the relocated `KERNEL.91` far import and
/// returns far with `add sp, 2` (caller cleanup).
fn import_cdecl_module(pushes: &[u8]) -> Vec<u8> {
    let mut one = pushes.to_vec();
    one.extend_from_slice(&[0xff, 0x1e, 0x08, 0x00]); // call far [0x0008]
    one.extend_from_slice(&[0x81, 0xc4, 0x02, 0x00]); // add sp, 2
    one.push(0xcb); // retf
    one.resize(0x20, 0x90);
    let mut data_bytes = vec![0_u8; 0x10];
    put16(&mut data_bytes, 0x08, 0xffff);
    module(
        &[
            code(&one, Vec::new()),
            data(&data_bytes, vec![far(1, 0x08, 1, 91)]),
        ],
        (1, 0),
        &["KERNEL"],
        &[0, 0],
    )
}

/// The text of the first call to `KERNEL_ordinal_91` in `listing`.
fn first_import_call(listing: &str) -> &str {
    let start =
        listing.find("KERNEL_ordinal_91(").expect("the import call") + "KERNEL_ordinal_91(".len();
    let mut depth = 0usize;
    for (offset, byte) in listing.as_bytes()[start..].iter().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' if depth == 0 => return &listing[start..start + offset],
            b')' => depth -= 1,
            _ => {}
        }
    }
    panic!("the argument list closes");
}

#[test]
fn ne_calls_show_their_recovered_stack_arguments() {
    // push bx; push ax; call far [0x0008] (KERNEL.91); retf
    let file = import_stack_module(&[0x53, 0x50], &[]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let listing = decompiled(&graph);
    assert!(!listing.contains("/* unknown arguments */"), "{listing}");
    let arguments = first_import_call(&listing);
    assert!(arguments.contains("ax"), "{listing}");
    assert!(arguments.contains("bx"), "{listing}");
    assert!(listing.contains("/* arguments inferred */"), "{listing}");
    // The far call lowers normally: no opaque effect follows it.
    assert!(!listing.contains("unmodeled instruction"), "{listing}");
    // The earlier profile (semantic row 91, IR schema 67) keeps the
    // unknown argument list: the recovery is gated on the schema.
    let older = crate::decompile::pipeline::run(
        &graph,
        &crate::decompile::pipeline::Context::for_profile(
            crate::decompile::profile::with_explicit_call_arguments(
                crate::decompile::profile::x86_16_segment_base_ssa(),
            ),
        ),
    )
    .decompilation
    .lines
    .iter()
    .map(|line| line.text.as_str())
    .collect::<Vec<_>>()
    .join("\n");
    assert!(older.contains("KERNEL_ordinal_91(?)"), "{older}");
}

#[test]
fn ne_calls_with_caller_cleanup_still_show_their_stack_arguments() {
    // push ax; call far [0x0008] (KERNEL.91); add sp, 2; retf
    let file = import_cdecl_module(&[0x50]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let listing = decompiled(&graph);
    assert!(!listing.contains("/* unknown arguments */"), "{listing}");
    let arguments = first_import_call(&listing);
    assert!(arguments.contains("ax"), "{listing}");
    assert!(!listing.contains("unmodeled instruction"), "{listing}");
    assert!(
        listing.contains("// assumes: x86_16_cdecl_far at 1 call with inferred arguments"),
        "{listing}"
    );
}

#[test]
fn ne_calls_with_no_pushed_arguments_show_an_empty_list() {
    // call far [0x0008] (KERNEL.91); retf
    let file = import_stack_module(&[], &[]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let listing = decompiled(&graph);
    assert!(!listing.contains("unknown arguments"), "{listing}");
    assert_eq!(first_import_call(&listing), "", "{listing}");
    assert!(
        listing.contains("// assumes: x86_16_cdecl_far at 1 call with inferred arguments"),
        "{listing}"
    );
    // The earlier profile (semantic row 95, IR schema 71) keeps the unknown
    // argument list: the recovery is gated on the schema.
    let older = crate::decompile::pipeline::run(
        &graph,
        &crate::decompile::pipeline::Context::for_profile(
            crate::decompile::profile::with_explicit_call_arguments(
                crate::decompile::profile::x86_16_wide_forms(),
            ),
        ),
    )
    .decompilation
    .lines
    .iter()
    .map(|line| line.text.as_str())
    .collect::<Vec<_>>()
    .join("\n");
    assert!(older.contains("KERNEL_ordinal_91(?)"), "{older}");
}

fn branch_call_module(then_push: u8, else_push: u8) -> Vec<u8> {
    let mut one = vec![
        0x55, 0x8b, 0xec, // push bp; mov bp,sp
        0x8b, 0x46, 0x06, // mov ax,[bp+6]
        0x85, 0xc9, // test cx,cx
        0x74, 0x03,      // jz +3 -> 0x0d
        then_push, // 0x0a
        0xeb, 0x01,      // 0x0b jmp +1 -> 0x0e
        else_push, // 0x0d
        0xff, 0x1e, 0x08, 0x00, // 0x0e call far [0x0008]
        0x5d, 0xcb, // pop bp; retf
    ];
    one.resize(0x20, 0x90);
    let mut data_bytes = vec![0_u8; 0x10];
    put16(&mut data_bytes, 0x08, 0xffff);
    module(
        &[
            code(&one, Vec::new()),
            data(&data_bytes, vec![far(1, 0x08, 1, 91)]),
        ],
        (1, 0),
        &["KERNEL"],
        &[0, 0],
    )
}

#[test]
fn ne_call_arguments_cross_a_memory_join() {
    // Both paths push the same `ax`; the call's memory state is a phi of
    // the two stores and the stack pointer a phi at one offset.
    let file = branch_call_module(0x50, 0x50);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let listing = decompiled(&graph);
    assert!(!listing.contains("unknown arguments"), "{listing}");
    let arguments = first_import_call(&listing);
    assert!(!arguments.is_empty(), "{listing}");
    assert!(listing.contains("/* arguments inferred */"), "{listing}");
    // The conflict: the paths pushed different values, so no argument is
    // shown (the walk cannot pick one value for the slot).
    let conflicted = branch_call_module(0x50, 0x53);
    let image = open(&conflicted).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let listing = decompiled(&graph);
    assert!(
        first_import_call(&listing).contains("unknown arguments"),
        "{listing}"
    );
}

fn internal_callee_module(callee: &[u8], pushes: &[u8], caller_after: &[u8]) -> Vec<u8> {
    let mut one = vec![0x55, 0x8b, 0xec]; // push bp; mov bp,sp
    one.extend_from_slice(pushes);
    let call_at = one.len();
    one.extend_from_slice(&[0x9a, 0xff, 0xff, 0x00, 0x00]);
    let relocation = far(0, (call_at + 1) as u16, 2, 0x0000);
    one.extend_from_slice(caller_after);
    one.push(0x5d); // pop bp
    one.push(0xcb); // retf
    one.resize(0x20, 0x90);
    let mut two = callee.to_vec();
    two.resize(0x10, 0x90);
    module(
        &[code(&one, vec![relocation]), code(&two, Vec::new())],
        (1, 0),
        &[],
        &[0, 0],
    )
}

fn call_arguments<'a>(listing: &'a str, name: &str) -> &'a str {
    let needle = format!("{name}(");
    let start = listing
        .find(&needle)
        .unwrap_or_else(|| panic!("{needle} in {listing}"))
        + needle.len();
    let mut depth = 0usize;
    for (offset, byte) in listing.as_bytes()[start..].iter().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' if depth == 0 => return &listing[start..start + offset],
            b')' => depth -= 1,
            _ => {}
        }
    }
    panic!("the argument list closes");
}

#[test]
fn internal_callee_stack_reads_bound_the_call_arguments() {
    // callee: push bp; mov bp,sp; mov ax,[bp+6]; pop bp; retf
    let callee = vec![0x55, 0x8b, 0xec, 0x8b, 0x46, 0x06, 0x5d, 0xcb];
    // caller: push bp; mov bp,sp; push ax; push bx; call far 2:0000;
    // add sp,4; pop bp; retf
    let file = internal_callee_module(&callee, &[0x50, 0x53], &[0x83, 0xc4, 0x04]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    assert!(
        graph.warnings.iter().any(|warning| {
            warning.contains("ne callee arguments: ") && warning.contains("0x20000 far args1")
        }),
        "missing callee argument summary: {:?}",
        graph.warnings
    );
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_CALL_ARGUMENT_RECOVERY_IR_SCHEMA_VERSION,
    );
    let call = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|instruction| {
            instruction
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::AbiCall { .. }))
        })
        .expect("the far call");
    assert!(
        call.effects.iter().any(|effect| matches!(
            effect,
            Effect::AbiCall {
                convention: crate::ir::CallConvention::X86_16(crate::ir::X86_16Call {
                    far: true,
                    stack_slots: Some(1),
                    ..
                }),
                ..
            }
        )),
        "unexpected call effects: {:?}",
        call.effects
    );
    let earlier =
        crate::ir::lift_function_for_schema(&graph, crate::ir::X86_16_WIDE_FORMS_IR_SCHEMA_VERSION);
    assert!(
        earlier
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .any(
                |instruction| instruction.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::AbiCall {
                        convention: crate::ir::CallConvention::X86_16(crate::ir::X86_16Call {
                            stack_slots: None,
                            ..
                        }),
                        ..
                    }
                ))
            )
    );
    let listing = decompiled(&graph);
    let arguments = call_arguments(&listing, "sub_20000");
    assert!(arguments.contains("bx"), "{listing}");
    assert!(!arguments.contains("ax"), "{listing}");
    assert!(!arguments.contains("unknown"), "{listing}");
}

#[test]
fn internal_callee_reading_no_slot_takes_no_arguments() {
    // callee: xor ax,ax; retf
    let callee = vec![0x31, 0xc0, 0xcb];
    let file = internal_callee_module(&callee, &[0x50, 0x53], &[0x83, 0xc4, 0x04]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    assert!(
        graph.warnings.iter().any(|warning| {
            warning.contains("ne callee arguments: ") && warning.contains("0x20000 far args0")
        }),
        "missing callee argument summary: {:?}",
        graph.warnings
    );
    let listing = decompiled(&graph);
    let arguments = call_arguments(&listing, "sub_20000");
    assert_eq!(arguments, "", "{listing}");
}

#[test]
fn internal_callee_taking_an_argument_address_has_no_slot_constraint() {
    // callee: push bp; mov bp,sp; lea di,[bp+6]; pop bp; retf
    let callee = vec![0x55, 0x8b, 0xec, 0x8d, 0x7e, 0x06, 0x5d, 0xcb];
    let file = internal_callee_module(&callee, &[0x50, 0x53], &[0x83, 0xc4, 0x04]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    assert!(
        !graph
            .warnings
            .iter()
            .any(|warning| warning.contains("ne callee arguments: ")),
        "unexpected callee argument summary: {:?}",
        graph.warnings
    );
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_CALL_ARGUMENT_RECOVERY_IR_SCHEMA_VERSION,
    );
    let call = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|instruction| {
            instruction
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::AbiCall { .. }))
        })
        .expect("the far call");
    assert!(
        call.effects.iter().any(|effect| matches!(
            effect,
            Effect::AbiCall {
                convention: crate::ir::CallConvention::X86_16(crate::ir::X86_16Call {
                    stack_slots: None,
                    ..
                }),
                ..
            }
        )),
        "unexpected call effects: {:?}",
        call.effects
    );
}

/// One resource type block: the 8-byte TYPEINFO followed by `count`
/// 12-byte NAMEINFO rows. Some NAMEINFO fields are set to values that look
/// like type ids, so stepping by 8 bytes would read the block wrongly.
fn resource_type(type_id: u16, count: u16) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&type_id.to_le_bytes());
    bytes.extend_from_slice(&count.to_le_bytes());
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    for index in 0..count {
        bytes.extend_from_slice(&(0x48_u16 + index * 0x20).to_le_bytes());
        bytes.extend_from_slice(&0x0900_u16.to_le_bytes());
        bytes.extend_from_slice(&0x0c50_u16.to_le_bytes());
        bytes.extend_from_slice(&(0x2c00_u16 + index).to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
    }
    bytes
}

/// A zero-segment NE module shaped like a Windows `.fon` font: no segments,
/// no entry point, an empty name table and a resource table with the given
/// `(type id, resource count)` blocks.
fn zero_segment_module(groups: &[(u16, u16)]) -> Vec<u8> {
    let mut file = module(&[], (0, 0), &[], &[]);
    align(&mut file);
    let offset = file.len() - NE;
    file.extend_from_slice(&0x0004_u16.to_le_bytes());
    for &(type_id, count) in groups {
        file.extend_from_slice(&resource_type(type_id, count));
    }
    file.extend_from_slice(&0_u16.to_le_bytes());
    put16(&mut file, NE + 0x0c, 0x8000);
    put16(&mut file, NE + 0x24, offset as u16);
    file
}

#[test]
fn zero_segment_ne_module_is_a_resource_only_image() {
    let file = zero_segment_module(&[(0x8007, 1), (0x8008, 2)]);
    let module = parsed(&file);
    assert!(module.segments.is_empty());
    assert_eq!(module.header.segment_count, 0);
    assert_eq!(module.entry_address(), None);

    let metadata = read_ne_metadata_from_bytes(&file, &module);
    assert_eq!(metadata.status, "complete");
    assert!(metadata.warnings.is_empty(), "{:?}", metadata.warnings);
    let table = metadata
        .resource_table
        .as_ref()
        .expect("the resource table");
    assert_eq!(table.alignment_shift, 4);
    assert_eq!(table.groups, 2);
    assert_eq!(table.resources, 3);
    assert_eq!(table.status, "read");

    let inspection = read_ne_inspection(&mut Cursor::new(&file)).unwrap();
    assert_eq!(inspection.status, "complete");
    assert_eq!(inspection.export_count, 0);
    assert_eq!(inspection.resource_table, metadata.resource_table);

    let image = open(&file).unwrap();
    assert_eq!(image.info.format, crate::ne::FORMAT);
    assert_eq!(image.info.architecture, "x86_16");
    assert!(image.info.segments.is_empty());
    assert_eq!(image.info.entry, None);
    assert_eq!(
        image.resource_only_message(),
        Some(crate::ne::RESOURCE_ONLY_MESSAGE)
    );
    assert!(image.resource_only());
    let discovery =
        crate::discovery::discover(&image, crate::discovery::DiscoveryLimits::default());
    assert_eq!(
        discovery.status,
        crate::discovery::DiscoveryStatus::Unsupported
    );
    assert_eq!(discovery.warnings, [crate::ne::RESOURCE_ONLY_MESSAGE]);

    let scratch = crate::strings::fixtures::Scratch::new("ne-resource-only");
    let path = scratch.0.join("ARIAL.FON");
    std::fs::write(&path, &file).unwrap();
    let opened = crate::lookup::open_image(&path, |path| {
        Ok(crate::native_view::ImageSource::Native(path.to_owned()))
    })
    .unwrap();
    let crate::lookup::OpenedImage::Unsupported(message) = opened else {
        panic!("a zero-segment NE module opened for analysis");
    };
    assert_eq!(message, crate::ne::RESOURCE_ONLY_MESSAGE);
    let info = crate::artifact::inspect(&path, 4).unwrap();
    assert_eq!(info.kind, crate::artifact::ArtifactKind::Ne);
    assert_eq!(info.resource_only, Some(crate::ne::RESOURCE_ONLY_MESSAGE));
    let image = info.image.as_ref().expect("the NE image");
    assert_eq!(image.format, "ne");
    assert!(image.segments.is_empty());
    assert_eq!(image.entry, None);
    let legacy = info.legacy_executable.as_ref().expect("the NE header");
    assert_eq!(legacy.segment_count, Some(0));
    let ne = legacy.ne.as_ref().expect("the NE inspection");
    assert_eq!(ne.status, "complete");
    assert!(ne.warnings.is_empty(), "{:?}", ne.warnings);
    let table = ne.resource_table.as_ref().expect("the resource table");
    assert_eq!(
        (table.groups, table.resources, table.status),
        (2, 3, "read")
    );

    // A module with a segment is still an ordinary NE image.
    let ordinary = open(&entry_module()).unwrap();
    assert!(!ordinary.resource_only());
    assert_eq!(ordinary.resource_only_message(), None);
}

#[test]
fn truncated_ne_resource_table_is_reported_partial() {
    let full = zero_segment_module(&[(0x8007, 1)]);
    let module = parsed(&full);
    let table_at = NE + usize::from(module.header.resource_table_offset);
    // The shift word, the 8-byte TYPEINFO and 4 bytes of the NAMEINFO row.
    let mut file = full.clone();
    file.truncate(table_at + 2 + 8 + 4);
    let module = parsed(&file);
    let metadata = read_ne_metadata_from_bytes(&file, &module);
    assert_eq!(metadata.status, "partial");
    assert_eq!(
        metadata.warnings,
        ["the NE resource table is truncated".to_owned()]
    );
    let table = metadata
        .resource_table
        .as_ref()
        .expect("the resource table");
    assert_eq!(table.groups, 1);
    assert_eq!(table.resources, 1);
    assert_eq!(table.status, "partial");
}

#[test]
fn callee_write_summary_keeps_state_the_callee_never_writes() {
    use crate::ir::CallConvention;
    // call far 2:0000 (relocated); read CX, DX, DS and SS after it.
    let one = [
        0x9a, 0xff, 0xff, 0x00, 0x00, // 0x00 call far (2:0000)
        0x8b, 0xc1, // 0x05 mov ax, cx
        0x8b, 0xd3, // 0x07 mov dx, bx
        0x8c, 0xd8, // 0x09 mov ax, ds
        0x8c, 0xd0, // 0x0b mov ax, ss
        0xcb, // 0x0d retf
    ];
    let two = [0xb8, 0x01, 0x00, 0xcb]; // mov ax, 1; retf
    let file = module(
        &[
            code(&one, vec![far(0, 0x01, 2, 0x0000)]),
            code(&two, Vec::new()),
        ],
        (1, 0),
        &[],
        &[0, 0],
    );
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    assert!(
        graph
            .warnings
            .iter()
            .any(|warning| warning.contains("ne callee writes: ")
                && warning.contains("0x20000 none")),
        "{:?}",
        graph.warnings
    );
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_CALLEE_PRESERVES_IR_SCHEMA_VERSION,
    );
    let call = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|instruction| instruction.address == 0x1_0000)
        .expect("call");
    let [
        crate::ir::Effect::AbiCall {
            convention: CallConvention::X86_16(native),
            ..
        },
    ] = call.effects.as_slice()
    else {
        panic!("unexpected call effects: {:?}", call.effects);
    };
    let convention = CallConvention::X86_16(*native);
    for root in ["cx", "dx", "ds", "es", "ss", "cs"] {
        assert!(convention.preserves_register(root), "{root}");
    }
    assert!(convention.preserves_register("ds"));
    assert!(convention.preserves_segment_base("cs"));
    assert!(convention.preserves_flags());
    assert!(convention.preserves_direction_flag());
    let text = decompiled(&graph);
    assert!(!text.contains("unknown_"), "{text}");
}

#[test]
fn callee_write_summary_names_written_registers_and_flags() {
    use crate::ir::CallConvention;
    // call far 2:0000 (relocated); store CX after it.
    let one = [
        0x9a, 0xff, 0xff, 0x00, 0x00, // 0x00 call far (2:0000)
        0x89, 0x0e, 0x10, 0x00, // 0x05 mov [0x0010], cx
        0xcb, // 0x09 retf
    ];
    let two = [0xb9, 0x07, 0x00, 0x42, 0xcb]; // mov cx, 7; inc dx; retf
    let file = module(
        &[
            code(&one, vec![far(0, 0x01, 2, 0x0000)]),
            code(&two, Vec::new()),
        ],
        (1, 0),
        &[],
        &[0, 0],
    );
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    assert!(
        graph
            .warnings
            .iter()
            .any(|warning| warning.contains("ne callee writes: 0x20000 cx dx flags")),
        "{:?}",
        graph.warnings
    );
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_CALLEE_PRESERVES_IR_SCHEMA_VERSION,
    );
    let call = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|instruction| instruction.address == 0x1_0000)
        .expect("call");
    let [
        crate::ir::Effect::AbiCall {
            convention: CallConvention::X86_16(native),
            ..
        },
    ] = call.effects.as_slice()
    else {
        panic!("unexpected call effects: {:?}", call.effects);
    };
    let convention = CallConvention::X86_16(*native);
    assert!(!convention.preserves_register("cx"));
    assert!(!convention.preserves_register("dx"));
    assert!(convention.preserves_register("ds"));
    assert!(!convention.preserves_flags());
    assert!(convention.preserves_direction_flag());
    let text = decompiled(&graph);
    assert!(text.contains("unknown_cx_10000"), "{text}");
}

#[test]
fn an_import_call_keeps_segment_selectors_but_not_caller_saved_state() {
    use crate::ir::CallConvention;
    let one = [
        0x9a, 0xff, 0xff, 0x00, 0x00, // call far (KERNEL.91)
        0xcb, // retf
    ];
    let file = module(
        &[code(&one, vec![far(1, 0x01, 1, 91)])],
        (1, 0),
        &["KERNEL"],
        &[0],
    );
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_CALLEE_PRESERVES_IR_SCHEMA_VERSION,
    );
    let call = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|instruction| instruction.address == 0x1_0000)
        .expect("call");
    let [
        crate::ir::Effect::AbiCall {
            convention: CallConvention::X86_16(native),
            ..
        },
    ] = call.effects.as_slice()
    else {
        panic!("unexpected call effects: {:?}", call.effects);
    };
    let convention = CallConvention::X86_16(*native);
    for root in ["ds", "es", "ss"] {
        assert!(convention.preserves_register(root), "{root}");
    }
    for root in ["cx", "dx", "cs"] {
        assert!(!convention.preserves_register(root), "{root}");
    }
    assert!(!convention.preserves_segment_base("cs"));
    assert!(!convention.preserves_flags());
    assert!(!convention.preserves_direction_flag());
}

#[test]
fn a_literal_far_call_with_a_chained_selector_fixup_resolves_its_target() {
    // call far 2:0010 with the selector field patched by a `Selector16` chain
    // 0x08 -> 0x03 (the `ff ff` selector placeholder), then retf.
    let one = [
        0x9a, 0x10, 0x00, 0xff, 0xff, // 0x00 call far 2:0010
        0xcb, // 0x05 retf
        0x90, 0x90, // 0x06, 0x07 padding
        0x03, 0x00, // 0x08 chain link to 0x03
    ];
    let mut two = vec![0x90; 0x10];
    two.push(0xcb); // 2:0010 retf
    let [p0, p1] = 8_u16.to_le_bytes();
    let file = module(
        &[
            code(&one, vec![[2, 0, p0, p1, 2, 0, 0, 0]]),
            code(&two, Vec::new()),
        ],
        (1, 0),
        &[],
        &[0, 0],
    );
    let image = open(&file).unwrap();
    let slots = crate::ne_far_refs::far_pointer_slots(&image);
    assert_eq!(
        slots.get(&0x1_0001),
        Some(&crate::ne::NeRelocation::Internal { address: 0x2_0010 }),
        "{slots:?}"
    );
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let call = graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|record| record.address == 0x1_0000)
        .expect("call");
    assert_eq!(call.flow, "call");
    assert_eq!(call.successors.as_slice(), [0x1_0005]);
    assert!(
        graph.call_targets.contains(&0x2_0010),
        "{:?}",
        graph.call_targets
    );
    assert!(
        !graph
            .warnings
            .iter()
            .any(|warning| warning.starts_with("unrepresentable direct call target")),
        "{:?}",
        graph.warnings
    );
    let transfer = call.pe_import.as_deref().expect("relocation annotation");
    assert_eq!(transfer.target.library.text, "");
    assert_eq!(transfer.target.slot_address, 0x2_0010);
    let discovery =
        crate::discovery::discover(&image, crate::discovery::DiscoveryLimits::default());
    assert!(
        discovery.candidates.iter().any(|candidate| {
            candidate.address == 0x2_0010
                && candidate.evidence.iter().any(|item| {
                    matches!(
                        item,
                        crate::discovery::CandidateEvidence::DirectCall { source: 0x1_0000 }
                    )
                })
        }),
        "{:?}",
        discovery.candidates
    );
    assert!(
        !discovery
            .warnings
            .iter()
            .any(|warning| warning.contains("unrepresentable")),
        "{:?}",
        discovery.warnings
    );
    let text = decompiled(&graph);
    assert!(text.contains("sub_20010("), "{text}");
    assert!(!text.contains("unrepresentable"), "{text}");
}

#[test]
fn a_literal_far_call_with_a_patched_module_selector_is_an_import() {
    // call far KERNEL selector (patched by a Selector16 import fixup); retf.
    let one = [0x9a, 0xff, 0xff, 0x00, 0x00, 0xcb];
    let [p0, p1] = 3_u16.to_le_bytes();
    let file = module(
        &[code(&one, vec![[2, 1, p0, p1, 1, 0, 0, 0]])],
        (1, 0),
        &["KERNEL"],
        &[0],
    );
    let image = open(&file).unwrap();
    let slots = crate::ne_far_refs::far_pointer_slots(&image);
    assert_eq!(
        slots.get(&0x1_0001),
        Some(&crate::ne::NeRelocation::Import {
            library: "KERNEL".to_owned(),
            name: None,
            ordinal: None,
        }),
        "{slots:?}"
    );
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let call = graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|record| record.address == 0x1_0000)
        .expect("call");
    assert_eq!(call.flow, "call");
    let transfer = call.pe_import.as_deref().expect("import annotation");
    assert_eq!(transfer.target.library.text, "KERNEL");
    assert!(
        graph
            .warnings
            .iter()
            .any(|warning| warning == "unresolved indirect call at 0x10000"),
        "{:?}",
        graph.warnings
    );
    assert!(
        !graph
            .warnings
            .iter()
            .any(|warning| warning.starts_with("unrepresentable direct call target")),
        "{:?}",
        graph.warnings
    );
}

#[test]
fn a_nested_direct_call_contributes_its_callees_writes() {
    use crate::ir::CallConvention;
    // Segment 1 calls far 2:0000 (selector patched); 2:0000 calls near
    // 2:0010; 2:0010 writes only DX.
    let one = [
        0x9a, 0x00, 0x00, 0xff, 0xff, // 0x00 call far 2:0000
        0x89, 0x0e, 0x10, 0x00, // 0x05 mov [0x0010], cx
        0xcb, // 0x09 retf
    ];
    let mut two = vec![0xe8, 0x0d, 0x00, 0xcb]; // 0x00 call 2:0010; retf
    two.resize(0x10, 0x90);
    two.extend_from_slice(&[0xba, 0x01, 0x00, 0xcb]); // 2:0010 mov dx,1; retf
    let [p0, p1] = 3_u16.to_le_bytes();
    let file = module(
        &[
            code(&one, vec![[2, 0, p0, p1, 2, 0, 0, 0]]),
            code(&two, Vec::new()),
        ],
        (1, 0),
        &[],
        &[0, 0],
    );
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    assert!(
        graph
            .warnings
            .iter()
            .any(|warning| warning.contains("ne callee writes: 0x20000 dx")),
        "{:?}",
        graph.warnings
    );
    assert!(
        !graph
            .warnings
            .iter()
            .any(|warning| warning.contains("ne callee writes: 0x20000 cx")),
        "{:?}",
        graph.warnings
    );
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_CALLEE_PRESERVES_IR_SCHEMA_VERSION,
    );
    let call = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|instruction| instruction.address == 0x1_0000)
        .expect("call");
    let [
        crate::ir::Effect::AbiCall {
            convention: CallConvention::X86_16(native),
            ..
        },
    ] = call.effects.as_slice()
    else {
        panic!("unexpected call effects: {:?}", call.effects);
    };
    let convention = CallConvention::X86_16(*native);
    assert!(convention.preserves_register("cx"));
    assert!(!convention.preserves_register("dx"));
    assert!(convention.preserves_flags());
    assert!(convention.preserves_direction_flag());
    let text = decompiled(&graph);
    assert!(!text.contains("unknown_"), "{text}");
}

#[test]
fn a_nested_import_call_keeps_the_conservative_write_set() {
    // 2:0000 calls the relocated KERNEL.91 far import and returns.
    let one = [0x9a, 0x00, 0x00, 0xff, 0xff, 0xcb];
    let two = [0x9a, 0xff, 0xff, 0x00, 0x00, 0xcb];
    let [p0, p1] = 3_u16.to_le_bytes();
    let file = module(
        &[
            code(&one, vec![[2, 0, p0, p1, 2, 0, 0, 0]]),
            code(&two, vec![far(1, 0x01, 1, 91)]),
        ],
        (1, 0),
        &["KERNEL"],
        &[0, 0],
    );
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    assert!(
        graph
            .warnings
            .iter()
            .any(|warning| warning.contains("ne callee writes: 0x20000 cx dx cs cs_base flags df")),
        "{:?}",
        graph.warnings
    );
}

#[test]
fn a_recursive_callee_write_summary_terminates() {
    // 2:0000 calls itself near and returns.
    let one = [0x9a, 0x00, 0x00, 0xff, 0xff, 0xcb];
    let two = [0xe8, 0xfd, 0xff, 0xcb]; // call 2:0000; retf
    let [p0, p1] = 3_u16.to_le_bytes();
    let file = module(
        &[
            code(&one, vec![[2, 0, p0, p1, 2, 0, 0, 0]]),
            code(&two, Vec::new()),
        ],
        (1, 0),
        &[],
        &[0, 0],
    );
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    assert!(
        graph
            .warnings
            .iter()
            .any(|warning| warning.contains("ne callee writes: 0x20000 cx dx flags df")),
        "{:?}",
        graph.warnings
    );
}

/// An NE module whose segment 1 calls a relocated far pointer to
/// `<module>.<ordinal>`, optionally preceded by `pushes`.
fn win16_catalog_module(module_name: &str, ordinal: u16, pushes: &[u8]) -> Vec<u8> {
    let mut one = pushes.to_vec();
    one.extend_from_slice(&[0xff, 0x1e, 0x08, 0x00]); // call far [0x0008]
    one.push(0xcb); // retf
    one.resize(0x20, 0x90);
    let mut data_bytes = vec![0_u8; 0x10];
    put16(&mut data_bytes, 0x08, 0xffff);
    module(
        &[
            code(&one, Vec::new()),
            data(&data_bytes, vec![far(1, 0x08, 1, ordinal)]),
        ],
        (1, 0),
        &[module_name],
        &[0, 0],
    )
}

#[test]
fn win16_api_catalog_names_and_models_import_calls() {
    // A private Win16 library (MFC200.dll) with ordinal-only imports.
    // The catalog covers both the name and the Pascal argument bytes.
    let catalog = Arc::new(
        crate::win16_api::Win16ApiCatalog::from_json(
            r#"{
              "extends_core": false,
              "modules": {
                "MFC200.DLL": {
                  "7": { "name": "CWnd::Create", "param_bytes": 12 }
                }
              }
            }"#,
        )
        .unwrap(),
    );
    crate::win16_api::set_active_for_test(Some(catalog));

    // No pushes at the call site: the catalog supplies callee_pops,
    // stack_slots and the Win16 Pascal preserves set.
    let file = win16_catalog_module("MFC200", 7, &[]);
    let image = open(&file).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_CALLEE_PRESERVES_IR_SCHEMA_VERSION,
    );
    let call = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|instruction| {
            instruction
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::AbiCall { .. }))
        })
        .expect("the import call is lifted");
    assert!(
        call.effects.iter().any(|effect| matches!(
            effect,
            Effect::AbiCall {
                convention: crate::ir::CallConvention::X86_16(conv),
                ..
            } if conv.far
                && conv.callee_pops == 12
                && conv.stack_slots == Some(6)
                && conv.preserves == Some(crate::win16_api::WIN16_PASCAL_PRESERVES)
                && conv.basis == crate::ir::X86_16Basis::Win16Api
        )),
        "{:?}",
        call.effects
    );
    let listing = decompiled(&graph);
    assert!(listing.contains("CWnd::Create("), "{listing}");
    // The original NE relocation stays in the pseudocode provenance.
    let pseudocode = crate::decompile::render(&ir, &crate::ssa::build_ssa(&ir));
    let pseudo_text = pseudocode
        .lines
        .iter()
        .map(|line| line.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(pseudo_text.contains("ne_import(\"MFC200.7\")"), "{pseudo_text}");

    // Two observed pushes contradict the catalog's 12 argument bytes:
    // the name remains, and call-site evidence decides the stack balance.
    let pushed = win16_catalog_module("MFC200", 7, &[0x53, 0x50]);
    let image = open(&pushed).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_CALLEE_PRESERVES_IR_SCHEMA_VERSION,
    );
    let call = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find(|instruction| {
            instruction
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::AbiCall { .. }))
        })
        .expect("the import call is lifted");
    assert!(
        call.effects.iter().any(|effect| matches!(
            effect,
            Effect::AbiCall {
                convention: crate::ir::CallConvention::X86_16(conv),
                ..
            } if conv.callee_pops == 4
                && conv.basis == crate::ir::X86_16Basis::ImportPascal
                && conv.preserves == Some(0)
        )),
        "{:?}",
        call.effects
    );
    assert!(decompiled(&graph).contains("CWnd::Create("));

    // A neighboring NE DLL supplies the export name for an ordinal-only
    // import even when no JSON entry names it.
    let dir = std::env::temp_dir().join(format!("zword-win16-neighbor-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let dll = dir.join("MYLIB.DLL");
    std::fs::write(
        &dll,
        crate::win16_api::tests::ne_dll_with_export(7, "CWndCreate"),
    )
    .unwrap();
    let app_path = dir.join("APP.EXE");
    std::fs::write(&app_path, win16_catalog_module("MYLIB", 7, &[])).unwrap();
    crate::win16_api::set_active_for_test(Some(Arc::new(
        crate::win16_api::Win16ApiCatalog::default(),
    )));
    crate::win16_api::note_image_dir(&dir);
    let image = Image::open(&app_path).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let listing = decompiled(&graph);
    assert!(listing.contains("CWndCreate("), "{listing}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ne_trace_feedback_produces_usable_catalog_and_annotations() {
    let dir = std::env::temp_dir().join(format!("zword-ne-trace-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let app_path = dir.join("APP.EXE");
    std::fs::write(&app_path, win16_catalog_module("MFC200", 7, &[])).unwrap();
    std::fs::write(
        dir.join("MFC200.DLL"),
        crate::win16_api::tests::ne_dll_with_export(7, "CWndCreate"),
    )
    .unwrap();
    let binary_id = crate::store::hash_file(&app_path).unwrap();
    let trace = serde_json::json!({
        "format": crate::ne_trace::TRACE_FORMAT,
        "version": crate::ne_trace::TRACE_VERSION,
        "binary_id": binary_id,
        "module": "APP.EXE",
        "provenance": { "collector": "dosbox-x", "guest": "windows-98" },
        "coverage": { "instructions": 12, "partial": true },
        "events": [
            { "kind": "call", "at": "0x10000", "target": { "import": "MFC200.7" },
              "far": true, "sp_before": 0x8ef0, "sp_after": 0x8eea },
            { "kind": "interrupt", "at": "0x10004", "vector": "0x21", "ah": "0x09" }
        ]
    })
    .to_string();

    let doc = crate::ne_trace::TraceDocument::parse(&trace).unwrap();
    doc.validate_binary_id(&binary_id).unwrap();
    let image = Image::open(&app_path).unwrap();
    doc.validate_against(&image).unwrap();
    let feedback = crate::ne_trace::translate(&doc).unwrap();
    assert!(feedback.conflicts.is_empty(), "{:?}", feedback.conflicts);
    let catalog_json = crate::ne_trace::to_catalog_json(&feedback);
    let annotations = crate::ne_trace::to_annotations_document(&feedback, &binary_id);
    assert_eq!(annotations["format"], "zword-annotations");
    assert!(annotations["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["value"] == "/* trace: int 0x21 ah=0x09 */"));

    // The trace-derived catalog changes the pseudocode when a sibling DLL
    // supplies the export name for the ordinal.
    let catalog = Arc::new(crate::win16_api::Win16ApiCatalog::from_json(&catalog_json).unwrap());
    crate::win16_api::set_active_for_test(Some(catalog));
    crate::win16_api::note_image_dir(&dir);
    let image = Image::open(&app_path).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_CALLEE_PRESERVES_IR_SCHEMA_VERSION,
    );
    assert!(
        ir.blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .any(|instruction| instruction.effects.iter().any(|effect| matches!(
                effect,
                Effect::AbiCall {
                    convention: crate::ir::CallConvention::X86_16(conv),
                    ..
                } if conv.callee_pops == 2
                    && conv.stack_slots == Some(1)
                    && conv.basis == crate::ir::X86_16Basis::Win16Api
            ))),
        "{:?}",
        ir.blocks
    );
    assert!(decompiled(&graph).contains("CWndCreate("), "{}", decompiled(&graph));

    crate::win16_api::set_active_for_test(None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sibling_ne_module_export_abi_models_import_call() {
    let dir = std::env::temp_dir().join(format!("zword-win16-export-abi-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // mov cx, 7; inc dx; retf 6: a far export that pops three stack words and
    // leaves CS, CS_BASE and DF unchanged.
    let dll = crate::win16_api::tests::ne_dll_with_exports(&[(
        7,
        "CreateWindowEx",
        &[0xb9, 0x07, 0x00, 0x42, 0xca, 0x06, 0x00],
    )]);
    std::fs::write(dir.join("ABIDLL.DLL"), dll).unwrap();
    let app_path = dir.join("APP.EXE");
    std::fs::write(&app_path, win16_catalog_module("ABIDLL", 7, &[])).unwrap();
    crate::win16_api::set_active_for_test(Some(Arc::new(
        crate::win16_api::Win16ApiCatalog::default(),
    )));
    let image = Image::open(&app_path).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_CALLEE_PRESERVES_IR_SCHEMA_VERSION,
    );
    let keeps = crate::win16_api::WIN16_KEEPS_CS
        | crate::win16_api::WIN16_KEEPS_CS_BASE
        | crate::win16_api::WIN16_KEEPS_DF;
    assert!(
        ir.blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .any(
                |instruction| instruction.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::AbiCall {
                        convention: crate::ir::CallConvention::X86_16(conv),
                        ..
                    } if conv.far
                        && conv.callee_pops == 6
                        && conv.stack_slots == Some(3)
                        && conv.preserves == Some(keeps)
                        && conv.basis == crate::ir::X86_16Basis::Win16Api
                ))
            ),
        "{:?}",
        ir.blocks
    );
    let listing = decompiled(&graph);
    assert!(listing.contains("CreateWindowEx("), "{listing}");
    crate::win16_api::set_active_for_test(None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sidecar_trace_is_applied_automatically_and_absence_stays_static() {
    crate::win16_api::clear_auto_trace_for_test();
    crate::annotations::clear_trace_overlays_for_test();
    let base = std::env::temp_dir().join(format!("zword-ne-auto-trace-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let app_dir = base.join("app");
    let store = base.join("store");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::create_dir_all(&store).unwrap();

    let app_path = app_dir.join("APP.EXE");
    std::fs::write(&app_path, win16_catalog_module("AUTODLL", 7, &[])).unwrap();
    // A DLL whose export name is static, but whose body (`jmp ax`) has no
    // static ABI summary, so the trace supplies the argument bytes.
    std::fs::write(
        app_dir.join("AUTODLL.DLL"),
        crate::win16_api::tests::ne_dll_with_exports(&[(7, "AutoCreate", &[0xff, 0xe0, 0xcb])]),
    )
    .unwrap();
    let binary_id = crate::store::hash_file(&app_path).unwrap();
    let trace = serde_json::json!({
        "format": crate::ne_trace::TRACE_FORMAT,
        "version": crate::ne_trace::TRACE_VERSION,
        "binary_id": binary_id,
        "module": "APP.EXE",
        "provenance": { "collector": "dosbox-x", "guest": "windows-98" },
        "coverage": { "instructions": 20, "partial": false },
        "events": [
            { "kind": "call", "at": "0x10000", "target": { "import": "AUTODLL.7" },
              "far": true, "sp_before": 0x8ef0, "sp_after": 0x8eea },
            { "kind": "interrupt", "at": "0x10003", "vector": "0x21", "ah": "0x09" },
            { "kind": "call", "at": "0x10010", "target": "0x10018",
              "far": true, "indirect": true, "sp_before": 0x8ef0, "sp_after": 0x8ef0 }
        ]
    });
    std::fs::write(
        app_dir.join(format!("APP.EXE{}", crate::ne_trace::SIDECAR_SUFFIX)),
        trace.to_string(),
    )
    .unwrap();

    let target =
        crate::onecall::resolve_cli_target(&store, app_path.to_str().unwrap(), 1 << 20).unwrap();
    assert_eq!(target.binary_id, binary_id);

    // The sidecar's annotations are visible read-only; the store revision
    // stays 0 because nothing was written to the annotation log.
    let set = crate::annotations::load(&store, &binary_id).unwrap();
    assert_eq!(set.revision(), 0);
    assert_eq!(
        set.get(
            crate::annotations::ADDRESS_COMMENT,
            &crate::annotations::address_key(0x10003)
        )
        .and_then(|entry| entry.value.as_str()),
        Some("/* trace: int 0x21 ah=0x09 */")
    );
    assert!(
        set.get(
            crate::annotations::FUNCTION_DEFINITION,
            &crate::annotations::address_key(0x10018)
        )
        .is_some()
    );
    assert_eq!(crate::annotations::revision(&store, &binary_id).unwrap(), 0);

    // The trace catalog supplies the two popped argument bytes; the sibling
    // DLL still supplies the export name.
    let snapshot = crate::store::open_snapshot(&store, &binary_id).unwrap();
    let image = Image::open(&snapshot).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_CALLEE_PRESERVES_IR_SCHEMA_VERSION,
    );
    assert!(
        ir.blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .any(|instruction| instruction.effects.iter().any(|effect| matches!(
                effect,
                Effect::AbiCall {
                    convention: crate::ir::CallConvention::X86_16(conv),
                    ..
                } if conv.callee_pops == 2
                    && conv.stack_slots == Some(1)
                    && conv.basis == crate::ir::X86_16Basis::Win16Api
            ))),
        "{:?}",
        ir.blocks
    );
    let listing = decompiled(&graph);
    assert!(listing.contains("AutoCreate("), "{listing}");

    // Without a sidecar trace the same shape stays on the static path.
    let plain_dir = base.join("plain");
    std::fs::create_dir_all(&plain_dir).unwrap();
    let plain = plain_dir.join("PLAIN.EXE");
    std::fs::write(&plain, win16_catalog_module("PLAINLIB", 7, &[])).unwrap();
    let image = Image::open(&plain).unwrap();
    let graph = crate::analysis::analyze_function(
        &image,
        0x1_0000,
        Limits {
            max_instructions: 100,
            max_blocks: 20,
        },
    )
    .unwrap();
    let ir = crate::ir::lift_function_for_schema(
        &graph,
        crate::ir::X86_16_CALLEE_PRESERVES_IR_SCHEMA_VERSION,
    );
    assert!(
        ir.blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .any(|instruction| instruction.effects.iter().any(|effect| matches!(
                effect,
                Effect::AbiCall {
                    convention: crate::ir::CallConvention::X86_16(conv),
                    ..
                } if conv.callee_pops == 0 && conv.basis == crate::ir::X86_16Basis::Assumed
            ))),
        "{:?}",
        ir.blocks
    );
    assert!(decompiled(&graph).contains("PLAINLIB_ordinal_7("));

    crate::win16_api::clear_auto_trace_for_test();
    crate::annotations::clear_trace_overlays_for_test();
    let _ = std::fs::remove_dir_all(&base);
}
