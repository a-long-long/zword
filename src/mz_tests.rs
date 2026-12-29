//! DOS programs built from bytes: the header, the inferred segments, damaged
//! and hostile files, the control flow only DOS explains, and what the
//! pseudocode says where something is not known.

use super::*;
use crate::{
    analysis::{AnalysisStatus, FunctionGraph, InstructionRecord, Limits, analyze_function},
    decompile::{Decompilation, DecompilationStatus, pipeline},
    discovery::{CandidateConfidence, CandidateEvidence, DiscoveryLimits, discover},
    image::Image,
    ir::{Effect, InstructionIr, Location, Value, lift_function},
};
use std::{io::Cursor, path::Path, sync::Arc};

/// The address of the first byte of a program's load image.
const CODE: u64 = 0x1000_0000;

/// A DOS program to be written as a file. Positions are `(segment, offset)`.
#[derive(Clone)]
pub(crate) struct Dos {
    pub image: Vec<u8>,
    pub relocations: Vec<(u16, u16)>,
    pub entry: (u16, u16),
    pub stack: (u16, u16),
    /// Paragraphs of memory after the load image.
    pub extra: u16,
}

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

impl Dos {
    /// One segment that starts with `code` and also holds the stack. Each of
    /// `words` is the place of a segment word a relocation patches.
    fn new(code: &[u8], words: &[u16]) -> Self {
        let mut image = code.to_vec();
        image.resize(code.len().next_multiple_of(16), 0);
        Self {
            image,
            relocations: words.iter().map(|&place| (0, place)).collect(),
            entry: (0, 0),
            stack: (0, 0x200),
            extra: 0x20,
        }
    }

    /// Append `bytes` as the next segment, on a paragraph; its paragraph.
    fn segment(&mut self, bytes: &[u8]) -> u16 {
        let paragraph = (self.image.len() / 16) as u16;
        self.image.extend_from_slice(bytes);
        self.image.resize(self.image.len().next_multiple_of(16), 0);
        paragraph
    }

    pub(crate) fn file(&self) -> Vec<u8> {
        let header = (HEADER_BYTES + 4 * self.relocations.len()).next_multiple_of(16);
        let length = header + self.image.len();
        let mut file = vec![0; header];
        file[..2].copy_from_slice(b"MZ");
        for (at, value) in [
            (0x02, length % 512),
            (0x04, length.div_ceil(512)),
            (0x06, self.relocations.len()),
            (0x08, header / 16),
            (0x0a, self.extra.into()),
            (0x0c, 0xffff),
            (0x0e, self.stack.0.into()),
            (0x10, self.stack.1.into()),
            (0x14, self.entry.1.into()),
            (0x16, self.entry.0.into()),
            (0x18, HEADER_BYTES),
        ] {
            put16(&mut file, at, value as u16);
        }
        for (index, &(segment, offset)) in self.relocations.iter().enumerate() {
            put16(&mut file, HEADER_BYTES + 4 * index, offset);
            put16(&mut file, HEADER_BYTES + 4 * index + 2, segment);
        }
        file.extend_from_slice(&self.image);
        file
    }

    fn open(&self) -> Image {
        open(&self.file()).unwrap()
    }
}

/// Four segments: the entry's code, a function only a far call leads to,
/// data that a stored segment word names, and the stack.
///
/// ```text
/// 0000:0000  mov ax, 0003; mov ds, ax; call far 0002:0000; call 0014
/// 0000:000d  mov ax, 4c00; int 21h
/// 0000:0014  mov ah, 9; mov dx, 0; int 21h; ret
/// 0002:0000  push bp; mov bp, sp; mov ax, [bp+6]; pop bp; retf
/// 0003:0000  "Hello, DOS$"
/// ```
pub(crate) fn sample() -> Dos {
    let mut program = Dos::new(
        &[
            0xb8, 0x03, 0x00, 0x8e, 0xd8, // mov ax, 3; mov ds, ax
            0x9a, 0x00, 0x00, 0x02, 0x00, // call far 2:0
            0xe8, 0x07, 0x00, // call 14
            0xb8, 0x00, 0x4c, 0xcd, 0x21, // mov ax, 4c00; int 21h
            0x90, 0x90, //
            0xb4, 0x09, 0xba, 0x00, 0x00, 0xcd, 0x21, 0xc3,
        ],
        &[1, 8],
    );
    assert_eq!(
        program.segment(&[0x55, 0x8b, 0xec, 0x8b, 0x46, 0x06, 0x5d, 0xcb]),
        2
    );
    assert_eq!(program.segment(b"Hello, DOS$"), 3);
    program.stack = (4, 0x100);
    program.extra = 0x10;
    program
}

fn open(file: &[u8]) -> Result<Image> {
    Image::open_snapshot_bytes(Path::new("program.exe"), Arc::from(file.to_vec()))
}

fn probed(file: &[u8]) -> Option<Header> {
    probe(&mut Cursor::new(file)).unwrap()
}

fn graph(image: &Image, address: u64) -> FunctionGraph {
    let limits = Limits {
        max_instructions: 1000,
        max_blocks: 100,
    };
    analyze_function(image, address, limits).unwrap()
}

fn records(graph: &FunctionGraph) -> impl Iterator<Item = &InstructionRecord> {
    graph.blocks.iter().flat_map(|block| &block.instructions)
}

/// What the graph says control does at `address`, if it reaches it.
fn flow(graph: &FunctionGraph, address: u64) -> Option<&str> {
    records(graph)
        .find(|record| record.address == address)
        .map(|record| record.flow.as_str())
}

fn warned(graph: &FunctionGraph, text: &str) -> bool {
    graph.warnings.iter().any(|warning| warning.contains(text))
}

fn decompiled(graph: &FunctionGraph) -> Decompilation {
    pipeline::run(graph, &pipeline::Context::current()).decompilation
}

fn text(graph: &FunctionGraph) -> String {
    let lines = decompiled(graph).lines;
    let lines: Vec<_> = lines.iter().map(|line| line.text.as_str()).collect();
    lines.join("\n")
}

fn lifted(graph: &FunctionGraph, address: u64) -> InstructionIr {
    lift_function(graph)
        .blocks
        .into_iter()
        .flat_map(|block| block.instructions)
        .find(|instruction| instruction.address == address)
        .unwrap()
}

fn report(image: &Image) -> DosProgram {
    image.mz().unwrap().report(0, 1 << 16)
}

fn noted(image: &Image, text: &str) -> bool {
    image
        .mz()
        .unwrap()
        .notes
        .iter()
        .any(|note| note.contains(text))
}

#[test]
fn segments_are_inferred_from_the_words_that_name_them() {
    let image = sample().open();
    assert_eq!(image.info.format, "mz");
    assert_eq!(image.info.architecture, "x86_16");
    assert_eq!(image.info.entry, Some(CODE));
    let report = report(&image);
    let rows: Vec<_> = report
        .segments
        .iter()
        .map(|segment| {
            (
                segment.paragraph.as_str(),
                segment.address,
                segment.role,
                segment.bytes_in_file,
                segment.bytes_in_memory,
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("0x0000", 0x1000_0000, "code", 0x20, 0x20),
            ("0x0002", 0x1002_0000, "code", 0x10, 0x10),
            ("0x0003", 0x1003_0000, "data", 0x10, 0x10),
            ("0x0004", 0x1004_0000, "data", 0, 0x100),
        ]
    );
    for (segment, basis) in report.segments.iter().zip([
        "the header's entry",
        "the far call or jump at 0x10000005 leads there",
        "the relocated word at 0x1 of the load image names it",
        "the header's stack",
    ]) {
        assert!(segment.basis.contains(basis), "{}", segment.basis);
    }
    assert_eq!((report.code_segments, report.data_segments), (2, 2));
    assert_eq!(report.segments_are, "inferred");
    assert_eq!(report.load_paragraph, "0x1000");
    assert!(report.load_paragraph_basis.starts_with("chosen by zword"));
    assert!(noted(&image, "1 segments are only named by a stored"));
    // The layout every other reader sees says it too.
    for (segment, row) in image.info.segments.iter().zip(&report.segments) {
        assert!(segment.name.as_deref().unwrap().ends_with("(inferred)"));
        assert_eq!(segment.executable, row.role == "code");
    }
    assert!(
        image
            .dyld_warnings()
            .iter()
            .any(|warning| warning.contains("declares no segments")
                && warning.contains("Paragraph 0x1000 is zword's choice"))
    );
}

#[test]
fn a_header_is_a_dos_program_only_without_a_newer_format() {
    let file = sample().file();
    let header = probed(&file).unwrap();
    assert_eq!(
        (header.image_offset, header.declared, header.relocations),
        (0x30, 0x40, 2)
    );
    for (at, value) in [
        (0, 0x4d5a),  // "ZM"
        (2, 512),     // more bytes in the last page than a page has
        (4, 0),       // no page
        (8, 1),       // the header ends inside its fixed part
        (8, 0x40),    // the header ends after the file
        (8, 0xffff),  //
        (0x18, 0x40), // a newer header is announced, and none is there
    ] {
        let mut file = file.clone();
        put16(&mut file, 0x3c, 0x70);
        put16(&mut file, at, value);
        assert!(probed(&file).is_none(), "{at:#x} = {value:#x}");
    }
    for length in [0, 1, 0x1b, 0x1c, 0x2f, 0x30] {
        assert!(probed(&file[..length]).is_none(), "{length:#x}");
    }
    assert!(probed(&file[..0x31]).is_some());
    // The same header with a newer one after it, and with other bytes there.
    for (signature, dos) in [
        (b"PE\0\0", false),
        (b"NE\0\0", false),
        (b"LE\0\0", false),
        (b"LX\0\0", false),
        (b"XX\0\0", true),
    ] {
        let mut file = file.clone();
        let at = file.len() as u16;
        put16(&mut file, 0x3c, at);
        put16(&mut file, 0x3e, 0);
        file.extend_from_slice(signature);
        assert_eq!(probed(&file).is_some(), dos, "{signature:?}");
    }
    // A table at 0x40 announces nothing when no offset is stored.
    let mut late = file.clone();
    put16(&mut late, 0x18, 0x40);
    late[0x3c..0x40].fill(0);
    assert!(probed(&late).is_some());
}

#[test]
fn inspect_shows_the_segments_in_pages() {
    use crate::{
        artifact::{ArtifactKind, inspect_page},
        strings::fixtures,
    };
    let scratch = fixtures::Scratch::new("mz-inspect");
    let path = fixtures::write(&scratch.0, &sample().file());
    let first = inspect_page(&path, 0, 3).unwrap();
    assert_eq!(first.kind, ArtifactKind::Mz);
    let program = first.dos_program.unwrap();
    assert_eq!((program.segments.len(), program.next_offset), (3, Some(3)));
    let last = inspect_page(&path, 3, 3).unwrap().dos_program.unwrap();
    assert_eq!((last.segments.len(), last.next_offset), (1, None));
    let past = inspect_page(&path, 9, 3).unwrap().dos_program.unwrap();
    assert_eq!((past.segments.len(), past.next_offset), (0, None));

    // A load image DOS could not place is named, not opened.
    let mut large = sample().file();
    put16(&mut large, 4, 0xffff);
    let path = fixtures::write(&scratch.0, &large);
    let info = inspect_page(&path, 0, 3).unwrap();
    assert_eq!(info.kind, ArtifactKind::Mz);
    let status = info.image_status.unwrap();
    assert_eq!(status.status, "unsupported");
    assert!(status.reason.contains("below 1 MiB"), "{}", status.reason);
}

#[test]
fn damaged_headers_keep_what_the_file_holds() {
    let sample = sample();
    // Relocations outside the load image. The second one wraps to the first
    // byte of the program, next to the word at 1.
    let mut wild = sample.clone();
    wild.relocations.extend([(0xf000, 0xfff0), (0xffff, 0x10)]);
    let image = wild.open();
    assert!(noted(&image, "1 relocation items name a place outside"));
    assert!(noted(&image, "2 relocation items patch bytes that another"));
    // What the two items make of the word is not known, so it names nothing.
    assert!(
        !report(&image)
            .segments
            .iter()
            .any(|s| s.paragraph == "0x0003")
    );
    let entry = graph(&image, CODE);
    assert!(text(&entry).contains("not one whole 16-bit constant"));

    // The same item twice.
    let mut twice = sample.clone();
    twice.relocations.push((0, 8));
    let image = twice.open();
    assert!(noted(&image, "2 relocation items patch bytes that another"));
    assert_eq!(report(&image).code_segments, 1);

    // More items than the file has room for.
    let mut file = sample.file();
    put16(&mut file, 6, 0xffff);
    let image = open(&file).unwrap();
    assert!(noted(&image, "65514 of 65535 relocation items lie past"));

    // A load image that is cut off, and one with bytes after it.
    let file = sample.file();
    let image = open(&file[..file.len() - 16]).unwrap();
    assert!(noted(
        &image,
        "the file ends 16 bytes before the load image"
    ));
    let data = &report(&image).segments[2];
    assert_eq!((data.bytes_in_file, data.bytes_in_memory), (0, 16));
    let image = open(&[&file[..], b"extra"].concat()).unwrap();
    assert!(noted(&image, "5 bytes follow the load image"));
    assert_eq!(report(&image).bytes_after_load_image, 5);

    // An entry outside the load image: in a segment that is there, in one
    // the program only has memory for, and in none.
    for entry in [(0, 0x5000), (4, 0), (0x7000, 0), (0xf000, 0), (0xffff, 0)] {
        let mut lost = sample.clone();
        lost.entry = entry;
        let image = lost.open();
        assert_eq!(image.info.entry, None, "{entry:x?}");
        assert!(noted(&image, "no code is known"), "{entry:x?}");
        assert_eq!(report(&image).code_segments, 0, "{entry:x?}");
        let found = discover(&image, DiscoveryLimits::default());
        assert!(found.candidates.is_empty(), "{entry:x?}");
    }
}

#[test]
fn a_segment_near_the_top_wraps_to_before_the_load_image() {
    // CS = SS = fff0, IP = 100: how a former .COM file starts at the first
    // byte of its load image.
    let mut program = Dos::new(&[0xb8, 0x00, 0x4c, 0xcd, 0x21], &[]);
    program.entry = (0xfff0, 0x100);
    program.stack = (0xfff0, 0xfffe);
    let image = program.open();
    assert_eq!(image.info.entry, Some(0x0ff0_0100));
    let segments = report(&image).segments;
    assert_eq!(segments.len(), 1);
    assert_eq!(segments[0].address, 0x0ff0_0100);
    assert_eq!((segments[0].role, segments[0].bytes_in_file), ("code", 16));
    let graph = graph(&image, 0x0ff0_0100);
    assert_eq!(flow(&graph, 0x0ff0_0103), Some("trap"));
}

#[test]
fn segments_that_overlap_map_the_shared_bytes_twice() {
    // The entry's code runs on into the paragraph where the segment of the
    // relocated word starts.
    let mut code = vec![0xba, 0x01, 0x00];
    code.resize(15, 0x90);
    code.extend([0xb8, 0x00, 0x4c, 0xcd, 0x21]);
    let image = Dos::new(&code, &[1]).open();
    let segments = report(&image).segments;
    assert_eq!(segments.len(), 2);
    assert_eq!(segments[0].bytes_in_file, 20);
    assert_eq!(segments[0].bytes_shared_with_next, Some(4));
    assert_eq!((segments[1].role, segments[1].bytes_in_file), ("data", 16));
    let graph = graph(&image, CODE);
    assert_eq!(flow(&graph, CODE + 0x12), Some("trap"));
}

#[test]
fn code_that_runs_on_through_every_segment_is_bounded_by_the_file() {
    // Each far call leads into the same slide of `nop`s, one paragraph after
    // the last, and every one of them runs on to the end of the file.
    const CALLS: u16 = 500;
    let mut code = Vec::new();
    let mut words = Vec::new();
    for index in 0..CALLS {
        words.push(code.len() as u16 + 3);
        code.extend([0x9a, 0, 0]);
        code.extend((0x100 + index).to_le_bytes());
    }
    code.extend([0xcd, 0x20]);
    code.resize(0x8000, 0x90);
    let image = Dos::new(&code, &words).open();
    let report = report(&image);
    assert_eq!(report.code_segments, usize::from(CALLS) + 1);
    let mapped: usize = report
        .segments
        .iter()
        .map(|segment| segment.bytes_in_file as usize)
        .sum();
    assert!(mapped <= 2 * code.len() + 16 * report.segments.len());
    assert!(noted(&image, "run on into the bytes of later segments"));
}

#[test]
fn an_exit_needs_an_ah_that_is_known_on_every_path() {
    let far = |nops: usize| {
        let mut code = vec![0xb4, 0x4c];
        code.resize(2 + nops, 0x90);
        code.extend([0xcd, 0x21, 0xc3]);
        code
    };
    let (near_enough, too_far) = (far(62), far(63));
    for (code, at, expected, warning) in [
        // mov ah, 4c / xor ax, ax / mov ax, 3100
        (
            &[0xb4, 0x4c, 0xcd, 0x21, 0xc3][..],
            2,
            "trap",
            "the AH set at 0x10000000 ends",
        ),
        (
            &[0x31, 0xc0, 0xcd, 0x21, 0xc3],
            2,
            "trap",
            "the AH set at 0x10000000 ends",
        ),
        (
            &[0xb8, 0x00, 0x31, 0xcd, 0x21, 0xc3],
            3,
            "trap",
            "the AH set at 0x10000000 ends",
        ),
        (&near_enough, 64, "trap", "the AH set at 0x10000000 ends"),
        (&too_far, 65, "next", AH_UNKNOWN),
        // A service that comes back.
        (&[0xb4, 0x09, 0xcd, 0x21, 0xc3], 2, "next", ""),
        // AH is written again: mov ah, al; a call; a pop.
        (
            &[0xb4, 0x4c, 0x88, 0xc4, 0xcd, 0x21, 0xc3],
            4,
            "next",
            AH_UNKNOWN,
        ),
        (
            &[0xb4, 0x4c, 0xe8, 0x02, 0x00, 0xcd, 0x21, 0xc3],
            5,
            "next",
            AH_UNKNOWN,
        ),
        (&[0xb4, 0x4c, 0x58, 0xcd, 0x21, 0xc3], 3, "next", AH_UNKNOWN),
        // AL alone does not matter.
        (
            &[0xb4, 0x4c, 0xb0, 0x01, 0xcd, 0x21, 0xc3],
            4,
            "trap",
            "the AH set at 0x10000000 ends",
        ),
        // Vectors that need no AH.
        (&[0xcd, 0x20, 0xc3], 0, "trap", "does not come back"),
        (&[0xcd, 0x27, 0xc3], 0, "trap", "does not come back"),
        (&[0xcd, 0x10, 0xc3], 0, "next", ""),
        (&[0xcd, 0x2f, 0xc3], 0, "next", ""),
    ] {
        let graph = graph(&Dos::new(code, &[]).open(), CODE);
        assert_eq!(flow(&graph, CODE + at), Some(expected), "{code:x?}");
        assert_eq!(
            flow(&graph, CODE + at + 2).is_some(),
            expected == "next",
            "{code:x?}"
        );
        assert_eq!(graph.warnings.is_empty(), warning.is_empty(), "{code:x?}");
        assert!(warning.is_empty() || warned(&graph, warning), "{code:x?}");
        let unknown = warning == AH_UNKNOWN;
        assert_eq!(
            graph.status == AnalysisStatus::Partial,
            unknown,
            "{code:x?}"
        );
        let text = text(&graph);
        assert_eq!(text.contains(AH_UNKNOWN), unknown, "{code:x?}\n{text}");
        let exits = ["_exit(", "_terminate(", "_stay_resident("];
        assert_eq!(
            exits.iter().any(|exit| text.contains(exit)),
            expected == "trap",
            "{code:x?}\n{text}"
        );
    }
}

#[test]
fn a_branch_behind_the_instruction_that_sets_ah_takes_the_exit_back() {
    for (code, interrupt) in [
        // test al, al; je 6; mov ah, 4c; 6: int 21h; ret
        (
            &[0x84, 0xc0, 0x74, 0x02, 0xb4, 0x4c, 0xcd, 0x21, 0xc3][..],
            6,
        ),
        // je 7; mov ah, 4c; 4: int 21h; ret; 7: mov ah, 30; jmp 4
        (
            &[
                0x74, 0x05, 0xb4, 0x4c, 0xcd, 0x21, 0xc3, 0xb4, 0x30, 0xeb, 0xf9,
            ],
            4,
        ),
    ] {
        let image = Dos::new(code, &[]).open();
        let interrupt = CODE + interrupt;
        assert!(image.mz().unwrap().resumed.contains(&interrupt));
        let graph = graph(&image, CODE);
        assert_eq!(flow(&graph, interrupt), Some("next"));
        assert_eq!(flow(&graph, interrupt + 2), Some("return"));
        assert_eq!(graph.status, AnalysisStatus::Partial);
        assert!(warned(&graph, AH_UNKNOWN));
        assert!(text(&graph).contains(AH_UNKNOWN));
    }
}

#[test]
fn far_transfers_lead_somewhere_only_with_a_relocated_segment() {
    // call far 0:0008; ret; nop; nop; 8: ret
    let call = [0x9a, 0x08, 0, 0, 0, 0xc3, 0x90, 0x90, 0xc3];
    let known = graph(&Dos::new(&call, &[3]).open(), CODE);
    assert_eq!(known.call_targets, [CODE + 8]);
    assert_eq!(known.status, AnalysisStatus::Complete);
    let text_of_known = text(&known);
    assert!(text_of_known.contains("sub_10000008"), "{text_of_known}");
    assert!(text_of_known.contains("that the call comes back is assumed"));

    let mut outside = call;
    outside[2] = 0x50;
    for (code, words, reason) in [
        (call, &[][..], "no relocation patches its segment"),
        (
            call,
            &[2][..],
            "change other bytes of this far call than its segment",
        ),
        (
            call,
            &[3, 3][..],
            "change other bytes of this far call than its segment",
        ),
        (outside, &[3][..], "which is outside its load image"),
    ] {
        let graph = graph(&Dos::new(&code, words).open(), CODE);
        assert!(graph.call_targets.is_empty(), "{words:?}");
        assert_eq!(graph.status, AnalysisStatus::Partial, "{words:?}");
        assert_eq!(flow(&graph, CODE), Some("call"), "{words:?}");
        assert_eq!(flow(&graph, CODE + 5), Some("return"), "{words:?}");
        assert!(warned(&graph, reason), "{words:?}: {:?}", graph.warnings);
        let text = text(&graph);
        assert!(text.contains(reason), "{words:?}\n{text}");
    }

    // jmp far 0:0008, with and without its relocation.
    let mut jump = call;
    jump[0] = 0xea;
    let known = graph(&Dos::new(&jump, &[3]).open(), CODE);
    let record = records(&known).next().unwrap();
    assert_eq!(record.flow, "branch");
    assert_eq!(record.successors.as_slice(), [CODE + 8]);
    assert!(warned(
        &known,
        "a far jump whose segment a relocation patches"
    ));
    let unknown = graph(&Dos::new(&jump, &[]).open(), CODE);
    assert_eq!(unknown.instruction_count, 1);
    assert!(text(&unknown).contains("far jump to the absolute address 0000:0008"));
}

#[test]
fn a_call_into_another_segment_makes_code_and_a_stored_pointer_does_not() {
    let function = [0x55, 0x8b, 0xec, 0x5d, 0xcb]; // push bp; ...; retf
    let mut program = Dos::new(&[0x9a, 0, 0, 1, 0, 0xcd, 0x20], &[3]);
    assert_eq!(program.segment(&function), 1);
    let pointed_at = program.segment(&function);
    // A table with the far address of the second function.
    let table = program.segment(&[0, 0, pointed_at as u8, 0]);
    program.relocations.push((table, 2));
    let image = program.open();
    let roles: Vec<_> = report(&image).segments.iter().map(|s| s.role).collect();
    assert_eq!(roles, ["code", "code", "data"]);
    let found = discover(&image, DiscoveryLimits::default());
    let starts: Vec<_> = found.candidates.iter().map(|c| c.address).collect();
    assert_eq!(starts, [CODE, 0x1001_0000]);
    let source = CandidateEvidence::DirectCall { source: CODE };
    assert!(found.candidates[1].evidence.contains(&source));
}

#[test]
fn discovery_follows_jumps_interrupts_and_16_bit_prologues() {
    // int 10h; jmp far 0:0010; ...; 10: int 20h; nop; push bp; mov bp, sp;
    // pop bp; ret
    let mut code = vec![0xcd, 0x10, 0xea, 0x10, 0, 0, 0];
    code.resize(0x10, 0x90);
    code.extend([0xcd, 0x20, 0x90, 0x55, 0x8b, 0xec, 0x5d, 0xc3]);
    let image = Dos::new(&code, &[5]).open();
    let found = discover(&image, DiscoveryLimits::default());
    let starts: Vec<_> = found
        .candidates
        .iter()
        .map(|candidate| (candidate.address, candidate.confidence))
        .collect();
    assert_eq!(
        starts,
        [
            (CODE, CandidateConfidence::ImageEntry),
            (CODE + 0x10, CandidateConfidence::Inferred),
            (CODE + 0x13, CandidateConfidence::Speculative),
        ]
    );
    let source = CandidateEvidence::TailJump { source: CODE + 2 };
    assert!(found.candidates[1].evidence.contains(&source));
}

#[test]
fn a_caller_ends_at_a_call_that_ends_the_program() {
    // call 8; inc ax; inc cx; inc dx; inc bx; ret; 8: call far 1:0; ...
    let mut code = vec![0xe8, 0x05, 0, 0x40, 0x41, 0x42, 0x43, 0xc3];
    code.extend([0x9a, 0, 0, 1, 0, 0x90]);
    let caller = Dos::new(&code, &[0x0b]);
    let assumed = "that the call comes back is assumed";

    // 1:0: je 7; mov ax, 4c01; int 21h; 7: int 20h. Every path exits.
    let mut program = caller.clone();
    program.segment(&[0x74, 0x05, 0xb8, 0x01, 0x4c, 0xcd, 0x21, 0xcd, 0x20]);
    let image = program.open();
    for address in [CODE, CODE + 8] {
        let graph = graph(&image, address);
        assert_eq!(graph.instruction_count, 1, "{address:#x}");
        assert!(
            warned(&graph, "ends the DOS program"),
            "{:?}",
            graph.warnings
        );
        assert!(!text(&graph).contains(assumed), "{address:#x}");
    }

    // The same with a return on one path, and with an interrupt that is not
    // known to end anything: the callers go on, and say that they assume it.
    for last in [&[0xcb][..], &[0xcd, 0x60]] {
        let mut program = caller.clone();
        program.segment(&[&[0x74, 0x05, 0xb8, 0x01, 0x4c, 0xcd, 0x21][..], last].concat());
        let graph = graph(&program.open(), CODE);
        assert_eq!(graph.instruction_count, 6, "{last:x?}");
        assert!(text(&graph).contains(assumed), "{last:x?}");
    }
}

#[test]
fn everything_the_program_does_not_tell_has_its_reason_in_the_text() {
    for (code, words, reason) in [
        (&[0xcf][..], &[][..], "return from an interrupt (iret)"),
        // call far [bx]; call bx
        (&[0xff, 0x1f, 0xc3], &[], "what this call changes is not"),
        (&[0xff, 0xd3, 0xc3], &[], "what this call changes is not"),
        // Ways to jump that look like a return: push ax; ret, push cs; push
        // ax; retf, add sp, 2; ret, and one that writes over the address:
        // push bp; mov bp, sp; mov [bp+2], ax; pop bp; ret
        (&[0x50, 0xc3], &[], "not known to lead to the caller"),
        (&[0x0e, 0x50, 0xcb], &[], "not known to lead to the caller"),
        (
            &[0x83, 0xc4, 0x02, 0xc3],
            &[],
            "not known to lead to the caller",
        ),
        (
            &[0x55, 0x8b, 0xec, 0x89, 0x46, 0x02, 0x5d, 0xc3],
            &[],
            "not known to lead to the caller",
        ),
        // mov sp, ax; ret
        (&[0x8b, 0xe0, 0xc3], &[], "where the stack stands at this"),
        // in al, 60; cli; pushf; popf; daa; fninit; xlatb; mov eax, 1
        (&[0xe4, 0x60, 0xc3], &[], "in: an access to an I/O port"),
        (&[0xfa, 0xc3], &[], "cli: whether interrupts are allowed"),
        (&[0x9c, 0x9d, 0xc3], &[], "pushf: the flags as one word"),
        (&[0x27, 0xc3], &[], "daa: decimal arithmetic"),
        (&[0xdb, 0xe3, 0xc3], &[], "a floating-point instruction"),
        (&[0xd7, 0xc3], &[], "xlatb: this instruction"),
        (
            &[0x66, 0xb8, 1, 0, 0, 0, 0xc3],
            &[],
            "a 32-bit register in 16-bit code",
        ),
        (&[0xff, 0x2f], &[], "far jump through a stored pointer"),
        // jmp bx; jmp cs:[bx+10]
        (&[0xff, 0xe3], &[], "where this jump leads is not known"),
        (
            &[0x2e, 0xff, 0xa7, 0x10, 0],
            &[],
            "where this jump leads is not known",
        ),
        // mov ds, ax; pop es; les bx, [10]; mov ss, ax
        (&[0x8e, 0xd8, 0xc3], &[], "DS is loaded here"),
        (&[0x07, 0xc3], &[], "ES is loaded here"),
        (&[0xc4, 0x1e, 0x10, 0, 0xc3], &[], "ES is loaded here"),
        (&[0x8e, 0xd0, 0xc3], &[], "SS is loaded here"),
        (
            &[0xcd, 0x34, 0x06, 0xc3],
            &[],
            "stands for a floating-point instruction",
        ),
        (&[0xcd, 0x3f, 0x01, 0x00], &[], "calls the overlay manager"),
        (
            &[0xcd, 0x60, 0xc3],
            &[],
            "int 60h is no DOS or BIOS service zword knows",
        ),
        (
            &[0xb4, 0x09, 0xcd, 0x21, 0xc3],
            &[],
            "what int 21h changes is not modeled",
        ),
        (
            &[0xe8, 0x00, 0x00, 0xc3],
            &[1],
            "changes the bytes of this jump, call or interrupt",
        ),
        // mov ax, 0 with a relocated constant; mov ax, [0] with a relocated
        // displacement
        (&[0xb8, 0, 0, 0xc3], &[1], "which zword chose"),
        (&[0xa1, 0, 0, 0xc3], &[1], "not one whole 16-bit constant"),
    ] {
        let image = Dos::new(code, words).open();
        let graph = graph(&image, CODE);
        let text = text(&graph);
        assert!(text.contains(reason), "{code:x?}: {reason}\n{text}");
        assert_ne!(
            decompiled(&graph).status,
            DecompilationStatus::Complete,
            "{code:x?}"
        );
    }
}

#[test]
fn a_relocated_constant_is_the_loaded_segment() {
    let image = sample().open();
    let load = lifted(&graph(&image, CODE), CODE);
    let [
        Effect::Write {
            value: Value::Constant { value, bits: 16 },
            ..
        },
        Effect::BoundedOpaque { reason, .. },
    ] = load.effects.as_slice()
    else {
        panic!("{:?}", load.effects);
    };
    assert_eq!(*value, 0x1003);
    assert_eq!(
        reason,
        "0x1003 is segment 0x3 of the file plus the load paragraph 0x1000, which zword chose"
    );
}

#[test]
fn memory_operands_name_their_segment() {
    // (code, segment, offset or address)
    for (code, segment, absolute) in [
        (&[0xa1, 0x10, 0x00][..], Some("ds"), Some(0x10)),
        (&[0x26, 0xa1, 0x10, 0x00], Some("es"), Some(0x10)),
        // A constant offset in CS is an address of this program.
        (&[0x2e, 0xa1, 0x10, 0x00], None, Some(CODE + 0x10)),
        (&[0x8b, 0x07], Some("ds"), None),
        // The stack has one address space, however it is reached.
        (&[0x8b, 0x46, 0x06], None, None),
        (&[0x36, 0x8b, 0x07], None, None),
    ] {
        let image = Dos::new(&[code, &[0xc3]].concat(), &[]).open();
        let load = lifted(&graph(&image, CODE), CODE);
        let [
            Effect::Write {
                value: Value::Read { location },
                ..
            },
        ] = load.effects.as_slice()
        else {
            panic!("{code:x?}: {:?}", load.effects);
        };
        let Location::Memory { address, bits: 16 } = location.as_ref() else {
            panic!("{code:x?}: {location:?}");
        };
        assert_eq!(address.segment.as_deref(), segment, "{code:x?}");
        assert_eq!(address.absolute, absolute, "{code:x?}");
    }
}

#[test]
fn reads_through_a_segment_register_loaded_between_them_differ() {
    // mov ax, [10]; mov ds, dx; sub ax, [10]; ret, and the same without the
    // load. Through ES, by a pointer: mov ax, es:[bx]; mov es, dx; ...
    for (with, without) in [
        (
            &[0xa1, 0x10, 0, 0x8e, 0xda, 0x2b, 0x06, 0x10, 0, 0xc3][..],
            &[0xa1, 0x10, 0, 0x2b, 0x06, 0x10, 0, 0xc3][..],
        ),
        (
            &[0x26, 0x8b, 0x07, 0x8e, 0xc2, 0x26, 0x2b, 0x07, 0xc3],
            &[0x26, 0x8b, 0x07, 0x26, 0x2b, 0x07, 0xc3],
        ),
    ] {
        // Without the load both reads name one word, through the segment the
        // function was entered with. With it the second does not.
        let text = |code: &[u8]| text(&graph(&Dos::new(code, &[]).open(), CODE));
        let (with, without) = (text(with), text(without));
        assert!(with.contains("unknown_"), "{with}");
        assert!(!without.contains("unknown_"), "{without}");
    }
}

/// The registers behind `code`, run by the evaluator of the IR, and its
/// text, checked against the same run.
fn run(code: &[u8]) -> (crate::decompile::eval::Machine, String) {
    use crate::decompile::{emit, eval};
    let graph = graph(&Dos::new(&[code, &[0xc3]].concat(), &[]).open(), CODE);
    let ir = lift_function(&graph);
    let output = pipeline::run(&graph, &pipeline::Context::current());
    let compared = emit::tests::check_traces("dos", &ir, &output);
    assert_eq!(compared, 6, "{code:x?}");
    emit::tests::check_citations("dos", &output);
    let trace = eval::run_ir(&ir, 1, 64).unwrap();
    (trace.machine, text(&graph))
}

#[test]
fn arithmetic_loops_and_strings_give_what_the_processor_does() {
    type Case<'a> = (&'a [u8], &'a [(&'a str, u128)]);
    let cases: &[Case] = &[
        // mov ax, 1234; mov bx, 5678; mul bx
        (
            &[0xb8, 0x34, 0x12, 0xbb, 0x78, 0x56, 0xf7, 0xe3],
            &[("ax", 0x0060), ("dx", 0x0626)],
        ),
        // mov ax, -2; mov bx, 3; imul bx
        (
            &[0xb8, 0xfe, 0xff, 0xbb, 0x03, 0x00, 0xf7, 0xeb],
            &[("ax", 0xfffa), ("dx", 0xffff)],
        ),
        // mov al, ff; mov bl, ff; mul bl, and mov bl, 2; imul bl
        (&[0xb0, 0xff, 0xb3, 0xff, 0xf6, 0xe3], &[("ax", 0xfe01)]),
        (&[0xb0, 0xff, 0xb3, 0x02, 0xf6, 0xeb], &[("ax", 0xfffe)]),
        // mov dx, 1; mov ax, 86a0; mov bx, 7; div bx
        (
            &[0xba, 1, 0, 0xb8, 0xa0, 0x86, 0xbb, 7, 0, 0xf7, 0xf3],
            &[("ax", 14285), ("dx", 5)],
        ),
        // mov bx, 2; mov ax, -7; cwd; idiv bx, also with a nop between
        (
            &[0xbb, 2, 0, 0xb8, 0xf9, 0xff, 0x99, 0xf7, 0xfb],
            &[("ax", 0xfffd), ("dx", 0xffff)],
        ),
        (
            &[0xbb, 2, 0, 0xb8, 0xf9, 0xff, 0x99, 0x90, 0xf7, 0xfb],
            &[("ax", 0xfffd), ("dx", 0xffff)],
        ),
        // mov ax, 1000; mov bl, 7; div bl, and mov ax, -100; idiv bl
        (&[0xb8, 0xe8, 0x03, 0xb3, 7, 0xf6, 0xf3], &[("ax", 0x068e)]),
        (&[0xb8, 0x9c, 0xff, 0xb3, 7, 0xf6, 0xfb], &[("ax", 0xfef2)]),
        // mov cx, 5; xor ax, ax; inc ax; loop
        (
            &[0xb9, 5, 0, 0x31, 0xc0, 0x40, 0xe2, 0xfd],
            &[("ax", 5), ("cx", 0)],
        ),
        // The same with cmp ax, 3 and loopne, and with test al, 1 and loope
        (
            &[0xb9, 5, 0, 0x31, 0xc0, 0x40, 0x3d, 3, 0, 0xe0, 0xfa],
            &[("ax", 3), ("cx", 2)],
        ),
        (
            &[0xb9, 5, 0, 0x31, 0xc0, 0x40, 0xa8, 1, 0xe1, 0xfb],
            &[("ax", 1), ("cx", 4)],
        ),
        // xor cx, cx; mov ax, 1; jcxz over mov ax, 2
        (
            &[0x31, 0xc9, 0xb8, 1, 0, 0xe3, 3, 0xb8, 2, 0],
            &[("ax", 1), ("cx", 0)],
        ),
        // mov ax, 81; rol al, 1; mov ax, 1; stc; rcr al, 1; mov cl, 3; ror
        (&[0xb8, 0x81, 0, 0xd0, 0xc0], &[("ax", 3)]),
        (&[0xb8, 0x01, 0, 0xf9, 0xd0, 0xd8], &[("ax", 0x80)]),
        (&[0xb8, 0x80, 0, 0xf9, 0xd0, 0xd0], &[("ax", 0x01)]),
        (&[0xb8, 0x10, 0, 0xb1, 3, 0xd3, 0xc8], &[("ax", 2)]),
        // mov word [100], 3; mov cl, 2; shl word [100], cl; mov ax, [100]
        (
            &[
                0xc7, 0x06, 0, 1, 3, 0, 0xb1, 2, 0xd3, 0x26, 0, 1, 0xa1, 0, 1,
            ],
            &[("ax", 12)],
        ),
        // mov word [100], 5; mov ax, 7; xchg ax, [100]; mov bx, [100]
        (
            &[
                0xc7, 0x06, 0, 1, 5, 0, 0xb8, 7, 0, 0x87, 0x06, 0, 1, 0x8b, 0x1e, 0, 1,
            ],
            &[("ax", 5), ("bx", 7)],
        ),
        // mov byte [50], 41; mov si, 50; mov ax, 0; cld; lodsb
        (
            &[
                0xc6, 0x06, 0x50, 0, 0x41, 0xbe, 0x50, 0, 0xb8, 0, 0, 0xfc, 0xac,
            ],
            &[("ax", 0x41), ("si", 0x51)],
        ),
        // mov di, 10; mov ax, 1234; std; stosw; cld; mov bx, es:[10]
        (
            &[
                0xbf, 0x10, 0, 0xb8, 0x34, 0x12, 0xfd, 0xab, 0xfc, 0x26, 0x8b, 0x1e, 0x10, 0,
            ],
            &[("di", 0x0e), ("bx", 0x1234)],
        ),
        // mov di, 10; mov byte es:[di], 5; mov al, 5; cld; scasb; mov ax, 0;
        // jne over mov ax, 1
        (
            &[
                0xbf, 0x10, 0, 0x26, 0xc6, 0x05, 5, 0xb0, 5, 0xfc, 0xae, 0xb8, 0, 0, 0x75, 3, 0xb8,
                1, 0,
            ],
            &[("ax", 1), ("di", 0x11)],
        ),
        // enter 4, 0; mov word [bp-4], 9; mov ax, [bp-4]; leave
        (
            &[
                0xc8, 4, 0, 0, 0xc7, 0x46, 0xfc, 9, 0, 0x8b, 0x46, 0xfc, 0xc9,
            ],
            &[("ax", 9)],
        ),
    ];
    let mut wrong = Vec::new();
    for (code, expected) in cases {
        let (machine, text) = run(code);
        for (register, value) in *expected {
            let found = machine.register(&format!("dos_{register}"));
            if found != Some(*value) {
                wrong.push(format!("{code:x?} {register} {found:x?}\n{text}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

#[test]
fn a_division_reads_as_one() {
    // push bp; mov bp, sp; mov ax, [bp+4]; cwd; idiv word [bp+6]; pop bp; ret
    let code = [
        0x55, 0x8b, 0xec, 0x8b, 0x46, 4, 0x99, 0xf7, 0x7e, 6, 0x5d, 0xc3,
    ];
    let text = text(&graph(&Dos::new(&code, &[]).open(), CODE));
    assert!(text.contains(" / "), "{text}");
    assert!(!text.contains("mips"), "{text}");
    assert!(!text.contains(" == 0 "), "{text}");
}

#[test]
fn a_return_says_what_it_leaves() {
    use DecompilationStatus::{Complete, Partial};
    let shown = |code: &[u8]| reasoned(&graph(&Dos::new(code, &[]).open(), CODE));
    let mut wrong = Vec::new();
    // A near and a far function that add their arguments, and one that
    // takes them off the stack.
    for (last, first) in [(&[0xc3][..], 4), (&[0xcb], 6), (&[0xca, 4, 0], 6)] {
        let code = [
            &[
                0x55,
                0x8b,
                0xec,
                0x8b,
                0x46,
                first,
                0x03,
                0x46,
                first + 2,
                0x5d,
            ],
            last,
        ]
        .concat();
        let (status, text) = shown(&code);
        if status != Complete || !text.contains("return ") || text.contains("left for") {
            wrong.push(format!("{last:x?} {status:?}\n{text}"));
        }
    }
    for (code, status, reason) in [
        // mov ax, 1
        (&[0xb8, 1, 0, 0xc3][..], Complete, "return 1"),
        // push si; mov si, 1; mov ax, si; pop si
        (
            &[0x56, 0xbe, 1, 0, 0x8b, 0xc6, 0x5e, 0xc3],
            Complete,
            "return 1",
        ),
        // mov dx, 5; mov si, 6
        (&[0xba, 5, 0, 0xc3], Partial, "dx = 5"),
        (&[0xbe, 6, 0, 0xcb], Partial, "si = 6"),
        // push si; push di; pop si; pop di: they change places
        (&[0x56, 0x57, 0x5e, 0x5f, 0xc3], Partial, "left for the"),
        // stc; clc; cmp ax, 1; std
        (&[0xf9, 0xc3], Partial, "reach the return unread"),
        (&[0xf8, 0xc3], Partial, "reach the return unread"),
        (&[0x3d, 1, 0, 0xc3], Partial, "reach the return unread"),
        (
            &[0xfd, 0xc3],
            Partial,
            "the direction flag is or may be set",
        ),
        // test ax, ax; jne over mov ax, 1; std; cld
        (
            &[0x85, 0xc0, 0x75, 3, 0xb8, 1, 0, 0xc3],
            Partial,
            "ax = v1: left for the caller",
        ),
        (&[0xfd, 0xfc, 0xb8, 1, 0, 0xc3], Complete, "return 1"),
    ] {
        let (found, text) = shown(code);
        if found != status || !text.contains(reason) {
            wrong.push(format!("{code:x?} {found:?}: {reason}\n{text}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// A function with a result says at each return what is in AX there; one that
/// leaves AX as received on every path has none.
#[test]
fn every_return_of_a_function_with_a_result_says_what_ax_holds() {
    use DecompilationStatus::{Complete, Partial};
    let mut wrong = Vec::new();
    for (code, status, expected) in [
        // cmp al, 61h; jb out; cmp al, 7ah; ja out; and al, dfh; ret; out: ret
        (
            &[
                0x3c, 0x61, 0x72, 7, 0x3c, 0x7a, 0x77, 3, 0x24, 0xdf, 0xc3, 0xc3,
            ][..],
            Complete,
            "return ax;",
        ),
        // cmp bx, 1; je other; mov ax, 5; ret; other: call F; ret; F: ret
        (
            &[
                0x83, 0xfb, 1, 0x74, 4, 0xb8, 5, 0, 0xc3, 0xe8, 1, 0, 0xc3, 0xc3,
            ],
            Partial,
            "return unknown_ax_10000009;",
        ),
        // cmp bx, 1; je seven; cmp bx, 2; je out; mov ax, 1; out: ret;
        // seven: mov ax, 7; ret
        (
            &[
                0x83, 0xfb, 1, 0x74, 9, 0x83, 0xfb, 2, 0x74, 3, 0xb8, 1, 0, 0xc3, 0xb8, 7, 0, 0xc3,
            ],
            Complete,
            "if (bx == 2) return ax;",
        ),
        // cmp bx, 1; je out; mov [10h], bx; ret; out: ret
        (
            &[0x83, 0xfb, 1, 0x74, 5, 0x89, 0x1e, 0x10, 0, 0xc3, 0xc3],
            Complete,
            "void sub_10000000(",
        ),
    ] {
        let (found, text) = reasoned(&graph(&Dos::new(code, &[]).open(), CODE));
        let result = !text.contains("void sub_");
        if found != status
            || !text.contains(expected)
            || result && text.contains("return;")
            || text.contains("left for the caller")
            || !result && text.contains("ax")
        {
            wrong.push(format!("{code:x?} {found:?}: {expected}\n{text}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// cmp bx, 1; je out; call F; or ax, ax; out: ret; F: ret. No return shows a
/// result, so what the function may have left in AX is named behind it.
#[test]
fn a_function_without_a_result_names_what_it_left_in_ax() {
    let code = [0x83, 0xfb, 1, 0x74, 5, 0xe8, 3, 0, 0x0b, 0xc0, 0xc3, 0xc3];
    let (status, text) = reasoned(&graph(&Dos::new(&code, &[]).open(), CODE));
    assert_eq!(status, DecompilationStatus::Partial, "{text}");
    assert!(
        text.contains("return; /* ax = v1: left for the caller"),
        "{text}"
    );
}

/// mov cx, bx; xor dx, dx; jcxz out; again: add dx, bx; dec cx; jne again;
/// out: mov ax, dx; ret. DX is named behind the return, so the path around
/// the loop sets the variable the comment reads.
#[test]
fn a_register_named_behind_a_return_is_set_on_its_path() {
    let code = [
        0x8b, 0xcb, 0x31, 0xd2, 0xe3, 5, 0x03, 0xd3, 0x49, 0x75, 0xfb, 0x8b, 0xc2, 0xc3,
    ];
    let (_, text) = reasoned(&graph(&Dos::new(&code, &[]).open(), CODE));
    let returns: Vec<_> = text
        .lines()
        .filter(|line| line.contains("return ") && line.contains("dx = v"))
        .collect();
    assert!(!returns.is_empty(), "{text}");
    for line in returns {
        assert!(line.contains("return v"), "{text}");
    }
}

#[test]
fn a_string_instruction_is_plain_only_in_a_known_direction() {
    for (code, status, expected) in [
        // lodsb; rep movsb; repne scasb; rep stosw; movs through cs
        (&[0xac, 0xc3][..], None, "__lodsb"),
        (&[0xf3, 0xa4, 0xc3], None, "__rep_movsb"),
        (&[0xfc, 0xf3, 0xa4, 0xc3], None, "__rep_movsb"),
        (&[0xf2, 0xae, 0xc3], None, "__repne_scasb"),
        (&[0xf3, 0xa6, 0xc3], None, "__repe_cmpsb"),
        (&[0xf3, 0xab, 0xc3], None, "__rep_stosw"),
        (&[0x2e, 0xa4, 0xc3], None, "__movsb_cs"),
        // push si; mov si, 10; cld; lodsw; pop si
        (
            &[0x56, 0xbe, 0x10, 0, 0xfc, 0xad, 0x5e, 0xc3],
            Some(DecompilationStatus::Complete),
            "return",
        ),
    ] {
        let (found, text) = reasoned(&graph(&Dos::new(code, &[]).open(), CODE));
        assert!(text.contains(expected), "{code:x?}: {expected}\n{text}");
        if let Some(status) = status {
            assert_eq!(found, status, "{text}");
        }
    }
}

#[test]
fn a_dos_service_has_its_name_where_ah_is_proven() {
    for (code, name) in [
        // mov ax, 3d00; int 21h
        (&[0xb8, 0, 0x3d, 0xcd, 0x21, 0xc3][..], "__int_21h_open("),
        (&[0xb4, 0x40, 0xcd, 0x21, 0xc3], "__int_21h_write("),
        // A service zword has no name for, and one with an unknown AH.
        (&[0xb4, 0x44, 0xcd, 0x21, 0xc3], "__int_21h_ah_44h("),
        (&[0xcd, 0x21, 0xc3], "__int_21h("),
        (&[0xb4, 0x4c, 0xcd, 0x21], "__int_21h_exit("),
        (&[0xcd, 0x10, 0xc3], "__int_10h("),
    ] {
        let text = text(&graph(&Dos::new(code, &[]).open(), CODE));
        assert!(text.contains(name), "{code:x?}\n{text}");
    }
    // What DOS documents to come back unchanged is, and what it does not
    // is not: mov bx, 7; mov ah, 3e; int 21h; mov ax, bx, and AH = 48h.
    let after = |ah| {
        let code = [0xbb, 7, 0, 0xb4, ah, 0xcd, 0x21, 0x8b, 0xc3, 0xc3];
        text(&graph(&Dos::new(&code, &[]).open(), CODE))
    };
    // The extended error changes BP too.
    let interrupt = |ah| crate::ir::dos_interrupt_changes(0x21, Some(ah));
    assert!(interrupt(0x59).contains(&"dos_bp") && !interrupt(0x44).contains(&"dos_bp"));
    assert!(after(0x3e).contains("return 7"), "{}", after(0x3e));
    assert!(!after(0x48).contains("return 7"), "{}", after(0x48));
    assert!(!after(0x44).contains("return 7"), "{}", after(0x44));
}

#[test]
fn a_call_moves_the_stack_as_the_function_called_does() {
    // push si; mov si, 7; push ax; push ax; call F; pop si; mov ax, 1; ret
    let caller = |callee: &[u8]| {
        let mut code = vec![0x56, 0xbe, 7, 0, 0x50, 0x50, 0xe8, 5, 0];
        code.extend([0x5e, 0xb8, 1, 0, 0xc3]);
        assert_eq!(code.len(), 14);
        code.extend(callee);
        graph(&Dos::new(&code, &[]).open(), CODE)
    };
    let left = |graph: &FunctionGraph| {
        records(graph)
            .filter_map(crate::ir::dos_return_note)
            .collect::<Vec<_>>()
    };
    // The function takes both words: SI is given back.
    let takes = caller(&[0xc2, 4, 0]);
    assert_eq!(left(&takes), [1]);
    let shown = text(&takes);
    assert!(shown.contains("takes 4 bytes of arguments"), "{shown}");
    assert!(!shown.contains("not known to lead"), "{shown}");
    // It leaves them: SI gets one of them, and the return goes nowhere.
    let leaves = caller(&[0xc3]);
    assert!(text(&leaves).contains("not known to lead to the caller"));
    // Its returns differ: test al, al; je; ret 4; ret
    let differs = caller(&[0x84, 0xc0, 0x74, 3, 0xc2, 4, 0, 0xc3]);
    assert!(text(&differs).contains("where the stack stands at this"));

    // push cs; call F with retf is a far call; without the push it is not.
    let far = [0x0e, 0xe8, 1, 0, 0xc3, 0xcb];
    let shown = text(&graph(&Dos::new(&far, &[]).open(), CODE));
    assert!(shown.contains("takes the CS pushed for it"), "{shown}");
    assert!(!shown.contains("not known to lead"), "{shown}");
    let odd = [0x90, 0xe8, 1, 0, 0xc3, 0xcb];
    let shown = text(&graph(&Dos::new(&odd, &[]).open(), CODE));
    assert!(!shown.contains("takes the CS"), "{shown}");
}

/// What a return says of the stack, where the function moves its return
/// address, overwrites it or may do so.
#[test]
fn a_return_leads_to_the_caller_only_with_the_address_it_was_called_with() {
    use DecompilationStatus::{Complete, Partial};
    let unknown = "not known to lead to the caller";
    let mut wrong = Vec::new();
    for (code, status, expected) in [
        // pop ax; push ax; mov ax, 1; ret
        (&[0x58, 0x50, 0xb8, 1, 0, 0xc3][..], Complete, "return 1;"),
        // pop dx; pop ax; push dx; ret, and with retf: DX is left
        (&[0x5a, 0x58, 0x52, 0xc3], Partial, "left for the caller"),
        (
            &[0x5a, 0x59, 0x58, 0x51, 0x52, 0xcb],
            Partial,
            "left for the caller",
        ),
        // push ax; ret, and push ax; pop sp; ret
        (&[0x50, 0xc3], Partial, unknown),
        (
            &[0x50, 0x5c, 0xc3],
            Partial,
            "where the stack stands at this",
        ),
        // mov bp, sp; mov [bp+0], ax; ret
        (&[0x8b, 0xec, 0x89, 0x46, 0, 0xc3], Partial, unknown),
        // push bx; mov bx, sp; mov word ss:[bx+2], 1234; pop bx; ret
        (
            &[
                0x53, 0x8b, 0xdc, 0x36, 0xc7, 0x47, 2, 0x34, 0x12, 0x5b, 0xc3,
            ],
            Partial,
            "a store into the stack at an address",
        ),
        // test ax, ax; je; ret; retf
        (
            &[0x85, 0xc0, 0x74, 1, 0xc3, 0xcb],
            Partial,
            "near and far returns",
        ),
        // The direction flag, set on one path: test ax, ax; je; std; ret
        (
            &[0x85, 0xc0, 0x74, 1, 0xfd, 0xc3],
            Partial,
            "the direction flag is or may be set",
        ),
        // mov dx, si; mov si, 5; mov si, dx; mov dx, si; ret keeps SI
        (
            &[
                0x57, 0x8b, 0xfe, 0xbe, 5, 0, 0x8b, 0xf7, 0x5f, 0xb8, 1, 0, 0xc3,
            ],
            Complete,
            "return 1;",
        ),
        // call $+3; pop ax; ret: the address of the pop is a plain store
        (&[0xe8, 0, 0, 0x58, 0xc3], Complete, "= 3;"),
        // call $+3 without the pop runs the rest twice
        (&[0xe8, 0, 0, 0x40, 0xc3], Partial, unknown),
        // push sp; pop ax; ret
        (&[0x54, 0x58, 0xc3], Partial, "an 8086 pushes it 2 lower"),
        // cld; lodsb with an address-size prefix goes by ESI
        (&[0xfc, 0x67, 0xac, 0xc3], Partial, "is not modeled"),
        // cld; popfd; lodsb: the direction came off the stack
        (&[0xfc, 0x66, 0x9d, 0xac, 0xc3], Partial, "__lodsb"),
    ] {
        let (found, text) = reasoned(&graph(&Dos::new(code, &[]).open(), CODE));
        if found != status || !text.contains(expected) {
            wrong.push(format!("{code:x?} {found:?}: {expected}\n{text}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// pop dx; pop cx; pop ax; push cx; push dx; retf: CX is read before the
/// store that puts it back, and the text behind the return does not read the
/// memory again.
#[test]
fn what_a_return_names_is_not_read_behind_a_store() {
    let code = [0x5a, 0x59, 0x58, 0x51, 0x52, 0xcb];
    let (_, text) = reasoned(&graph(&Dos::new(&code, &[]).open(), CODE));
    let comment = text.split("/* cx = ").nth(1).expect(&text);
    assert!(comment.starts_with('v'), "{text}");
}

/// cmp cx, 1; je L; call F; jmp J; L: call F; J: mov [10], bx; ret; F: ret
#[test]
fn a_value_one_of_two_calls_left_is_named_after_both() {
    let code = [
        0x83, 0xf9, 0x01, 0x74, 0x05, 0xe8, 0x0a, 0x00, 0xeb, 0x03, 0xe8, 0x05, 0x00, 0x89, 0x1e,
        0x10, 0x00, 0xc3, 0xc3,
    ];
    let (_, text) = reasoned(&graph(&Dos::new(&code, &[]).open(), CODE));
    let name = format!("= unknown_bx_{:x}_or_{:x};", CODE + 5, CODE + 10);
    assert!(text.contains(&name), "{text}");
}

#[test]
fn a_called_function_takes_what_its_stack_shows() {
    // call F; ret; F: ...
    let change = |callee: &[u8]| {
        let code = [&[0xe8, 1, 0, 0xc3], callee].concat();
        let image = Dos::new(&code, &[]).open();
        image.mz().unwrap().call_change(CODE, false)
    };
    // pop dx; pop ax; push dx; ret takes a word itself.
    assert_eq!(change(&[0x5a, 0x58, 0x52, 0xc3]), Some((2, false)));
    // pop dx; push ax; push dx; ret leaves one.
    assert_eq!(change(&[0x5a, 0x50, 0x52, 0xc3]), Some((-2, false)));
    // push ax; ret goes elsewhere.
    assert_eq!(change(&[0x50, 0xc3]), None);
    // push bp; mov bp, sp; sub sp, 4; leave; ret 6
    let framed = [0x55, 0x8b, 0xec, 0x83, 0xec, 4, 0xc9, 0xc2, 6, 0];
    assert_eq!(change(&framed), Some((6, false)));
    // It calls itself: push ax; call F; pop ax; ret
    assert_eq!(
        change(&[0x50, 0xe8, 0xfc, 0xff, 0x58, 0xc3]),
        Some((0, false))
    );
}

/// Almost 1 MiB of near calls, each of another place: every third byte starts
/// a function that runs through the ones behind it.
fn calls_only() -> Dos {
    let mut random = XorShift(0x5eed_0196);
    let mut program = Dos::new(&[], &[]);
    let segments = 14;
    for segment in 0..segments {
        let mut code = Vec::new();
        if segment + 1 < segments {
            code.extend([0x9a, 0, 0, 0, (segment + 1) << 4]);
            program.relocations.push((u16::from(segment) << 12, 3));
        }
        let first = code.len();
        while code.len() + 3 <= 0xfff0 {
            let target = first + random.next() as usize % ((0xfff0 - first) / 3) * 3;
            code.push(0xe8);
            code.extend(
                (target as u16)
                    .wrapping_sub(code.len() as u16 + 2)
                    .to_le_bytes(),
            );
        }
        code.resize(0x1_0000, 0xc3);
        program.segment(&code);
    }
    program
}

#[test]
fn a_function_nothing_calls_starts_with_the_registers_it_saves() {
    let starts = |before: &[u8]| {
        // int 20h; `before`; push bx; push si; push bp; mov bp, sp; pop bp;
        // pop si; pop bx; ret
        let function = [0x53, 0x56, 0x55, 0x8b, 0xec, 0x5d, 0x5e, 0x5b, 0xc3];
        let code = [&[0xcd, 0x20][..], before, &function].concat();
        let image = Dos::new(&code, &[]).open();
        let found = discover(&image, DiscoveryLimits::default()).candidates;
        let found = found.into_iter().map(|found| found.address - CODE);
        found.filter(|&at| at != 0).collect::<Vec<_>>()
    };
    // Behind a near return, a far one, and one that takes arguments.
    assert_eq!(starts(&[0x40, 0xc3]), [4]);
    assert_eq!(starts(&[0x40, 0xcb]), [4]);
    assert_eq!(starts(&[0x40, 0xc2, 4, 0]), [6]);
    // What the pushes belong to is not known.
    assert_eq!(starts(&[0x40, 0x41]), [6]);
}

#[test]
fn a_file_of_nothing_but_calls_ends_in_time() {
    let started = std::time::Instant::now();
    let in_time = || {
        let elapsed = started.elapsed();
        assert!(elapsed < std::time::Duration::from_secs(20), "{elapsed:?}");
    };
    let image = calls_only().open();
    let limits = Limits {
        max_instructions: 4096,
        max_blocks: 4096,
    };
    let graph = analyze_function(&image, CODE, limits).unwrap();
    in_time();
    let (status, text) = reasoned(&graph);
    assert_eq!(status, DecompilationStatus::Partial, "{text}");
    in_time();
    // Its call targets are no list of functions; a sweep of them all would
    // take minutes.
    let found = discover(&image, DiscoveryLimits::default());
    in_time();
    assert_eq!(found.status, crate::discovery::DiscoveryStatus::Partial);
    assert!(found.candidates.len() < 100, "{}", found.candidates.len());
    let warned = |warning: &String| warning.contains("lead to more than 32768");
    assert!(found.warnings.iter().any(warned), "{:?}", found.warnings);
    // What a sweep would ask for in two segments.
    let program = image.mz().unwrap();
    for segment in 0..2 {
        for call in 0..0xfff0 / 3 - 2 {
            program.call_change(CODE + (segment << 28) + 5 + 3 * call, false);
            if call % 256 == 0 {
                in_time();
            }
        }
    }
}

#[test]
fn how_much_is_read_of_a_called_function_depends_on_the_file_alone() {
    // call F; ret; F: nops; ret 2
    let change = |nops: usize, others: usize| {
        let mut code = vec![0xe8, 1, 0, 0xc3];
        code.resize(4 + nops, 0x90);
        code.extend([0xc2, 2, 0]);
        // Calls nothing reaches, each of another place.
        for other in 0..others {
            code.extend([0xe8]);
            code.extend((other as u16 * 2).to_le_bytes());
        }
        let image = Dos::new(&code, &[]).open();
        image.mz().unwrap().call_change(CODE, false)
    };
    assert_eq!(change(1990, 0), Some((2, false)));
    assert_eq!(change(2000, 0), None);
    assert_eq!(change(1990, 8000), None);
    assert_eq!(change(300, 8000), Some((2, false)));
}

#[test]
fn an_entry_at_the_start_of_the_load_image_is_no_packer() {
    // CS:IP is ffff:0010, the first byte.
    let mut program = Dos::new(&[0x90, 0xc3], &[]);
    program.entry = (0xffff, 0x10);
    assert!(open(&program.file()).is_ok());
}

#[test]
fn facts_of_an_instruction_survive_the_graph() {
    use crate::mz_frame::{Return, Target};
    for facts in [
        Facts::default(),
        Facts {
            named: true,
            service: Some(0),
            direction: Some(false),
            sign_in_dx: true,
            call: Some(-2),
            near_to_far: true,
            left: Some(Return {
                kind: Target::Mixed,
                left: 0x7ff,
            }),
        },
        Facts {
            direction: Some(true),
            call: Some(0),
            left: Some(Return::default()),
            ..Facts::default()
        },
    ] {
        assert_eq!(Facts::unpack(facts.pack()), facts);
    }
}

#[test]
fn a_packed_program_is_named_and_not_read() {
    let refused = |file: &[u8]| open(file).err().unwrap().to_string();
    let plain = Dos::new(&[0x90; 0x40], &[1, 5, 9]);
    assert!(open(&plain.file()).is_ok());
    for (mark, packer) in [
        (&b"LZ91"[..], "LZEXE"),
        (b"LZ09", "LZEXE"),
        (b"diet\xf9\x9c", "DIET"),
        (b"\x0f\x01PKLITE Copr.", "PKLITE"),
    ] {
        let mut file = plain.file();
        // The marks lie where the relocation table is.
        put16(&mut file, 6, 0);
        file[HEADER_BYTES..HEADER_BYTES + mark.len().min(10)]
            .copy_from_slice(&mark[..mark.len().min(10)]);
        assert!(refused(&file).contains(packer), "{packer}");
    }
    // UPX has the mark in its unpacker, with its version and the kind of file.
    let mut upx = plain.clone();
    upx.entry = (0, 0x10);
    let marked = |mark: &[u8]| {
        let mut upx = upx.clone();
        upx.image[0x20..0x26].copy_from_slice(mark);
        open(&upx.file())
    };
    let refusal = marked(b"UPX!\x0d\x03").err().unwrap().to_string();
    assert!(refusal.contains("packed with UPX"), "{refusal}");
    // The words of a program about UPX, and a marked file of another kind.
    assert!(marked(b"UPX! i").is_ok());
    assert!(marked(b"UPX!\x0d\x01").is_ok());
    let mut exepack = plain;
    exepack.entry = (0, 0x12);
    exepack.image[0x10..0x12].copy_from_slice(b"RB");
    assert!(refused(&exepack.file()).contains("EXEPACK"));
    exepack.entry = (0, 0x13);
    assert!(open(&exepack.file()).is_ok());
}

#[test]
fn the_stub_of_an_early_djgpp_opens() {
    let mut program = Dos::new(&[0; 0x40], &[]);
    program.image[..8].copy_from_slice(b"go32stub");
    program.entry = (0, 0x10);
    program.image[0x10..0x14].copy_from_slice(&[0xb4, 0x4c, 0xcd, 0x21]);
    let mut file = program.file();
    // Text from 0x18 on, where others have the table and a newer header.
    let mut text = b"\r\nstub.h generated from stub.asm by djasm.".to_vec();
    text.resize(0x200 - 0x18, b' ');
    file.splice(HEADER_BYTES - 4..0x20, text);
    put16(&mut file, 8, 0x20);
    put16(&mut file, 2, 0x40);
    put16(&mut file, 4, 2);
    assert!(probed(&file).is_some());
    file[0x200] = b'G';
    assert!(probed(&file).is_none());
}

#[test]
fn a_string_has_the_address_of_its_segment() {
    use crate::nav_format::{Details, Source, parse};
    let read = |file: &[u8]| parse(&mut Source::from_bytes(file.to_vec())).unwrap();
    let mut file = sample().file();
    let layout = read(&file).unwrap();
    assert!(matches!(layout.details, Details::Dos));
    assert_eq!(layout.format, FORMAT);
    let hello = file.windows(5).position(|bytes| bytes == b"Hello").unwrap() as u64;
    assert!(layout.segments.iter().any(|segment| {
        segment.address == Some(0x1003_0000) && segment.file_offset == hello && !segment.executable
    }));
    // A packed program keeps its file offsets, with the reason.
    put16(&mut file, 6, 0);
    file[HEADER_BYTES..HEADER_BYTES + 4].copy_from_slice(b"LZ91");
    let layout = read(&file).unwrap();
    assert!(layout.segments.is_empty() && layout.warnings[0].contains("LZEXE"));
    // A file of a newer format is none.
    put16(&mut file, 0x18, 0x40);
    put16(&mut file, 0x3c, 0x200);
    assert!(read(&file).is_none());
}

#[test]
fn the_bytes_after_the_load_image_are_named() {
    for (first, what) in [
        (&b"FBOV"[..], "overlays of a Borland compiler"),
        (b"MZ\0\0", "another MZ header, as overlays do"),
        (&[0x4c, 1, 3, 0], "32-bit COFF program for a DOS extender"),
        (b"LE\0\0", "like a program for a DOS extender"),
    ] {
        let image = open(&[&sample().file(), first].concat()).unwrap();
        assert!(noted(&image, what), "{what}");
        assert!(noted(&image, "4 bytes follow the load image"));
    }
    let image = open(&[&sample().file()[..], b"F"].concat()).unwrap();
    assert!(!noted(&image, "the bytes after"));
}

/// The text of the function, with the reasons it is partial for.
fn reasoned(graph: &FunctionGraph) -> (DecompilationStatus, String) {
    let found = decompiled(graph);
    let reasons: Vec<_> = (found.unknowns.iter())
        .map(|unknown| unknown.reason.as_str())
        .collect();
    let text = format!("{}\n// {}", found.text(), reasons.join("\n// "));
    (found.status, text)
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
fn mutated_programs_never_panic_from_the_header_to_pseudocode() {
    let base = sample().file();
    let mut random = XorShift(0x5eed_0131);
    let limits = Limits {
        max_instructions: 200,
        max_blocks: 40,
    };
    let (mut opened, mut decompiled_count) = (0, 0);
    for round in 0..3000 {
        let mut file = base.clone();
        for _ in 0..1 + random.next() % 8 {
            let at = random.next() as usize;
            // The header most of the time, anywhere otherwise.
            let within = if random.next() % 4 == 0 {
                file.len()
            } else {
                0x24
            };
            file[2 + at % (within - 2)] = random.next() as u8;
        }
        if round % 7 == 0 {
            file.truncate(random.next() as usize % file.len());
        }
        let Ok(image) = open(&file) else {
            continue;
        };
        let Some(program) = image.mz() else {
            continue;
        };
        opened += 1;
        // Every segment stays inside its window, the file and the bound.
        let mut mapped = 0;
        for segment in &program.segments {
            assert!(segment.begin <= segment.end && segment.end <= segment.memory_end);
            assert!(segment.memory_end - segment.begin <= 0x1_0000);
            assert!(segment.end as usize <= program.image.len().max(segment.begin as usize));
            mapped += (segment.end - segment.begin) as usize;
        }
        assert!(mapped <= 2 * program.image.len() + 32 * (program.segments.len() + 1));
        let _ = report(&image);
        let _ = discover(&image, DiscoveryLimits::default());
        let starts = image.info.segments.iter().map(|segment| segment.address);
        for start in image.info.entry.into_iter().chain(starts).take(3) {
            if let Ok(graph) = analyze_function(&image, start, limits) {
                let _ = decompiled(&graph);
                decompiled_count += 1;
            }
        }
    }
    assert!(opened > 500, "{opened}");
    assert!(decompiled_count > 500, "{decompiled_count}");
}
