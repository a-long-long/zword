//! The by-kind reader over an original synthetic PE32+ file with sparse
//! sections, independently generated handlers, and an ordinary import table.

use std::collections::BTreeSet;

use super::handler_fixtures::{
    C_THUNK, C_WRAPPER, COOKIE_HANDLER, COOKIE_SLOT, FH4_THUNK, SCOPE_ACTIONS, SCOPE_BEGIN,
    SCOPE_CATCH, SCOPE_CONTINUATION, SCOPE_DATA, SCOPE_END, import_handlers, scope_fh4,
};
use crate::{
    analysis::{
        AnalysisProfile, AnalysisStatus, FunctionGraph, HANDLER_KINDS_IN_CURRENT,
        HANDLER_PROVENANCE_PREFIX, Limits, analyze_function,
        analyze_function_by_handler_kind as by_kind, analyze_function_with_profile,
    },
    image::{Image, PeOwnerEvidence},
};

const BASE: u64 = 0x1_8000_0000;
/// Synthetic import tables, then synthetic unwind records.
const META: u32 = 0x700000;
const UNWIND: u32 = META + 0x1000;
/// (name, RVA, size, raw size, executable, writable)
const SECTIONS: [(&str, u32, u32, u32, bool, bool); 13] = [
    (".text", 0x1f2000, 0x2000, 0x2000, true, false),
    (".text2", 0x5d6000, 0x1000, 0x1000, true, false),
    (".text3", 0x350000, 0x1000, 0x1000, true, false),
    (".text4", 0x344000, 0x1000, 0x1000, true, false),
    (".text5", 0x189000, 0x1000, 0x1000, true, false),
    (".text6", 0x5de000, 0x1000, 0x1000, true, false),
    (".rdata", 0x634000, 0x2000, 0x2000, false, false),
    (".rdata2", 0x6e5000, 0x1000, 0x1000, false, false),
    (".meta", META, 0x2000, 0x2000, false, false),
    (".wtext", 0x710000, 0x1000, 0x200, true, true),
    (".data", 0x72c000, 0x4000, 0x400, false, true),
    (".pdata", 0x740000, 0x1000, 0x400, false, false),
    (".reloc", 0x750000, 0x1000, 0x200, false, false),
];

struct Builder {
    bytes: Vec<u8>,
    raw: Vec<(u32, u32, u32)>,
}

impl Builder {
    fn new() -> Self {
        const OPTIONAL: usize = 0x98;
        const SECTION_TABLE: usize = OPTIONAL + 240;
        let mut raw = Vec::new();
        let mut offset = 0x400_u32;
        for (_, rva, _, size, _, _) in SECTIONS {
            raw.push((rva, size, offset));
            offset += size;
        }
        let mut bytes = vec![0_u8; offset as usize];
        let put16 = |bytes: &mut [u8], at: usize, value: u16| {
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        };
        let put32 = |bytes: &mut [u8], at: usize, value: u32| {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        bytes[..2].copy_from_slice(b"MZ");
        put32(&mut bytes, 0x3c, 0x80);
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        put16(&mut bytes, 0x84, 0x8664);
        put16(&mut bytes, 0x86, SECTIONS.len() as u16);
        put16(&mut bytes, 0x94, 240);
        put16(&mut bytes, 0x96, 0x2022); // executable, large address aware, DLL
        put16(&mut bytes, OPTIONAL, 0x20b);
        bytes[OPTIONAL + 24..OPTIONAL + 32].copy_from_slice(&BASE.to_le_bytes());
        put32(&mut bytes, OPTIONAL + 32, 0x1000);
        put32(&mut bytes, OPTIONAL + 36, 0x200);
        put32(&mut bytes, OPTIONAL + 56, 0x751000);
        put32(&mut bytes, OPTIONAL + 60, 0x400);
        put32(&mut bytes, OPTIONAL + 108, 16);
        for (index, ((name, rva, size, raw_size, executable, writable), (_, _, offset))) in
            SECTIONS.into_iter().zip(&raw).enumerate()
        {
            let header = SECTION_TABLE + 40 * index;
            bytes[header..header + name.len()].copy_from_slice(name.as_bytes());
            put32(&mut bytes, header + 8, size);
            put32(&mut bytes, header + 12, rva);
            put32(&mut bytes, header + 16, raw_size);
            put32(&mut bytes, header + 20, *offset);
            let flags = match (executable, writable) {
                (true, false) => 0x6000_0020_u32,
                (true, true) => 0xe000_0020,
                (false, true) => 0xc000_0040,
                (false, false) => 0x4000_0040,
            };
            put32(&mut bytes, header + 36, flags);
        }
        Self { bytes, raw }
    }

    fn directory(&mut self, index: usize, rva: u32, size: u32) {
        let at = 0x98 + 112 + 8 * index;
        self.bytes[at..at + 4].copy_from_slice(&rva.to_le_bytes());
        self.bytes[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
    }

    fn offset(&self, rva: u32, length: usize) -> usize {
        let (start, _, offset) = *self
            .raw
            .iter()
            .find(|(start, size, _)| rva >= *start && rva + length as u32 <= start + size)
            .unwrap_or_else(|| panic!("0x{rva:x} is outside the fixture's sections"));
        (offset + rva - start) as usize
    }

    fn put(&mut self, rva: u32, data: &[u8]) {
        let at = self.offset(rva, data.len());
        self.bytes[at..at + data.len()].copy_from_slice(data);
    }

    fn words(&mut self, rva: u32, words: &[u32]) {
        let data: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        self.put(rva, &data);
    }

    /// Replace the one occurrence of `old` in the bytes at `rva..rva+length`.
    fn replace(&mut self, rva: u32, length: usize, old: u32, new: u32) {
        let at = self.offset(rva, length);
        let places: Vec<usize> = (at..at + length - 3)
            .filter(|&place| self.bytes[place..place + 4] == old.to_le_bytes())
            .collect();
        assert_eq!(places.len(), 1, "0x{old:x} in the bytes at 0x{rva:x}");
        self.bytes[places[0]..places[0] + 4].copy_from_slice(&new.to_le_bytes());
    }
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// The fixture image. `change` edits it before the unwind rows are sorted
/// into the exception directory.
fn fixture_with(change: impl FnOnce(&mut Builder)) -> Vec<u8> {
    let mut pe = Builder::new();
    let routines = import_handlers();
    for chunk in &routines.code {
        pe.put(chunk.rva as u32, &chunk.bytes);
    }
    pe.put(COOKIE_SLOT as u32, &[0; 8]);
    pe.put(SCOPE_DATA as u32, &scope_fh4());
    for rva in [
        SCOPE_BEGIN,
        SCOPE_CATCH,
        SCOPE_CONTINUATION,
        SCOPE_ACTIONS[1].0,
        SCOPE_ACTIONS[2].0,
    ] {
        pe.put(rva as u32, &[0xc3]);
    }

    // One import descriptor per run of adjacent slots, each with the
    // library fixture assigns to them.
    let mut imports: Vec<_> = routines.imports.iter().collect();
    imports.sort_by_key(|row| row.slot_rva);
    let mut descriptors = 0_u32;
    let mut index = 0;
    while index < imports.len() {
        let first = imports[index];
        let mut count = 1;
        while imports.get(index + count).is_some_and(|row| {
            row.slot_rva == first.slot_rva + 8 * count as u64 && row.library == first.library
        }) {
            count += 1;
        }
        let library = META + 0x800 + 0x40 * index as u32;
        let lookup = META + 0xc00 + 0x10 * index as u32;
        pe.put(library, first.library.as_bytes());
        for (entry, row) in imports[index..index + count].iter().enumerate() {
            let hint_name = META + 0x400 + 0x40 * (index + entry) as u32;
            pe.put(hint_name + 2, row.name.as_bytes());
            pe.words(lookup + 8 * entry as u32, &[hint_name, 0]);
            pe.words(row.slot_rva as u32, &[hint_name, 0]);
        }
        pe.words(
            META + 20 * descriptors,
            &[lookup, 0, 0, library, first.slot_rva as u32],
        );
        descriptors += 1;
        index += count;
    }
    pe.directory(1, META, 20 * (descriptors + 1));

    // Owner bodies and local handlers.
    let bodies: [(u32, &[u8]); 22] = [
        (0x1f2000, &[0x90, 0xc3]),                   // A: nop; ret
        (0x1f2010, &[0x90, 0x90, 0xc3, 0x90, 0xc3]), // B, and its __except body
        (0x1f2020, &[0xc3]),                         // F: a __finally funclet
        (0x1f2030, &[0xc3]),                         // D
        (0x1f2040, &[0xc3]),                         // E
        (0x1f2050, &[0x33, 0xc0, 0xc3]),             // E's handler returns 0
        (0x1f2060, &[0xc3]),                         // G: unwind RVA zero
        (0x1f2068, &[0xc3]),                         // H: unwind RVA unaligned
        (0x1f2070, &[0xc3]),                         // I: unwind record in .data
        (0x1f2078, &[0xc3]),                         // a fragment chained to B
        (0x1f2080, &[0xc3]),                         // a fragment chained to A
        (0x1f2088, &[0xc3]),                         // L
        (0x1f20a0, &[0xb8, 1, 0, 0, 0, 0xc3]),       // L's handler returns 1
        (0x1f20b0, &[0x90, 0x90, 0xc3, 0xc3]),       // M, with its callback inside
        (0x1f20c0, &[0xb8, 1, 0, 0, 0, 0xc3]),       // R's handler, relocated
        (0x1f20d0, &[0xc3]),                         // P
        (0x1f20d8, &[0xc3]),                         // Q
        (0x1f20e0, &[0xc3]),                         // R
        (0x1f20e8, &[0xc3]),                         // S
        (0x1f20f8, &[0xc3]),                         // S's fragment and callback
        (0x1f2100, &[0xc3]),                         // T, its own callback
        (0x710000, &[0xb8, 1, 0, 0, 0, 0xc3]),       // P's handler, writable code
    ];
    for (rva, body) in bodies {
        pe.put(rva, body);
    }

    // Unwind records: version 1 with both handler flags is 0x19, version 1
    // with chained information is 0x21.
    pe.words(UNWIND, &[0x19, COOKIE_HANDLER as u32, 0x20]); // A: __GSHandlerCheck, cookie at +0x20
    pe.words(UNWIND + 0x10, &[0x01]); // no handler
    pe.words(
        UNWIND + 0x20, // B: __GSHandlerCheck_SEH, an __except row, a __finally row, cookie record
        &[
            0x19,
            C_WRAPPER as u32,
            2,
            0x1f2010,
            0x1f2012,
            1,
            0x1f2013,
            0x1f2010,
            0x1f2012,
            0x1f2020,
            0,
            0x23,
        ],
    );
    pe.words(
        UNWIND + 0x60, // D: the __C_specific_handler thunk, one __finally row
        &[0x19, C_THUNK as u32, 1, 0x1f2030, 0x1f2031, 0x1f2020, 0],
    );
    pe.words(UNWIND + 0x90, &[0x19, 0x1f2050, 0]); // E
    pe.words(UNWIND + 0xa0, &[0x19, 0x1f20a0, 0]); // L
    pe.words(
        UNWIND + 0xb0, // M: a __finally row whose callback is inside the owner
        &[0x19, C_THUNK as u32, 1, 0x1f20b0, 0x1f20b2, 0x1f20b2, 0],
    );
    pe.words(UNWIND + 0xe0, &[0x21, 0x1f2010, 0x1f2015, UNWIND + 0x20]);
    pe.words(UNWIND + 0xf0, &[0x21, 0x1f2000, 0x1f2002, UNWIND]);
    pe.words(UNWIND + 0x100, &[0x19, 0x710000, 0]); // P
    pe.words(
        UNWIND + 0x120, // Q: a scope table that a relocation writes
        &[0x19, C_THUNK as u32, 1, 0x1f20d8, 0x1f20d9, 0x1f2020, 0],
    );
    pe.words(UNWIND + 0x140, &[0x19, 0x1f20c0, 0]); // R
    pe.words(
        UNWIND + 0x150, // S: a __finally row whose callback is S's own chained fragment
        &[0x19, C_THUNK as u32, 1, 0x1f20e8, 0x1f20e9, 0x1f20f8, 0],
    );
    pe.words(UNWIND + 0x170, &[0x21, 0x1f20e8, 0x1f20e9, UNWIND + 0x150]);
    pe.words(
        UNWIND + 0x180, // T: a __finally row whose callback is T's own entry
        &[0x19, C_THUNK as u32, 1, 0x1f2100, 0x1f2101, 0x1f2100, 0],
    );
    pe.words(0x72c100, &[0x19, COOKIE_HANDLER as u32, 0x20]); // I: a record in writable data
    // C: the synthetic function's range and handler data, behind the thunk.
    pe.words(SCOPE_DATA as u32 - 8, &[0x19, FH4_THUNK as u32]);

    // Base relocations: eight bytes at R's handler and at Q's scope table.
    pe.words(0x750000, &[0x1f2000, 12]);
    pe.put(0x750008, &[0xc1, 0xa0, 0, 0]);
    pe.words(0x75000c, &[UNWIND, 12]);
    pe.put(0x750014, &[0x28, 0xa1, 0, 0]);
    pe.directory(5, 0x750000, 24);

    change(&mut pe);

    let mut rows = vec![
        (0x1f2000, 0x1f2002, UNWIND),
        (0x1f2010, 0x1f2015, UNWIND + 0x20),
        (0x1f2020, 0x1f2021, UNWIND + 0x10),
        (0x1f2030, 0x1f2031, UNWIND + 0x60),
        (0x1f2040, 0x1f2041, UNWIND + 0x90),
        (0x1f2060, 0x1f2061, 0),
        (0x1f2068, 0x1f2069, UNWIND + 0x11),
        (0x1f2070, 0x1f2071, 0x72c100),
        (0x1f2078, 0x1f2079, UNWIND + 0xe0),
        (0x1f2080, 0x1f2081, UNWIND + 0xf0),
        (0x1f2088, 0x1f2089, UNWIND + 0xa0),
        (0x1f20b0, 0x1f20b4, UNWIND + 0xb0),
        (0x1f20d0, 0x1f20d1, UNWIND + 0x100),
        (0x1f20d8, 0x1f20d9, UNWIND + 0x120),
        (0x1f20e0, 0x1f20e1, UNWIND + 0x140),
        (0x1f20e8, 0x1f20e9, UNWIND + 0x150),
        (0x1f20f8, 0x1f20f9, UNWIND + 0x170),
        (0x1f2100, 0x1f2101, UNWIND + 0x180),
        (SCOPE_BEGIN as u32, SCOPE_END as u32, SCOPE_DATA as u32 - 8),
        // The catch funclet is a function of its own.
        (SCOPE_CATCH as u32, SCOPE_CATCH as u32 + 1, UNWIND + 0x10),
    ];
    rows.extend(
        routines
            .unwind_rows
            .iter()
            .filter(|(begin, _)| *begin != SCOPE_ACTIONS[0].0)
            .map(|(begin, end)| (*begin as u32, *end as u32, UNWIND + 0x10)),
    );
    rows.sort_unstable();
    for (index, (begin, end, unwind)) in rows.iter().enumerate() {
        pe.words(0x740000 + 12 * index as u32, &[*begin, *end, *unwind]);
    }
    pe.directory(3, 0x740000, 12 * rows.len() as u32);
    pe.bytes
}

fn fixture() -> Vec<u8> {
    fixture_with(|_| {})
}

/// Where [`throws_again`] names the routine that throws.
const THROW_NAME: u32 = META + 0x700;

/// The fixture with a catch funclet that only throws the exception again:
/// `xor edx, edx; xor ecx, ecx; call _CxxThrowException`. Its record gives no
/// continuation.
fn throws_again() -> Vec<u8> {
    const CATCH: u32 = SCOPE_CATCH as u32;
    const THUNK: u32 = CATCH + 0x20;
    const SLOT: u32 = 0x6340a0;
    const LOOKUP: u32 = META + 0xd00;
    const LIBRARY: u32 = META + 0xf00;
    const NAME: u32 = THROW_NAME;
    const IMPORT_SIZE: usize = 0x98 + 112 + 8 + 4;
    let mut catch = vec![0x33, 0xd2, 0x33, 0xc9, 0xe8];
    catch.extend((THUNK - (CATCH + 9)).to_le_bytes());
    catch.push(0x90);
    let mut thunk = vec![0xff, 0x25];
    thunk.extend((SLOT - (THUNK + 6)).to_le_bytes());
    let mut bytes = fixture_with(|pe| {
        pe.put(SCOPE_DATA as u32 + 0x51, &[0]); // No encoded continuation.
        pe.put(CATCH, &catch);
        pe.put(THUNK, &thunk);
        let size = super::dword(&pe.bytes, IMPORT_SIZE) as u32;
        pe.words(META + size - 20, &[LOOKUP, 0, 0, LIBRARY, SLOT]);
        pe.directory(1, META, size + 20);
        pe.words(LOOKUP, &[NAME, 0]);
        pe.words(SLOT, &[NAME, 0]);
        pe.put(LIBRARY, b"api-ms-win-crt-private-l1-1-0.dll\0");
        pe.put(NAME + 2, b"_CxxThrowException\0");
    });
    let layout = Builder::new();
    let pdata = layout.offset(0x740000, 0x400);
    let row = bytes[pdata..pdata + 0x400]
        .chunks_exact(12)
        .position(|row| super::dword(row, 0) == u64::from(CATCH))
        .unwrap();
    let end = pdata + row * 12 + 4;
    bytes[end..end + 4].copy_from_slice(&(CATCH + catch.len() as u32).to_le_bytes());
    bytes
}

/// The text names the funclet of such a catch: no continuation follows it, so
/// nothing else says that the function has a handler. The line changes neither
/// the rest of the text nor the status, and a plan of 0.2.4 has no such line.
#[test]
fn a_catch_funclet_that_throws_again_is_named_in_the_text() {
    use crate::decompile::{calls::NoCallees, pipeline, profile};

    let opened = open(&throws_again(), "throw-text");
    let graph = analyze_function(&opened.0, BASE + SCOPE_BEGIN, LIMITS).unwrap();
    assert_eq!(
        crate::analysis::rethrowing_catches(&graph),
        [(BASE + SCOPE_CATCH, 1)]
    );
    let shown = |graph: &FunctionGraph, dispatcher| {
        let context = pipeline::Context::for_profile(dispatcher);
        let output = pipeline::run_with(graph, &context, &NoCallees).decompilation;
        (output.status, output.text())
    };
    let (status, text) = shown(&graph, profile::current());
    let line = format!(
        "// exception handler: an exception raised in this function can enter the catch funclet 0x{:x}, a function of its own, which throws it again and never comes back here",
        BASE + SCOPE_CATCH
    );
    assert_eq!(
        text.lines().filter(|found| *found == line).count(),
        1,
        "{text}"
    );

    let mut without = graph.clone();
    without
        .warnings
        .retain(|warning| !warning.contains("rethrows through"));
    let (plain_status, plain) = shown(&without, profile::current());
    assert_eq!(status, plain_status);
    let rest: Vec<&str> = text.lines().filter(|found| *found != line).collect();
    assert_eq!(rest, plain.lines().collect::<Vec<_>>());

    let (_, old) = shown(&graph, profile::before_outputs_025());
    assert!(!old.contains("// exception handler:"), "{old}");
}

#[test]
fn a_terminal_crt_throw_witnesses_the_fh4_catch_without_a_continuation() {
    let mut bytes = throws_again();
    let layout = Builder::new();
    let examine = |bytes: &[u8], suffix: &str, enabled| {
        let image = open(bytes, suffix);
        let found = super::scope_table_by_kind_with_rethrows(
            &image.0,
            BASE + SCOPE_BEGIN,
            enabled,
            false.into(),
        );
        let PeOwnerEvidence::Table { table, .. } = found.unwrap() else {
            panic!("the FH4 owner has a table");
        };
        for witness in &table.witnesses {
            let start = witness.file_offset as usize;
            assert_eq!(witness.bytes, bytes[start..start + witness.bytes.len()]);
        }
        table
    };
    let original = examine(&bytes, "throw-disabled", false);
    let original_fh4 = original.fh4.unwrap();
    assert_eq!(original_fh4.partial.len(), 1);
    assert!(original_fh4.rethrow_catches.is_empty());

    let improved = examine(&bytes, "throw-confirmed", true);
    let improved_fh4 = improved.fh4.unwrap();
    assert!(improved_fh4.partial.is_empty());
    assert!(improved_fh4.catch_continuations.is_empty());
    assert_eq!(improved_fh4.rethrow_catches, [SCOPE_CATCH + BASE]);
    assert_eq!(improved.witnesses.len(), original.witnesses.len() + 9);

    let opened = open(&bytes, "throw-graph");
    let historical = by_kind(&opened.0, BASE + SCOPE_BEGIN, LIMITS).unwrap();
    let current = analyze_function(&opened.0, BASE + SCOPE_BEGIN, LIMITS).unwrap();
    assert!(
        historical
            .warnings
            .iter()
            .any(|warning| warning.contains("no explicit continuation address"))
    );
    assert!(
        !current
            .warnings
            .iter()
            .any(|warning| warning.contains("no explicit continuation address"))
    );
    assert!(current.warnings.iter().any(|warning| {
        warning.contains("rethrows through _CxxThrowException with both arguments null")
    }));
    assert_eq!(
        serde_json::to_vec(&historical.blocks).unwrap(),
        serde_json::to_vec(&current.blocks).unwrap()
    );

    bytes[layout.offset(THROW_NAME + 2, 1)] = b'F';
    let wrong_import = examine(&bytes, "throw-other-import", true).fh4.unwrap();
    assert_eq!(wrong_import.partial, original_fh4.partial);
    assert!(wrong_import.rethrow_catches.is_empty());
}

/// The opened image. Its file is removed when the test ends, also by a panic.
struct Opened(Image, std::path::PathBuf);

impl Drop for Opened {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.1);
    }
}

fn open(bytes: &[u8], name: &str) -> Opened {
    let path = std::env::temp_dir().join(format!("zword-pe-eh-{name}-{}", std::process::id()));
    std::fs::write(&path, bytes).unwrap();
    Opened(Image::open(&path).unwrap(), path)
}

const LIMITS: Limits = Limits {
    max_instructions: 64,
    max_blocks: 16,
};

const BY_CODE: &str = "identified by its code: every path returns ExceptionContinueSearch or ends in int 0x29 and stores nothing outside its frame";
const FAILURE: &str = "a cookie mismatch goes to 0x1801f2190, which ends the process on every path, assuming the named system imports it calls behave as documented";
const UNMODELED: &str = "Windows exception continuation entry state is unmodeled";

fn provenance(text: &str) -> String {
    format!("{HANDLER_PROVENANCE_PREFIX}{text}")
}

fn scope(graph: &FunctionGraph) -> crate::analysis::PeExceptionScopeEvidence {
    graph
        .exception_cleanup
        .as_ref()
        .unwrap()
        .evidence
        .pe_scope_table
        .clone()
        .unwrap()
}

fn slot(name: &str) -> u64 {
    BASE + import_handlers()
        .imports
        .iter()
        .find(|row| row.name == name)
        .unwrap()
        .slot_rva
}

#[test]
fn owners_are_read_by_handler_kind_and_only_continuations_leave_them_partial() {
    let opened = open(&fixture(), "kinds");
    let image = &opened.0;
    let c_import = format!(
        "the import api-ms-win-crt-private-l1-1-0.dll!__C_specific_handler, slot 0x{:x} (observed metadata; its code is in that module and is not examined)",
        slot("__C_specific_handler")
    );

    // A: a cookie check. Complete, with the handler as evidence and with
    // what the identification rests on as a warning that is not a gap.
    let a = by_kind(image, BASE + 0x1f2000, LIMITS).unwrap();
    assert_eq!(a.status, AnalysisStatus::Complete, "{:?}", a.warnings);
    assert_eq!(
        a.warnings,
        [provenance(&format!("0x1801f3100 is {BY_CODE}; {FAILURE}"))]
    );
    let evidence = scope(&a);
    assert_eq!(evidence.kind, "gs_cookie_check");
    assert_eq!(evidence.language_handler_address, BASE + COOKIE_HANDLER);
    assert_eq!(evidence.handler_slot_address, None);
    // Handler, common routine, cookie check, failure entry, the import the
    // failure report ends the process through (slot, name, library), and
    // the owner's cookie record.
    assert_eq!(evidence.witnesses.len(), 8);
    assert_eq!(evidence.witnesses[4].address, slot("TerminateProcess"));
    assert_eq!(unhex(&evidence.witnesses[5].bytes), b"TerminateProcess");
    assert_eq!(evidence.witnesses[7].bytes, "20000000");
    // The provenance warning is evidence, not a gap: a graph that is partial
    // only for a reason the decompiler accounts for stays accounted for.
    let mut accounted = a.clone();
    accounted.status = AnalysisStatus::Partial;
    accounted
        .warnings
        .push("unresolved indirect call at 0x1801f2000".to_owned());
    assert!(!crate::decompile::pipeline::GraphSideInfo::from_graph(&accounted).graph_partial);
    accounted.warnings.push(UNMODELED.to_owned());
    assert!(crate::decompile::pipeline::GraphSideInfo::from_graph(&accounted).graph_partial);

    // B: an __except body inside the owner. Decoded detached, partial.
    let b = by_kind(image, BASE + 0x1f2010, LIMITS).unwrap();
    assert_eq!(b.status, AnalysisStatus::Partial);
    assert_eq!(
        b.warnings,
        [
            provenance(&format!(
                "0x1805d6190 is a cookie wrapper, by its code, in front of {c_import}; {FAILURE}"
            )),
            UNMODELED.to_owned()
        ]
    );
    let cleanup = b.exception_cleanup.as_ref().unwrap();
    assert_eq!(cleanup.evidence.call_sites.len(), 1);
    assert_eq!(
        cleanup.evidence.call_sites[0].landing_pad,
        Some(BASE + 0x1f2013)
    );
    assert_eq!(cleanup.blocks.len(), 1);
    assert_eq!(cleanup.blocks[0].start, BASE + 0x1f2013);
    let evidence = scope(&b);
    assert_eq!(evidence.kind, "c_scope");
    assert_eq!(evidence.language_handler_address, BASE + C_WRAPPER);
    assert_eq!(
        evidence.handler_slot_address,
        Some(slot("__C_specific_handler"))
    );
    assert_eq!(evidence.termination_callbacks.len(), 1);
    assert_eq!(
        evidence.termination_callbacks[0].callback_address,
        BASE + 0x1f2020
    );
    // The import's name and library are witnesses with their bytes.
    let texts: BTreeSet<String> = evidence
        .witnesses
        .iter()
        .filter_map(|witness| String::from_utf8(unhex(&witness.bytes)).ok())
        .collect();
    assert!(texts.contains("__C_specific_handler"), "{texts:?}");
    assert!(
        texts.contains("api-ms-win-crt-private-l1-1-0.dll"),
        "{texts:?}"
    );

    // D: only a __finally callback, which has an unwind row of its own.
    let d = by_kind(image, BASE + 0x1f2030, LIMITS).unwrap();
    assert_eq!(d.status, AnalysisStatus::Complete, "{:?}", d.warnings);
    assert_eq!(
        d.warnings,
        [provenance(&format!("0x1801f3170 is named by {c_import}"))]
    );
    let evidence = scope(&d);
    assert_eq!(evidence.kind, "c_scope");
    assert_eq!(evidence.termination_callbacks.len(), 1);
    assert!(d.exception_cleanup.as_ref().unwrap().blocks.is_empty());

    // E: a handler that is not identified. Partial, and the warning names
    // the handler and what was expected.
    let e = by_kind(image, BASE + 0x1f2040, LIMITS).unwrap();
    assert_eq!(e.status, AnalysisStatus::Partial);
    assert_eq!(
        e.warnings,
        [
            "Windows exception metadata: language handler at 0x1801f2050 is not identified (a path returns something other than ExceptionContinueSearch); expected an import or export named __C_specific_handler, __CxxFrameHandler3 or __CxxFrameHandler4, or a stack-cookie check"
        ]
    );
    assert!(e.exception_cleanup.is_none());

    // The __finally funclet itself names no handler.
    let f = by_kind(image, BASE + 0x1f2020, LIMITS).unwrap();
    assert_eq!(f.status, AnalysisStatus::Complete);
    assert!(f.warnings.is_empty() && f.exception_cleanup.is_none());

    // C: the synthetic FuncInfo4 behind the __CxxFrameHandler4 thunk.
    let PeOwnerEvidence::Table { table, .. } = image
        .pe_x64_exception_scopes_by_kind(BASE + SCOPE_BEGIN, false, false)
        .unwrap()
    else {
        panic!("the FH4 owner has a table");
    };
    assert_eq!(table.kind, super::ScopeKind::Fh4);
    assert_eq!(table.handler_slot, Some(slot("__CxxFrameHandler4")));
    // Thunk, import slot, then the import's name and library strings.
    assert_eq!(table.witnesses[0].address, BASE + FH4_THUNK);
    assert_eq!(table.witnesses[1].address, slot("__CxxFrameHandler4"));
    assert_eq!(table.witnesses[2].bytes, b"__CxxFrameHandler4");
    assert_eq!(
        table.witnesses[3].bytes,
        b"api-ms-win-crt-private-l1-1-0.dll"
    );
    let fh4 = table.fh4.as_ref().unwrap();
    let actions: Vec<(u64, bool)> = fh4
        .unwind_actions
        .iter()
        .map(|action| (action.target - BASE, action.object_destructor))
        .collect();
    assert_eq!(actions, SCOPE_ACTIONS.map(|(rva, tag)| (rva, tag != 3)));
    assert_eq!(fh4.catch_functions, [BASE + SCOPE_CATCH]);
    assert_eq!(fh4.catch_continuations.len(), 1);
    assert_eq!(fh4.catch_continuations[0].target, BASE + SCOPE_CONTINUATION);
    assert!(fh4.partial.is_empty(), "{:?}", fh4.partial);
    // As a function: its catch continuation leaves it partial, and each of
    // its callbacks is accounted for (two destructors outside the owner, an
    // import thunk, a catch funclet with an unwind row).
    let c = by_kind(image, BASE + SCOPE_BEGIN, LIMITS).unwrap();
    assert_eq!(c.status, AnalysisStatus::Partial);
    assert_eq!(c.warnings.len(), 2, "{:?}", c.warnings);
    assert!(c.warnings[0].starts_with(&provenance(
        "0x1801f3180 is named by the import api-ms-win-crt-private-l1-1-0.dll!__CxxFrameHandler4, slot 0x"
    )));
    assert_eq!(c.warnings[1], UNMODELED);
}

const UNWIND_REFUSED: &str = "PE x64 unwind information is not immutable read-only data";

/// The fixture with row I (0x1f2070) pointing at a copy of A's unwind
/// record at `record`, and with `relocated`, a base relocation that writes
/// the record's first eight bytes.
fn moved_unwind_record(record: u32, relocated: bool) -> Vec<u8> {
    let mut bytes = fixture();
    let mut layout = Builder::new();
    layout.put(record, &[0; 12]);
    let at = layout.offset(record, 12);
    bytes[at..at + 12].copy_from_slice(&[0x19, 0, 0, 0, 0, 0x31, 0x1f, 0, 0x20, 0, 0, 0]);
    let rows = layout.offset(0x740000, 12);
    let row = (0..64)
        .map(|index| rows + 12 * index)
        .find(|&at| bytes[at..at + 4] == 0x1f2070_u32.to_le_bytes())
        .expect("row I");
    assert_eq!(bytes[row + 8..row + 12], 0x72c100_u32.to_le_bytes());
    bytes[row + 8..row + 12].copy_from_slice(&record.to_le_bytes());
    if relocated {
        // A third relocation block after the fixture's two (24 bytes): one
        // DIR64 entry at the record, then padding.
        let page = record & !0xfff;
        let entry = 0xa000 | (record & 0xfff) as u16;
        let block = layout.offset(0x750018, 12);
        bytes[block..block + 4].copy_from_slice(&page.to_le_bytes());
        bytes[block + 4..block + 8].copy_from_slice(&12_u32.to_le_bytes());
        bytes[block + 8..block + 10].copy_from_slice(&entry.to_le_bytes());
        bytes[block + 10..block + 12].copy_from_slice(&[0, 0]);
        let size = 0x98 + 112 + 8 * 5 + 4;
        assert_eq!(bytes[size..size + 4], 24_u32.to_le_bytes());
        bytes[size..size + 4].copy_from_slice(&36_u32.to_le_bytes());
    }
    bytes
}

fn refuses_unwind_record(graph: &FunctionGraph) -> bool {
    graph.status == AnalysisStatus::Partial
        && graph
            .warnings
            .iter()
            .any(|warning| warning.contains(UNWIND_REFUSED))
}

/// The graphs every sealed PE x64 sweep profile up to v123 saved refuse an
/// unwind record outside read-only data, in code as in writable code.
/// Reading records from `.text` (images without `.rdata`, such as
/// bootmgfw.efi) would change the graphs of saved v113 to v123 plans of
/// those images, so only `AnalysisProfile::Current` (sweep v124) does it;
/// those plans arrive as `PrePeUnwindInCode`, and this pins the rule their
/// rows were made with.
#[test]
fn an_unwind_record_in_code_is_refused_as_saved_plans_expect() {
    // Row I (0x1f2070) moved to a record in `.text`, then in `.wtext`.
    for (record, name) in [
        (0x1f3f00, "unwind-in-text"),
        (0x710100, "unwind-in-writable-text"),
    ] {
        let opened = open(&moved_unwind_record(record, false), name);
        for profile in [
            AnalysisProfile::PrePeUnwindInCode,
            AnalysisProfile::PrePeFh4Rethrows,
        ] {
            let graph =
                analyze_function_with_profile(&opened.0, BASE + 0x1f2070, LIMITS, profile, None)
                    .unwrap();
            assert!(
                refuses_unwind_record(&graph),
                "{name}: {:?}",
                graph.warnings
            );
        }
        let graph = by_kind(&opened.0, BASE + 0x1f2070, LIMITS).unwrap();
        assert!(
            refuses_unwind_record(&graph),
            "{name}: {:?}",
            graph.warnings
        );
    }
}

/// Images without `.rdata` (bootmgfw.efi) keep their unwind records in
/// `.text`. Under `AnalysisProfile::Current` (sweep v124 and one-function
/// commands) a record in a read-only executable section is the file's bytes
/// at run time and is read as one in `.rdata`; one in a writable executable
/// section, or one a base relocation writes, is still refused.
#[test]
fn current_reads_an_unwind_record_in_read_only_code_that_no_loader_write_reaches() {
    let current = |image: &Image, entry: u64| {
        analyze_function_with_profile(image, entry, LIMITS, AnalysisProfile::Current, None).unwrap()
    };
    let opened = open(
        &moved_unwind_record(0x1f3f00, false),
        "current-unwind-in-text",
    );
    let graph = current(&opened.0, BASE + 0x1f2070);
    assert!(
        graph
            .warnings
            .iter()
            .all(|warning| !warning.contains(UNWIND_REFUSED)),
        "{:?}",
        graph.warnings
    );
    // The same record as A's, so the same handler and cookie are named.
    let a = current(&opened.0, BASE + 0x1f2000);
    assert_eq!(graph.status, a.status, "{:?}", graph.warnings);
    assert_eq!(
        graph.warnings.len(),
        a.warnings.len(),
        "{:?}",
        graph.warnings
    );
    // The image's other index, for the earlier profiles, is not affected.
    let earlier = analyze_function_with_profile(
        &opened.0,
        BASE + 0x1f2070,
        LIMITS,
        AnalysisProfile::PrePeUnwindInCode,
        None,
    )
    .unwrap();
    assert!(refuses_unwind_record(&earlier), "{:?}", earlier.warnings);

    for (record, relocated, name) in [
        (0x710100, false, "current-unwind-in-writable-text"),
        (0x1f3f00, true, "current-unwind-in-relocated-text"),
    ] {
        let opened = open(&moved_unwind_record(record, relocated), name);
        let graph = current(&opened.0, BASE + 0x1f2070);
        assert!(
            refuses_unwind_record(&graph),
            "{name}: {:?}",
            graph.warnings
        );
    }
}

/// Finding 7 of the batch 9 review: a row whose unwind information was not
/// read, an entry inside an owner, a chained fragment and a continue-search
/// handler all answered "no handler", with no warning.
#[test]
fn rows_that_are_not_read_as_expected_say_so_and_name_the_address() {
    let opened = open(&fixture(), "states");
    let image = &opened.0;
    let one = |entry: u64| {
        let graph = by_kind(image, BASE + entry, LIMITS).unwrap();
        assert_eq!(graph.warnings.len(), 1, "{:?}", graph.warnings);
        assert!(graph.exception_cleanup.is_none());
        (graph.status, graph.warnings[0].clone())
    };
    let not_read = "so the language handler of this code, if it has one, is not read";

    // G: the row's unwind RVA is zero. H: it is not a multiple of four.
    assert_eq!(
        one(0x1f2060),
        (
            AnalysisStatus::Partial,
            format!(
                "Windows exception metadata: PE x64 unwind information RVA is zero or unaligned: the unwind row 0x1801f2060..0x1801f2061 with unwind information at 0x180000000, {not_read}"
            )
        )
    );
    assert_eq!(
        one(0x1f2068),
        (
            AnalysisStatus::Partial,
            format!(
                "Windows exception metadata: PE x64 unwind information RVA is zero or unaligned: the unwind row 0x1801f2068..0x1801f2069 with unwind information at 0x180701011, {not_read}"
            )
        )
    );
    // I: the unwind record is in a writable section.
    assert_eq!(
        one(0x1f2070),
        (
            AnalysisStatus::Partial,
            format!(
                "Windows exception metadata: PE x64 unwind information is not immutable read-only data: the unwind row 0x1801f2070..0x1801f2071 with unwind information at 0x18072c100, {not_read}"
            )
        )
    );

    // An entry inside an owner is covered by the owner's handler. Inside A,
    // whose handler selects no continuation: complete, with the handler
    // named. Inside B, whose scope table names one: partial.
    assert_eq!(
        one(0x1f2001),
        (
            AnalysisStatus::Complete,
            provenance(&format!(
                "0x1801f3100 is {BY_CODE}; {FAILURE}; this code is inside the exception owner that starts at 0x1801f2000, whose handler data names no continuation"
            ))
        )
    );
    assert_eq!(
        one(0x1f2011),
        (
            AnalysisStatus::Partial,
            "Windows exception metadata: this code is inside the exception owner that starts at 0x1801f2010, whose handler data names the continuation 0x1801f2013; continuations are decoded at that function's entry and not here".to_owned()
        )
    );
    // The same for chained fragments of A and of B.
    assert_eq!(
        one(0x1f2080),
        (
            AnalysisStatus::Complete,
            provenance(&format!(
                "0x1801f3100 is {BY_CODE}; {FAILURE}; this code is a chained fragment of the function at 0x1801f2000, whose handler data names no continuation"
            ))
        )
    );
    assert_eq!(
        one(0x1f2078),
        (
            AnalysisStatus::Partial,
            "Windows exception metadata: this code is a chained fragment of the function at 0x1801f2010, whose handler data names the continuation 0x1801f2013; continuations are decoded at that function's entry and not here".to_owned()
        )
    );

    // L: a handler that returns 1 on its one path and checks no cookie. The
    // stored evidence kinds have no name for it, so the function carries the
    // note and no record.
    assert_eq!(
        one(0x1f2088),
        (
            AnalysisStatus::Complete,
            provenance(&format!("0x1801f20a0 is {BY_CODE}"))
        )
    );
}

/// Finding 8 of the batch 9 review: a callback was accounted for without a
/// look at where it is.
#[test]
fn a_callback_inside_its_owner_is_not_accounted_for() {
    // M: a __finally row whose callback address lies in the owner's range.
    let opened = open(&fixture(), "callbacks");
    let m = by_kind(&opened.0, BASE + 0x1f20b0, LIMITS).unwrap();
    assert_eq!(m.status, AnalysisStatus::Partial);
    assert_eq!(
        m.warnings[1],
        "Windows exception callback at 0x1801f20b2 lies inside its owner 0x1801f20b0..0x1801f20b4 or a fragment chained to it: it is code of this function that only an exception reaches (1 such callbacks)"
    );
    // S: the callback is a chained fragment of S. It has an unwind row, and
    // it is still S's own code.
    let s = by_kind(&opened.0, BASE + 0x1f20e8, LIMITS).unwrap();
    assert_eq!(s.status, AnalysisStatus::Partial);
    assert_eq!(
        s.warnings[1],
        "Windows exception callback at 0x1801f20f8 lies inside its owner 0x1801f20e8..0x1801f20e9 or a fragment chained to it: it is code of this function that only an exception reaches (1 such callbacks)"
    );
    // T: the callback is T's own entry, as for an FH3 funclet, whose
    // FuncInfo is its parent's and names the funclet itself. That is a call
    // of this function, and it is accounted for.
    let t = by_kind(&opened.0, BASE + 0x1f2100, LIMITS).unwrap();
    assert_eq!(t.status, AnalysisStatus::Complete, "{:?}", t.warnings);
    assert_eq!(t.warnings.len(), 1);
    drop(opened);

    // The synthetic FuncInfo4 with the first destructor record pointed into the
    // function it belongs to.
    let length = scope_fh4().len();
    let inside = SCOPE_BEGIN as u32 + 4;
    let bytes =
        fixture_with(|pe| pe.replace(SCOPE_DATA as u32, length, SCOPE_ACTIONS[1].0 as u32, inside));
    let opened = open(&bytes, "destructor");
    let c = by_kind(&opened.0, BASE + SCOPE_BEGIN, LIMITS).unwrap();
    assert!(
        c.warnings.contains(&format!(
            "Windows exception callback at 0x{:x} lies inside its owner 0x{:x}..0x{:x} or a fragment chained to it: it is code of this function that only an exception reaches (1 such callbacks)",
            BASE + u64::from(inside),
            BASE + SCOPE_BEGIN,
            BASE + SCOPE_END
        )),
        "{:?}",
        c.warnings
    );
    drop(opened);

    // The funclet record pointed at a veneer that jumps into the function:
    // jmp begin+1. A veneer is a callback only when it leads elsewhere.
    let veneer = 0x1f20f0_u32;
    let jump = |target: u32| {
        let mut code = vec![0xe9];
        code.extend(target.wrapping_sub(veneer + 5).to_le_bytes());
        code
    };
    let bytes = fixture_with(|pe| {
        pe.put(veneer, &jump(SCOPE_BEGIN as u32 + 1));
        pe.replace(SCOPE_DATA as u32, length, SCOPE_ACTIONS[0].0 as u32, veneer);
    });
    let opened = open(&bytes, "veneer");
    let c = by_kind(&opened.0, BASE + SCOPE_BEGIN, LIMITS).unwrap();
    assert!(
        c.warnings.contains(
            &"Windows exception callback at 0x1801f20f0 has no unwind row of its own and is not a decoded frameless veneer (1 such callbacks)".to_owned()
        ),
        "{:?}",
        c.warnings
    );
    drop(opened);
    // The same veneer jumping to another function is decoded and accounted.
    let bytes = fixture_with(|pe| {
        pe.put(veneer, &jump(0x1f2020));
        pe.replace(SCOPE_DATA as u32, length, SCOPE_ACTIONS[0].0 as u32, veneer);
    });
    let opened = open(&bytes, "veneer-out");
    let c = by_kind(&opened.0, BASE + SCOPE_BEGIN, LIMITS).unwrap();
    assert_eq!(c.warnings.len(), 2, "{:?}", c.warnings);
    assert_eq!(c.warnings[1], UNMODELED);
}

/// Finding 9 of the batch 9 review: handler routines were read from any
/// executable mapping, writable ones included, and relocations over them and
/// over C and FH3 tables were ignored.
#[test]
fn handler_bytes_and_tables_the_loader_can_change_are_not_evidence() {
    let opened = open(&fixture(), "mutable");
    let image = &opened.0;
    let expected = "expected an import or export named __C_specific_handler, __CxxFrameHandler3 or __CxxFrameHandler4, or a stack-cookie check";
    // P: the handler is in a section that is executable and writable. Its
    // bytes are the ones L's handler is accepted with.
    let p = by_kind(image, BASE + 0x1f20d0, LIMITS).unwrap();
    assert_eq!(p.status, AnalysisStatus::Partial);
    assert_eq!(
        p.warnings,
        [format!(
            "Windows exception metadata: language handler at 0x180710000 is not identified (the routine has no original executable bytes); {expected}"
        )]
    );
    // R: a base relocation writes into the handler's bytes.
    let r = by_kind(image, BASE + 0x1f20e0, LIMITS).unwrap();
    assert_eq!(r.status, AnalysisStatus::Partial);
    assert_eq!(
        r.warnings,
        [format!(
            "Windows exception metadata: language handler at 0x1801f20c0 is not identified (the routine has no original executable bytes); {expected}"
        )]
    );
    // Q: a base relocation writes into the C scope table.
    let q = by_kind(image, BASE + 0x1f20d8, LIMITS).unwrap();
    assert_eq!(q.status, AnalysisStatus::Partial);
    assert_eq!(
        q.warnings,
        [
            "Windows exception metadata: the C scope table at 0x180701128 is not immutable read-only data inside its unwind record"
        ]
    );
    // D has the same handler and the same kind of table with no relocation.
    let d = by_kind(image, BASE + 0x1f2030, LIMITS).unwrap();
    assert_eq!(d.status, AnalysisStatus::Complete);
}

/// Finding 11 of the batch 9 review: direct analysis and the PE x64 sweeps
/// up to v91 store graphs under one analyzer id and serve them to each
/// other, so they must come from one reader.
#[test]
fn the_by_kind_reader_has_an_analyzer_id_of_its_own() {
    let opened = open(&fixture(), "analyzer");
    let image = &opened.0;
    // `analyze_function` is `AnalysisProfile::Current`.
    let direct = analyze_function(image, BASE + 0x1f2000, LIMITS).unwrap();
    let noted = direct
        .warnings
        .iter()
        .any(|warning| warning.starts_with(HANDLER_PROVENANCE_PREFIX));
    assert_eq!(
        noted, HANDLER_KINDS_IN_CURRENT,
        "direct analysis reads language handlers by kind exactly when the switch says so"
    );

    let root = std::env::temp_dir().join(format!("zword-pe-eh-store-{}", std::process::id()));
    let binary = "0".repeat(64);
    let ids = [
        AnalysisProfile::Current,
        AnalysisProfile::PrePeFh4Rethrows,
        AnalysisProfile::PreXbeKernelImports,
    ]
    .map(|profile| {
        crate::store::stage_function_unflushed(&root, &binary, &direct, profile)
            .unwrap()
            .artifact_id()
            .to_owned()
    });
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        ids[1] != ids[2],
        HANDLER_KINDS_IN_CURRENT,
        "`Current` may read PE x64 handlers by kind only under an analyzer id that the sweep profiles up to v91 do not share: apply every part of integration/sweep-profile-v92.patch or none"
    );
    assert_ne!(
        ids[0], ids[1],
        "the FH4 rethrow proof needs its own graph ID"
    );
}

#[test]
fn an_unindexed_exception_directory_flags_every_function() {
    let mut bytes = fixture();
    // The second owner starts inside the first: overlapping ranges still
    // leave the directory unindexed.
    let pdata = 0x400
        + SECTIONS
            .iter()
            .take_while(|row| row.0 != ".pdata")
            .map(|row| row.3 as usize)
            .sum::<usize>();
    bytes[pdata + 12..pdata + 16].copy_from_slice(&0x1f2001_u32.to_le_bytes());
    let opened = open(&bytes, "overlapping");
    let result = opened
        .0
        .pe_x64_exception_scopes_by_kind(BASE + 0x1f2000, false, false);
    assert_eq!(
        result.unwrap_err(),
        "the exception directory is not indexed (overlapping or empty PE exception owners), so this function's language handler, if it has one, is not read"
    );
}

#[test]
fn an_out_of_order_exception_directory_is_sorted_not_refused() {
    let mut bytes = fixture();
    // Swap the first two rows. The Windows loader sorts the directory by
    // BeginAddress when it maps the image, so the table is still indexed;
    // Go's linker has written rows in this order.
    let pdata = 0x400
        + SECTIONS
            .iter()
            .take_while(|row| row.0 != ".pdata")
            .map(|row| row.3 as usize)
            .sum::<usize>();
    let (first, second) = bytes[pdata..pdata + 24].split_at_mut(12);
    first.swap_with_slice(second);
    let opened = open(&bytes, "out-of-order");
    // The plain reader: SCOPE_BEGIN is a continuation entry, so an indexed
    // directory returns its owner (a scope or an owner-local refusal), not
    // the `None` that a directory-level failure leaves.
    let scopes = opened
        .0
        .pe_x64_exception_scopes(BASE + SCOPE_BEGIN, false, false);
    assert!(
        !matches!(scopes, Ok(None)),
        "the plain scope index did not index the out-of-order table: {scopes:?}"
    );
    let by_kind = opened
        .0
        .pe_x64_exception_scopes_by_kind(BASE + 0x1f2000, false, false);
    assert!(
        by_kind.is_ok(),
        "the handler-kind index refused an out-of-order table"
    );
    // The by-kind index binary-searches its owners by start, so the moved
    // owner must still resolve to the evidence the sorted table gives: the
    // row's file position (and so its runtime_file_offset) may move, but
    // its kind, table address, bytes and handler must not.
    let identity = |evidence: &PeOwnerEvidence| match evidence {
        PeOwnerEvidence::Absent => "absent".to_owned(),
        PeOwnerEvidence::Note(text) => format!("note:{text}"),
        PeOwnerEvidence::Table { table, .. } => format!(
            "table:{:?}:{:x}:{:?}:{:x}:{}",
            table.kind,
            table.scope_table_address,
            table.runtime_bytes,
            table.language_handler,
            table.targets.len()
        ),
    };
    let ordered = open(&fixture(), "ordered");
    let ordered_kind = ordered
        .0
        .pe_x64_exception_scopes_by_kind(BASE + 0x1f2010, false, false)
        .unwrap();
    assert!(
        !matches!(&ordered_kind, PeOwnerEvidence::Absent),
        "the fixture's second owner must carry handler evidence"
    );
    let moved_kind = opened
        .0
        .pe_x64_exception_scopes_by_kind(BASE + 0x1f2010, false, false)
        .unwrap();
    assert_eq!(
        identity(&moved_kind),
        identity(&ordered_kind),
        "the owner moved by the sort keeps its by-kind evidence"
    );
}

/// Not a pass or fail test. Writes the fixture image and the two changed
/// images of `a_callback_inside_its_owner_is_not_accounted_for` to a
/// directory, so that a build from before the batch 9 review fixes can be
/// run on the same files (`benchmarks/results/handlers-batch9/NOTES.md`).
#[test]
#[ignore = "writes the fixture images: set ZWORD_EH_FIXTURE_DIR"]
fn write_the_fixture_images() {
    let directory = std::path::PathBuf::from(
        std::env::var("ZWORD_EH_FIXTURE_DIR").expect("set ZWORD_EH_FIXTURE_DIR"),
    );
    let length = scope_fh4().len();
    let veneer = 0x1f20f0_u32;
    let mut jump = vec![0xe9];
    jump.extend((SCOPE_BEGIN as u32 + 1 - (veneer + 5)).to_le_bytes());
    for (name, bytes) in [
        ("base.pe", fixture()),
        (
            "destructor.pe",
            fixture_with(|pe| {
                pe.replace(
                    SCOPE_DATA as u32,
                    length,
                    SCOPE_ACTIONS[1].0 as u32,
                    SCOPE_BEGIN as u32 + 4,
                )
            }),
        ),
        (
            "veneer.pe",
            fixture_with(|pe| {
                pe.put(veneer, &jump);
                pe.replace(SCOPE_DATA as u32, length, SCOPE_ACTIONS[0].0 as u32, veneer);
            }),
        ),
    ] {
        std::fs::write(directory.join(name), bytes).unwrap();
    }
}

/// From the image to the text: the `__except` body of B and the catch
/// continuation of C, read from the scope table and the FuncInfo4 of the
/// synthetic file, are rendered as routines after the body by today's
/// dispatcher (semantic row 73, or row 75 over it for a function with a
/// call), and the function is complete. The
/// dispatcher before it leaves both partial, as it did.
#[test]
fn continuations_read_from_the_image_are_rendered_as_routines() {
    use crate::decompile::{DecompilationStatus, pipeline, profile};
    let opened = open(&fixture(), "routines");
    let image = &opened.0;
    let current = profile::current();
    let before = profile::profile(
        current.id - profile::base_profile_id(current.id) + profile::X86_PACKED_CONVERT_PROFILE,
    )
    .expect("the twin of row 72");
    assert!(!before.renders_pe_catch_continuations());
    for (entry, continuation, observed, inferred) in [
        (
            BASE + 0x1f2010,
            BASE + 0x1f2013,
            "// observed: C scope table at 0x",
            "rax then holds the exception code",
        ),
        (
            BASE + SCOPE_BEGIN,
            BASE + SCOPE_CONTINUATION,
            "// observed: FH4 handler record at 0x",
            "// inferred: when the catch funclet returns",
        ),
    ] {
        let graph = by_kind(image, entry, LIMITS).unwrap();
        assert_eq!(graph.status, AnalysisStatus::Partial);
        assert!(graph.warnings.iter().any(|warning| warning == UNMODELED));
        let old = pipeline::run(&graph, &pipeline::Context::for_profile(before)).decompilation;
        assert_eq!(old.status, DecompilationStatus::Partial);
        assert!(
            old.unknowns
                .iter()
                .any(|unknown| unknown.reason == "source IR coverage is partial")
        );
        let selected = profile::for_graph(current, &graph);
        assert!(selected.renders_pe_catch_continuations());
        let new = pipeline::run(&graph, &pipeline::Context::current()).decompilation;
        let text = new.text();
        assert_eq!(
            new.status,
            DecompilationStatus::Complete,
            "{text}\n{:?}",
            new.unknowns
        );
        assert!(text.starts_with(&old.text()), "{text}");
        assert!(
            text.contains(&format!("exception_continuation_{continuation:x}(")),
            "{text}"
        );
        assert!(text.contains(observed), "{text}");
        assert!(text.contains(inferred), "{text}");
        if entry == BASE + SCOPE_BEGIN {
            assert!(
                text.contains(&format!("names catch funclet 0x{:x}", BASE + SCOPE_CATCH)),
                "{text}"
            );
        }
    }
    // A function whose handler adds no continuation keeps its profile.
    let plain = by_kind(image, BASE + 0x1f2000, LIMITS).unwrap();
    assert!(!profile::for_graph(current, &plain).renders_pe_catch_continuations());
}
