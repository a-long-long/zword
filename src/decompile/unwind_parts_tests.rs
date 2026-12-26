//! The unwind-parts layer on an x86-64 ELF image built here from the
//! published layouts (ELF gABI, LSB "Exception Frames", the Itanium C++ ABI
//! exception tables), in the shapes the review found:
//!
//! | address  | code                                                        |
//! |----------|-------------------------------------------------------------|
//! | 0x401000 | `guarded`: `push rbx; call helper; pop rbx; ret`, then its  |
//! |          | landing pad `mov rdi, rax; call resume; int3` at 0x401008   |
//! | 0x401020 | `check_range`: `push rbp; mov rbp, rsp; test edi, edi;`     |
//! |          | `js 0x401030; lea eax, [rdi+rdi]; pop rbp; ret`             |
//! | 0x401030 | its `.cold` part: `mov eax, -1; jmp 0x40102b`, whose FDE    |
//! |          | starts with `DW_CFA_def_cfa rbp+16` (GCC's shape)           |
//! | 0x401040 | `helper`: `ret`                                             |
//! | 0x401044 | `resume`: `ret`                                             |
//! | 0x401048 | `split`: `push rax; call helper; pop rax; ret`, whose table |
//! |          | names LPStart 0x401050 and the pad 0x401051 (LLVM's shape)  |
//! | 0x401050 | its cold part: `nop`, then the pad `mov rdi, rax; call      |
//! |          | resume; int3`, whose FDE starts with `DW_CFA_def_cfa rsp+16`|
//! | 0x40105c | `load`: `fld tbyte ptr [rdi]; ret`, a `long double` result   |

use std::sync::Arc;

use super::*;
use crate::decompile::pipeline::{self, Context};
use crate::decompile::{DecompilationStatus, profile};

pub(crate) const GUARDED: u64 = 0x40_1000;
pub(crate) const GUARDED_PAD: u64 = 0x40_1008;
pub(crate) const CHECK_RANGE: u64 = 0x40_1020;
pub(crate) const CHECK_RANGE_COLD: u64 = 0x40_1030;
const HELPER: u64 = 0x40_1040;
const RESUME: u64 = 0x40_1044;
pub(crate) const SPLIT: u64 = 0x40_1048;
pub(crate) const SPLIT_COLD: u64 = 0x40_1050;
const SPLIT_PAD: u64 = 0x40_1051;
pub(crate) const LOAD: u64 = 0x40_105c;

const TEXT: u64 = 0x40_1000;
const TEXT_OFFSET: usize = 0x1000;
const TEXT_SIZE: usize = 0x60;
const DATA: u64 = 0x40_2000;
const DATA_OFFSET: usize = 0x2000;
const EH_FRAME: u64 = DATA + 0x100;
const EXCEPT: u64 = DATA + 0x300;

fn code() -> Vec<u8> {
    let mut code = vec![0xcc_u8; TEXT_SIZE];
    let mut put = |at: u64, bytes: &[u8]| {
        let at = (at - TEXT) as usize;
        code[at..at + bytes.len()].copy_from_slice(bytes);
    };
    put(
        GUARDED,
        &[
            0x53, 0xe8, 0x3a, 0, 0, 0, 0x5b, 0xc3, 0x48, 0x89, 0xc7, 0xe8, 0x34, 0, 0, 0, 0xcc,
        ],
    );
    put(
        CHECK_RANGE,
        &[
            0x55, 0x48, 0x89, 0xe5, 0x85, 0xff, 0x78, 0x08, 0x8d, 0x04, 0x3f, 0x5d, 0xc3,
        ],
    );
    put(
        CHECK_RANGE_COLD,
        &[0xb8, 0xff, 0xff, 0xff, 0xff, 0xeb, 0xf4],
    );
    put(HELPER, &[0xc3]);
    put(LOAD, &[0xdb, 0x2f, 0xc3]);
    put(RESUME, &[0xc3]);
    put(SPLIT, &[0x50, 0xe8, 0xf2, 0xff, 0xff, 0xff, 0x58, 0xc3]);
    put(
        SPLIT_COLD,
        &[0x90, 0x48, 0x89, 0xc7, 0xe8, 0xeb, 0xff, 0xff, 0xff, 0xcc],
    );
    code
}

/// `.eh_frame` under construction at [`EH_FRAME`].
struct Frames(Vec<u8>);

impl Frames {
    fn at(&self) -> u64 {
        EH_FRAME + self.0.len() as u64
    }

    fn entry(&mut self, mut body: Vec<u8>) {
        while (body.len() + 4) % 8 != 0 {
            body.push(0); // DW_CFA_nop
        }
        self.0.extend((body.len() as u32).to_le_bytes());
        self.0.extend(body);
    }

    /// A version 1 CIE, "zR" or (with an LSDA) "zPLR", with the entry
    /// state `DW_CFA_def_cfa rsp+8; DW_CFA_offset rip at cfa-8`.
    fn cie(&mut self, lsda: bool) -> u64 {
        let at = self.at();
        let mut body = vec![0, 0, 0, 0, 1];
        body.extend_from_slice(if lsda { b"zPLR\0" } else { b"zR\0" });
        body.extend([1, 0x78, 16]);
        if lsda {
            body.extend([7, 0x9b, 0, 0, 0, 0, 0x1b, 0x1b]);
        } else {
            body.extend([1, 0x1b]);
        }
        body.extend([0x0c, 7, 8, 0x90, 1]);
        self.entry(body);
        at
    }

    /// An FDE for `[begin, end)` under `cie`, PC-relative pointers.
    fn fde(&mut self, cie: u64, begin: u64, end: u64, lsda: Option<u64>, rules: &[u8]) -> u64 {
        let at = self.at();
        let mut body = ((at + 4 - cie) as u32).to_le_bytes().to_vec();
        body.extend(((begin as i64 - (at + 8) as i64) as i32).to_le_bytes());
        body.extend(((end - begin) as u32).to_le_bytes());
        match lsda {
            Some(lsda) => {
                body.push(4);
                let field = at + 4 + body.len() as u64;
                body.extend(((lsda as i64 - field as i64) as i32).to_le_bytes());
            }
            None => body.push(0),
        }
        body.extend_from_slice(rules);
        self.entry(body);
        at
    }
}

/// The exception tables at [`EXCEPT`]: `guarded`'s (one cleanup row), and
/// `split`'s in LLVM's layout, whose call-site length runs over its cold
/// part's header to the shared action table.
fn tables() -> (Vec<u8>, u64, u64, u64) {
    let guarded = EXCEPT;
    let mut bytes = vec![0xff, 0xff, 0x01, 0x04, 0x01, 0x05, 0x08, 0x00];
    let split = EXCEPT + bytes.len() as u64;
    bytes.push(0x10);
    bytes.extend((SPLIT_COLD as i64 - (split + 1) as i64).to_le_bytes());
    bytes.extend([0xff, 0x01, 20, 0x01, 0x05, 0x01, 0x00]);
    let cold = EXCEPT + bytes.len() as u64;
    bytes.push(0x10);
    bytes.extend((SPLIT_COLD as i64 - (cold + 1) as i64).to_le_bytes());
    bytes.extend([0xff, 0x01, 0x04, 0x00, 0x0a, 0x00, 0x00]);
    (bytes, guarded, split, cold)
}

/// The image of the module documentation, symbols for every function but
/// the two cold parts.
pub(crate) fn elf_with_parts() -> Vec<u8> {
    let (except, guarded_lsda, split_lsda, cold_lsda) = tables();
    let mut frames = Frames(Vec::new());
    let plain = frames.cie(false);
    let handled = frames.cie(true);
    let mut rows = Vec::new();
    let mut row = |frames: &mut Frames, cie, begin, end, lsda, rules: &[u8]| {
        let fde = frames.fde(cie, begin, end, lsda, rules);
        rows.push((begin, fde));
    };
    // guarded: push rbx (advance 1, def_cfa_offset 16, rbx at cfa-16).
    row(
        &mut frames,
        handled,
        GUARDED,
        GUARDED + 0x11,
        Some(guarded_lsda),
        &[0x41, 0x0e, 16, 0x83, 2],
    );
    row(
        &mut frames,
        plain,
        CHECK_RANGE,
        CHECK_RANGE + 0x0d,
        None,
        &[0x41, 0x0e, 16, 0x86, 2, 0x43, 0x0d, 6],
    );
    row(
        &mut frames,
        plain,
        CHECK_RANGE_COLD,
        CHECK_RANGE_COLD + 7,
        None,
        &[0x0c, 6, 16, 0x86, 2],
    );
    row(&mut frames, plain, HELPER, HELPER + 1, None, &[]);
    row(&mut frames, plain, RESUME, RESUME + 1, None, &[]);
    row(
        &mut frames,
        handled,
        SPLIT,
        SPLIT + 8,
        Some(split_lsda),
        &[0x41, 0x0e, 16],
    );
    row(
        &mut frames,
        handled,
        SPLIT_COLD,
        SPLIT_COLD + 0x0a,
        Some(cold_lsda),
        &[0x0c, 7, 16],
    );
    frames.0.extend([0, 0, 0, 0]);
    // .eh_frame_hdr: version 1, eh_frame_ptr pcrel sdata4, count udata4,
    // table datarel sdata4.
    let mut header = vec![1, 0x1b, 0x03, 0x3b];
    header.extend(((EH_FRAME as i64 - (DATA + 4) as i64) as i32).to_le_bytes());
    header.extend((rows.len() as u32).to_le_bytes());
    for (begin, fde) in &rows {
        header.extend(((*begin as i64 - DATA as i64) as i32).to_le_bytes());
        header.extend(((*fde as i64 - DATA as i64) as i32).to_le_bytes());
    }

    let mut b = vec![0_u8; 0x2800];
    let put =
        |b: &mut Vec<u8>, at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
    let le16 = |b: &mut Vec<u8>, at: usize, value: u16| put(b, at, &value.to_le_bytes());
    let le32 = |b: &mut Vec<u8>, at: usize, value: u32| put(b, at, &value.to_le_bytes());
    let le64 = |b: &mut Vec<u8>, at: usize, value: u64| put(b, at, &value.to_le_bytes());
    put(&mut b, 0, b"\x7fELF\x02\x01\x01");
    le16(&mut b, 16, 2); // ET_EXEC
    le16(&mut b, 18, 62); // EM_X86_64
    le32(&mut b, 20, 1);
    le64(&mut b, 24, GUARDED);
    le64(&mut b, 32, 0x40); // e_phoff
    le64(&mut b, 40, 0x2600); // e_shoff
    le16(&mut b, 52, 64);
    le16(&mut b, 54, 56);
    le16(&mut b, 56, 3);
    le16(&mut b, 58, 64);
    le16(&mut b, 60, 8);
    le16(&mut b, 62, 7);
    // PT_LOAD R+X over the headers and the code, PT_LOAD R over the unwind
    // data, PT_GNU_EH_FRAME over the header.
    for (index, (kind, flags, offset, address, size)) in [
        (
            1_u32,
            5_u32,
            0_u64,
            0x40_0000_u64,
            (TEXT_OFFSET + TEXT_SIZE) as u64,
        ),
        (1, 4, DATA_OFFSET as u64, DATA, 0x400),
        (
            0x6474_e550,
            4,
            DATA_OFFSET as u64,
            DATA,
            header.len() as u64,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x40 + index * 56;
        le32(&mut b, at, kind);
        le32(&mut b, at + 4, flags);
        le64(&mut b, at + 8, offset);
        le64(&mut b, at + 16, address);
        le64(&mut b, at + 24, address);
        le64(&mut b, at + 32, size);
        le64(&mut b, at + 40, size);
        le64(&mut b, at + 48, if kind == 1 { 0x1000 } else { 4 });
    }
    put(&mut b, TEXT_OFFSET, &code());
    put(&mut b, DATA_OFFSET, &header);
    put(&mut b, DATA_OFFSET + 0x100, &frames.0);
    put(&mut b, DATA_OFFSET + 0x300, &except);
    // .symtab and .strtab: the named functions, global.
    let mut strtab = vec![0_u8];
    let mut symtab = vec![0_u8; 24];
    for (name, address, size) in [
        ("guarded", GUARDED, 0x11_u64),
        ("check_range", CHECK_RANGE, 0x0d),
        ("helper", HELPER, 1),
        ("resume", RESUME, 1),
        ("split", SPLIT, 8),
        ("load", LOAD, 3),
    ] {
        let mut symbol = [0_u8; 24];
        symbol[..4].copy_from_slice(&(strtab.len() as u32).to_le_bytes());
        symbol[4] = 0x12; // STB_GLOBAL, STT_FUNC
        symbol[6..8].copy_from_slice(&1_u16.to_le_bytes());
        symbol[8..16].copy_from_slice(&address.to_le_bytes());
        symbol[16..24].copy_from_slice(&size.to_le_bytes());
        symtab.extend(symbol);
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    put(&mut b, 0x2400, &symtab);
    put(&mut b, 0x2500, &strtab);
    let names = [
        "",
        ".text",
        ".eh_frame_hdr",
        ".eh_frame",
        ".gcc_except_table",
        ".symtab",
        ".strtab",
        ".shstrtab",
    ];
    let mut shstrtab = Vec::new();
    let mut offsets = Vec::new();
    for name in names {
        offsets.push(shstrtab.len() as u32);
        shstrtab.extend_from_slice(name.as_bytes());
        shstrtab.push(0);
    }
    put(&mut b, 0x2580, &shstrtab);
    // sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info,
    // sh_entsize.
    let sections: [(u32, u64, u64, u64, u64, u32, u32, u64); 8] = [
        (0, 0, 0, 0, 0, 0, 0, 0),
        (1, 6, TEXT, TEXT_OFFSET as u64, TEXT_SIZE as u64, 0, 0, 0),
        (1, 2, DATA, DATA_OFFSET as u64, header.len() as u64, 0, 0, 0),
        (
            1,
            2,
            EH_FRAME,
            DATA_OFFSET as u64 + 0x100,
            frames.0.len() as u64,
            0,
            0,
            0,
        ),
        (
            1,
            2,
            EXCEPT,
            DATA_OFFSET as u64 + 0x300,
            except.len() as u64,
            0,
            0,
            0,
        ),
        (2, 0, 0, 0x2400, symtab.len() as u64, 6, 1, 24),
        (3, 0, 0, 0x2500, strtab.len() as u64, 0, 0, 0),
        (3, 0, 0, 0x2580, shstrtab.len() as u64, 0, 0, 0),
    ];
    for (index, (kind, flags, address, offset, size, link, info, entry)) in
        sections.into_iter().enumerate()
    {
        let at = 0x2600 + index * 64;
        le32(&mut b, at, offsets[index]);
        le32(&mut b, at + 4, kind);
        le64(&mut b, at + 8, flags);
        le64(&mut b, at + 16, address);
        le64(&mut b, at + 24, offset);
        le64(&mut b, at + 32, size);
        le32(&mut b, at + 40, link);
        le32(&mut b, at + 44, info);
        le64(&mut b, at + 48, 1);
        le64(&mut b, at + 56, entry);
    }
    b.truncate(0x2600 + 8 * 64);
    b
}

fn open() -> (crate::strings::fixtures::Scratch, Image) {
    let scratch = crate::strings::fixtures::Scratch::new("unwind-parts");
    let path = crate::strings::fixtures::write(&scratch.0, &elf_with_parts());
    let image = Image::open(&path).expect("open the fixture");
    (scratch, image)
}

#[test]
fn elf_unwind_index_coalesces_repeated_starts() {
    let mut bytes = elf_with_parts();
    let first = DATA_OFFSET + 12;
    bytes.copy_within(first..first + 8, first + 8);
    let scratch = crate::strings::fixtures::Scratch::new("repeated-unwind-start");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let starts = [GUARDED, CHECK_RANGE_COLD, HELPER, RESUME, SPLIT, SPLIT_COLD];
    assert_eq!(image.unwind_function_starts().unwrap(), starts);
    let index = UnwindIndex::build(&image).unwrap();
    let UnwindIndex::Elf(elf) = &index else {
        panic!("expected an ELF index");
    };
    assert_eq!(elf.rows.len(), starts.len());
    assert!(elf.rows.windows(2).all(|pair| pair[0].0 < pair[1].0));
    let guarded = index.entry(&image, GUARDED).unwrap();
    assert_eq!(guarded.exceptions.unwrap().pads[0].address, GUARDED_PAD);
}

#[test]
fn elf_unwind_index_validates_folded_aliases_and_keeps_the_first_fde() {
    let mut bytes = elf_with_parts();
    let first = DATA_OFFSET + 12;
    // Two distinct FDEs start at the same address after code folding.
    // Only the first has an exception table.
    bytes.copy_within(first..first + 4, first + 8);
    let second = first + 12;
    let offset = u32::from_le_bytes(bytes[second..second + 4].try_into().unwrap());
    let begin = DATA_OFFSET + offset as usize + 8;
    let relative = GUARDED as i64 - (DATA + u64::from(offset) + 8) as i64;
    bytes[begin..begin + 4].copy_from_slice(&(relative as i32).to_le_bytes());
    let scratch = crate::strings::fixtures::Scratch::new("folded-unwind-start");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let index = UnwindIndex::build(&image).unwrap();
    let guarded = index.entry(&image, GUARDED).unwrap();
    assert_eq!(guarded.exceptions.unwrap().pads[0].address, GUARDED_PAD);

    // A handler on a later alias must still count for exception coverage,
    // and neither description alone proves an unambiguous code range.
    bytes[first..first + 16].rotate_left(8);
    let aliased = crate::strings::fixtures::Scratch::new("folded-handler");
    let path = crate::strings::fixtures::write(&aliased.0, &bytes);
    let image = Image::open(&path).unwrap();
    let cover = image.unwind_cover().unwrap();
    assert!(!cover.handler_free(GUARDED));
    assert_eq!(cover.range(GUARDED), None);
    assert_eq!(image.unwind_facts().ranges[&GUARDED], GUARDED + 0x11);

    // Even a skipped alias needs a valid FDE pointer.
    bytes[second..second + 4].fill(0);
    let bad = crate::strings::fixtures::Scratch::new("invalid-folded-fde");
    let image = Image::open(&crate::strings::fixtures::write(&bad.0, &bytes)).unwrap();
    assert!(image.unwind_index_rows().is_err());
}

#[test]
fn elf_unwind_index_rejects_decreasing_starts() {
    let mut bytes = elf_with_parts();
    let first = DATA_OFFSET + 12;
    bytes[first..first + 16].rotate_left(8);
    let scratch = crate::strings::fixtures::Scratch::new("decreasing-unwind-start");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    assert!(image.unwind_index_rows().is_err());
}

#[test]
fn cancelled_elf_pad_scan_is_not_cached() {
    use crate::decompile::cancel;

    let (_scratch, image) = open();
    let index = UnwindIndex::build(&image).unwrap();
    let UnwindIndex::Elf(elf) = &index else {
        panic!("expected an ELF index");
    };
    let token = cancel::CancelToken::new();
    token.cancel();
    cancel::scoped(Some(token.id()), || {
        let _ = index.entry(&image, SPLIT_COLD);
        assert!(
            elf.pad_owners
                .iter()
                .all(|cache| cache.lock().unwrap().is_none())
        );
        assert!(UnwindIndex::build(&image).is_none());
    });
    let part = index.entry(&image, SPLIT_COLD).unwrap().part;
    assert!(matches!(
        part,
        Some(PartEvidence::ElfMidFrame {
            pad_owner: Some(PadOwner { start: SPLIT, .. }),
            ..
        })
    ));
}

#[test]
fn an_unread_owner_table_rules_out_even_a_unique_jump_owner() {
    for (at, value, reason) in [
        (0, 0x07, "unsupported LPStart encoding"),
        (8 + 11, 19, OWNER_TABLE_STOP), // cold header has a different action table
    ] {
        let mut bytes = elf_with_parts();
        bytes[DATA_OFFSET + 0x300 + at] = value;
        let scratch = crate::strings::fixtures::Scratch::new("unread-owner");
        let path = crate::strings::fixtures::write(&scratch.0, &bytes);
        let image = Image::open(&path).unwrap();
        let answers = Answers {
            index: UnwindIndex::build(&image).unwrap(),
            image: &image,
            pads: false,
        };
        let graph =
            crate::analysis::analyze_function(&image, CHECK_RANGE_COLD, PAD_LIMITS).unwrap();
        // Earlier plans disregarded a unique jump even when the bad
        // table's known LPStart ruled out this part.
        let entry = answers
            .index
            .entry_for(&image, CHECK_RANGE_COLD, false)
            .unwrap();
        let mut report = Report::default();
        from_unwind_entry(&mut report, &entry, &graph, &answers, false);
        let header = Header::read(report.lines.iter().map(String::as_str));
        assert_eq!(header.part_of, Some(None), "{report:?}");
        assert!(
            report.lines.iter().any(|line| line.contains(reason)),
            "{report:?}"
        );
        assert!(report.unknowns.iter().any(|(_, why)| why.contains(reason)));
        let UnwindIndex::Elf(elf) = &answers.index else {
            unreachable!()
        };
        assert!(elf.pad_owners[0].lock().unwrap().as_ref().unwrap().is_err());
        assert!(elf.pad_owners[1].lock().unwrap().is_none());
    }
}

#[test]
fn bad_sibling_lsda_only_blocks_owners_the_missing_offsets_could_reach() {
    for (base, site, unread) in [
        (SPLIT_COLD + 10, 0x01, None),
        (SPLIT_COLD, 0x01, Some(unwind_fragments::LSDA_BYTE_LIMIT)),
        (
            SPLIT_COLD + 10,
            0x0b,
            Some(unwind_fragments::LSDA_BYTE_LIMIT),
        ),
        (
            SPLIT_COLD + 10,
            0x07,
            Some("unsupported call-site encoding"),
        ),
    ] {
        let mut bytes = elf_with_parts();
        // A call-site span over 64 KiB. Only unsigned site encodings
        // prove an unread offset cannot reach below the given LPStart.
        let at = DATA_OFFSET + 0x300;
        let relative = (base as i64 - (EXCEPT + 1) as i64) as i16;
        bytes[at] = 0x1a;
        bytes[at + 1..at + 3].copy_from_slice(&relative.to_le_bytes());
        bytes[at + 3..at + 8].copy_from_slice(&[0xff, site, 0x81, 0x80, 4]);
        let scratch = crate::strings::fixtures::Scratch::new("bad-sibling-lsda");
        let path = crate::strings::fixtures::write(&scratch.0, &bytes);
        let image = Image::open(&path).unwrap();
        let index = UnwindIndex::build(&image).unwrap();
        let part = index.entry(&image, SPLIT_COLD).unwrap().part;
        let Some(PartEvidence::ElfMidFrame {
            pad_owner,
            pad_owner_unread,
            ..
        }) = part
        else {
            panic!("expected the cold part");
        };
        assert_eq!(pad_owner_unread.as_deref(), unread);
        if unread.is_none() {
            assert_eq!(pad_owner.map(|owner| owner.start), Some(SPLIT));
        } else {
            assert!(pad_owner.is_none());
        }
    }
}

#[test]
fn a_single_table_row_or_chain_limit_does_not_discard_other_tables() {
    for reason in [
        unwind_fragments::LSDA_ROW_LIMIT,
        unwind_fragments::LSDA_CHAIN_LIMIT,
    ] {
        let mut bytes = elf_with_parts();
        let lsda = DATA + (bytes.len() - DATA_OFFSET) as u64;
        bytes.push(0x00);
        bytes.extend((SPLIT_COLD + 10).to_le_bytes());
        bytes.extend([0xff, 0x01]);
        if reason == unwind_fragments::LSDA_ROW_LIMIT {
            bytes.extend([0x84, 0x80, 0x01]); // 4097 rows of four bytes
            bytes.resize(bytes.len() + 4097 * 4, 0);
        } else {
            bytes.extend([4, 0, 1, 1, 1]);
            bytes.extend([0, 1].repeat(64)); // no terminating action
        }
        let size = (bytes.len() - DATA_OFFSET) as u64;
        for field in [32, 40] {
            let at = 0x40 + 56 + field;
            bytes[at..at + 8].copy_from_slice(&size.to_le_bytes());
        }
        let scratch = crate::strings::fixtures::Scratch::new("local-lsda-limit");
        let image = Image::open(&crate::strings::fixtures::write(&scratch.0, &bytes)).unwrap();
        let UnwindIndex::Elf(mut elf) = UnwindIndex::build(&image).unwrap() else {
            panic!("expected ELF");
        };
        elf.owner_tables[0] = lsda;
        let scan = elf.pad_owners(&image, true).unwrap();
        assert_eq!(scan.missing_from, Some((SPLIT_COLD + 11, reason)));
        assert_eq!(scan.owners.len(), 1);
        assert_eq!(scan.owners[0].start, SPLIT);
    }
}

#[test]
fn malformed_owner_scan_is_cached_after_the_first_lookup() {
    let mut bytes = elf_with_parts();
    bytes[DATA_OFFSET + 0x300] = 0x07; // unsupported LPStart
    let scratch = crate::strings::fixtures::Scratch::new("cached-bad-lsda");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let index = UnwindIndex::build(&image).unwrap();
    let UnwindIndex::Elf(elf) = &index else {
        panic!("expected ELF");
    };
    for start in [CHECK_RANGE_COLD, SPLIT_COLD] {
        let part = index.entry(&image, start).unwrap().part;
        assert!(matches!(
            part,
            Some(PartEvidence::ElfMidFrame {
                pad_owner: None,
                pad_owner_unread: Some(_),
                ..
            })
        ));
        assert!(elf.pad_owners[1].lock().unwrap().is_some());
    }
}

#[test]
fn omitted_lpstart_does_not_spend_the_explicit_owner_budget() {
    let (_scratch, image) = open();
    let rows = image.unwind_index_rows().unwrap();
    let row = |start| *rows.iter().find(|r| r.0 == start).unwrap();
    // Repeat a known local-only table to exercise the scan independently
    // of the parser's input ordering checks.
    let mut many = vec![row(GUARDED); MAX_OWNER_FDES + 1];
    many.extend([row(SPLIT), row(SPLIT_COLD)]);
    let elf = ElfRows::read(&image, many).unwrap();
    assert_eq!(
        elf.scan_pad_owners(&image, MAX_OWNER_LSDA_BYTES, MAX_OWNER_STEPS, false),
        Err(OWNER_READ_LIMIT)
    );
    let owners = &elf
        .scan_pad_owners(&image, MAX_OWNER_LSDA_BYTES, MAX_OWNER_STEPS, true)
        .unwrap()
        .owners;
    assert_eq!(owners.len(), 1);
    assert_eq!(owners[0].start, SPLIT);
}

#[test]
fn short_explicit_lsda_fits_its_actual_read_budget() {
    let (_scratch, image) = open();
    let UnwindIndex::Elf(elf) = UnwindIndex::build(&image).unwrap() else {
        panic!("expected ELF");
    };
    let owners = &elf
        .scan_pad_owners(&image, 64, MAX_OWNER_STEPS, true)
        .unwrap()
        .owners;
    assert_eq!(owners.len(), 1);
    assert_eq!(owners[0].start, SPLIT);
    assert_eq!(
        elf.scan_pad_owners(&image, 16, MAX_OWNER_STEPS, true),
        Err(OWNER_READ_LIMIT)
    );
}

#[test]
fn owner_scan_grows_the_shared_table_for_a_cold_only_action() {
    let mut bytes = elf_with_parts();
    let (_, _, hot_lsda, cold_lsda) = tables();
    let hot = DATA_OFFSET + (hot_lsda - DATA) as usize;
    let cold = DATA_OFFSET + (cold_lsda - DATA) as usize;
    bytes[cold + 15] = 65; // action 65 starts 64 bytes into the shared action table
    bytes[hot + 96..hot + 98].copy_from_slice(&[0, 0]);
    let scratch = crate::strings::fixtures::Scratch::new("shared-cold-action");
    let image = Image::open(&crate::strings::fixtures::write(&scratch.0, &bytes)).unwrap();
    let UnwindIndex::Elf(elf) = UnwindIndex::build(&image).unwrap() else {
        panic!("expected ELF");
    };
    // One local probe, then a 64-byte prefix and only its missing suffix.
    assert_eq!(
        elf.scan_pad_owners(&image, 65, MAX_OWNER_STEPS, true),
        Err(OWNER_READ_LIMIT)
    );
    let scan = elf
        .scan_pad_owners(&image, 129, MAX_OWNER_STEPS, true)
        .unwrap();
    assert_eq!(scan.missing_from, None);
    assert_eq!(scan.owners.len(), 1);
    assert_eq!(scan.owners[0].start, SPLIT);
}

#[test]
fn llvm_split_header_can_point_to_pads_in_the_hot_fragment() {
    let mut bytes = elf_with_parts();
    let (_, _, hot_lsda, cold_lsda) = tables();
    for address in [hot_lsda, cold_lsda] {
        let at = DATA_OFFSET + (address + 1 - DATA) as usize;
        let relative = SPLIT as i64 - (address + 1) as i64;
        bytes[at..at + 8].copy_from_slice(&relative.to_le_bytes());
    }
    let scratch = crate::strings::fixtures::Scratch::new("llvm-hot-pad");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let index = UnwindIndex::build(&image).unwrap();
    assert!(
        !index
            .entry_for(&image, SPLIT, false)
            .unwrap()
            .exceptions
            .unwrap()
            .split_header
    );
    let table = index.entry(&image, SPLIT).unwrap().exceptions.unwrap();
    assert_eq!(table.pads[0].address, SPLIT + 1);
    assert_eq!(table.stopped_at, Some(cold_lsda));
    assert!(table.split_header);
    assert!(matches!(
        index.entry(&image, CHECK_RANGE_COLD).unwrap().part,
        Some(PartEvidence::ElfMidFrame {
            pad_owner_unread: None,
            ..
        })
    ));
    let graph = crate::analysis::analyze_function(&image, SPLIT, PAD_LIMITS).unwrap();
    let answers = Answers {
        image: &image,
        index,
        pads: false,
    };
    for (context, missing) in [
        (
            Context::for_profile(profile::before_x64_call_evidence()),
            true,
        ),
        (Context::current(), false),
    ] {
        let result = pipeline::run_with(&graph, &context, &answers).decompilation;
        assert_eq!(
            result.unknowns.iter().any(|gap| gap.address == Some(cold_lsda)
                && gap.reason.contains("exception table")),
            missing,
            "{:?}", result.unknowns,
        );
    }
}

#[test]
fn shared_lsdas_reuse_pads_only_for_matching_fde_lengths() {
    for length in [8_u32, 1] {
        let mut bytes = elf_with_parts();
        // Point guarded's FDE at split's table. For equal lengths both
        // own its pad. With a shorter FDE, guarded's row is clipped.
        let (_, _, split_lsda, _) = tables();
        let row = DATA_OFFSET + 16;
        let offset = u32::from_le_bytes(bytes[row..row + 4].try_into().unwrap());
        let fde = DATA_OFFSET + offset as usize;
        bytes[fde + 12..fde + 16].copy_from_slice(&length.to_le_bytes());
        let pointer = split_lsda as i64 - (DATA + u64::from(offset) + 17) as i64;
        bytes[fde + 17..fde + 21].copy_from_slice(&(pointer as i32).to_le_bytes());
        let scratch = crate::strings::fixtures::Scratch::new("lsda-cache");
        let path = crate::strings::fixtures::write(&scratch.0, &bytes);
        let image = Image::open(&path).unwrap();
        let UnwindIndex::Elf(elf) = UnwindIndex::build(&image).unwrap() else {
            panic!("expected an ELF index");
        };
        let single_read = elf.scan_pad_owners(&image, READ_CHUNK, MAX_OWNER_STEPS, false);
        if length == 8 {
            let owners = single_read.unwrap();
            assert_eq!(owners.owners.len(), 2);
            assert_eq!(
                (owners.owners[0].start, owners.owners[1].start),
                (GUARDED, SPLIT)
            );
            // Two rows (including the stop), one row in the shared cold
            // header and two visits to the pad, including the cache hit.
            assert_eq!(
                elf.scan_pad_owners(&image, READ_CHUNK, 3, false),
                Err(unwind_fragments::LSDA_WORK_LIMIT)
            );
            assert_eq!(
                elf.scan_pad_owners(&image, READ_CHUNK, 4, false),
                Err(unwind_fragments::LSDA_WORK_LIMIT)
            );
            assert_eq!(
                elf.scan_pad_owners(&image, READ_CHUNK, 5, false).unwrap(),
                owners
            );
            assert_eq!(
                elf.scan_pad_owners(&image, 64, 4, true),
                Err(unwind_fragments::LSDA_WORK_LIMIT)
            );
            assert_eq!(elf.scan_pad_owners(&image, 64, 5, true).unwrap(), owners);
            let part = SPLIT_COLD..SPLIT_COLD + 10;
            assert_eq!(elf.pad_owner(&image, part.clone(), false), Ok(None));
            assert_eq!(elf.pad_owner(&image, part, true), Err(OWNER_AMBIGUOUS));
        } else {
            assert_eq!(single_read, Err(OWNER_READ_LIMIT));
            let owners = elf
                .scan_pad_owners(&image, 2 * READ_CHUNK, MAX_OWNER_STEPS, false)
                .unwrap();
            assert_eq!(owners.owners.len(), 1);
            assert_eq!(owners.owners[0].start, SPLIT);
            assert_eq!(
                elf.scan_pad_owners(&image, 128, MAX_OWNER_STEPS, true)
                    .unwrap(),
                owners
            );
        }
    }
}

/// Several distinct FDEs share a table with an explicit LPStart. No
/// prefix of the owners is evidence that just one row names a pad.
#[test]
fn an_elf_pad_owner_limit_keeps_the_reason_in_partial_output() {
    let mut bytes = elf_with_parts();
    let mut frames = Frames(Vec::new());
    let handled = frames.cie(true);
    let plain = frames.cie(false);
    let lsda = DATA + (bytes.len() - DATA_OFFSET) as u64;
    let count = MAX_PAD_OWNERS / unwind_fragments::MAX_LSDA_ROWS + 1;
    let mut rows = Vec::new();
    for i in 0..count {
        let start = GUARDED + i as u64;
        let fde = frames.fde(handled, start, start + 1, Some(lsda), &[]);
        rows.push((start, fde));
    }
    let cold = frames.fde(plain, SPLIT_COLD, SPLIT_COLD + 10, None, &[0x0c, 7, 16]);
    rows.push((SPLIT_COLD, cold));
    assert!(frames.0.len() <= 0x200);
    bytes[DATA_OFFSET + 0x100..][..frames.0.len()].copy_from_slice(&frames.0);
    let mut header = (rows.len() as u32).to_le_bytes().to_vec();
    for (start, fde) in rows {
        header.extend(((start as i64 - DATA as i64) as i32).to_le_bytes());
        header.extend(((fde - DATA) as i32).to_le_bytes());
    }
    bytes[DATA_OFFSET + 8..][..header.len()].copy_from_slice(&header);

    bytes.push(0x00); // absolute LPStart, udata2 call-site fields
    bytes.extend(SPLIT_COLD.to_le_bytes());
    bytes.extend([0xff, 0x02, 0x80, 0xe0, 0x01]); // 4096 * 7 bytes
    for pad in 1..=4096_u16 {
        bytes.extend([0, 0, 0, 0]);
        bytes.extend(pad.to_le_bytes());
        bytes.push(0);
    }
    // Extend the PT_LOAD and PT_GNU_EH_FRAME extents.
    for (index, size) in [(1, bytes.len() - DATA_OFFSET), (2, 8 + header.len())] {
        for field in [32, 40] {
            let at = 0x40 + index * 56 + field;
            bytes[at..at + 8].copy_from_slice(&(size as u64).to_le_bytes());
        }
    }
    let scratch = crate::strings::fixtures::Scratch::new("shared-lsda");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let answers = Answers {
        image: &image,
        index: UnwindIndex::build(&image).unwrap(),
        pads: false,
    };
    let graph = crate::analysis::analyze_function(&image, SPLIT_COLD, PAD_LIMITS).unwrap();
    let output = pipeline::run_with(&graph, &Context::current(), &answers).decompilation;
    assert_eq!(output.status, DecompilationStatus::Partial);
    assert!(output.text().contains("landing pad owner limit"));
    assert!(
        output
            .unknowns
            .iter()
            .any(|unknown| unknown.reason.contains("landing pad owner limit"))
    );
}

#[test]
fn the_index_reads_landing_pads_parts_and_the_rows_they_belong_to() {
    let (_scratch, image) = open();
    let index = UnwindIndex::build(&image).expect("an unwind index");
    // guarded: its table's one row lands at the cleanup pad.
    let guarded = index.entry(&image, GUARDED).expect("guarded has a pad");
    assert_eq!((guarded.start, guarded.end), (GUARDED, GUARDED + 0x11));
    assert!(guarded.part.is_none());
    let table = guarded.exceptions.expect("an exception table");
    assert_eq!(table.lsda, Some(EXCEPT));
    assert_eq!(table.unread, None);
    assert_eq!(table.rows, 1);
    assert_eq!(
        table.pads,
        vec![LandingPad {
            address: GUARDED_PAD,
            sites: vec![(GUARDED + 1, GUARDED + 6)],
            more_sites: 0,
            cleanup: true,
            catches: 0,
            catch_all: false,
            filters: 0,
        }]
    );
    // The cold part: its first rule, and no table names a pad in it.
    let cold = index.entry(&image, CHECK_RANGE_COLD).expect("a part");
    assert_eq!(
        cold.part,
        Some(PartEvidence::ElfMidFrame {
            rule: "DW_CFA_def_cfa rbp+16".to_owned(),
            pad_owner: None,
            pad_owner_unread: None,
            branch_owner: None,
            branch_owner_unread: None,
        })
    );
    assert!(cold.exceptions.is_none());
    // The row its jump reaches is check_range's; a part is no owner.
    let owner = index.owner(&image, 0x40_102b).expect("check_range's row");
    assert_eq!((owner.start, owner.end), (CHECK_RANGE, CHECK_RANGE + 0x0d));
    assert_eq!(index.owner(&image, CHECK_RANGE_COLD + 1), None);
    assert_eq!(index.owner(&image, 0x40_1100), None);
    // split: the pad lies in its cold part, through the LPStart; the rows
    // end at the cold part's header.
    let split = index.entry(&image, SPLIT).expect("split has a pad");
    let table = split.exceptions.expect("an exception table");
    assert_eq!(table.pads.len(), 1);
    assert_eq!(table.pads[0].address, SPLIT_PAD);
    assert_eq!(table.stopped_at, Some(EXCEPT + 8 + 16));
    // The cold part: split's table names a pad inside it.
    let cold = index.entry(&image, SPLIT_COLD).expect("a part");
    let Some(PartEvidence::ElfMidFrame {
        rule,
        pad_owner,
        pad_owner_unread: None,
        branch_owner: None,
        branch_owner_unread: None,
    }) = cold.part
    else {
        panic!("{cold:?}");
    };
    assert_eq!(rule, "DW_CFA_def_cfa rsp+16");
    let pad_owner = pad_owner.expect("split names the pad");
    assert_eq!((pad_owner.start, pad_owner.pad), (SPLIT, SPLIT_PAD));
    // Its own table has a row without a pad: nothing to show.
    assert!(cold.exceptions.is_none());
    // A function without a table or a part has nothing to say.
    assert_eq!(index.entry(&image, HELPER), None);
    assert_eq!(index.entry(&image, CHECK_RANGE), None);
    // Not a row's start.
    assert_eq!(index.entry(&image, GUARDED + 1), None);
}

/// A callee source that answers the layer's questions from the image.
struct Answers<'a> {
    image: &'a Image,
    index: UnwindIndex,
    /// Whether it decodes landing pads (`landing_pad_graph`).
    pads: bool,
}

impl CalleeSource for Answers<'_> {
    fn unwind_entry(&self, entry: u64) -> Option<Arc<UnwindEntry>> {
        self.index.entry(self.image, entry).map(Arc::new)
    }

    fn unwind_entry_for(&self, entry: u64, x64_evidence: bool) -> Option<Arc<UnwindEntry>> {
        self.index
            .entry_for(self.image, entry, x64_evidence)
            .map(Arc::new)
    }

    fn unwind_entry_with(
        &self,
        entry: u64,
        x64_evidence: bool,
        branch_owner: bool,
    ) -> Option<Arc<UnwindEntry>> {
        self.index
            .entry_with(self.image, entry, x64_evidence, branch_owner)
            .map(Arc::new)
    }

    fn unwind_entry_later(&self, entry: u64) -> Option<Arc<UnwindEntry>> {
        self.index.later(self.image, entry).map(Arc::new)
    }

    fn unwind_owner(&self, address: u64) -> Option<OwnerRow> {
        self.index.owner(self.image, address)
    }

    fn landing_pad_graph(&self, pad: u64) -> Option<Arc<crate::analysis::FunctionGraph>> {
        self.pads
            .then(|| crate::analysis::analyze_function(self.image, pad, PAD_LIMITS).ok())
            .flatten()
            .map(Arc::new)
    }

    fn name(&self, address: u64) -> Option<String> {
        match address {
            CHECK_RANGE => Some("check_range".to_owned()),
            SPLIT => Some("split".to_owned()),
            _ => None,
        }
    }
}

/// Under the layer each shape is partial with its header in front of the
/// text the profile before the layer prints, which is unchanged; here no
/// landing pad's code is decoded, so none is shown.
#[test]
fn the_layer_adds_a_header_and_a_reason_and_the_profile_before_keeps_its_text() {
    let (_scratch, image) = open();
    let answers = Answers {
        image: &image,
        index: UnwindIndex::build(&image).unwrap(),
        pads: false,
    };
    let before = Context::for_profile(profile::before_unwind_parts());
    // The layers over unwind parts but the floats-and-saves layer, which
    // hides the alignment push of the split function's body.
    let now = Context::for_profile(profile::before_floats_and_saves());
    assert!(now.profile.has_unwind_parts() && !before.profile.has_unwind_parts());
    for (entry, first, part) in [
        (GUARDED, PADS_NOTE, false),
        (CHECK_RANGE_COLD, PART_NOTE, true),
        (SPLIT, PADS_NOTE, false),
        (SPLIT_COLD, PART_NOTE, true),
    ] {
        let graph = crate::analysis::analyze_function(
            &image,
            entry,
            crate::analysis::Limits {
                max_instructions: 1000,
                max_blocks: 100,
            },
        )
        .unwrap();
        let old = pipeline::run_with(&graph, &before, &answers).decompilation;
        let new = pipeline::run_with(&graph, &now, &answers).decompilation;
        let old_text: Vec<&str> = old.lines.iter().map(|line| line.text.as_str()).collect();
        let new_text: Vec<&str> = new.lines.iter().map(|line| line.text.as_str()).collect();
        let header = new_text.len() - old_text.len();
        assert!(header >= 2, "0x{entry:x}: {new_text:#?}");
        assert!(new_text[0].starts_with(first), "0x{entry:x}: {new_text:#?}");
        assert!(
            new_text[..header]
                .iter()
                .all(|line| line.starts_with("// ")),
            "{new_text:#?}"
        );
        // The rest of the text is the text of the profile before the layer.
        assert_eq!(new_text[header..], old_text[..]);
        assert_eq!(old.status, DecompilationStatus::Complete, "{old_text:#?}");
        assert_eq!(new.status, DecompilationStatus::Partial, "0x{entry:x}");
        assert_eq!(new.unknowns.len(), old.unknowns.len() + 1);
        let reason = &new.unknowns.last().unwrap().reason;
        let min = new.confidence.as_ref().map(|confidence| confidence.min);
        if part {
            assert!(reason.starts_with("unwind part of "), "{reason}");
            assert_eq!(min, Some(Confidence::Low));
            let row = new_text[..header]
                .iter()
                .find(|line| line.starts_with("// observed: the FDE"))
                .unwrap();
            assert!(row.contains("DW_CFA_def_cfa"), "{row}");
            assert!(!row.contains("a frame entered elsewhere"), "{row}");
            assert!(
                new_text[..header]
                    .iter()
                    .any(|line| { line.starts_with("// inferred:") && line.contains("frame") })
            );
        } else {
            assert!(reason.starts_with("1 landing pad not shown"), "{reason}");
            assert_eq!(
                min,
                old.confidence.as_ref().map(|confidence| confidence.min)
            );
        }
    }
    // The owner each part names: by its jump, by the table that names a
    // pad in it.
    let header = |entry| {
        let graph = crate::analysis::analyze_function(
            &image,
            entry,
            crate::analysis::Limits {
                max_instructions: 1000,
                max_blocks: 100,
            },
        )
        .unwrap();
        let text = pipeline::run_with(&graph, &now, &answers)
            .decompilation
            .text();
        Header::read(text.lines())
    };
    assert_eq!(header(CHECK_RANGE_COLD).part_of, Some(Some(CHECK_RANGE)));
    assert_eq!(header(SPLIT_COLD).part_of, Some(Some(SPLIT)));
    assert_eq!(header(GUARDED).pads, Some(Some(1)));
    assert_eq!(header(HELPER), Header::default());
}

#[test]
fn elf_landing_pad_live_ins_are_checked_against_the_unwind_entry_state() {
    // The pad writes to [rbx] and returns. RDX is the selector, but RCX
    // is undefined unless the pad itself sets it first.
    for (code, undefined) in [
        (&[0x48, 0x89, 0x13, 0x5b, 0xc3][..], false), // mov [rbx], rdx
        (&[0x48, 0x89, 0xc1, 0x48, 0x89, 0x0b, 0x5b, 0xc3], false), // mov rcx, rax; mov [rbx], rcx
        (&[0x48, 0x89, 0x0b, 0x5b, 0xc3], true),      // mov [rbx], rcx
    ] {
        let mut bytes = elf_with_parts();
        let at = TEXT_OFFSET + (GUARDED_PAD - TEXT) as usize;
        bytes[at..at + code.len()].copy_from_slice(code);
        let scratch = crate::strings::fixtures::Scratch::new("elf-pad-live-ins");
        let path = crate::strings::fixtures::write(&scratch.0, &bytes);
        let image = Image::open(&path).unwrap();
        let answers = Answers {
            image: &image,
            index: UnwindIndex::build(&image).unwrap(),
            pads: true,
        };
        let graph = crate::analysis::analyze_function(&image, GUARDED, PAD_LIMITS).unwrap();
        let before = Context::for_profile(profile::before_unwind_parts());
        let old = pipeline::run_with(&graph, &before, &answers).decompilation;
        assert_eq!(old.status, DecompilationStatus::Complete);
        assert!(!old.text().contains("landing_pad_"));
        let now = pipeline::run_with(&graph, &Context::current(), &answers).decompilation;
        assert!(now.text().contains("landing_pad_401008("), "{}", now.text());
        if undefined {
            assert_eq!(now.status, DecompilationStatus::Partial, "{}", now.text());
            assert!(
                now.unknowns.iter().any(|unknown| {
                    unknown.address == Some(GUARDED_PAD)
                        && unknown.reason.contains("reads rcx before writing it")
                }),
                "{:?}",
                now.unknowns
            );
        } else {
            assert_eq!(now.status, DecompilationStatus::Complete, "{now:?}");
            assert!(now.unknowns.is_empty());
        }
    }
}

#[test]
fn an_elf_landing_pad_can_read_mxcsr_control_during_scalar_arithmetic() {
    // The pad reads only RBX, the frame and the floating-point controls.
    // An XMM register it did not set itself would still be undefined.
    for (source, undefined) in [(0xc0, false), (0xc1, true)] {
        let mut bytes = elf_with_parts();
        let at = TEXT_OFFSET + (GUARDED_PAD - TEXT) as usize;
        bytes[at..at + 9].copy_from_slice(&[
            0x0f, 0x10, 0x03, // movups xmm0, [rbx]
            0xf3, 0x0f, 0x58, source, // addss xmm0, xmm0 or xmm1
            0x5b, 0xc3, // pop rbx; ret
        ]);
        let scratch = crate::strings::fixtures::Scratch::new("elf-pad-mxcsr");
        let path = crate::strings::fixtures::write(&scratch.0, &bytes);
        let image = Image::open(&path).unwrap();
        let answers = Answers {
            image: &image,
            index: UnwindIndex::build(&image).unwrap(),
            pads: true,
        };
        let graph = crate::analysis::analyze_function(&image, GUARDED, PAD_LIMITS).unwrap();
        let before = Context::for_profile(profile::before_x64_call_evidence());
        let old = pipeline::run_with(&graph, &before, &answers).decompilation;
        assert_eq!(old.status, DecompilationStatus::Partial);
        assert!(old.unknowns.iter().any(|unknown| {
            unknown.address == Some(GUARDED_PAD)
                && unknown.reason.contains("reads mxcsr before writing it")
        }));
        let now = pipeline::run_with(&graph, &Context::current(), &answers).decompilation;
        let text = now.text();
        assert!(text.contains("landing_pad_401008("), "{text}");
        assert!(text.contains("mxcsr=mxcsr"), "{text}");
        let reads = |register| {
            now.unknowns.iter().any(|unknown| {
                unknown.address == Some(GUARDED_PAD)
                    && unknown
                        .reason
                        .contains(&format!("reads {register} before writing it"))
            })
        };
        assert!(!reads("mxcsr"), "{text}\n{:?}", now.unknowns);
        assert_eq!(reads("xmm1"), undefined, "{text}\n{:?}", now.unknowns);
        let expected = if undefined {
            DecompilationStatus::Partial
        } else {
            DecompilationStatus::Complete
        };
        assert_eq!(now.status, expected, "{text}\n{:?}", now.unknowns);
    }
}

/// With the pads' code decoded, each landing pad is a routine of its own
/// after the body, under lines that name the call-site ranges and the
/// entry state; the body's text is the text before the layer.
#[test]
fn landing_pads_are_shown_after_the_body_as_routines_of_their_own() {
    let (_scratch, image) = open();
    let answers = Answers {
        image: &image,
        index: UnwindIndex::build(&image).unwrap(),
        pads: true,
    };
    let before = Context::for_profile(profile::before_unwind_parts());
    // The layers over unwind parts but the floats-and-saves layer, which
    // hides the alignment push of the split function's body.
    let now = Context::for_profile(profile::before_floats_and_saves());
    for (entry, pad) in [(GUARDED, GUARDED_PAD), (SPLIT, SPLIT_PAD)] {
        let graph = crate::analysis::analyze_function(
            &image,
            entry,
            crate::analysis::Limits {
                max_instructions: 1000,
                max_blocks: 100,
            },
        )
        .unwrap();
        let old = pipeline::run_with(&graph, &before, &answers);
        let new = pipeline::run_with(&graph, &now, &answers);
        let text: Vec<&str> = new
            .decompilation
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect();
        let old_text: Vec<&str> = old
            .decompilation
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect();
        assert!(text[0].starts_with(SHOWN_NOTE), "{text:#?}");
        assert!(
            text[0].starts_with(&format!("{SHOWN_NOTE}1 (0x{pad:x} ")),
            "{text:#?}"
        );
        assert!(text[1].starts_with("// observed: the exception table"));
        // The body follows the header, as before the layer.
        assert_eq!(text[2..2 + old_text.len()], old_text[..], "{text:#?}");
        let routine = &text[2 + old_text.len()..];
        assert_eq!(
            routine[0],
            format!(
                "{ROUTINE_NOTE}0x{pad:x}: code of this function that only the unwinder enters, shown as a routine of its own"
            )
        );
        assert!(routine[1].starts_with("// observed: the exception table at 0x"));
        assert!(routine[2].contains("rax = the exception object"));
        assert!(
            routine
                .iter()
                .any(|line| line.contains(&format!("landing_pad_{pad:x}("))),
            "{routine:#?}"
        );
        // Nothing is left unshown, and the reader of the header agrees.
        assert!(
            new.decompilation
                .unknowns
                .iter()
                .all(|unknown| !unknown.reason.contains("landing pad")
                    || unknown.reason.starts_with("in a landing pad")),
            "{:?}",
            new.decompilation.unknowns
        );
        let header = Header::read(text.iter().copied());
        assert_eq!((header.pads, header.shown), (None, Some(1)));
        // The signature reads the text as the layer found it.
        assert_eq!(
            new.before_unwind_parts.map(|before| before.0),
            Some(old.decompilation.status)
        );
        assert_eq!(
            crate::decompile::callee_reads::signature_of_output(&new, entry, "elf", "x86_64"),
            crate::decompile::callee_reads::signature_of_output(&old, entry, "elf", "x86_64"),
        );
    }
}

/// The x87 stack depth each instruction leaves, from its bytes.
#[test]
fn x87_instructions_push_and_pop_the_register_stack() {
    for (bytes, change) in [
        (&[0xdb, 0x2f][..], Some(1)),         // fld tbyte [rdi]
        (&[0xdd, 0x07], Some(1)),             // fld qword [rdi]
        (&[0xd9, 0xee], Some(1)),             // fldz
        (&[0xd9, 0xc1], Some(1)),             // fld st(1)
        (&[0xdf, 0x2f], Some(1)),             // fild qword [rdi]
        (&[0xdb, 0x3f], Some(-1)),            // fstp tbyte [rdi]
        (&[0xdd, 0xd8], Some(-1)),            // fstp st(0)
        (&[0xde, 0xc1], Some(-1)),            // faddp
        (&[0xde, 0xd9], Some(-2)),            // fcompp
        (&[0xdf, 0xe9], Some(-1)),            // fucomip
        (&[0xd9, 0xc9], Some(0)),             // fxch
        (&[0xd9, 0xe0], Some(0)),             // fchs
        (&[0xdb, 0xe3], None),                // fninit
        (&[0xdd, 0x27], None),                // frstor
        (&[0x66, 0x0f, 0x28, 0xc1], Some(0)), // movapd
        (&[0xc3], Some(0)),                   // ret
    ] {
        assert_eq!(x87_change(bytes), change, "{bytes:02x?}");
    }
}

/// `load` returns its `long double` in st(0), which the text does not
/// show: under the layer the function says so; before it, it did not.
#[test]
fn a_long_double_left_in_st0_at_the_return_is_a_reason() {
    let (_scratch, image) = open();
    let answers = Answers {
        image: &image,
        index: UnwindIndex::build(&image).unwrap(),
        pads: false,
    };
    let graph = crate::analysis::analyze_function(
        &image,
        LOAD,
        crate::analysis::Limits {
            max_instructions: 1000,
            max_blocks: 100,
        },
    )
    .unwrap();
    assert_eq!(x87_result(&graph, true), Some((LOAD + 2, 1)));
    assert_eq!(x87_result(&graph, false), Some((LOAD + 2, 1)));
    let old = pipeline::run_with(
        &graph,
        &Context::for_profile(profile::before_unwind_parts()),
        &answers,
    )
    .decompilation;
    let new = pipeline::run_with(&graph, &Context::current(), &answers).decompilation;
    let text: Vec<&str> = new.lines.iter().map(|line| line.text.as_str()).collect();
    assert_eq!(
        text[0],
        format!(
            "{RESULT_NOTE}the return at 0x{:x} leaves 1 value on the x87 register stack: a long double result in st(0) under the System V x86-64 ABI, which this text does not show",
            LOAD + 2
        )
    );
    assert_eq!(
        text[1..],
        old.lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()[..]
    );
    assert_eq!(new.status, DecompilationStatus::Partial);
    assert!(
        new.unknowns
            .iter()
            .any(|unknown| unknown.reason.starts_with("the long double result")),
        "{:?}",
        new.unknowns
    );
    assert_eq!(
        Header::read(text.iter().copied()).x87_result,
        Some(LOAD + 2)
    );
    // A function whose x87 values are all stored before it returns, or
    // that holds none, has nothing to say.
    for entry in [GUARDED, HELPER] {
        let graph = crate::analysis::analyze_function(
            &image,
            entry,
            crate::analysis::Limits {
                max_instructions: 1000,
                max_blocks: 100,
            },
        )
        .unwrap();
        assert_eq!(x87_result(&graph, true), None);
    }
}

/// The header lines as the reply reads them.
#[test]
fn the_reply_reads_the_header() {
    let header = Header::read(
        [
            "// unwind part: code split from the function at 0x1b4c (check_range), decompiled alone from 0x1b5d: partial, it runs in that function's frame",
            "// observed: the FDE at 0x8b8 covers 0x1b5d..0x1b67",
            "// landing pads not shown: 3 (0x1 cleanup; 0x2 catch; 0x3 catch), entered by the unwinder",
            "// landing pads shown after the body: 2 (0x4 cleanup; 0x5 catch), routines of their own",
            "uint64_t sub_1b5d() {",
            "// landing pads not shown: 9 (not read: below the header)",
        ]
        .into_iter(),
    );
    assert_eq!(header.part_of, Some(Some(0x1b4c)));
    assert_eq!(header.pads, Some(Some(3)));
    assert_eq!(header.shown, Some(2));
    let header = Header::read(
        [
            "// unwind part: code split from a function this text does not identify, decompiled alone from 0x1a3c: partial",
            "// exception table not read: the exception table at 0x728: unsupported call-site encoding; landing pads it may name are not shown",
        ]
        .into_iter(),
    );
    assert_eq!(header.part_of, Some(None));
    assert_eq!(header.pads, Some(None));
    assert_eq!(
        Header::read(["// assumes: x", "void f() {"].into_iter()),
        Header::default()
    );
}

#[test]
fn broken_pe_chains_are_parts_without_an_identified_primary() {
    use crate::strings::fixtures;

    // A .pdata entry for each ret, followed by its .xdata. The last
    // CHAININFO ends at the mapping boundary, before its chained record.
    let mut data = vec![0; 0x400];
    let mut row = |at: usize, begin: u32, unwind: u32| {
        for (i, word) in [begin, begin + 1, unwind].into_iter().enumerate() {
            data[at + i * 4..at + i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
    };
    for (i, info) in [
        0x2080, 0x2090, 0x20a0, 0x20b0, 0x20c0, 0x2100, 0x23fc, 0x2001,
    ]
    .into_iter()
    .enumerate()
    {
        row(i * 12, 0x1000 + i as u32, info);
    }
    row(0x94, 0x1000, 0x2080); // valid
    row(0xa4, 0x1002, 0x2080); // returns to its own begin
    row(0xb4, 0x1000, 0x20b0); // cycle
    row(0xc4, 0x1000, 0x9000); // primary header outside the image
    for i in 0..MAX_CHAIN {
        row(0x104 + 16 * i, 0x1010 + i as u32, 0x2110 + 16 * i as u32);
    }
    data[0x80] = 1;
    for at in [0x90, 0xa0, 0xb0, 0xc0, 0x3fc]
        .into_iter()
        .chain((0..MAX_CHAIN).map(|i| 0x100 + 16 * i))
    {
        data[at] = 1 | (4 << 3);
    }
    let mut bytes = fixtures::pe64_sections(&[0xc3; 0x40], &data);
    let directory = 0x98 + 112 + 24;
    bytes[directory..directory + 4].copy_from_slice(&0x2000_u32.to_le_bytes());
    bytes[directory + 4..directory + 8].copy_from_slice(&(8 * 12_u32).to_le_bytes());
    let scratch = fixtures::Scratch::new("pe-chains");
    let image = Image::open(&fixtures::write(&scratch.0, &bytes)).unwrap();
    let answers = Answers {
        index: UnwindIndex::build(&image).unwrap(),
        image: &image,
        pads: false,
    };
    let base = 0x1_4000_1000;
    assert!(answers.unwind_entry(base).is_none());
    for i in 1..8 {
        let graph = crate::analysis::analyze_function(&image, base + i, PAD_LIMITS).unwrap();
        let output = pipeline::run_with(&graph, &Context::current(), &answers).decompilation;
        let text = output.text();
        let owner = Header::read(text.lines()).part_of;
        assert_eq!(
            owner,
            Some(matches!(i, 1 | 7).then_some(base)),
            "row {i}: {text}"
        );
        assert_eq!(output.status, DecompilationStatus::Partial);
        if i == 7 {
            assert!(text.contains("indirect record"), "{text}");
            assert!(!text.contains("UNW_FLAG_CHAININFO"), "{text}");
        } else if i == 1 {
            assert!(text.contains("UNW_FLAG_CHAININFO"), "{text}");
        } else {
            assert!(
                output
                    .unknowns
                    .iter()
                    .any(|u| u.reason.contains("chain not followed")),
                "{text}"
            );
        }
    }
}

#[test]
fn an_early_stop_in_a_call_site_table_is_partial_even_before_the_first_pad() {
    for after_pad in [false, true] {
        let mut bytes = elf_with_parts();
        let at = DATA_OFFSET + 0x300;
        if after_pad {
            bytes[at + 3] = 8;
            bytes[at + 8..at + 12].copy_from_slice(&[2, 1, 8, 0]); // overlaps row one
        } else {
            bytes[at + 4] = 0x20; // outside guarded
        }
        let scratch = crate::strings::fixtures::Scratch::new("stopped-lsda");
        let path = crate::strings::fixtures::write(&scratch.0, &bytes);
        let image = Image::open(&path).unwrap();
        let answers = Answers {
            index: UnwindIndex::build(&image).unwrap(),
            image: &image,
            pads: true,
        };
        let graph = crate::analysis::analyze_function(&image, GUARDED, PAD_LIMITS).unwrap();
        let output = pipeline::run_with(&graph, &Context::current(), &answers).decompilation;
        let text = output.text();
        assert_eq!(output.status, DecompilationStatus::Partial, "{text}");
        assert!(
            output
                .unknowns
                .iter()
                .any(|u| u.reason.contains("exception table")
                    && u.address == Some(EXCEPT + if after_pad { 8 } else { 4 })),
            "{text}"
        );
        assert_eq!(text.contains("landing_pad_401008("), after_pad, "{text}");
    }
}

#[test]
fn an_llvm_split_header_is_not_a_missing_call_site() {
    let (_scratch, image) = open();
    let answers = Answers {
        index: UnwindIndex::build(&image).unwrap(),
        image: &image,
        pads: true,
    };
    let graph = crate::analysis::analyze_function(&image, SPLIT, PAD_LIMITS).unwrap();
    let output = pipeline::run_with(&graph, &Context::current(), &answers).decompilation;
    assert!(
        !output
            .unknowns
            .iter()
            .any(|u| u.reason.contains("exception table"))
    );
}

#[test]
fn a_cold_header_with_a_different_action_table_does_not_excuse_a_stop() {
    let mut bytes = elf_with_parts();
    bytes[DATA_OFFSET + 0x300 + 8 + 11] = 19; // declared span one byte short
    let scratch = crate::strings::fixtures::Scratch::new("unshared-lsda");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let index = UnwindIndex::build(&image).unwrap();
    let table = index.entry(&image, SPLIT).unwrap().exceptions.unwrap();
    assert_eq!(table.stopped_at, Some(EXCEPT + 8 + 16));
    assert!(!table.split_header);
}

#[test]
fn a_part_with_more_exits_than_checked_has_no_identified_owner() {
    let (_scratch, image) = open();
    let answers = Answers {
        index: UnwindIndex::build(&image).unwrap(),
        image: &image,
        pads: false,
    };
    let mut graph =
        crate::analysis::analyze_function(&image, CHECK_RANGE_COLD, PAD_LIMITS).unwrap();
    // The first sixteen distinct targets all lead to guarded. The
    // seventeenth leads to a different row.
    for extra in [GUARDED, HELPER] {
        graph
            .blocks
            .iter_mut()
            .find(|block| block.start == CHECK_RANGE_COLD)
            .unwrap()
            .instructions
            .last_mut()
            .unwrap()
            .successors = (GUARDED..GUARDED + MAX_EXITS as u64)
            .chain([extra])
            .collect();
        let entry = answers.unwind_entry(CHECK_RANGE_COLD).unwrap();
        let mut report = Report::default();
        from_unwind_entry(&mut report, &entry, &graph, &answers, false);
        let header = Header::read(report.lines.iter().map(String::as_str));
        assert_eq!(header.part_of, Some((extra == GUARDED).then_some(GUARDED)));
        if extra == HELPER {
            assert!(report.lines.iter().any(|line| line.contains("exit limit")));
        }
    }
}

/// Under the unwind-owners rules the function whose jumps enter the part
/// owns it also when the part has more exits than are read, unless an
/// exit that was read reaches another function's row.
#[test]
fn a_part_with_more_exits_than_checked_takes_its_branch_owner_when_no_exit_disagrees() {
    let (_scratch, image) = open();
    let answers = Answers {
        index: UnwindIndex::build(&image).unwrap(),
        image: &image,
        pads: false,
    };
    let mut graph =
        crate::analysis::analyze_function(&image, CHECK_RANGE_COLD, PAD_LIMITS).unwrap();
    // Exits into check_range, whose `js` enters the part, and to
    // addresses no row covers; or with one into the middle of guarded.
    let own = (CHECK_RANGE + 1..CHECK_RANGE + 12).chain(0x40_1100..0x40_1108);
    for (other, owner) in [(None, Some(CHECK_RANGE)), (Some(GUARDED + 1), None)] {
        graph
            .blocks
            .iter_mut()
            .find(|block| block.start == CHECK_RANGE_COLD)
            .unwrap()
            .instructions
            .last_mut()
            .unwrap()
            .successors = other.into_iter().chain(own.clone()).collect();
        for owners in [false, true] {
            let entry = answers
                .unwind_entry_with(CHECK_RANGE_COLD, true, owners)
                .unwrap();
            let mut report = Report::default();
            from_unwind_entry(&mut report, &entry, &graph, &answers, owners);
            let header = Header::read(report.lines.iter().map(String::as_str));
            assert_eq!(
                header.part_of,
                Some(owner.filter(|_| owners)),
                "{owners}: {report:?}"
            );
            let limit = report
                .lines
                .iter()
                .any(|line| line.contains("more than 16 distinct jump targets"));
            assert_eq!(limit, owners && owner.is_some(), "{report:?}");
            if !owners || owner.is_none() {
                assert!(report.lines.iter().any(|line| line.contains("exit limit")));
            }
        }
    }
}

#[test]
fn a_cut_short_pad_owner_index_is_no_evidence_for_one_owner() {
    let mut bytes = elf_with_parts();
    // Give split 32 different pads outside its row. Repeat that FDE in
    // the index to reach the image limit without a large fixture.
    let at = DATA_OFFSET + 0x300 + 8 + 11;
    bytes[at..at + 2].copy_from_slice(&[0x80, 1]); // 128-byte call-site table
    for i in 0..32 {
        bytes[at + 2 + i * 4..at + 6 + i * 4].copy_from_slice(&[0, 0, 1 + i as u8, 0]);
    }
    let scratch = crate::strings::fixtures::Scratch::new("many-pad-owners");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let rows = image.unwind_index_rows().unwrap();
    let row = |start| *rows.iter().find(|r| r.0 == start).unwrap();
    let mut repeated = vec![row(SPLIT); MAX_PAD_OWNERS / 32 + 1];
    repeated.push(row(SPLIT_COLD));
    let answers = Answers {
        index: UnwindIndex::Elf(ElfRows::read(&image, repeated).unwrap()),
        image: &image,
        pads: false,
    };
    let graph = crate::analysis::analyze_function(&image, SPLIT_COLD, PAD_LIMITS).unwrap();
    let entry = answers.unwind_entry(SPLIT_COLD).unwrap();
    let mut report = Report::default();
    from_unwind_entry(&mut report, &entry, &graph, &answers, false);
    let header = Header::read(report.lines.iter().map(String::as_str));
    assert_eq!(header.part_of, Some(None), "{report:?}");
    assert!(
        report
            .lines
            .iter()
            .any(|line| line.contains("pad owner limit"))
    );
}

#[test]
fn the_observed_call_site_count_includes_ranges_omitted_per_pad() {
    let (_scratch, image) = open();
    let index = UnwindIndex::build(&image).unwrap();
    let entry = index.entry(&image, GUARDED).unwrap();
    let graph = crate::analysis::analyze_function(&image, GUARDED, PAD_LIMITS).unwrap();
    let mut table = entry.exceptions.clone().unwrap();
    table.rows = 6;
    table.pads[0].sites = (0..4).map(|n| (GUARDED + n, GUARDED + n + 1)).collect();
    table.pads[0].more_sites = 2;
    let mut report = Report::default();
    landing_pads(&mut report, &entry, &table, &graph);
    let observed = report.pads.unwrap().observed;
    assert!(observed.contains("and 2 more"), "{observed}");
}

/// The tables of the other ELF architectures, of x86-64 images without an
/// index and of Mach-O images belong to semantic bit 60: under the profile
/// 0.2.4 served, the text and the status stay.
#[test]
fn tables_0_2_4_did_not_read_are_read_under_bit_60_only() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    use DecompilationStatus::{Complete, Partial};
    for (name, entry, shown, then) in [
        ("pads-aarch64.elf", 0x106d4, true, Complete),
        ("pads-riscv64.elf", 0x16fc, false, Complete),
        // The call that reads the program counter is not modeled.
        ("pads-i386.elf", 0x14b0, false, Partial),
        ("pads-x86_64-noindex.elf", 0x1630, true, Complete),
        ("pads-compact.dylib", 0x550, true, Complete),
        ("pads-framed.dylib", 0x550, true, Complete),
    ] {
        let image =
            Image::open(&fixtures.join("tests/fixtures/elf_exceptions").join(name)).unwrap();
        let answers = Answers {
            image: &image,
            index: UnwindIndex::build(&image).unwrap(),
            pads: true,
        };
        let limits = crate::analysis::Limits {
            max_instructions: 1000,
            max_blocks: 100,
        };
        let graph = crate::analysis::analyze_function(&image, entry, limits).unwrap();
        let run = |profile| {
            pipeline::run_with(&graph, &Context::for_profile(profile), &answers).decompilation
        };
        let text = |decompilation: &Decompilation| {
            let lines = decompilation.lines.iter().map(|line| line.text.as_str());
            lines.collect::<Vec<_>>().join("\n")
        };
        let before = run(profile::before_outputs_025());
        let now = run(profile::current());
        assert_eq!(before.status, then, "{name}");
        assert!(!text(&before).contains("landing pad"), "{}", text(&before));
        assert_eq!(text(&now).contains(SHOWN_NOTE), shown, "{}", text(&now));
        assert_eq!(text(&now).contains(PADS_NOTE), !shown, "{}", text(&now));
        assert_eq!(now.status == DecompilationStatus::Complete, shown, "{name}");
    }
}

/// A table that does not read is said to be unread, whatever its bytes.
#[test]
fn a_damaged_aarch64_table_is_reported_and_never_a_silent_complete() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let original =
        std::fs::read(fixtures.join("tests/fixtures/elf_exceptions/pads-aarch64.elf")).unwrap();
    let scratch = crate::strings::fixtures::Scratch::new("damaged-aarch64-lsda");
    let path = crate::strings::fixtures::write(&scratch.0, &original);
    let image = Image::open(&path).unwrap();
    let index = UnwindIndex::build(&image).unwrap();
    let (entry, table) = image
        .unwind_index_rows()
        .unwrap()
        .iter()
        .find_map(|row| Some((row.0, index.entry(&image, row.0)?.exceptions?)))
        .unwrap();
    assert!(table.unread.is_none() && !table.pads.is_empty());
    // An FDE that points to no CIE may still name a table.
    let fde = index.entry(&image, entry).unwrap().record_file_offset;
    let mut bytes = original.clone();
    bytes[fde.unwrap() as usize + 4] ^= 0x40;
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let damaged = UnwindIndex::build(&image)
        .unwrap()
        .entry(&image, entry)
        .unwrap();
    assert_eq!(
        damaged.exceptions.unwrap().unread.as_deref(),
        Some(FDE_UNREAD)
    );
    let at = table.lsda_file_offset.unwrap() as usize;
    // Each byte of the header and of the first rows, with three values.
    for offset in 0..16 {
        for value in [0x00, 0x7f, 0xff] {
            let mut bytes = original.clone();
            if bytes[at + offset] == value {
                continue;
            }
            bytes[at + offset] = value;
            let path = crate::strings::fixtures::write(&scratch.0, &bytes);
            let image = Image::open(&path).unwrap();
            let index = UnwindIndex::build(&image).unwrap();
            let exceptions = index
                .entry(&image, entry)
                .and_then(|entry| entry.exceptions);
            if (offset, value) == (4, 0) {
                // A call-site table of length zero is what compilers write for
                // a `noexcept` function: it is read, and names no pad.
                assert!(exceptions.is_none());
                continue;
            }
            let exceptions =
                exceptions.unwrap_or_else(|| panic!("byte {offset} = {value:#x}: nothing is said"));
            assert!(
                exceptions.unread.is_some()
                    || exceptions.stopped_at.is_some()
                    || !exceptions.pads.is_empty(),
                "byte {offset} = {value:#x}"
            );
        }
    }
}

/// What an ARM exception index says of a function whose handlers are not in
/// a C++ exception table, by the words of its row and of its table entry.
#[test]
fn an_arm_exception_index_row_says_what_its_function_has() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let original =
        std::fs::read(fixtures.join("tests/fixtures/elf_exceptions/pads-arm.elf")).unwrap();
    let scratch = crate::strings::fixtures::Scratch::new("arm-exidx");
    // `caught`: its row and its table entry, which are where they are mapped.
    const ENTRY: u64 = 0x10444;
    const ROW: usize = 0x388;
    const TABLE: usize = 0x3e8;
    let said = |changes: &[(usize, u32)]| {
        let mut bytes = original.clone();
        for &(at, word) in changes {
            bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
        let path = crate::strings::fixtures::write(&scratch.0, &bytes);
        let image = Image::open(&path).unwrap();
        let index = UnwindIndex::build(&image).unwrap();
        index.entry(&image, ENTRY)
    };
    let found = said(&[]).unwrap();
    assert_eq!(found.record_kind, Some(RecordKind::ArmExidx));
    assert_eq!(found.record, Some(ROW as u64));
    assert_eq!(found.exceptions.unwrap().pads.len(), 2);
    let word = |at: usize| u32::from_le_bytes(original[at..at + 4].try_into().unwrap());
    assert_eq!(word(ROW + 4) as usize, TABLE - (ROW + 4));
    // Unwinding stops here, or the row holds the unwind instructions.
    assert_eq!(said(&[(ROW + 4, 1)]), None);
    assert_eq!(said(&[(ROW + 4, 0x80b0_b0b0)]), None);
    // A routine of the ABI without descriptors, with some, and reserved.
    assert_eq!(said(&[(TABLE, 0x80b0_b0b0), (TABLE + 4, 0)]), None);
    assert_eq!(said(&[(TABLE, 0x8101_b0b0), (TABLE + 8, 0)]), None);
    for changes in [
        &[(TABLE, 0x80b0_b0b0), (TABLE + 4, 0x0004_0001)][..],
        &[(TABLE, 0x8300_0000)],
        // An entry outside the file.
        &[(ROW + 4, 0x3000_0000)],
        // More unwind instructions than there are bytes.
        &[(TABLE + 4, 0xff00_0000)],
    ] {
        let table = said(changes).unwrap().exceptions.unwrap();
        assert!(
            table.unread.is_some() || table.stopped_at.is_some(),
            "{changes:x?}: {table:?}"
        );
    }
    // Rows that are not in the order of their functions: the second starts at
    // 0x10000.
    let unread = said(&[(ROW + 8, 0xfc70)]).unwrap().exceptions.unwrap();
    assert!(
        unread.unread.unwrap().contains("not in the order"),
        "the index is not read"
    );
}
