//! Functions of MIPS and SPARC programs without symbols and unwind tables,
//! found by the instructions that open them.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

const BASE: u64 = 0x40_0000;
const DATA: u64 = 0x80_0000;
const MIPS: u16 = 8;
const SPARC32PLUS: u16 = 18;
const SPARC64: u16 = 43;

/// An ELF file with one readable and executable segment, `words` at
/// [`BASE`], and no sections. The entry is the first word.
fn elf(class64: bool, big: bool, machine: u16, flags: u32, words: &[u32]) -> Vec<u8> {
    elf_with_data(class64, big, machine, flags, words, 6, &[])
}

/// The same with a second segment of the permissions `access` that holds the
/// addresses `data`.
fn elf_with_data(
    class64: bool,
    big: bool,
    machine: u16,
    flags: u32,
    words: &[u32],
    access: u32,
    data: &[u64],
) -> Vec<u8> {
    let u16s = |value: u16| {
        if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    };
    let u32s = |value: u32| {
        if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    };
    let u64s = |value: u64| {
        if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    };
    let address = |value: u64| {
        if class64 {
            u64s(value).to_vec()
        } else {
            u32s(value as u32).to_vec()
        }
    };
    let (header, entry) = if class64 { (64, 56) } else { (52, 32) };
    let size = 4 * words.len() as u64;
    let mut file = b"\x7fELF".to_vec();
    file.extend([1 + u8::from(class64), 1 + u8::from(big), 1]);
    file.resize(16, 0);
    file.extend(u16s(2)); // executable
    file.extend(u16s(machine));
    file.extend(u32s(1));
    file.extend(address(BASE)); // entry
    file.extend(address(header)); // program headers
    file.extend(address(0));
    file.extend(u32s(flags));
    let count = 1 + u16::from(!data.is_empty());
    for value in [header as u16, entry, count, 0, 0, 0] {
        file.extend(u16s(value));
    }
    let data: Vec<u8> = data.iter().flat_map(|&value| address(value)).collect();
    let behind = (0x1000 + size).next_multiple_of(0x1000);
    for (access, offset, start, size) in [
        (5, 0x1000, BASE, size),
        (access, behind, DATA, data.len() as u64),
    ]
    .into_iter()
    .take(count.into())
    {
        file.extend(u32s(1)); // LOAD
        if class64 {
            file.extend(u32s(access));
        }
        for value in [offset, start, start, size, size] {
            file.extend(address(value));
        }
        if !class64 {
            file.extend(u32s(access));
        }
        file.extend(address(0x1000));
    }
    file.resize(0x1000, 0);
    file.extend(words.iter().flat_map(|&word| u32s(word)));
    if !data.is_empty() {
        file.resize(behind as usize, 0);
        file.extend(data);
    }
    file
}

/// `file` of [`elf_with_data`] with a section table that calls the first
/// `code` words of the first segment code and its other `constants` words
/// data.
fn with_sections(
    mut file: Vec<u8>,
    class64: bool,
    big: bool,
    code: u64,
    constants: u64,
) -> Vec<u8> {
    let bytes = |value: u64, size: usize| {
        if big {
            value.to_be_bytes()[8 - size..].to_vec()
        } else {
            value.to_le_bytes()[..size].to_vec()
        }
    };
    let word = if class64 { 8 } else { 4 };
    let table = file.len() as u64;
    let rows = [
        [0, 0, 0, 0, 0],
        [1, 6, BASE, 0x1000, 4 * code],
        [1, 2, BASE + 4 * code, 0x1000 + 4 * code, 4 * constants],
        // The names: none.
        [3, 0, 0, 0x0, 1],
    ];
    for [kind, flags, address, offset, size] in rows {
        file.extend(bytes(0, 4));
        file.extend(bytes(kind, 4));
        for value in [flags, address, offset, size] {
            file.extend(bytes(value, word));
        }
        file.extend(bytes(0, 8)); // link and info
        file.extend(bytes(1, word));
        file.extend(bytes(0, word));
    }
    let (offset, counts) = if class64 { (40, 58) } else { (32, 46) };
    file[offset..offset + word].copy_from_slice(&bytes(table, word));
    let row = (file.len() as u64 - table) / rows.len() as u64;
    for (index, value) in [row, rows.len() as u64, 3].into_iter().enumerate() {
        file[counts + 2 * index..][..2].copy_from_slice(&bytes(value, 2));
    }
    file
}

pub(crate) fn mips(words: &[u32]) -> Vec<u8> {
    elf(false, false, MIPS, 0x7000_1000, words) // O32, MIPS32r2
}

pub(crate) fn sparc64(words: &[u32]) -> Vec<u8> {
    elf(true, true, SPARC64, 0, words)
}

fn discovered(file: &[u8], frame_starts: bool, limits: DiscoveryLimits) -> Discovery {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "zword-frame-starts-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, file).unwrap();
    let image = Image::open(&path).unwrap();
    let found = discover_with_policy(
        &image,
        limits,
        DiscoveryPolicy {
            frame_starts,
            ..DiscoveryPolicy::CURRENT
        },
    );
    drop(image);
    std::fs::remove_file(&path).unwrap();
    found
}

/// The starts found by their instructions, as word numbers.
fn starts(file: &[u8]) -> Vec<u64> {
    let found = discovered(file, true, DiscoveryLimits::default());
    let mut starts = Vec::new();
    for candidate in &found.candidates {
        if candidate.evidence == [CandidateEvidence::ProloguePattern] {
            assert_eq!(candidate.confidence, CandidateConfidence::Speculative);
            starts.push((candidate.address - BASE) / 4);
        }
    }
    let before = discovered(file, false, DiscoveryLimits::default());
    assert!(
        before
            .candidates
            .iter()
            .all(|candidate| candidate.evidence != [CandidateEvidence::ProloguePattern])
    );
    assert_eq!(
        found.candidates.len(),
        before.candidates.len() + starts.len()
    );
    starts
}

// MIPS
const JR_RA: u32 = 0x03e0_0008;
const JR_T9: u32 = 0x0320_0008;
const JR_V0: u32 = 0x0040_0008;
const LUI_GP: u32 = 0x3c1c_0001;
const ADDIU_GP: u32 = 0x279c_0010;
const ADDU_GP_T9: u32 = 0x0399_e021;
const FRAME: u32 = 0x27bd_ffe0; // addiu $sp, $sp, -32
const SAVE_RA: u32 = 0xafbf_001c; // sw $ra, 28($sp)
const LOAD_RA: u32 = 0x8fbf_001c;
const FREE: u32 = 0x27bd_0020;
const ANDI: u32 = 0x3083_0003; // andi $v1, $a0, 3
const LI_V0: u32 = 0x2402_0001;

const fn beqz_a0(words: u32) -> u32 {
    0x1080_0000 | (words - 1)
}

const fn jal(word: u32) -> u32 {
    0x0c00_0000 | ((BASE as u32 >> 2) + word)
}

/// Position-independent code reads its own address from `$t9`: at the first
/// word of the function, in whichever register it keeps the result.
#[test]
fn mips_functions_that_compute_the_global_pointer_are_found() {
    let words = [
        JR_RA,
        0, // the entry
        LUI_GP,
        ADDIU_GP,
        ADDU_GP_T9,
        FRAME,
        SAVE_RA,
        LOAD_RA,
        JR_RA,
        FREE, // 2
        // A leaf that keeps it in $v1, behind two words of padding.
        0,
        0,
        0x3c03_0001,
        0x0079_1821,
        0x2463_0010,
        JR_RA,
        0x8c62_0000, // 12
        // $t9 first, and a tail call before the next function.
        LUI_GP,
        0x033c_e021,
        ADDIU_GP,
        JR_T9,
        0, // 17
        LUI_GP,
        ADDIU_GP,
        ADDU_GP_T9,
        JR_RA,
        0, // 22
    ];
    assert_eq!(starts(&mips(&words)), [2, 12, 17, 22]);
    let big = elf(false, true, MIPS, 0x7000_1000, &words);
    assert_eq!(starts(&big), [2, 12, 17, 22]);
}

#[test]
fn mips64_functions_with_a_frame_before_the_global_pointer_are_found() {
    let words = [
        JR_RA,
        0, // the entry
        0x67bd_ffd0,
        0xffbc_0020,
        LUI_GP,
        0x0399_e02d,
        0x679c_0010,
        JR_RA,
        0x67bd_0030, // 2
        0x3c03_0001,
        0x0079_182d,
        0x6463_0010,
        JR_RA,
        0xdc62_0000, // 9
        0x67bd_ffe0,
        0xffbf_0018,
        0xdfbf_0018,
        JR_RA,
        0x67bd_0020, // 14
    ];
    let file = elf(true, false, MIPS, 0x8000_0000, &words); // N64, MIPS64r2
    assert_eq!(starts(&file), [2, 9, 14]);
}

/// The compiler can put instructions before the frame: the function starts
/// with them, also when they return early.
#[test]
fn what_stands_before_the_frame_belongs_to_the_function() {
    let words = [
        JR_RA,
        0, // the entry
        ANDI,
        FRAME,
        SAVE_RA,
        LOAD_RA,
        JR_RA,
        FREE, // 2
        beqz_a0(4),
        ANDI,
        JR_RA,
        LI_V0,
        FRAME,
        SAVE_RA,
        LOAD_RA,
        JR_RA,
        FREE, // 8
        // The same with the return padded.
        beqz_a0(6),
        ANDI,
        JR_RA,
        LI_V0,
        0,
        0,
        FRAME,
        SAVE_RA,
        LOAD_RA,
        JR_RA,
        FREE, // 17
        // Not an early return: nothing goes on behind it.
        beqz_a0(2),
        ANDI,
        JR_RA,
        LI_V0, // 28
        FRAME,
        SAVE_RA,
        LOAD_RA,
        JR_RA,
        FREE, // 32
    ];
    assert_eq!(starts(&mips(&words)), [2, 8, 17, 32]);
}

/// A call that does not return ends a function, and so does a jump.
#[test]
fn a_function_behind_a_call_or_a_jump_is_found() {
    let words = [
        JR_RA,
        0, // the entry
        FRAME,
        SAVE_RA,
        jal(0),
        0, // 2: no return behind the call
        FRAME,
        SAVE_RA,
        LOAD_RA,
        0x1000_fff6,
        FREE, // 6: b 0
        FRAME,
        SAVE_RA,
        JR_V0,
        FREE, // 11
        ANDI,
        FRAME,
        SAVE_RA,
        LOAD_RA,
        JR_RA,
        FREE, // 15
    ];
    assert_eq!(starts(&mips(&words)), [2, 6, 11, 15]);
}

/// More words than an optimizing compiler puts before a frame: the start is
/// not guessed further back than that.
#[test]
fn a_long_run_before_the_frame_is_not_taken_with_it() {
    let mut words = vec![JR_RA, 0];
    words.extend([ANDI; 40]);
    words.extend([FRAME, SAVE_RA, LOAD_RA, JR_RA, FREE]);
    assert_eq!(starts(&mips(&words)), [42]);
}

/// A compiler can save registers on one path of a function only, behind the
/// returns of the others (`pred_perm` of GNU find). The branch over a return
/// shows that the function begins further back, however far that is. Where
/// its first word cannot be told, the save in its middle is still no start.
#[test]
fn a_frame_behind_an_early_return_starts_no_function() {
    let body = [FRAME, SAVE_RA, LOAD_RA, JR_RA, FREE];
    // One return 24 words behind the start, and two that make 48.
    let part = |words: &mut Vec<u32>| {
        words.extend([beqz_a0(24), 0]);
        words.extend([ANDI; 20]);
        words.extend([JR_RA, 0]);
    };
    for parts in [1, 2] {
        let mut words = vec![JR_RA, 0];
        (0..parts).for_each(|_| part(&mut words));
        words.extend(body);
        assert_eq!(starts(&mips(&words)), [2], "{parts}");
    }
    let mut words = vec![JR_RA, 0];
    words.extend([ANDI; 40]);
    words.extend([beqz_a0(4), 0, JR_RA, 0]);
    words.extend(body);
    assert_eq!(starts(&mips(&words)), [0_u64; 0]);
}

/// A frame alone, a positive or odd adjustment of `$sp`, an address that is
/// not computed from `$t9`, and plain data start nothing.
#[test]
fn other_words_start_no_function() {
    let words = [
        JR_RA,
        0, // the entry
        FRAME,
        ANDI,
        JR_RA,
        FREE, // no $ra, no $gp
        FREE,
        SAVE_RA,
        JR_RA,
        0, //
        0x27bd_fffc,
        SAVE_RA,
        JR_RA,
        0, // addiu $sp, $sp, -4
        LUI_GP,
        ADDIU_GP,
        JR_RA,
        0, //
        0x3c03_0001,
        0x0064_1821,
        JR_RA,
        0, // addu $v1, $v1, $a0
        0x6c6c_6548,
        0x6f77_206f,
        0x0064_6c72,
        0xffff_ffff, //
    ];
    assert_eq!(starts(&mips(&words)), Vec::<u64>::new());
}

/// A function without a frame, whose address is in writable data. Other
/// values that look like one: the inside of a function, a stub of
/// `.MIPS.stubs`, an address between two instructions, the page of an
/// address, and a constant in the segment of the code.
#[test]
fn a_mips_function_whose_address_is_in_writable_data_is_found() {
    let mut words = vec![
        JR_RA,
        0, // the entry
        ANDI,
        JR_RA,
        LI_V0, // 2
        ANDI,
        ANDI,
        JR_RA,
        LI_V0, // 5
        0,
        0,
        ANDI,
        JR_RA,
        LI_V0, // 11
        0x8f99_8010,
        0x03e0_7825,
        0x0320_f809,
        0x2418_0007, // 14: a stub
        beqz_a0(2),
        0,
        ANDI,
        JR_RA,
        LI_V0, // 18
    ];
    words.resize(0x4000, ANDI);
    words.extend([JR_RA, 0]);
    words.resize(0x8000, 0);
    words.extend([ANDI, JR_RA, LI_V0]); // 0x8000: at a multiple of 64 KiB
    let code = words.len() as u64;
    words.extend([0, ANDI, JR_RA, LI_V0, 0]); // no code, by the section table
    let constants = words.len() as u64 - code;
    let at = |word: u64| BASE + 4 * word;
    let data = [
        at(2),
        at(6),
        at(11),
        at(14),
        at(20),
        at(0x8000),
        at(code + 1),
        at(5) + 2,
        7,
        DATA,
    ];
    let found = |class64, big, flags, access, sections| {
        let mut file = elf_with_data(class64, big, MIPS, flags, &words, access, &data);
        if sections {
            file = with_sections(file, class64, big, code, constants);
        }
        discovered(&file, true, DiscoveryLimits::default())
            .candidates
            .into_iter()
            .filter(|candidate| candidate.address != BASE)
            .map(|candidate| (candidate.address, candidate.confidence, candidate.evidence))
            .collect::<Vec<_>>()
    };
    for (class64, big, flags) in [
        (false, false, 0x7000_1000),
        (false, true, 0x7000_1000),
        (true, false, 0x8000_0000),
    ] {
        let size = if class64 { 8 } else { 4 };
        let pointer = |address, slot| {
            (
                address,
                CandidateConfidence::Inferred,
                vec![CandidateEvidence::DataPointer { slot }],
            )
        };
        assert_eq!(
            found(class64, big, flags, 6, true),
            [pointer(at(2), DATA), pointer(at(11), DATA + 2 * size)]
        );
        // The table of a `switch` is in read-only data.
        assert_eq!(found(class64, big, flags, 4, true), []);
        // Without a section table nothing tells code from constants.
        assert_eq!(found(class64, big, flags, 6, false), []);
    }
}

/// The words that open a function are looked for in sections of code only, or
/// in the whole segment of a file without a section table.
#[test]
fn an_opening_among_constants_starts_no_function() {
    let function = [FRAME, SAVE_RA, LOAD_RA, JR_RA, FREE];
    let mut words = vec![JR_RA, 0];
    words.extend(function);
    let code = words.len() as u64;
    words.push(0);
    words.extend(function);
    let constants = words.len() as u64 - code;
    for (class64, big, flags) in [
        (false, false, 0x7000_1000),
        (false, true, 0x7000_1000),
        (true, true, 0x8000_0000),
    ] {
        let file = elf(class64, big, MIPS, flags, &words);
        assert_eq!(starts(&file), [2, code + 1]);
        let file = with_sections(file, class64, big, code, constants);
        assert_eq!(starts(&file), [2]);
    }
}

// SPARC
const SAVE: u32 = 0x9de3_bf50; // save %sp, -176, %sp
const RET: u32 = 0x81c7_e008;
const RESTORE: u32 = 0x81e8_0000;
const RETL: u32 = 0x81c3_e008;
const NOP: u32 = 0x0100_0000;
const MOV: u32 = 0x9010_2001; // mov 1, %o0
const CMP: u32 = 0x80a2_2000; // cmp %o0, 0

#[test]
fn sparc_functions_are_found_by_their_register_window() {
    let words = [
        RETL,
        NOP, // the entry
        SAVE,
        RET,
        RESTORE, // 2
        // Behind words that are no instructions.
        0,
        0,
        SAVE,
        RET,
        RESTORE, // 7
        // A large frame: sethi, xor, save %sp, %g1, %sp.
        NOP,
        0x033f_ffc0,
        0x8218_7c00,
        0x9de3_8001,
        RET,
        RESTORE, // 11
        // An early return: be +4.
        CMP,
        0x0280_0004,
        NOP,
        RETL,
        MOV,
        SAVE,
        RET,
        RESTORE, // 16
        // ba,a has no delay slot.
        SAVE,
        0x30bf_ffe8, // 24: ba,a 1
        SAVE,
        RET,
        RESTORE, // 26
        // A frame of a size that no compiler makes.
        0x9de3_bf51,
        RET,
        RESTORE, //
    ];
    assert_eq!(starts(&sparc64(&words)), [2, 7, 11, 16, 24, 26]);
    let small = elf(false, true, SPARC32PLUS, 0x100, &words);
    assert_eq!(starts(&small), [2, 7, 11, 16, 24, 26]);
}

/// The code is searched in pieces of just under 64 KiB, the most that is read
/// at once: a function at any place around the end of one is found once, with
/// the words before its frame.
#[test]
fn a_function_across_two_pieces_is_found_once() {
    const PIECE: usize = 16 * 1024;
    for shift in 0..100 {
        let mut words = vec![JR_RA, 0];
        // Code that ends nowhere near.
        words.resize(PIECE - 90 + shift, ANDI);
        words.extend([JR_RA, 0]);
        let start = words.len() as u64;
        words.extend([
            beqz_a0(4),
            ANDI,
            JR_RA,
            LI_V0,
            ANDI,
            LUI_GP,
            ADDIU_GP,
            ADDU_GP_T9,
            JR_RA,
            0,
        ]);
        words.resize(2 * PIECE + 100, ANDI);
        assert_eq!(starts(&mips(&words)), [start], "{shift}");
    }
}

/// Code that returns every few words, with a branch over each return and an
/// opening behind it: from every opening the way back is as long as it can
/// be. It ends early and says so, and what comes behind is still found.
#[test]
fn returns_with_a_branch_over_each_do_not_hold_the_search_up() {
    const PIECE: usize = 16 * 1024;
    let made = |over: u32, open: [u32; 2], back: u32, slot: u32| {
        let period = [over, slot, open[0], open[1], back, slot];
        let mut words = vec![back, slot];
        words.extend(period.iter().cycle().take(6 * PIECE));
        // Code that ends nowhere near, and an ordinary function.
        words.resize(words.len() + PIECE, open[1]);
        words.extend([back, slot]);
        let start = words.len() as u64;
        words.extend([open[0], open[1], back, slot]);
        (words, start)
    };
    let (words, start) = made(beqz_a0(6), [FRAME, SAVE_RA], JR_RA, 0);
    // `be` over the return, `save`, `mov %o0, %o1`, `retl`, `nop`.
    let sparc = made(
        0x0280_0006,
        [0x9de3_bf80, 0x9210_0008],
        0x81c3_e008,
        0x0100_0000,
    );
    for (file, start) in [(mips(&words), start), (sparc64(&sparc.0), sparc.1)] {
        let found = discovered(&file, true, DiscoveryLimits::default());
        let warnings = found.warnings.join("; ");
        assert!(warnings.contains("start search limit"), "{warnings}");
        let address = BASE + 4 * start;
        assert!(found.candidates.iter().any(|one| one.address == address));
    }
}

/// The limits of discovery hold, and say so.
#[test]
fn the_search_keeps_the_limits_of_discovery() {
    let mut words = vec![JR_RA, 0];
    for _ in 0..100 {
        words.extend([FRAME, SAVE_RA, LOAD_RA, JR_RA, FREE]);
    }
    let file = mips(&words);
    let found = |limits| {
        let found = discovered(&file, true, limits);
        (found.candidates.len(), found.warnings.join("; "))
    };
    let limits = DiscoveryLimits::default();
    assert_eq!(found(limits), (101, String::new()));
    let (count, warnings) = found(DiscoveryLimits {
        max_candidates: 10,
        ..limits
    });
    assert_eq!(count, 10);
    assert!(warnings.contains("candidate limit"), "{warnings}");
    let (count, warnings) = found(DiscoveryLimits {
        max_scan_bytes: 400,
        ..limits
    });
    assert_eq!(count, 21);
    assert!(warnings.contains("scan limit"), "{warnings}");
}
