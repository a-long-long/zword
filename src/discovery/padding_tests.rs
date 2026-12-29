//! PE x86-64 alignment padding never starts a function (sweep v125 on).

use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

const BASE: u64 = 0x1_4000_0000;
const TEXT: u64 = BASE + 0x1000;

/// A PE32+ x64 image with one executable section `.text` at RVA 0x1000
/// (file offset 0x200, 0x200 bytes), its entry at the start of `.text`,
/// holding these code bytes; the rest of the section is INT3.
pub(crate) fn pe_with_code(code: &[(u64, &[u8])]) -> Vec<u8> {
    let mut file = vec![0_u8; 0x400];
    file[0..2].copy_from_slice(b"MZ");
    file[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    file[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    file[coff..coff + 2].copy_from_slice(&0x8664_u16.to_le_bytes());
    file[coff + 2..coff + 4].copy_from_slice(&1_u16.to_le_bytes());
    file[coff + 16..coff + 18].copy_from_slice(&240_u16.to_le_bytes());
    let optional = coff + 20;
    file[optional..optional + 2].copy_from_slice(&0x20b_u16.to_le_bytes());
    file[optional + 16..optional + 20].copy_from_slice(&0x1000_u32.to_le_bytes());
    file[optional + 24..optional + 32].copy_from_slice(&BASE.to_le_bytes());
    file[optional + 32..optional + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
    file[optional + 36..optional + 40].copy_from_slice(&0x200_u32.to_le_bytes());
    file[optional + 56..optional + 60].copy_from_slice(&0x2000_u32.to_le_bytes());
    file[optional + 60..optional + 64].copy_from_slice(&0x200_u32.to_le_bytes());
    file[optional + 108..optional + 112].copy_from_slice(&16_u32.to_le_bytes());
    let section = optional + 240;
    file[section..section + 5].copy_from_slice(b".text");
    file[section + 8..section + 12].copy_from_slice(&0x200_u32.to_le_bytes());
    file[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
    file[section + 16..section + 20].copy_from_slice(&0x200_u32.to_le_bytes());
    file[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
    file[section + 36..section + 40].copy_from_slice(&0x6000_0020_u32.to_le_bytes());
    file[0x200..0x400].fill(0xcc);
    for (offset, bytes) in code {
        let at = 0x200 + *offset as usize;
        file[at..at + bytes.len()].copy_from_slice(bytes);
    }
    file
}

fn padding_starts(bytes: &[u8], strict: bool) -> Vec<u64> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "zword-pe-padding-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::File::create(&path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
    let image = Image::open(&path).unwrap();
    let found = discover_with_policy(
        &image,
        DiscoveryLimits::default(),
        DiscoveryPolicy {
            stub_sections_and_padding: strict,
            user_starts: Vec::new(),
            ..DiscoveryPolicy::CURRENT
        },
    );
    drop(image);
    std::fs::remove_file(path).unwrap();
    found
        .candidates
        .iter()
        .filter(|candidate| {
            candidate
                .evidence
                .contains(&CandidateEvidence::PaddingAlignedStart)
        })
        .map(|candidate| candidate.address)
        .collect()
}

#[test]
fn alignment_filler_between_functions_is_not_a_function_start() {
    let bytes = pe_with_code(&[
        // The entry function: ret, then three INT3.
        (0x00, &[0xc3]),
        // Filler that only returns: xchg ax, ax; ret (notepad.exe 0x140023ad4).
        (0x04, &[0x66, 0x90, 0xc3]),
        // A leaf reached by nothing: mov rax, rcx; ret.
        (0x10, &[0x48, 0x89, 0xc8, 0xc3]),
        // Zero fill after INT3 padding.
        (0x20, &[0, 0, 0, 0]),
        // A hot-patchable leaf: xchg ax, ax; mov eax, 1; ret.
        (0x30, &[0x66, 0x90, 0xb8, 1, 0, 0, 0, 0xc3]),
    ]);
    // Before v125 the filler and the zero fill each start a speculative
    // function.
    assert_eq!(
        padding_starts(&bytes, false),
        [TEXT + 0x04, TEXT + 0x10, TEXT + 0x20, TEXT + 0x30]
    );
    // From v125 only the code after padding does.
    assert_eq!(padding_starts(&bytes, true), [TEXT + 0x10, TEXT + 0x30]);
}

/// A PE32 i386 image like that of [`pe_with_code`].
pub(crate) fn pe32_with_code(code: &[(u64, &[u8])]) -> Vec<u8> {
    pe32_with_long_code(code, 0x200)
}

/// [`pe32_with_code`] with `size` bytes of code, a multiple of 0x200.
fn pe32_with_long_code(code: &[(u64, &[u8])], size: u32) -> Vec<u8> {
    let mut file = vec![0_u8; 0x200 + size as usize];
    let mut put = |at: usize, bytes: &[u8]| file[at..at + bytes.len()].copy_from_slice(bytes);
    let word = |value: u32| value.to_le_bytes();
    put(0, b"MZ");
    put(0x3c, &word(0x80));
    put(0x80, b"PE\0\0");
    put(0x84, &0x14c_u16.to_le_bytes());
    put(0x86, &1_u16.to_le_bytes());
    put(0x94, &224_u16.to_le_bytes());
    let optional = 0x98;
    put(optional, &0x10b_u16.to_le_bytes());
    put(optional + 16, &word(0x1000));
    put(optional + 28, &word(PE32_TEXT as u32 - 0x1000));
    put(optional + 32, &word(0x1000));
    put(optional + 36, &word(0x200));
    put(optional + 56, &word(0x1000 + size.next_multiple_of(0x1000)));
    put(optional + 60, &word(0x200));
    put(optional + 92, &word(16));
    let section = optional + 224;
    put(section, b".text");
    put(section + 8, &word(size));
    put(section + 12, &word(0x1000));
    put(section + 16, &word(size));
    put(section + 20, &word(0x200));
    put(section + 36, &word(0x6000_0020));
    put(0x200, &vec![0xcc; size as usize]);
    for (offset, bytes) in code {
        put(0x200 + *offset as usize, bytes);
    }
    file
}

const PE32_TEXT: u64 = 0x40_1000;

/// The candidates of `bytes`, as offsets from `text`, with their evidence.
fn starts(bytes: &[u8], text: u64, hotpatch: bool) -> Vec<(u64, Vec<CandidateEvidence>)> {
    let image = Image::open_snapshot_bytes("starts.exe".as_ref(), bytes.to_vec().into()).unwrap();
    let policy = DiscoveryPolicy {
        pe_i386_hotpatch_starts: hotpatch,
        ..DiscoveryPolicy::CURRENT
    };
    discover_with_policy(&image, DiscoveryLimits::default(), policy)
        .candidates
        .iter()
        .map(|found| {
            (
                found.address - text,
                found.evidence.iter().cloned().collect(),
            )
        })
        .collect()
}

/// `mov edi, edi; push ebp; mov ebp, esp` in 32-bit Windows code nothing
/// calls directly: the function starts at the `mov`. A prologue without it,
/// one that is called two bytes into such a function, and one in x86-64 code
/// keep their starts.
#[test]
fn a_hot_patchable_function_starts_at_its_filler() {
    let bytes = pe32_with_code(&[
        // call +0x42; ret
        (0x00, &[0xe8, 0x3d, 0, 0, 0, 0xc3]),
        (0x10, &[0x8b, 0xff, 0x55, 0x8b, 0xec, 0x5d, 0xc3]),
        // Behind the last function without padding, at an odd address.
        (0x17, &[0x8b, 0xff, 0x55, 0x8b, 0xec, 0x5d, 0xc3]),
        (0x20, &[0x55, 0x8b, 0xec, 0x5d, 0xc3]),
        // mov edi, eax is an instruction of the function before.
        (0x30, &[0x8b, 0xf8, 0x55, 0x8b, 0xec, 0x5d, 0xc3]),
        (0x40, &[0x8b, 0xff, 0x55, 0x8b, 0xec, 0x5d, 0xc3]),
    ]);
    let prologues = |hotpatch| -> Vec<u64> {
        starts(&bytes, PE32_TEXT, hotpatch)
            .into_iter()
            .filter(|(_, evidence)| evidence.contains(&CandidateEvidence::ProloguePattern))
            .map(|(offset, _)| offset)
            .collect()
    };
    assert_eq!(prologues(false), [0x12, 0x19, 0x20, 0x32]);
    assert_eq!(prologues(true), [0x10, 0x17, 0x20, 0x32]);
    let all = starts(&bytes, PE32_TEXT, true);
    assert!(all.iter().any(|(offset, _)| *offset == 0x42), "{all:?}");
    assert!(all.iter().all(|(offset, _)| ![0x12, 0x19].contains(offset)));
    // The same two bytes in front of an x86-64 prologue mean nothing.
    let wide = pe_with_code(&[
        (0x00, &[0xc3]),
        (0x10, &[0x8b, 0xff, 0x55, 0x48, 0x8b, 0xec, 0x5d, 0xc3]),
    ]);
    assert_eq!(starts(&wide, TEXT, false), starts(&wide, TEXT, true));
}

/// The scan reads the code in windows. A hot-patchable function that starts
/// at the last place of one, or at any place near it, starts at its
/// `mov edi, edi` too.
#[test]
fn a_hot_patchable_function_at_the_edge_of_a_window_starts_at_its_filler() {
    let edge = WINDOW_BYTES as u64;
    for start in edge - 8..edge + 4 {
        let bytes = pe32_with_long_code(
            &[
                (0x00, &[0xc3]),
                (start, &[0x8b, 0xff, 0x55, 0x8b, 0xec, 0x5d, 0xc3]),
            ],
            2 * WINDOW_BYTES as u32,
        );
        let found: Vec<u64> = starts(&bytes, PE32_TEXT, true)
            .into_iter()
            .map(|(offset, _)| offset)
            .collect();
        assert_eq!(found, [0, start], "at {start:#x}");
    }
}

/// Two bytes in front of a multiple of 16, `mov edi, edi` can be alignment
/// that an assembler wrote behind the function before. It opens a function
/// there when the five bytes for the patch stand before it.
#[test]
fn a_filler_in_front_of_an_aligned_function_is_alignment_without_room_for_a_patch() {
    let function = [0x8b, 0xff, 0x55, 0x8b, 0xec, 0x5d, 0xc3];
    let first = |before: &[u8], filler: u64| {
        let bytes = pe32_with_code(&[
            (0x00, &[0xc3]),
            (filler - before.len() as u64, before),
            (filler, &function),
        ]);
        starts(&bytes, PE32_TEXT, true)
            .into_iter()
            .filter(|(_, evidence)| evidence.contains(&CandidateEvidence::ProloguePattern))
            .map(|(offset, _)| offset)
            .collect::<Vec<u64>>()
    };
    // mov eax, ecx; pop ebp; ret 8
    let code = [0x89, 0xc8, 0x5d, 0xc2, 0x08, 0x00];
    assert_eq!(first(&code, 0x3e), [0x40]);
    // A longer alignment: lea esp, [esp]; mov edi, edi.
    assert_eq!(first(&[0x8d, 0xa4, 0x24, 0, 0, 0, 0], 0x3e), [0x40]);
    for fill in [0xcc, 0x90, 0x00] {
        assert_eq!(first(&[fill; 5], 0x3e), [0x3e], "{fill:#x}");
    }
    // At any other place it is no alignment.
    assert_eq!(first(&code, 0x3c), [0x3c]);
}
