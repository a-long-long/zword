use super::*;
use crate::decompile::calls::{Callee, Prototype};
use crate::decompile::{callees, protos};

const A: u64 = 0x1000;
const B: u64 = 0x1100;
const C: u64 = 0x1200;
const D: u64 = 0x1300;
const MALLOC: u64 = 0x1400;
const STRLEN: u64 = 0x1500;
const MEMSET: u64 = 0x1600;
const ABORT: u64 = 0x1700;
const STRDUP: u64 = 0x1800;
const STRNLEN: u64 = 0x1900;
const STRSPN: u64 = 0x1a00;
const STRCSPN: u64 = 0x1b00;
const WCTYPE: u64 = 0x1c00;
const STRXFRM: u64 = 0x1d00;
const STRTOUL: u64 = 0x1e00;
const STAT: u64 = 0x1f00;
const TCGETATTR: u64 = 0x2000;
const TCSETATTR: u64 = 0x2100;
const E: u64 = 0x1380;
const DATA: u64 = 0x4000;
const TABLE: u64 = 0x4080;

struct Library;
impl CalleeSource for Library {
    fn prototype(&self, target: &Callee<'_>) -> Option<Prototype> {
        let name = match target {
            Callee::Address(MALLOC) => "malloc",
            Callee::Address(STRLEN) => "strlen",
            Callee::Address(MEMSET) => "memset",
            Callee::Address(ABORT) => "abort",
            Callee::Address(STRDUP) => "strdup",
            Callee::Address(STRNLEN) => "strnlen",
            Callee::Address(STRSPN) => "strspn",
            Callee::Address(STRCSPN) => "strcspn",
            Callee::Address(WCTYPE) => "wctype",
            Callee::Address(STRXFRM) => "strxfrm",
            Callee::Address(STRTOUL) => "strtoul",
            Callee::Address(STAT) => "stat",
            Callee::Address(TCGETATTR) => "tcgetattr",
            Callee::Address(TCSETATTR) => "tcsetattr",
            _ => return None,
        };
        let found = protos::lookup(protos::Family::for_format("elf")?, None, name)?;
        callees::convert(found.prototype, "elf", "x86_64")
    }
    fn string_at(&self, address: u64) -> Option<(String, bool)> {
        (address == DATA).then(|| ("example".to_owned(), false))
    }
}

fn rel(address: u64, mut code: Vec<u8>, target: u64) -> Vec<u8> {
    code.push(0xe8);
    code.extend_from_slice(
        &((target as i64 - address as i64 - code.len() as i64 - 4) as i32).to_le_bytes(),
    );
    code
}
fn call(address: u64, code: &[u8], target: u64) -> Vec<u8> {
    let mut bytes = rel(address, code.to_vec(), target);
    bytes.push(0xc3);
    bytes
}

fn answers(code: Vec<(u64, Vec<u8>)>, windows: bool) -> Answers {
    answers_with(code, windows, &[])
}

/// The answers for an image with the jump table `table` at `TABLE`.
fn answers_with(code: Vec<(u64, Vec<u8>)>, windows: bool, table: &[u8]) -> Answers {
    with_index(code, windows, table).0
}

fn with_index(code: Vec<(u64, Vec<u8>)>, windows: bool, table: &[u8]) -> (Answers, CallerIndex) {
    with_extents(code, windows, table, None)
}

fn with_extents(
    mut code: Vec<(u64, Vec<u8>)>,
    windows: bool,
    table: &[u8],
    short: Option<u64>,
) -> (Answers, CallerIndex) {
    let functions = code
        .iter()
        .map(|(a, b)| (*a, *a + b.len() as u64 + u64::from(short == Some(*a))))
        .collect::<Vec<_>>();
    let starts = functions.iter().map(|r| r.0).collect::<Vec<_>>();
    for addr in [
        MALLOC, STRLEN, MEMSET, ABORT, STRDUP, STRNLEN, STRSPN, STRCSPN, WCTYPE, STRXFRM, STRTOUL,
        STAT, TCGETATTR, TCSETATTR,
    ] {
        code.push((addr, vec![0xc3]));
    }
    let mut index = CallerIndex::scan(code, &[], None, A);
    index.set_functions(functions);
    let segments = [Segment {
        name: None,
        address: DATA,
        memory_size: 0x100,
        file_offset: 0,
        file_size: 0x100,
        readable: true,
        writable: false,
        executable: false,
    }];
    let mut scan = Scan {
        callees: &Library,
        segments: &segments,
        data: data_range(&segments),
        absolute: true,
        windows,
        elf: !windows,
        factory: InstructionInfoFactory::new(),
        positions: widths::Positions::new(flow::registers(windows)),
        read: &|address, len| (address == TABLE).then(|| table.get(..len).map(<[u8]>::to_vec))?,
        walk: flow::Walk::default(),
        calls: Vec::new(),
        walk_calls: 0,
        last_site: 0,
        known: Default::default(),
        answers: Vec::new(),
        locals: Vec::new(),
        structs: Vec::new(),
        frame_tags: Vec::new(),
        frame_overflow: false,
        row_tags: [0; ARGS],
        found: Default::default(),
        types: pointees::Found::new(true),
    };
    (index.summarize(&mut scan, &starts), index)
}

const BYTE_LOAD: &[u8] = &[0x0f, 0xb6, 0x07, 0xc3];
const COPY: &[u8] = &[0x48, 0x89, 0xf8, 0xc3];

#[test]
fn whole_words_through_frame_and_permuted_calls() {
    let spill = [
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x48, 0x89, 0x75, 0xf8, 0x48, 0x8b, 0x7d,
        0xf8,
    ]; // rsi -> [rbp-8] -> rdi
    let mut body = rel(A, spill.to_vec(), B);
    body.extend([0xc9, 0xc3]);
    let types = answers(
        vec![(A, body), (B, call(B, &[], C)), (C, BYTE_LOAD.to_vec())],
        false,
    );
    assert_eq!(types.pointers(A), 0x0202);
    assert_eq!(types.pointers(B), 0x0101);
    assert_eq!(
        answers(
            vec![(A, call(A, &[], B)), (B, vec![0x0f, 0xb6, 0x01, 0xc3])],
            true
        )
        .pointers(A),
        0x0101
    );
}

#[test]
fn a_cursor_in_a_loop_is_a_witness_but_an_advanced_argument_is_not_a_copy() {
    let cursor = vec![
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x7d, 0xf8, 0x48, 0x8b, 0x45, 0xf8, 0x0f, 0xb6, 0x00,
        0x48, 0x83, 0x45, 0xf8, 1, 0x84, 0xc0, 0x75, 0xf0, 0xc9, 0xc3,
    ];
    let types = answers(
        vec![
            (A, call(A, &[], B)),
            (B, cursor),
            (C, call(C, &[0x48, 0xff, 0xc7], B)),
        ],
        false,
    );
    assert_eq!(types.pointers(A), 0x0101);
    assert_eq!(types.pointers(C), 0);
}

#[test]
fn prototypes_and_known_results_in_both_directions() {
    let mut body = rel(A, vec![0xbf, 8, 0, 0, 0], MALLOC);
    body.extend([0x48, 0x89, 0xc7]); // mov rdi, rax
    let types = answers(
        vec![
            (A, call(A, &body, B)),
            (B, COPY.to_vec()),
            (C, call(C, &[], D)),
            (D, call(D, &[], STRLEN)),
        ],
        false,
    );
    assert_eq!(types.pointers(B), 1);
    assert_eq!(types.pointers(C), 0x0101);
    assert_eq!(types.pointers(D), 0x0101);
    let types = answers(vec![(A, call(A, &[], MEMSET))], false);
    assert_eq!(types.pointers(A), 1);
}

#[test]
fn each_observed_site_must_agree_including_unknown_and_unreadable_callers() {
    let string = &[0xbf, 0, 0x40, 0, 0];
    let global = &[0x48, 0x8d, 0x3d, 0x09, 0x30, 0, 0]; // lea rdi, [rip+0x3009]
    let local = &[0x48, 0x83, 0xec, 0x18, 0x48, 0x8d, 0x7c, 0x24, 8];
    for (origin, mask) in [(&string[..], 0x0101), (&global[..], 1), (&local[..], 1)] {
        assert_eq!(
            answers(vec![(A, call(A, origin, C)), (C, COPY.to_vec())], false).pointers(C),
            mask
        );
    }
    for origin in [
        &[0xbf, 3, 0, 0, 0][..],
        &[0x48, 0x8b, 0x38],
        &[0x0f, 0x0b],
        &[],
    ] {
        let result = answers(
            vec![
                (A, call(A, string, C)),
                (B, call(B, origin, C)),
                (C, COPY.to_vec()),
            ],
            false,
        );
        assert_eq!(result.pointers(C), 0, "{origin:x?}");
    }
    let result = answers(
        vec![
            (A, call(A, string, C)),
            (B, call(B, string, C)),
            (C, COPY.to_vec()),
        ],
        false,
    );
    assert_eq!(result.pointers(C), 0x0101);
}

#[test]
fn no_proof_from_partial_overwrites_mixed_uses_or_scalar_callers() {
    for code in [
        &[0x48, 0x83, 0xe7, 7][..], // and rdi,7 (then no copy)
        &[0x89, 0xff],              // mov edi,edi
        &[
            0x48, 0x89, 0x7c, 0x24, 0xf8, 0xc6, 0x44, 0x24, 0xf9, 1, 0x48, 0x8b, 0x7c, 0x24, 0xf8,
        ],
        &[0x8b, 7], // dword read conflicts with the callee's byte read
        &[0x48, 0x89, 0x7c, 0x24, 0xf8, 0x8b, 0x44, 0x24, 0xfc], // high half of a spill
        &[
            0x48, 0x83, 0xec, 0x18, 0x48, 0x89, 0x7c, 0x24, 8, 0x48, 0x89, 0xe0, 0x48, 0x83, 0xc0,
            8, 0x48, 0xc7, 0, 1, 0, 0, 0, 0x48, 0x8b, 0x7c, 0x24, 8,
        ], // alias
        &[0x85, 0xf6, 0x74, 3, 0x48, 0xff, 0xc7], // the argument differs along one path
    ] {
        let result = answers(vec![(A, call(A, code, B)), (B, BYTE_LOAD.to_vec())], false);
        assert_eq!(result.pointers(A), 0, "{code:x?}");
    }
    let mixed = answers(
        vec![
            (A, call(A, &[], C)),
            (B, call(B, &[0xbf, 7, 0, 0, 0], C)),
            (C, BYTE_LOAD.to_vec()),
        ],
        false,
    );
    assert_eq!(mixed.pointers(A), 0x0101);
    assert_eq!(mixed.pointers(C), 0);
    // An integer use of a copied parameter on another path vetoes all paths.
    let mixed = answers(
        vec![
            (A, call(A, &[], B)),
            (
                B,
                vec![0x85, 0xf6, 0x74, 4, 0x0f, 0xb6, 7, 0xc3, 0x89, 0xf8, 0xc3],
            ),
        ],
        false,
    );
    assert_eq!(mixed.pointers(A), 0);
}

#[test]
fn recursion_needs_a_seed_and_a_conflict_disables_the_cycle() {
    for (evidence, expected) in [
        (&[][..], 0),
        (&[0x0f, 0xb6, 7], 0x0101),
        (&[0x0f, 0xb6, 7, 0x89, 0xf8], 0),
    ] {
        let types = answers(vec![(A, call(A, &[], B)), (B, call(B, evidence, A))], false);
        assert_eq!(types.pointers(A), expected);
        assert_eq!(types.pointers(B), expected);
    }
}

#[test]
fn a_slot_below_a_local_passed_by_address_keeps_its_value() {
    // push rbp; mov rbp,rsp; sub rsp,48; mov [rbp-at],rdi;
    // lea rdi,[rbp-16]; call B; mov rdi,[rbp-at]; call C
    for (at, expected) in [(24u8, 0x0101), (16, 0), (8, 0)] {
        let mut code = rel(
            A,
            vec![
                0x55,
                0x48,
                0x89,
                0xe5,
                0x48,
                0x83,
                0xec,
                0x30,
                0x48,
                0x89,
                0x7d,
                at.wrapping_neg(),
                0x48,
                0x8d,
                0x7d,
                0xf0,
            ],
            B,
        );
        code.extend([0x48, 0x8b, 0x7d, at.wrapping_neg()]);
        let mut body = rel(A, code, C);
        body.extend([0xc9, 0xc3]);
        let types = answers(
            vec![(A, body), (B, COPY.to_vec()), (C, BYTE_LOAD.to_vec())],
            false,
        );
        assert_eq!(types.pointers(A), expected, "{at}");
    }
}

#[test]
fn frame_address_on_the_stack_can_alias_the_saved_argument() {
    // sub rsp,24; mov [rsp+16],rdi; lea rax,[rsp+16]; mov [rsp],rax
    let mut code = rel(
        A,
        vec![
            0x48, 0x83, 0xec, 0x18, 0x48, 0x89, 0x7c, 0x24, 0x10, 0x48, 0x8d, 0x44, 0x24, 0x10,
            0x48, 0x89, 0x04, 0x24,
        ],
        B,
    );
    code.extend([0x48, 0x8b, 0x7c, 0x24, 0x10]); // may be changed by B
    let result = answers(
        vec![
            (A, call(A, &code, C)),
            (B, vec![0xc3]),
            (C, BYTE_LOAD.to_vec()),
        ],
        false,
    );
    assert_eq!(result.pointers(A), 0);
}

#[test]
fn a_callee_use_reaches_its_forwarder_whoever_else_calls_the_callee() {
    // B is unreadable (jmp rax) and passes 7. A's value is still read as
    // bytes.
    let mut incomplete = rel(B, vec![0xbf, 7, 0, 0, 0], C);
    incomplete.extend([0xff, 0xe0]);
    let result = answers(
        vec![
            (A, call(A, &[], C)),
            (B, incomplete),
            (C, BYTE_LOAD.to_vec()),
        ],
        false,
    );
    assert_eq!(result.pointers(A), 0x0101);
    // An observed scalar caller vetoes the type of the callee and of the
    // functions it hands the number on to. A's own value is still read as
    // bytes.
    let result = answers(
        vec![
            (A, call(A, &[], C)),
            (B, call(B, &[0xbf, 7, 0, 0, 0], C)),
            (C, call(C, &[], D)),
            (D, call(D, &[], STRLEN)),
        ],
        false,
    );
    assert_eq!(result.pointers(A), 0x0101);
    assert_eq!(result.pointers(C), 0);
    assert_eq!(result.pointers(D), 0);
    // An integer use in a callee reaches every value handed to it.
    let result = answers(
        vec![
            (A, call(A, &[0x0f, 0xb6, 7], C)),
            (C, call(C, &[], D)),
            (D, vec![0x0f, 0xb6, 0x07, 0x89, 0xf8, 0xc3]),
        ],
        false,
    );
    assert_eq!((result.pointers(A), result.pointers(C)), (0, 0));
    // Without B, both A and the forwarding C have a byte pointer.
    let result = answers(
        vec![
            (A, call(A, &[], C)),
            (C, call(C, &[], D)),
            (D, BYTE_LOAD.to_vec()),
        ],
        false,
    );
    assert_eq!(result.pointers(A), 0x0101);
    assert_eq!(result.pointers(C), 0x0101);
    // A value modified before the call still conflicts.
    let result = answers(
        vec![
            (A, call(A, &[], B)),
            (B, call(B, &[0x0f, 0xb6, 7, 0x48, 0xff, 0xc7], MALLOC)),
        ],
        false,
    );
    assert_eq!(result.pointers(A), 0);
}

#[test]
fn a_spill_that_looks_like_a_jump_to_the_entry_is_no_caller() {
    // push rbp; mov rbp,rsp; mov [rbp-8],rdi; mov rax,[rbp-8]; pop rbp; ret
    // Bytes 7d f8 inside the spill read as `jge` back to the entry.
    let copy = vec![
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x7d, 0xf8, 0x48, 0x8b, 0x45, 0xf8, 0x5d, 0xc3,
    ];
    let string = &[0xbf, 0, 0x40, 0, 0];
    let types = answers(
        vec![
            (A, call(A, string, C)),
            (B, call(B, string, C)),
            (C, copy.clone()),
        ],
        false,
    );
    assert_eq!(types.pointers(C), 0x0101);
    // A possible site in bytes no walk decoded still needs a caller.
    let mut unreached = call(A, string, C);
    unreached.extend(rel(A + unreached.len() as u64, vec![], C));
    let types = answers(vec![(A, unreached), (C, copy)], false);
    assert_eq!(types.pointers(C), 0);
}

#[test]
fn an_index_added_to_the_argument_makes_a_cursor_and_paths_join() {
    // movsxd rdx,esi; mov rax,rdi; add rax,rdx; movzx eax,byte [rax]; ret
    let indexed = vec![
        0x48, 0x63, 0xd6, 0x48, 0x89, 0xf8, 0x48, 0x01, 0xd0, 0x0f, 0xb6, 0x00, 0xc3,
    ];
    // test esi,esi; je +1; nop; call C: both arms keep rdi.
    let diamond = [0x85, 0xf6, 0x74, 0x01, 0x90];
    let types = answers(
        vec![
            (A, call(A, &diamond, C)),
            (B, call(B, &[0x48, 0x83, 0xc7, 0x01], C)), // add rdi,1
            (C, indexed),
        ],
        false,
    );
    assert_eq!(types.pointers(A), 0x0101);
    assert_eq!(types.pointers(B), 0);
}

#[test]
fn every_site_passing_a_constant_address() {
    let string = &[0xbf, 0, 0x40, 0, 0];
    let global = &[0x48, 0x8d, 0x3d, 0x09, 0x2f, 0, 0]; // lea rdi, [rip+0x2f09]: 0x4010
    let result = answers(
        vec![
            (A, call(A, string, C)),
            (B, call(B, global, C)),
            (C, COPY.to_vec()),
        ],
        false,
    );
    // Both are addresses. Only one is known to hold bytes.
    assert_eq!(result.pointers(C), 1);
}

#[test]
fn disagreement_between_two_pointer_widths_is_not_a_generic_vote() {
    let result = answers(
        vec![
            (A, call(A, &[0x0f, 0xb6, 7], C)),
            (B, call(B, &[0x8b, 7], C)),
            (C, COPY.to_vec()),
        ],
        false,
    );
    assert_eq!(result.pointers(C), 0);
}

#[test]
fn caller_agreement_continues_through_a_wrapper() {
    let result = answers(
        vec![
            (A, call(A, &[0xbf, 0, 0x40, 0, 0], B)),
            (B, call(B, &[], C)),
            (C, COPY.to_vec()),
        ],
        false,
    );
    assert_eq!(result.pointers(B), 0x0101);
    assert_eq!(result.pointers(C), 0x0101);
}

/// The level of each position that `types` gives a width, from the first.
fn levels(types: &Answers, entry: u64) -> [u16; 3] {
    let answer = types.widths(entry);
    [answer & 3, answer >> 2 & 3, answer >> 4 & 3]
}

const LOW32: &[u8] = &[0x89, 0xf8, 0xc3]; // mov eax,edi
const LOW16: &[u8] = &[0x0f, 0xb7, 0xc7, 0xc3]; // movzx eax,di
const LOW8: &[u8] = &[0x40, 0x0f, 0xb6, 0xc7, 0xc3]; // movzx eax,dil

#[test]
fn a_forwarded_register_takes_the_width_its_callee_reads() {
    for (callee, level) in [
        (LOW32, 3),
        (LOW16, 2),
        (LOW8, 1),
        (&[0x8d, 0x47, 1, 0xc3][..], 3),            // lea eax,[rdi+1]
        (&[0x48, 0x63, 0xc7, 0xc3], 3),             // movsxd rax,edi
        (&[0x40, 0x84, 0xff, 0x89, 0xf8, 0xc3], 3), // test dil,dil; mov eax,edi
        (&[0x85, 0xff, 0x48, 0x89, 0xf7, 0xc3], 3), // test edi,edi; mov rdi,rsi
        (&[0x89, 0xff, 0x48, 0x89, 0xf8, 0xc3], 3), // mov edi,edi; mov rax,rdi
        (&[0x01, 0xc7, 0x48, 0x89, 0xf8, 0xc3], 3), // add edi,eax; mov rax,rdi
        (&[0x0f, 0x44, 0xf8, 0x48, 0x89, 0xf8, 0xc3], 3), // cmove edi,eax; mov rax,rdi
        (&[0xf7, 0xdf, 0x48, 0x89, 0xf8, 0xc3], 3), // neg edi; mov rax,rdi
        // No evidence, or a read of more than 32 bits.
        (&[0x31, 0xff, 0x89, 0xf8, 0xc3], 0), // xor edi,edi
        (&[0xc3], 0),
        (COPY, 0),
        (BYTE_LOAD, 0),
        (&[0x57, 0x58, 0xc3], 0),                   // push rdi
        (&[0x48, 0x89, 0x3e, 0xc3], 0),             // mov [rsi],rdi
        (&[0x48, 0x8d, 0x47, 1, 0xc3], 0),          // lea rax,[rdi+1]
        (&[0x48, 0x85, 0xff, 0x89, 0xf8, 0xc3], 0), // test rdi,rdi
        (&[0x48, 0x01, 0xfe, 0xc3], 0),             // add rsi,rdi
        (&[0x48, 0xc1, 0xef, 3, 0xc3], 0),          // shr rdi,3
        (&[0x8b, 0x04, 0x3e, 0xc3], 0),             // mov eax,[rsi+rdi]
        // A write of the low byte leaves the rest: mov dil,1; mov rax,rdi
        (&[0x40, 0xb7, 1, 0x89, 0xf8, 0xc3], 0),
        // test esi,esi; je +3; mov rax,rdi; mov eax,edi: whole on a path
        (
            &[0x85, 0xf6, 0x74, 3, 0x48, 0x89, 0xf8, 0x89, 0xf8, 0xc3],
            0,
        ),
        // test esi,esi; je +2; xor edi,edi; mov rax,rdi: so is the other
        (
            &[0x85, 0xf6, 0x74, 2, 0x31, 0xff, 0x48, 0x89, 0xf8, 0xc3],
            0,
        ),
    ] {
        let mut tail = vec![0xe9];
        tail.extend(((C - A - 5) as i32).to_le_bytes());
        for body in [call(A, &[], C), tail] {
            let types = answers(vec![(A, body), (C, callee.to_vec())], false);
            assert_eq!(levels(&types, A)[0], level, "{callee:x?}");
            assert_eq!(levels(&types, C)[0], level);
        }
    }
    // Windows: mov eax,ecx
    let types = answers(
        vec![(A, call(A, &[], C)), (C, vec![0x89, 0xc8, 0xc3])],
        true,
    );
    assert_eq!(levels(&types, A), [3, 0, 0]);
}

#[test]
fn a_whole_use_beside_the_call_keeps_the_register_width() {
    for code in [
        &[0x48, 0x89, 0xfb][..],      // mov rbx,rdi
        &[0x57],                      // push rdi
        &[0x48, 0x89, 0x3e],          // mov [rsi],rdi
        &[0x48, 0x83, 0xff, 5],       // cmp rdi,5
        &[0x80, 0x3f, 0],             // cmp byte [rdi],0
        &[0x85, 0xf6, 0x74, 1, 0x57], // push rdi along one path
        &[0x40, 0xb7, 1],             // mov dil,1
    ] {
        let types = answers(vec![(A, call(A, code, C)), (C, LOW32.to_vec())], false);
        assert_eq!(levels(&types, A)[0], 0, "{code:x?}");
    }
    // Reads of the low bits agree. The widest one counts.
    for (code, level) in [
        (&[0x40, 0x84, 0xff][..], 2), // test dil,dil
        (&[0x85, 0xff], 3),           // test edi,edi
    ] {
        let types = answers(vec![(A, call(A, code, C)), (C, LOW16.to_vec())], false);
        assert_eq!(levels(&types, A), [level, 0, 0]);
    }
    // mov edi,esi hands on 32 bits of rsi, not the first parameter.
    let types = answers(
        vec![(A, call(A, &[0x89, 0xf7], C)), (C, LOW32.to_vec())],
        false,
    );
    assert_eq!(levels(&types, A)[0], 0);
    // Another callee of the same register may read all of it.
    let mut second = rel(A, vec![0x85, 0xf6, 0x74, 6], B);
    second.push(0xc3);
    let types = answers(
        vec![
            (A, call(A, &second, C)),
            (B, COPY.to_vec()),
            (C, LOW32.to_vec()),
        ],
        false,
    );
    assert_eq!(levels(&types, A)[0], 0);
}

#[test]
fn a_register_may_outlive_the_call_of_a_local_function() {
    // mov [rdi],esi; call B; shr rsi,32 or mov eax,esi; ret
    for (after, level) in [(&[0x48, 0xc1, 0xee, 0x20][..], 0), (&[0x89, 0xf0], 3)] {
        for (target, expected) in [(B, level), (MALLOC, 3)] {
            let mut body = rel(A, vec![0x89, 0x37], target);
            body.extend(after);
            body.push(0xc3);
            let types = answers(vec![(A, body), (B, vec![0x31, 0xc0, 0xc3])], false);
            assert_eq!(levels(&types, A)[1], expected, "{after:x?}");
        }
    }
    // B writes RSI on one path, or on both: test eax,eax; je +2;
    // xor esi,esi; ret. Then the shift reads another value.
    for (callee, level) in [
        (&[0x85, 0xc0, 0x74, 2, 0x31, 0xf6, 0xc3][..], 0),
        (&[0x31, 0xf6, 0xc3], 3),
    ] {
        let mut body = rel(A, vec![0x89, 0x37], B);
        body.extend([0x48, 0xc1, 0xee, 0x20, 0xc3]);
        // C calls A, so that A's own answer is one step of a chain.
        let types = answers(
            vec![(A, body), (B, callee.to_vec()), (C, call(C, &[], A))],
            false,
        );
        assert_eq!(levels(&types, A)[1], level, "{callee:x?}");
        assert_eq!(levels(&types, C)[1], level, "{callee:x?}");
    }
    // mov eax,edi; call B; call C or D; ret: nothing says that the second
    // call takes what B may have left in RDI, though C would read it.
    for (target, level) in [(B, 3), (C, 3), (D, 3)] {
        let mut body = rel(A, vec![0x89, 0xf8], B);
        body = call(A, &body, target);
        let types = answers(
            vec![(A, body), (B, vec![0x31, 0xc0, 0xc3]), (C, COPY.to_vec())],
            false,
        );
        assert_eq!(levels(&types, A)[0], level, "{target:x}");
    }
}

#[test]
fn widths_follow_chains_cycles_and_prototypes_but_no_unread_body() {
    let types = answers(
        vec![
            (A, call(A, &[], B)),
            (B, call(B, &[], C)),
            (C, LOW8.to_vec()),
        ],
        false,
    );
    assert_eq!(levels(&types, A), [1, 0, 0]);
    assert_eq!(levels(&types, B), [1, 0, 0]);
    for (evidence, expected) in [(&[][..], 0), (&[0x85, 0xff], 3), (&[0x48, 0x85, 0xff], 0)] {
        let types = answers(vec![(A, call(A, &[], B)), (B, call(B, evidence, A))], false);
        assert_eq!(levels(&types, A)[0], expected);
        assert_eq!(levels(&types, B)[0], expected);
    }
    // B reads nothing: what RDI still holds there is no use of it.
    // test edi,edi; call B; ret
    let types = answers(
        vec![(A, call(A, &[0x85, 0xff], B)), (B, vec![0x31, 0xc0, 0xc3])],
        false,
    );
    assert_eq!(levels(&types, A), [3, 0, 0]);
    // B reads RSI alone: RDI is a gap in its arguments, of no known width.
    // mov eax,esi; ret
    let types = answers(
        vec![
            (A, call(A, &[], B)),
            (B, vec![0x89, 0xf0, 0xc3]),
            (C, call(C, &[], A)),
        ],
        false,
    );
    assert_eq!(levels(&types, A), [0, 3, 0]);
    assert_eq!(levels(&types, C), [0, 3, 0]);
    // memset(void *, int, size_t): only the second is narrow. strlen takes
    // a pointer, and D has no body that can be read.
    let types = answers(vec![(A, call(A, &[], MEMSET))], false);
    assert_eq!(levels(&types, A), [0, 3, 0]);
    let types = answers(vec![(A, call(A, &[0x85, 0xff], STRLEN))], false);
    assert_eq!(types.widths(A), 0);
    for body in [vec![0x89, 0xf8, 0x06], vec![0x89, 0xf8, 0xff, 0xe0]] {
        let types = answers(vec![(A, call(A, &[], D)), (D, body)], false);
        assert_eq!(types.widths(A), 0);
    }
}

/// `address`: a `switch` on rdi with two cases. The first reads a byte
/// through rsi, the second and the default return.
fn switch(address: u64, bound: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut code = bound.to_vec();
    code.extend([0x89, 0xf8]); // mov eax,edi
    let next = address + code.len() as u64 + 7;
    code.extend([0x48, 0x8d, 0x15]); // lea rdx,[rip+table]
    code.extend((TABLE.wrapping_sub(next) as u32).to_le_bytes());
    code.extend([0x48, 0x63, 0x04, 0x82]); // movsxd rax,[rdx+rax*4]
    code.extend([0x48, 0x01, 0xd0, 0x3e, 0xff, 0xe0]); // add rax,rdx; notrack jmp rax
    let first = address + code.len() as u64;
    code.extend([0x0f, 0xb6, 0x06, 0xc3]); // movzx eax,byte [rsi]; ret
    let second = address + code.len() as u64;
    code.push(0xc3);
    let row = |target: u64| (target.wrapping_sub(TABLE) as u32).to_le_bytes();
    (code, [row(first), row(second)].concat())
}

#[test]
fn a_switch_is_read_through_its_bounded_table() {
    // cmp edi,1; ja to the last ret
    let bound = [0x83, 0xff, 1, 0x77, 23];
    let (body, table) = switch(B, &bound);
    assert_eq!(body[5 + 23], 0xc3);
    let run = |body: Vec<u8>, table: &[u8]| {
        answers_with(vec![(A, call(A, &[], B)), (B, body)], false, table)
    };
    let types = run(body.clone(), &table);
    assert_eq!(levels(&types, A), [3, 0, 0]);
    assert_eq!(types.pointers(A), 0x0202);
    // No table, no bound, or a bound on another register: a case could
    // hide any use.
    for (body, table) in [
        (body.clone(), &[][..]),
        (switch(B, &[0x83, 0xff, 1, 0x90, 0x90]).0, &table),
        (switch(B, &[0x83, 0xfe, 1, 0x77, 23]).0, &table),
        // cmp edi,1; add edi,1 (flags); ja
        (
            switch(B, &[0x83, 0xff, 1, 0x83, 0xc7, 1, 0x77, 23]).0,
            &table,
        ),
    ] {
        let types = run(body, table);
        assert_eq!((types.pointers(A), types.widths(A)), (0, 0));
    }
    // A row that leaves the function gives the registers to code that is
    // not known.
    let mut outside = table.clone();
    outside[4..].copy_from_slice(&(C.wrapping_sub(TABLE) as u32).to_le_bytes());
    let types = run(body, &outside);
    assert_eq!(types.widths(A), 0);
    assert_eq!(types.pointers(A), 0x0202);
}

#[test]
fn a_branch_or_call_to_other_code_leaves_the_rest_of_the_body_read() {
    // test esi,esi; jne C; ret: the branch may be a tail call.
    let mut branch = vec![0x85, 0xf6, 0x0f, 0x85];
    branch.extend(((C - A - 8) as i32).to_le_bytes());
    branch.push(0xc3);
    let types = answers(vec![(A, branch.clone()), (C, BYTE_LOAD.to_vec())], false);
    assert_eq!(types.pointers(A), 0x0101);
    let types = answers(vec![(A, branch.clone()), (C, LOW32.to_vec())], false);
    assert_eq!(levels(&types, A), [3, 3, 0]);
    // Here the fallthrough reads the register whole.
    branch.pop();
    branch.extend(COPY);
    let types = answers(vec![(A, branch), (C, LOW32.to_vec())], false);
    assert_eq!(levels(&types, A)[0], 0);
    // call rax gives the function no name, only its registers.
    for (code, pointers, level) in [
        (&[0x0f, 0xb6, 0x07, 0xff, 0xd0, 0xc3][..], 0x0101, 0),
        (&[0x89, 0xf8, 0xff, 0xd0, 0xc3], 0, 0),
        (&[0x89, 0xf8, 0x31, 0xff, 0xff, 0xd0, 0xc3], 0, 3), // xor edi,edi
        (&[0xff, 0xd7, 0xc3], 0, 0),                         // call rdi
        (&[0xff, 0x57, 8, 0xc3], 1, 0),                      // call [rdi+8]
        (&[0xff, 0x14, 0xc7, 0xc3], 0, 0),                   // call [rdi+rax*8]
        // movzx eax,byte [rdi]; jmp [rsi+8]; or mov rax,[rsi+8]; jmp rax
        (&[0x0f, 0xb6, 0x07, 0xff, 0x66, 8], 0x0103, 0),
        (
            &[0x0f, 0xb6, 0x07, 0x48, 0x8b, 0x46, 8, 0xff, 0xe0],
            0x0103,
            0,
        ),
    ] {
        let types = answers(vec![(A, call(A, &[], C)), (C, code.to_vec())], false);
        assert_eq!(types.pointers(A), pointers, "{code:x?}");
        assert_eq!(levels(&types, A)[0], level, "{code:x?}");
    }
}

#[test]
fn a_call_that_never_returns_ends_its_path() {
    // test esi,esi; je +5; call abort; then the rest of the body, which
    // the call does not run on into, or the end of the code.
    let guard = rel(A, vec![0x85, 0xf6, 0x74, 5], ABORT);
    let types = answers(
        vec![(A, call(A, &guard, C)), (C, BYTE_LOAD.to_vec())],
        false,
    );
    assert_eq!(types.pointers(A), 0x0101);
    let mut last = call(A, &[0x85, 0xf6, 0x74, 6], C);
    for target in [ABORT, D] {
        let mut body = rel(A, last.clone(), target);
        if target == ABORT {
            body.extend([0x0f, 0x0b]); // ud2
        }
        let types = answers(
            vec![(A, body), (C, BYTE_LOAD.to_vec()), (D, call(D, &[], ABORT))],
            false,
        );
        assert_eq!(types.pointers(A), 0x0101);
    }
    // A code path that just ends leaves no summary.
    last.push(0x90);
    let types = answers(vec![(A, last), (C, BYTE_LOAD.to_vec())], false);
    assert_eq!(types.pointers(A), 0);
}

#[test]
fn a_lost_stack_pointer_leaves_the_registers() {
    // sub rsp,rax, or and rsp,-16, then push rax
    for code in [
        &[0x48, 0x29, 0xc4][..],
        &[0x48, 0x83, 0xe4, 0xf0, 0x50],
        &[0x48, 0x81, 0xec, 0, 0, 1, 0], // sub rsp,0x10000
    ] {
        let types = answers(vec![(A, call(A, code, C)), (C, BYTE_LOAD.to_vec())], false);
        assert_eq!(types.pointers(A), 0x0101, "{code:x?}");
        // mov [rbp-8],rdi; ..; mov rdi,[rbp-8]: the slot is not followed.
        let mut spill = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x7d, 0xf8];
        spill.extend(code);
        spill.extend([0x48, 0x8b, 0x7d, 0xf8]);
        let types = answers(
            vec![(A, call(A, &spill, C)), (C, BYTE_LOAD.to_vec())],
            false,
        );
        assert_eq!(types.pointers(A), 0, "{code:x?}");
    }
}

#[test]
fn an_indexed_access_names_the_address_where_the_other_register_is_a_number() {
    for (code, pointers) in [
        // mov eax,esi; movzx eax,byte [rdi+rax], and with them exchanged
        (&[0x89, 0xf0, 0x0f, 0xb6, 0x04, 0x07, 0xc3][..], 0x0101),
        (&[0x89, 0xf0, 0x0f, 0xb6, 0x04, 0x38, 0xc3], 0x0101),
        // lea rax,[rdi+rsi-1] or [rsi+rdi*4]; cmp byte [rax],0
        (
            &[0x48, 0x8d, 0x44, 0x37, 0xff, 0x0f, 0xb6, 0x07, 0xc3],
            0x0101,
        ),
        (&[0x48, 0x8d, 0x04, 0xbe, 0x80, 0x38, 0, 0xc3], 0x0202),
        // mov eax,[rdi+rsi*4]: the index is no pointer
        (&[0x8b, 0x04, 0xb7, 0xc3], 1),
        (&[0x8b, 0x04, 0xbe, 0xc3], 2), // mov eax,[rsi+rdi*4]
        // movzx eax,byte [rdi+rsi]: either may be the address
        (&[0x0f, 0xb6, 0x04, 0x37, 0xc3], 0),
        (&[0x0f, 0xb6, 0x07, 0x0f, 0xb6, 0x04, 0x37, 0xc3], 0x0101),
        // cmp rdi,rsi and sub rax,rdi say nothing of the byte load
        (&[0x0f, 0xb6, 0x07, 0x48, 0x39, 0xf7, 0xc3], 0x0101),
        (&[0x0f, 0xb6, 0x07, 0x48, 0x29, 0xf8, 0xc3], 0x0101),
        (&[0x48, 0x39, 0xf7, 0xc3], 0),
        // sub eax,edi; cmovb rax,rdi; or rsi,rdi; test dil,7; and rdi,-8
        (&[0x0f, 0xb6, 0x07, 0x29, 0xf8, 0xc3], 0x0101),
        (&[0x0f, 0xb6, 0x07, 0x48, 0x0f, 0x42, 0xc7, 0xc3], 0x0101),
        (&[0x0f, 0xb6, 0x07, 0x48, 0x09, 0xfe, 0xc3], 0x0101),
        (&[0x0f, 0xb6, 0x07, 0x40, 0xf6, 0xc7, 7, 0xc3], 0x0101),
        (&[0x0f, 0xb6, 0x07, 0x48, 0x83, 0xe7, 0xf8, 0xc3], 0x0101),
        // shr rdi,3; test dil,1; and rdi,0xff..00
        (&[0x0f, 0xb6, 0x07, 0x48, 0xc1, 0xef, 3, 0xc3], 0),
        (&[0x0f, 0xb6, 0x07, 0x40, 0xf6, 0xc7, 1, 0xc3], 0),
        (
            &[
                0x0f, 0xb6, 0x07, 0x48, 0x81, 0xe7, 0, 0xff, 0xff, 0xff, 0xc3,
            ],
            0,
        ),
        // cmp edi,esi and cmp rdi,5 compare numbers
        (&[0x0f, 0xb6, 0x07, 0x39, 0xf7, 0xc3], 0),
        (&[0x0f, 0xb6, 0x07, 0x48, 0x83, 0xff, 5, 0xc3], 0),
    ] {
        let types = answers(vec![(A, call(A, &[], C)), (C, code.to_vec())], false);
        assert_eq!(types.pointers(A), pointers, "{code:x?}");
    }
}

#[test]
fn zero_agrees_with_every_caller_and_is_no_evidence() {
    let string = &[0xbf, 0, 0x40, 0, 0];
    for zero in [&[0x31, 0xff][..], &[0xbf, 0, 0, 0, 0]] {
        // xor edi,edi; mov edi,0
        let types = answers(
            vec![
                (A, call(A, string, C)),
                (B, call(B, zero, C)),
                (C, COPY.to_vec()),
            ],
            false,
        );
        assert_eq!(types.pointers(C), 0x0101);
        let types = answers(vec![(B, call(B, zero, C)), (C, COPY.to_vec())], false);
        assert_eq!(types.pointers(C), 0);
        let types = answers(
            vec![
                (A, call(A, &[], C)),
                (B, call(B, zero, C)),
                (C, BYTE_LOAD.to_vec()),
            ],
            false,
        );
        assert_eq!(types.pointers(A), 0x0101);
    }
}

#[test]
fn exhaustion_never_exposes_a_provisional_answer() {
    let mut rows: Vec<_> = (0..=MAX_ROUNDS)
        .map(|i| Summary {
            entry: i as u64,
            ..Summary::default()
        })
        .collect();
    let calls = (0..MAX_ROUNDS)
        .map(|i| Call {
            caller: i as u32,
            site: i as u64,
            target: i as u32 + 1,
            args: [Source::Parameter(0); ARGS],
            held: Default::default(),
        })
        .collect();
    for row in &mut rows[1..] {
        row.expected = 1;
    }
    rows.last_mut().unwrap().facts[0] = READ | BYTE;
    let mut unrelated = Summary {
        entry: A,
        ..Summary::default()
    };
    unrelated.facts[0] = READ | BYTE | ACROSS;
    rows.push(unrelated);
    let targets = (0..=MAX_ROUNDS as u64).collect();
    assert_eq!(
        &*solve(
            rows,
            calls,
            targets,
            &[],
            &[],
            Default::default(),
            Default::default()
        )
        .0,
        &[(A, 0x101, 0)]
    );
}

#[test]
fn every_site_start_is_found_in_a_word() {
    for byte in 0..=255u8 {
        let far = matches!(byte, 0x0f | 0xe8 | 0xe9);
        let starts = far || matches!(byte, 0x70..=0x7f | 0xea | 0xeb);
        for filler in [0u8, 0x0e, 0x10, 0x6f, 0x80, 0xe7, 0xec, 0xff] {
            for at in 0..8 {
                let mut word = [filler; 8];
                word[at] = byte;
                for (short, starts) in [(true, starts), (false, far)] {
                    let expected = if starts { 0x80u64 << (8 * at) } else { 0 };
                    let word = u64::from_le_bytes(word);
                    assert_eq!(site_starts(word, short), expected, "{word:x?}");
                }
            }
        }
    }
    // A site in the last, short word.
    let mut sites = Vec::new();
    let mut body = vec![0x90; 9];
    body.extend([0x74, 0x10]);
    find_sites(A, &body, &mut sites);
    assert_eq!(sites.len(), 1);
    assert_eq!((sites[0].offset, sites[0].target), (9, A + 27));
    // Short jumps are looked for only where they can leave the body. The
    // sites are those a look at every offset finds.
    let mut random = 0x2545_f491_4f6c_dd1du64;
    for length in [1, 7, 9, 130, 137, 260, 300, 511, 2048] {
        for _ in 0..40 {
            let body: Vec<u8> = (0..length)
                .map(|_| {
                    random ^= random << 13;
                    random ^= random >> 7;
                    random ^= random << 17;
                    let bytes = random.to_le_bytes();
                    // Half of the bytes start a pattern.
                    [0xeb, 0x70, 0x7f, 0xe8, 0x0f, 0x84, bytes[1], bytes[2]][bytes[0] as usize % 8]
                })
                .collect();
            find_sites(A, &body, &mut sites);
            let found = sites.iter().map(|site| (site.offset, site.target));
            let all = (0..length).filter_map(|offset| {
                let target = site_target(A, &body, offset)?;
                (target <= A || target - A >= length as u64).then_some((offset, target))
            });
            assert!(found.eq(all), "{body:x?}");
        }
    }
}

fn advance(entry: u64, prefix: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut arithmetic = extra.to_vec();
    arithmetic.extend([0x48, 0x8d, 0x44, 0x03, 1]); // rax = rbx + rax + 1
    advance_by(entry, prefix, &arithmetic)
}

fn advance_by(entry: u64, prefix: &[u8], arithmetic: &[u8]) -> Vec<u8> {
    advance_after(entry, prefix, STRLEN, &[], arithmetic)
}

fn advance_after(
    entry: u64,
    prefix: &[u8],
    target: u64,
    args: &[u8],
    arithmetic: &[u8],
) -> Vec<u8> {
    let mut code = prefix.to_vec();
    code.extend([
        0x53, 0x41, 0x54, // save rbx, r12
        0x49, 0x89, 0xfc, // r12 = rdi
        0x48, 0x8b, 0x1f, // rbx = *rdi
        0x48, 0x89, 0xdf, // rdi = rbx
    ]);
    code.extend(args);
    let mut code = rel(entry, code, target);
    code.extend(arithmetic);
    code.extend([
        0x49, 0x89, 0x04, 0x24, // *r12 = rax
        0x41, 0x5c, 0x5b, 0xc3,
    ]);
    code
}

fn slots(code: Vec<(u64, Vec<u8>)>, order: &[u64]) -> Vec<u8> {
    let (answers, index) = with_index(code, false, &[]);
    let index = std::sync::Arc::new(index);
    let first = answers.0.clone();
    let values = order
        .iter()
        .map(|&entry| answers.string_slots(entry, &Library, || Some(index.clone()), || true))
        .collect();
    assert_eq!(answers.0, first);
    values
}

#[test]
fn string_slots_require_a_byte_length_prototype_for_all_count_advances() {
    for arithmetic in [
        &[0x48, 0x8d, 0x44, 3, 1][..],            // lea rax,[rbx+rax+1]
        &[0x48, 0x01, 0xd8],                      // add rax,rbx
        &[0x48, 0x83, 0xc0, 1, 0x48, 0x8d, 4, 3], // add rax,1 then lea rax,[rbx+rax]
    ] {
        let check = |target, args: &[u8]| {
            let body = advance_after(A, &[], target, args, arithmetic);
            slots(vec![(A, body)], &[A])
        };
        for target in [STRLEN, STRNLEN, STRSPN, STRCSPN] {
            assert_eq!(check(target, &[]), [1], "{target:x} {arithmetic:x?}");
        }
        assert_eq!(check(WCTYPE, &[]), [0]); // classification descriptor
        assert_eq!(check(STRTOUL, &[0x31, 0xf6, 0x31, 0xd2]), [0]); // parsed number
        // strxfrm(NULL, cursor, 0) returns a size for a different string.
        let transform = [0x48, 0x89, 0xde, 0x31, 0xff, 0x31, 0xd2];
        assert_eq!(check(STRXFRM, &transform), [0]);
    }
}

#[test]
fn string_slots_accept_commuted_full_word_adds_only_with_a_count_and_cursor() {
    let check = |ops: &[u8]| slots(vec![(A, advance_by(A, &[], ops))], &[A]);
    assert_eq!(check(&[0x48, 0x01, 0xd8]), [1]); // add rax,rbx
    assert_eq!(check(&[0x48, 0xff, 0xc3, 0x48, 0x03, 0xc3]), [1]); // ++rbx first
    for ops in [
        &[0x01, 0xd8][..],                     // add eax,ebx
        &[0xb4, 1, 0x48, 0x01, 0xd8],          // modified high byte of count
        &[0x48, 0x89, 0xf0, 0x48, 0x01, 0xd8], // unrelated scalar
        &[0x48, 0x01, 0xf8],                   // stale rdi
        &[0x4c, 0x01, 0xe0],                   // slot itself
        &[0x49, 0x03, 0x04, 0x24],             // memory operand
        &[0x48, 0x29, 0xd8],                   // subtract
        &[0xf0, 0x48, 0x01, 0xd8],             // invalid LOCK on a register
    ] {
        assert_eq!(check(ops), [0], "{ops:x?}");
    }
}

#[test]
fn string_slots_allow_one_bounded_count_bias_only_at_the_next_cursor_lea() {
    let add = &[0x48, 0x83, 0xc0, 1][..]; // add rax,1
    let lea = &[0x48, 0x8d, 0x04, 0x03][..]; // lea rax,[rbx+rax]
    let check = |ops: &[&[u8]]| slots(vec![(A, advance_by(A, &[], &ops.concat()))], &[A]);
    assert_eq!(check(&[add, lea]), [1]);
    let reversed = &[0x48, 0x8d, 0x0c, 0x18, 0x48, 0x89, 0xc8]; // rcx = rax+rbx
    assert_eq!(check(&[add, reversed]), [1]);
    for n in [i32::MIN, -1, 0, 1, 4096, 4097, i32::MAX] {
        let result = check(&[&[0x48, 0x05], &n.to_le_bytes(), lea]);
        assert_eq!(result, [u8::from(matches!(n, 1 | 4096))], "{n}");
    }
    for before in [
        &[0x48, 0x83, 0xc0, 0xff][..], // negative imm8
        &[0x83, 0xc0, 1],              // add eax,1
        &[0x66, 0x83, 0xc0, 1],        // add ax,1
        &[0x48, 0xff, 0xc0],           // inc rax
    ] {
        assert_eq!(check(&[before, lea]), [0], "{before:x?}");
    }
    for between in [
        add,                                   // chained bias
        &[0x90],                               // intervening instruction
        &[0x74, 0],                            // branch to the next instruction
        &[0x50, 0x58],                         // spill and reload
        &[0x48, 0x89, 0xc1, 0x48, 0x89, 0xc8], // copy and restore
    ] {
        assert_eq!(check(&[add, between, lea]), [0], "{between:x?}");
    }
    for after in [
        &[0x48, 0x01, 0xd8][..],                  // register add
        &[0x48, 0x8d, 0x04, 0x43],                // scale 2
        &[0x48, 0x8d, 0x44, 3, 1],                // extra displacement
        &[0x48, 0x8d, 0x44, 3, 0xff],             // negative displacement
        &[0x67, 0x48, 0x8d, 4, 3],                // 32-bit address
        &[0x64, 0x48, 0x8d, 4, 3],                // segment prefix
        &[0x48, 0x8d, 4, 6],                      // unrelated base
        &[0x48, 0x8d, 0x0c, 3, 0x48, 0x8d, 4, 3], // reuse
    ] {
        assert_eq!(check(&[add, after]), [0], "{after:x?}");
    }
    for prior in [
        &[0x48, 0xff, 0xc3][..], // already advanced cursor
        &[0xb0, 0],              // partial count overwrite
        &[0x48, 0x89, 0xf0],     // unknown in place of count
    ] {
        assert_eq!(check(&[prior, add, lea]), [0], "{prior:x?}");
    }
    // Both paths reach the same LEA. A bad count on just one path vetoes it.
    assert_eq!(check(&[&[0x74, 4], add, lea]), [1]);
    assert_eq!(check(&[&[0x74, 2, 0xb0, 0], add, lea]), [0]);
}

#[test]
fn string_slots_never_pair_cursor_use_with_a_biased_store_on_a_disjoint_path() {
    let check = |argument| {
        let first = vec![
            0x53, 0x41, 0x54, // save rbx, r12
            0x49, 0x89, 0xfc, 0x48, 0x8b, 0x1f, // r12 = rdi, rbx = *rdi
            0x74, 10, // branch to the path with the store
            0x48, 0x89, 0xdf, // rdi = rbx
        ];
        let mut body = rel(A, first, STRLEN);
        body.extend([0xeb, 20, 0x48, 0x89, argument]); // skip store path, or set rdi
        let mut body = rel(A, body, STRLEN);
        body.extend([
            0x48, 0x83, 0xc0, 1, 0x48, 0x8d, 4, 3, // rax = rbx + (rax + 1)
            0x49, 0x89, 4, 0x24, // *r12 = rax
            0x41, 0x5c, 0x5b, 0xc3,
        ]);
        slots(vec![(A, body)], &[A])
    };
    assert_eq!(check(0xdf), [1]); // strlen(cursor)
    assert_eq!(check(0xf7), [0]); // strlen(rsi)
}

#[test]
fn string_slots_follow_only_one_unchanged_direct_hop_in_either_order() {
    let mut tail = rel(C, vec![], B);
    tail[0] = 0xe9;
    let code = vec![
        (A, call(A, &[], B)),
        (B, advance(B, &[], &[])),
        (C, tail),
        (D, call(D, &[], A)),
    ];
    assert_eq!(slots(code.clone(), &[A, B, C, D]), [1, 1, 1, 0]);
    assert_eq!(slots(code, &[D, C, B, A]), [0, 1, 1, 1]);
    for changed in [
        &[0x48, 0xff, 0xc7][..], // advance outer
        &[0x48, 0x8b, 0x47, 8],  // another field
        &[0x48, 0x89, 0x3e],     // escape to unknown memory
        &[0x48, 0x89, 0xfe],     // ambiguous second argument
    ] {
        let code = vec![(A, call(A, changed, B)), (B, advance(B, &[], &[]))];
        assert_eq!(slots(code, &[A]), [0], "{changed:x?}");
    }
    let conflict = vec![
        (A, call(A, &[0xbf, 7, 0, 0, 0], B)),
        (B, advance(B, &[], &[])),
    ];
    assert_eq!(slots(conflict, &[B]), [0]);
}

#[test]
fn string_slots_require_private_spills_and_a_typed_writeback_on_a_complete_path() {
    let mut clear = vec![
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x48, 0x89, 0x75, 0xf8, // spill rsi
        0x48, 0xc7, 0x06, 0, 0, 0, 0, // *rsi = 0
    ];
    let output = |prefix: &[u8], target| {
        let mut body = rel(A, prefix.to_vec(), target);
        body.extend([0x48, 0x8b, 0x75, 0xf8, 0x48, 0x89, 6, 0xc9, 0xc3]);
        slots(vec![(A, body)], &[A])
    };
    assert_eq!(output(&clear, STRDUP), [2]);
    assert_eq!(output(&clear, MALLOC), [0]);
    assert_eq!(output(&clear, STRLEN), [0]);
    assert_eq!(output(&clear[..12], STRDUP), [0]);
    clear.extend([0xc6, 0x45, 0xfc, 0]); // partial overwrite of spill
    assert_eq!(output(&clear, STRDUP), [0]);
    let good = advance(A, &[], &[]);
    let mut no_write = good[..16].to_vec();
    no_write.extend([0x41, 0x5c, 0x5b, 0xc3]);
    assert_eq!(slots(vec![(A, no_write)], &[A]), [0]);
    let mut guarded = advance(A, &[0x48, 0x85, 0xff, 0x74, good.len() as u8], &[]);
    guarded.push(0xc3);
    assert_eq!(slots(vec![(A, guarded)], &[A]), [1]);
    for extra in [
        &[0x49, 0x8b, 0x54, 0x24, 8][..],   // another word
        &[0x41, 0x8b, 0x14, 0x24],          // mixed width
        &[0x49, 0x8b, 0x14, 0x34],          // indexed
        &[0x49, 0x89, 0x14, 0x24],          // unknown store
        &[0x74, 4, 0x49, 0x89, 0x14, 0x24], // one bad path
        &[0xff, 0xd2],                      // indirect call
        &[0x74, 0xfe],                      // loop exhausts the proof budget
        &[0x48, 0x8b, 0x0b],                // word read through cursor
        &[0x48, 0x01, 0xd3],                // arbitrary offset
        &[0x4c, 0x89, 0x26],                // escape
    ] {
        let code = advance(A, &[], extra);
        assert_eq!(slots(vec![(A, code)], &[A]), [0], "{extra:x?}");
    }
}

#[test]
fn string_slots_retry_a_missing_index_and_incomplete_or_failed_capture() {
    use std::sync::Arc;
    let bodies = vec![(A, advance(A, &[], &[])), (B, advance(B, &[], &[]))];
    let (bounded, short) = with_extents(bodies.clone(), false, &[], Some(B));
    assert_eq!(
        bounded.string_slots(A, &Library, || Some(Arc::new(short)), || true),
        1
    );
    assert_eq!(
        bounded.string_slots(B, &Library, || panic!("unbacked"), || true),
        0
    );
    assert_eq!(
        bounded.string_slots(A, &Library, || panic!("warm"), || true),
        1
    );
    let (answers, index) = with_index(bodies.clone(), false, &[]);
    assert_eq!(bounded.0, answers.0);
    let (_, mut short) = with_index(bodies, false, &[]);
    let Code::Held(bytes) = &mut short.code else {
        panic!("held bytes")
    };
    bytes
        .iter_mut()
        .find(|(addr, _)| *addr == B)
        .unwrap()
        .1
        .truncate(1);
    assert_eq!(answers.string_slots(A, &Library, || None, || true), 0);
    assert_eq!(
        answers.string_slots(A, &Library, || Some(Arc::new(short)), || true),
        0
    );
    let index = Arc::new(index);
    let healthy = std::cell::Cell::new(true);
    assert_eq!(
        answers.string_slots(
            A,
            &Library,
            || Some(index.clone()),
            || healthy.replace(false)
        ),
        0
    );
    assert_eq!(
        answers.string_slots(B, &Library, || Some(index), || true),
        1
    );
    assert_eq!(
        answers.string_slots(A, &Library, || panic!("warm"), || false),
        0
    );
    assert_eq!(
        answers.string_slots(A, &Library, || panic!("warm"), || true),
        1
    );
}

#[test]
fn string_slots_reject_overlapping_instructions_and_result_or_volatile_escapes() {
    // An edge lands on the second byte of a two-byte nop.
    let overlap = advance(A, &[0x74, 1, 0x66, 0x90], &[]);
    assert_eq!(slots(vec![(A, overlap)], &[A]), [0]);
    let mut probe = rel(A, vec![], B);
    probe.extend([0x48, 0x8b, 0, 0xc3]); // word read through the returned cursor
    assert_eq!(
        slots(vec![(A, probe), (B, advance(B, &[], &[]))], &[A, B]),
        [0, 1]
    );
    let escaped = advance(A, &[], &[0x4c, 0x89, 0xe2]); // rdx = r12 before ret
    assert_eq!(slots(vec![(A, escaped)], &[A]), [0]);
    for (copy, store) in [(0xfa, 0x02), (0xfb, 0x03)] {
        // Save the slot in R10 or R11 and write through the old alias
        // after another function had the register.
        let mut caller = rel(A, vec![0x49, 0x89, copy], B);
        caller.extend([0x49, 0xc7, store, 0, 0, 0, 0, 0xc3]);
        assert_eq!(
            slots(vec![(A, caller), (B, advance(B, &[], &[]))], &[A]),
            [0]
        );
    }
}

#[test]
fn string_slots_keep_direct_proofs_on_wrapper_saturation_and_bound_summary_storage() {
    // Prior layout: entry, seven masks of six bytes each, the read
    // summary, two counts and two flags. The new byte uses tail padding.
    use std::mem::{align_of, size_of};
    let prior = 8 + 7 * ARGS + size_of::<widths::Reads>() + 8 + 2;
    assert_eq!(
        size_of::<Summary>(),
        prior.next_multiple_of(align_of::<Summary>())
    );
    let mut bodies = vec![(A, advance(A, &[], &[])), (B, advance(B, &[], &[]))];
    for n in 0..=string_slots::LIMIT {
        let entry = 0x100 + 8 * n as u64;
        bodies.push((entry, call(entry, &[], A)));
    }
    bodies.sort_unstable_by_key(|b| b.0);
    assert_eq!(slots(bodies, &[A, B, 0x100]), [1, 1, 0]);
    let mut guarded = rel(A, vec![0x74, 6], B);
    guarded.push(0xc3);
    guarded = rel(A, guarded, B);
    guarded.push(0xc3);
    assert_eq!(
        slots(vec![(A, guarded), (B, advance(B, &[], &[]))], &[A, B]),
        [1, 1]
    );
}

#[test]
fn string_slots_never_publish_a_partial_table_after_a_paged_read_fails() {
    use crate::image::input::{ImageInput, PagedSnapshot};
    use sha2::{Digest, Sha256};
    use std::sync::Arc;

    let body = advance(A, &[], &[]);
    let (answers, mut index) = with_index(vec![(A, body.clone())], false, &[]);
    let scratch = crate::strings::fixtures::Scratch::new("string-slot-capture");
    let path = scratch.0.join("code.bin");
    std::fs::write(&path, &body).unwrap();
    let pages = PagedSnapshot::capture(
        std::fs::File::open(&path).unwrap(),
        body.len() as u64,
        &format!("{:x}", Sha256::digest(&body)),
        2,
    )
    .unwrap();
    let reader = ImageInput::from_paged(pages.clone())
        .capture_reader()
        .unwrap();
    index.code = Code::Paged(super::super::PagedCode {
        segments: vec![(A, body.len() as u64, 0)],
        reader,
        pages: Default::default(),
    });
    pages.forget_resident_pages();
    pages.inject_read_failures(usize::MAX);
    assert_eq!(
        answers.string_slots(
            A,
            &Library,
            || Some(Arc::new(index)),
            || pages.failure().is_none()
        ),
        0
    );
    assert!(pages.failure().is_some());
    let (_, fresh) = with_index(vec![(A, body)], false, &[]);
    assert_eq!(
        answers.string_slots(A, &Library, || Some(Arc::new(fresh)), || true),
        1
    );
}

/// The prototype row of the import at `address` in the test library and
/// the parameter index that names a structure.
fn structure(address: u64, param: u8) -> Option<(u32, u8)> {
    Some((Library.prototype(&Callee::Address(address))?.row, param))
}

const RESERVE: &[u8] = &[0x48, 0x81, 0xec, 0x98, 0x00, 0x00, 0x00]; // sub rsp,0x98
const RELEASE: &[u8] = &[0x48, 0x81, 0xc4, 0x98, 0x00, 0x00, 0x00, 0xc3]; // add rsp,0x98; ret
const RSI_OBJECT: &[u8] = &[0x48, 0x8d, 0x74, 0x24, 0x10]; // lea rsi,[rsp+0x10]
const RDI_OBJECT: &[u8] = &[0x48, 0x8d, 0x7c, 0x24, 0x10]; // lea rdi,[rsp+0x10]
const FIELD_LOAD: &[u8] = &[0x8b, 0x47, 0x18, 0xc3]; // mov eax,[rdi+0x18]; ret

/// A body that hands the frame object at `[rsp+0x10]` first to `typed` in
/// RSI and then to `local` in RDI.
fn object_caller(at: u64, typed: u64, local: u64) -> Vec<u8> {
    let mut code = RESERVE.to_vec();
    code.extend(RSI_OBJECT);
    let mut code = rel(at, code, typed);
    code.extend(RDI_OBJECT);
    let mut code = rel(at, code, local);
    code.extend(RELEASE);
    code
}

#[test]
fn structs_follow_typed_frame_objects_to_a_local_callee() {
    let types = answers(
        vec![
            (A, object_caller(A, STAT, C)),
            (B, object_caller(B, STAT, C)),
            (C, FIELD_LOAD.to_vec()),
        ],
        false,
    );
    let stat = structure(STAT, 1);
    assert!(stat.is_some());
    assert_eq!(types.structs(C).0, [stat, None, None, None, None, None]);
    assert!(types.structs(A).is_empty());
    assert!(types.structs(B).is_empty());
}

#[test]
fn structs_need_every_caller_to_agree() {
    // Another structure.
    let types = answers(
        vec![
            (A, object_caller(A, STAT, C)),
            (B, object_caller(B, TCGETATTR, C)),
            (C, FIELD_LOAD.to_vec()),
        ],
        false,
    );
    assert!(types.structs(C).is_empty());
    // A caller that passes a number.
    let number = call(B, &[0xbf, 0x05, 0x00, 0x00, 0x00], C); // mov edi,5
    let types = answers(
        vec![
            (A, object_caller(A, STAT, C)),
            (B, number),
            (C, FIELD_LOAD.to_vec()),
        ],
        false,
    );
    assert!(types.structs(C).is_empty());
    // A frame object no prototype names.
    let mut plain = RESERVE.to_vec();
    plain.extend(RDI_OBJECT);
    let mut plain = rel(B, plain, C);
    plain.extend(RELEASE);
    let types = answers(
        vec![
            (A, object_caller(A, STAT, C)),
            (B, plain),
            (C, FIELD_LOAD.to_vec()),
        ],
        false,
    );
    assert!(types.structs(C).is_empty());
    // Zero agrees with every caller.
    let null = call(B, &[0x31, 0xff], C); // xor edi,edi
    let types = answers(
        vec![
            (A, object_caller(A, STAT, C)),
            (B, null),
            (C, FIELD_LOAD.to_vec()),
        ],
        false,
    );
    assert_eq!(types.structs(C).0[0], structure(STAT, 1));
}

#[test]
fn structs_pass_up_from_uses_and_down_through_forwarded_parameters() {
    // D hands its RDX to tcsetattr and E hands its own RDX to D: both use
    // it as a `struct termios`. A hands a `tcgetattr` object to B, which
    // forwards it to C unchanged.
    let forward_rsi = call(E, &[], D);
    let forward_rdi = call(B, &[], C);
    let types = answers(
        vec![
            (A, object_caller(A, TCGETATTR, B)),
            (B, forward_rdi),
            (C, FIELD_LOAD.to_vec()),
            (D, call(D, &[], TCSETATTR)),
            (E, forward_rsi),
        ],
        false,
    );
    let termios = structure(TCGETATTR, 1);
    assert!(termios.is_some());
    assert_eq!(types.structs(B).0[0], termios);
    assert_eq!(types.structs(C).0[0], termios);
    // The first prototype that names a structure names it for the image.
    assert_eq!(types.structs(D).0, [None, None, termios, None, None, None]);
    assert_eq!(types.structs(E).0, [None, None, termios, None, None, None]);
}

#[test]
fn structs_keep_a_frame_object_two_prototypes_disagree_on_untyped() {
    let mut code = RESERVE.to_vec();
    code.extend(RSI_OBJECT);
    let mut code = rel(A, code, STAT);
    code.extend(RSI_OBJECT);
    let mut code = rel(A, code, TCGETATTR);
    code.extend(RDI_OBJECT);
    let mut code = rel(A, code, C);
    code.extend(RELEASE);
    let types = answers(vec![(A, code), (C, FIELD_LOAD.to_vec())], false);
    assert!(types.structs(C).is_empty());
}

/// Bit 96: the prototype row of the import at `address` in the test
/// library and the index of its parameter whose type an answer names.
fn pointer(address: u64, param: u8) -> Option<(u32, u8)> {
    structure(address, param)
}

const KEEP_RDI: &[u8] = &[0x48, 0x89, 0xfb]; // mov rbx,rdi
const RESTORE_RDI: &[u8] = &[0x48, 0x89, 0xdf]; // mov rdi,rbx

/// A body that hands its RDI unchanged to `first` and then to `second`.
fn both(at: u64, first: u64, second: u64) -> Vec<u8> {
    let code = rel(at, KEEP_RDI.to_vec(), first);
    let mut code = code;
    code.extend(RESTORE_RDI);
    call(at, &code, second)
}

#[test]
fn forwarded_pointers_follow_a_chain_of_local_calls() {
    // A hands its RDI to B, B to C, and C to strlen.
    let types = answers(
        vec![
            (A, call(A, &[], B)),
            (B, call(B, &[], C)),
            (C, call(C, &[], STRLEN)),
        ],
        false,
    );
    let string = pointer(STRLEN, 0);
    assert!(string.is_some());
    for entry in [A, B, C] {
        assert_eq!(
            types.forwarded(entry).0,
            [string, None, None, None, None, None]
        );
    }
    // The pointer masks say the same, and nothing else here.
    assert!(types.structs(A).is_empty());
    // A number at the end of the chain is no pointer.
    let types = answers(
        vec![
            (A, call(A, &[], B)),
            (B, call(B, &[], C)),
            (C, call(C, &[], TCSETATTR)),
        ],
        false,
    );
    for entry in [A, B, C] {
        assert!(types.forwarded(entry).is_empty());
    }
}

#[test]
fn forwarded_pointers_settle_around_a_cycle() {
    // A and B call each other; B also hands the value to strlen.
    let types = answers(vec![(A, call(A, &[], B)), (B, both(B, A, STRLEN))], false);
    let string = pointer(STRLEN, 0);
    assert_eq!(types.forwarded(A).0[0], string);
    assert_eq!(types.forwarded(B).0[0], string);
    // A cycle with no prototype says nothing.
    let types = answers(vec![(A, call(A, &[], B)), (B, call(B, &[], A))], false);
    assert!(types.forwarded(A).is_empty());
    assert!(types.forwarded(B).is_empty());
    // A conflict anywhere on the cycle reaches all of it.
    let types = answers(
        vec![(A, both(A, B, TCSETATTR)), (B, both(B, A, STRLEN))],
        false,
    );
    assert!(types.forwarded(A).is_empty());
    assert!(types.forwarded(B).is_empty());
}

#[test]
fn forwarded_pointers_abstain_on_two_types_but_not_on_void() {
    // B takes a string, D a number, E both a path and a `struct stat *`.
    let mut stat = vec![0x48, 0x89, 0xfe]; // mov rsi,rdi
    stat = call(E, &stat, STAT);
    let code = vec![
        (A, both(A, B, D)),
        (B, call(B, &[], STRLEN)),
        (C, both(C, B, MEMSET)),
        (D, call(D, &[], TCSETATTR)),
        (E, stat),
    ];
    let types = answers(code, false);
    let string = pointer(STRLEN, 0);
    assert!(types.forwarded(A).is_empty());
    // B takes a string, but A, a caller, also hands the value to a number.
    assert!(types.forwarded(B).is_empty());
    // `void *` gives way to the string.
    assert_eq!(types.forwarded(C).0[0], string);
    assert!(types.forwarded(D).is_empty());
    assert!(types.forwarded(E).is_empty());
    // A `void *` alone is left to the pointer masks where they answer
    // (bit 123), and answered where arithmetic in another callee keeps
    // them from it.
    let types = answers(vec![(A, call(A, &[], MEMSET))], false);
    assert_eq!(types.pointers(A) & 1, 1);
    assert!(types.forwarded(A).is_empty());
    let multiply = call(B, &[0x48, 0x0f, 0xaf, 0xc7], MEMSET); // imul rax,rdi
    let types = answers(vec![(A, both(A, MEMSET, B)), (B, multiply)], false);
    assert_eq!(types.pointers(A), 0);
    assert_eq!(types.forwarded(A).0[0], pointer(MEMSET, 0));
    // A structure is bit 108's to answer.
    let types = answers(vec![(A, call(A, &[], TCGETATTR))], false);
    assert!(types.forwarded(A).is_empty());
    assert!(!types.structs(A).is_empty());
}

#[test]
fn forwarded_pointers_pass_down_only_from_every_known_caller() {
    // A uses its RDI as a string and hands it to C, which reads a byte
    // through it: A is C's only caller.
    let reader = BYTE_LOAD.to_vec();
    let types = answers(vec![(A, both(A, STRLEN, C)), (C, reader.clone())], false);
    let string = pointer(STRLEN, 0);
    assert_eq!(types.forwarded(C).0[0], string);
    // A second caller that passes something unknown withholds agreement.
    let unknown = call(B, &[0x48, 0x8b, 0x3f], C); // mov rdi,[rdi]
    let types = answers(
        vec![(A, both(A, STRLEN, C)), (B, unknown), (C, reader.clone())],
        false,
    );
    assert!(types.forwarded(C).is_empty());
    // So does a function whose address is taken: its callers are unknown.
    let mut lea = vec![0x48, 0x8d, 0x05]; // lea rax,[rip+C]
    lea.extend(((C as i64 - (D as i64 + 7)) as i32).to_le_bytes());
    lea.push(0xc3);
    let types = answers(vec![(A, both(A, STRLEN, C)), (C, reader), (D, lea)], false);
    assert!(types.forwarded(C).is_empty());
    assert_eq!(types.forwarded(A).0[0], string);
}

#[test]
fn forwarded_pointers_never_type_a_number() {
    // B multiplies its RDI before it hands it to strlen: B is answered
    // for nothing, and tells A, which forwards to it, nothing.
    let mut multiply = vec![0x48, 0x0f, 0xaf, 0xc7]; // imul rax,rdi
    multiply = call(B, &multiply, STRLEN);
    let types = answers(vec![(A, call(A, &[], B)), (B, multiply)], false);
    assert!(types.forwarded(A).is_empty());
    assert!(types.forwarded(B).is_empty());
    // C takes a string, but D hands it the number 5.
    let five = call(D, &[0xbf, 0x05, 0x00, 0x00, 0x00], C); // mov edi,5
    let types = answers(vec![(C, call(C, &[], STRLEN)), (D, five)], false);
    assert!(types.forwarded(C).is_empty());
    // A number handed on: A hands B the number 5, and B hands it to C.
    let number = call(A, &[0xbf, 0x05, 0x00, 0x00, 0x00], B); // mov edi,5
    let types = answers(
        vec![(A, number), (B, call(B, &[], C)), (C, call(C, &[], STRLEN))],
        false,
    );
    assert!(types.forwarded(B).is_empty());
    assert!(types.forwarded(C).is_empty());
}

#[test]
fn the_forwarded_pointer_mask_takes_no_room_in_a_summary() {
    // One summary a function: bit 96 keeps its tables in the scratch of the
    // pointer solver's rounds and its mask in what was padding.
    assert_eq!(std::mem::size_of::<Summary>(), 80);
}

#[test]
fn forwarded_pointers_name_a_type_by_its_plain_spelling() {
    // `strcpy`'s `char *` destination and `strlen`'s `const char *` are
    // one type: no conflict, whichever comes first.
    const STRCPY: u64 = 0x2200;
    struct Copy;
    impl CalleeSource for Copy {
        fn prototype(&self, target: &Callee<'_>) -> Option<Prototype> {
            let name = match target {
                Callee::Address(STRCPY) => "strcpy",
                Callee::Address(STRLEN) => "strlen",
                _ => return None,
            };
            let found = protos::lookup(protos::Family::for_format("elf")?, None, name)?;
            callees::convert(found.prototype, "elf", "x86_64")
        }
    }
    for (first, second) in [(STRCPY, STRLEN), (STRLEN, STRCPY)] {
        let code = vec![(A, both(A, first, second)), (STRCPY, vec![0xc3])];
        let functions = code
            .iter()
            .map(|(a, b)| (*a, *a + b.len() as u64))
            .collect::<Vec<_>>();
        let starts = functions.iter().map(|r| r.0).collect::<Vec<_>>();
        let mut all = code;
        all.push((STRLEN, vec![0xc3]));
        let mut index = CallerIndex::scan(all, &[], None, A);
        index.set_functions(functions);
        let mut scan = Scan {
            callees: &Copy,
            segments: &[],
            data: (0, 0),
            absolute: true,
            windows: false,
            elf: true,
            factory: InstructionInfoFactory::new(),
            positions: widths::Positions::new(flow::registers(false)),
            read: &|_, _| None,
            walk: flow::Walk::default(),
            calls: Vec::new(),
            walk_calls: 0,
            last_site: 0,
            known: Default::default(),
            answers: Vec::new(),
            locals: Vec::new(),
            structs: Vec::new(),
            frame_tags: Vec::new(),
            frame_overflow: false,
            row_tags: [0; ARGS],
            found: Default::default(),
            types: pointees::Found::new(true),
        };
        let types = index.summarize(&mut scan, &starts);
        let answer = types.forwarded(A).0[0];
        let first_row = Copy.prototype(&Callee::Address(first)).map(|p| (p.row, 0));
        assert_eq!(answer, first_row, "{first:x}");
    }
}

#[test]
fn forwarded_pointers_take_a_veto_from_any_caller() {
    // C hands its RDI to strlen. D multiplies the value it hands C, E also
    // hands it to a number parameter: each vetoes C, as a number would.
    let multiply = call(D, &[0x48, 0x0f, 0xaf, 0xc7], C); // imul rax,rdi
    let types = answers(vec![(C, call(C, &[], STRLEN)), (D, multiply)], false);
    assert!(types.forwarded(C).is_empty());
    let types = answers(
        vec![(C, call(C, &[], STRLEN)), (E, both(E, TCSETATTR, C))],
        false,
    );
    assert!(types.forwarded(C).is_empty());
    // Without them C keeps its answer.
    let types = answers(vec![(C, call(C, &[], STRLEN)), (E, call(E, &[], C))], false);
    assert_eq!(types.forwarded(C).0[0], pointer(STRLEN, 0));
    // Callers agree only on a position the function reads: C reads a byte
    // through RSI and never reads RDI.
    let reader = vec![0x0f, 0xb6, 0x06, 0xc3]; // movzx eax,byte [rsi]; ret
    let types = answers(vec![(A, both(A, STRLEN, C)), (C, reader)], false);
    assert!(types.forwarded(C).0[0].is_none());
}

#[test]
fn released_profiles_keep_no_forwarded_pointer_state() {
    // Without bit 96 the scan names no type and solves nothing.
    let mut found = pointees::Found::new(false);
    let ty = protos::lookup(protos::Family::for_format("elf").unwrap(), None, "strlen")
        .unwrap()
        .prototype
        .params()
        .next()
        .unwrap()
        .ty;
    assert_eq!(
        found.id(ty, crate::decompile::abi::DataModel::Lp64, 1, 0),
        0
    );
    assert_eq!(found.keep(0, &[CONFLICT; ARGS]), 0);
    assert!(!found.enabled());
}
