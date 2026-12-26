//! Results of one or two bytes on x86 (`narrow_results`). Every body is
//! written here as instruction bytes; what it returns is read from them and
//! from the calling conventions, never from zword's output.

use crate::analysis::{AnalysisProfile, Limits, analyze_function_with_profile};
use crate::decompile::DecompilationStatus;
use crate::decompile::calls::NoCallees;
use crate::decompile::pipeline::{GraphSideInfo, build_options, native};
use crate::decompile::profile;
use crate::image::Image;
use crate::ir::lift_function_for_profile;

const BASE: u32 = 0x1_0000;
const CODE: u32 = 0x100;

/// A little-endian ELF executable whose one segment holds `code` at its
/// entry, `BASE + CODE`.
fn elf(code: &[u8]) -> Vec<u8> {
    let (entry, size) = (BASE + CODE, CODE + code.len() as u32);
    let mut file = b"\x7fELF".to_vec();
    file.extend([2, 1, 1]);
    file.resize(16, 0);
    file.extend(2u16.to_le_bytes());
    file.extend(62u16.to_le_bytes());
    file.extend(1u32.to_le_bytes());
    for word in [entry, 64, 0] {
        file.extend(u64::from(word).to_le_bytes());
    }
    file.extend(0u32.to_le_bytes());
    for half in [64u16, 56, 1, 64, 0, 0] {
        file.extend(half.to_le_bytes());
    }
    for word in [1u32, 5] {
        file.extend(word.to_le_bytes());
    }
    for word in [0, BASE, BASE, size, size, 0x1000] {
        file.extend(u64::from(word).to_le_bytes());
    }
    file.resize(CODE as usize, 0);
    file.extend(code);
    file
}

/// The same for 32-bit x86.
fn elf32(code: &[u8]) -> Vec<u8> {
    let (entry, size) = (BASE + CODE, CODE + code.len() as u32);
    let mut file = b"\x7fELF".to_vec();
    file.extend([1, 1, 1]);
    file.resize(16, 0);
    file.extend(2u16.to_le_bytes());
    file.extend(3u16.to_le_bytes());
    for word in [1, entry, 52, 0, 0] {
        file.extend(word.to_le_bytes());
    }
    for half in [52u16, 32, 1, 40, 0, 0] {
        file.extend(half.to_le_bytes());
    }
    for word in [1, 0, BASE, BASE, size, size, 5, 0x1000] {
        file.extend(word.to_le_bytes());
    }
    file.resize(CODE as usize, 0);
    file.extend(code);
    file
}

/// The text of the function that `parts` make up.
fn text_under(
    parts: &[&[u8]],
    dispatcher: &'static profile::SemanticProfile,
) -> (String, DecompilationStatus) {
    text_of(elf(&parts.concat()), dispatcher)
}

fn text_of(
    bytes: Vec<u8>,
    dispatcher: &'static profile::SemanticProfile,
) -> (String, DecompilationStatus) {
    text_entered(bytes, dispatcher, false)
}

/// The same of code that an exception lands in, or not.
fn text_entered(
    bytes: Vec<u8>,
    dispatcher: &'static profile::SemanticProfile,
    landing_pad: bool,
) -> (String, DecompilationStatus) {
    let image = Image::open_snapshot_bytes("narrow.elf".as_ref(), bytes.into()).unwrap();
    let limits = Limits {
        max_instructions: 512,
        max_blocks: 64,
    };
    let entry = u64::from(BASE + CODE);
    let graph =
        analyze_function_with_profile(&image, entry, limits, AnalysisProfile::Current, None)
            .unwrap();
    let mut profile = profile::for_graph(dispatcher, &graph);
    if graph.architecture == "i386" && !profile.has_outputs_025_later() {
        profile = Box::leak(Box::new(profile::with_outputs_025(profile)));
    }
    let ir = lift_function_for_profile(&graph, profile);
    let mut side = GraphSideInfo::for_semantics(&graph, profile, &NoCallees);
    side.as_mut().unwrap().landing_pad = landing_pad;
    let output = native(ir, side, profile, &build_options(profile), &NoCallees);
    (output.decompilation.text(), output.decompilation.status)
}

fn text(parts: &[&[u8]]) -> String {
    let (text, status) = text_under(parts, profile::current());
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    text
}

const RET: &[u8] = &[0xc3];
const MOV_AL_1: &[u8] = &[0xb0, 1];
const XOR_EAX: &[u8] = &[0x31, 0xc0];
const CMP_EDI_ESI: &[u8] = &[0x39, 0xf7];
const SETE_AL: &[u8] = &[0x0f, 0x94, 0xc0];
/// mov rax, [rdi]
const LOAD: &[u8] = &[0x48, 0x8b, 0x07];
/// sub rsp, 8 and add rsp, 8 around a call.
const ENTER: &[u8] = &[0x48, 0x83, 0xec, 8];
const LEAVE: &[u8] = &[0x48, 0x83, 0xc4, 8];
const HIGH: &str = "0xffffffffffffff00";
const ASSUMED: &str = "the result is al: what stands above it in rax is left over";

/// Declared `ty`, with exactly these returns, in this order, and no trace of
/// the rest of the register.
fn assert_narrow(text: &str, ty: &str, returns: &[&str], assumed: bool) {
    let header = text.lines().find(|line| line.ends_with('{')).unwrap();
    assert!(header.starts_with(&format!("{ty} sub_10100(")), "{text}");
    let shown: Vec<&str> = text
        .lines()
        .filter(|line| !line.starts_with("//"))
        .filter_map(|line| Some(&line[line.find("return ")?..]))
        .collect();
    assert_eq!(shown, returns, "{text}");
    assert!(!text.contains(HIGH), "{text}");
    assert_eq!(text.contains(ASSUMED), assumed, "{text}");
}

/// `mainGtU` of bzip2 compares two bytes behind its first parameter, which
/// the compiler moved to RAX before. An address is no structure whose first
/// byte the function changes.
#[test]
fn a_byte_over_a_pointer_the_function_reads_through_is_the_result() {
    // mov rax, rdi; cmp [...], sil; seta al; ret
    let mov = &[0x48, 0x89, 0xf8][..];
    let seta = &[0x0f, 0x97, 0xc0][..];
    // [rdi]; [rax + rdx + 1]
    for compare in [&[0x40, 0x38, 0x37][..], &[0x40, 0x38, 0x74, 0x10, 1]] {
        let shown = text(&[mov, compare, seta, RET]);
        let at = shown.find("return ").unwrap();
        let returned = shown[at..].lines().next().unwrap();
        assert!(returned.contains("rdi"), "{shown}");
        assert!(returned.contains(" > "), "{shown}");
        assert_narrow(&shown, "uint8_t", &[returned], true);
    }
    // Written there: mov [rdi], esi; mov rax, rdi; mov al, 1; ret
    let shown = text(&[&[0x89, 0x37], mov, MOV_AL_1, RET]);
    assert_narrow(&shown, "uint8_t", &["return 1;"], true);
    // Stored itself, it may be a structure: mov [rsi], rdi; mov rax, rdi; ...
    let stored = text(&[&[0x48, 0x89, 0x3e], mov, MOV_AL_1, RET]);
    assert_whole(&stored, true);
}

/// Declared with the whole register, whose upper part the text shows where
/// `kept` says so.
fn assert_whole(text: &str, kept: bool) {
    let header = text.lines().find(|line| line.ends_with('{')).unwrap();
    assert!(header.starts_with("uint64_t sub_10100("), "{text}");
    assert_eq!(text.contains(HIGH), kept, "{text}");
    assert!(!text.contains(ASSUMED), "{text}");
}

/// Nothing set RAX above AL: no caller can use what is there.
#[test]
fn a_byte_over_an_unset_register_is_the_result() {
    assert_narrow(&text(&[MOV_AL_1, RET]), "uint8_t", &["return 1;"], false);
    assert_narrow(
        &text(&[CMP_EDI_ESI, SETE_AL, RET]),
        "uint8_t",
        &["return rdi == rsi;"],
        false,
    );
    // mov ax, 5
    assert_narrow(
        &text(&[&[0x66, 0xb8, 5, 0], RET]),
        "uint16_t",
        &["return 5;"],
        false,
    );
}

/// Before the bit the text shows the register, `rax` undeclared.
#[test]
fn an_earlier_profile_keeps_its_text() {
    let (text, _) = text_under(&[MOV_AL_1, RET], profile::before_outputs_025());
    assert!(
        text.contains("return (rax & 0xffffffffffffff00) | 1;"),
        "{text}"
    );
    assert!(text.contains("uint64_t sub_10100("), "{text}");
}

/// One return decides for the others, which may set the whole register.
#[test]
fn every_return_gives_the_part_one_of_them_shows() {
    // cmp edi, esi; je +3; mov al, 1; ret; xor eax, eax; ret
    assert_narrow(
        &text(&[CMP_EDI_ESI, &[0x74, 3], MOV_AL_1, RET, XOR_EAX, RET]),
        "uint8_t",
        &["return 0;", "return 1;"],
        false,
    );
    // cmp edi, esi; je +3; mov al, 1; ret; mov eax, 0xffffffff; ret
    let minus = text(&[
        CMP_EDI_ESI,
        &[0x74, 3],
        MOV_AL_1,
        RET,
        &[0xb8, 0xff, 0xff, 0xff, 0xff],
        RET,
    ]);
    assert_narrow(&minus, "uint8_t", &["return 0xff;", "return 1;"], false);
}

/// A call leaves its own result above AL, and a value the function compared
/// stands there still. The text says what it takes for left over.
#[test]
fn a_byte_over_an_earlier_value_is_the_result_and_the_text_says_so() {
    // call to the function behind this one
    let call: &[u8] = &[0xe8, 7, 0, 0, 0];
    let called = text(&[ENTER, call, MOV_AL_1, LEAVE, RET, RET]);
    assert_narrow(&called, "uint8_t", &["return 1;"], true);
    // The same with a use of the result between: mov [rip + 0x100], rax
    let store: &[u8] = &[0x48, 0x89, 0x05, 0, 1, 0, 0];
    let call: &[u8] = &[0xe8, 14, 0, 0, 0];
    let stored = text(&[ENTER, call, store, MOV_AL_1, LEAVE, RET, RET]);
    assert_narrow(&stored, "uint8_t", &["return 1;"], true);
    // mov rax, [rdi]; cmp rax, rsi; sete al; ret
    let compared = text(&[LOAD, &[0x48, 0x39, 0xf0], SETE_AL, RET]);
    assert_narrow(
        &compared,
        "uint8_t",
        &["return *(uint64_t*)rdi == rsi;"],
        true,
    );
}

/// The upper part belongs to the value where the function put it there for
/// the return, and nothing is decided where a flag was widened.
#[test]
fn a_byte_of_a_larger_result_stays_a_part_of_it() {
    // mov rax, rdi; mov al, 1; ret
    assert_whole(&text(&[&[0x48, 0x89, 0xf8], MOV_AL_1, RET]), true);
    // The same with RDI compared before: cmp rdi, rsi; ...; sete al
    assert_whole(
        &text(&[&[0x48, 0x39, 0xf7], &[0x48, 0x89, 0xf8], SETE_AL, RET]),
        true,
    );
    // mov rax, [rdi]; mov al, 1; ret
    assert_whole(&text(&[LOAD, MOV_AL_1, RET]), true);
    // xor eax, eax; cmp edi, esi; sete al; ret
    assert_whole(&text(&[XOR_EAX, CMP_EDI_ESI, SETE_AL, RET]), false);
}

/// Two returns that cannot be one byte: the text keeps what it had.
#[test]
fn returns_that_contradict_each_other_decide_nothing() {
    // cmp edi, esi; je +3; mov al, 1; ret; mov rax, [rdi]; ret
    let load = text(&[CMP_EDI_ESI, &[0x74, 3], MOV_AL_1, RET, LOAD, RET]);
    assert_whole(&load, true);
    // ...; mov eax, 0x1234; ret
    let constant = text(&[
        CMP_EDI_ESI,
        &[0x74, 3],
        MOV_AL_1,
        RET,
        &[0xb8, 0x34, 0x12, 0, 0],
        RET,
    ]);
    assert_whole(&constant, true);
    // ...; mov ax, 5; ret
    let word = text(&[
        CMP_EDI_ESI,
        &[0x74, 3],
        MOV_AL_1,
        RET,
        &[0x66, 0xb8, 5, 0],
        RET,
    ]);
    assert_whole(&word, true);
}

/// The part, and two ways a function can return a value besides it: one
/// jump for each, in this order.
fn beside_the_part(before: &[u8], first: &[u8], second: &[u8]) -> String {
    // cmp edi, esi; je to the first; jb to the second; mov al, 1; ret
    let far = 3 + first.len() as u8 + 1;
    text(&[
        before,
        CMP_EDI_ESI,
        &[0x74, 5, 0x72, far],
        MOV_AL_1,
        RET,
        first,
        RET,
        second,
        RET,
    ])
}

/// One value that a return gives as an `int` and another one whole, or that
/// is an operand at one return and the result at another: what the second
/// return says does not depend on which of them comes first.
#[test]
fn the_order_of_the_returns_decides_nothing() {
    // mov rcx, [rdi]; mov eax, ecx | mov rax, rcx
    let (int, whole): (&[u8], &[u8]) = (&[0x89, 0xc8], &[0x48, 0x89, 0xc8]);
    let load: &[u8] = &[0x48, 0x8b, 0x0f];
    // mov ecx, 0x1234; lea eax, [rsi + rcx] | mov eax, ecx
    let (sum, constant): (&[u8], &[u8]) = (&[0x8d, 0x04, 0x0e], &[0x89, 0xc8]);
    let number: &[u8] = &[0xb9, 0x34, 0x12, 0, 0];
    for (before, one, other) in [(load, int, whole), (number, sum, constant)] {
        for (first, second) in [(one, other), (other, one)] {
            assert_whole(&beside_the_part(before, first, second), true);
        }
        // The first of them alone says nothing against the part: nothing
        // set the register above it.
        let alone = beside_the_part(before, one, one);
        assert!(alone.contains("uint8_t sub_10100("), "{alone}");
    }
}

/// `call f; test eax, eax; jne L; mov al, 1; ret; L: ...`: EAX is 0 where the
/// byte is written, so the function may return an `int`. `test` and `other`
/// are the comparison and the code at L.
fn behind_a_tested_call(test: &[u8], other: &[u8], other_first: bool) -> String {
    let one: Vec<u8> = [MOV_AL_1, LEAVE, RET].concat();
    let other: Vec<u8> = [other, LEAVE, RET].concat();
    let (jump, first, second) = if other_first {
        (0x74, &other, &one)
    } else {
        (0x75, &one, &other)
    };
    let past = (test.len() + 2 + first.len() + second.len()) as u8;
    text(&[
        ENTER,
        &[0xe8, past, 0, 0, 0],
        test,
        &[jump, first.len() as u8],
        first,
        second,
        // The function that is called.
        RET,
    ])
}

const TEST_EAX: &[u8] = &[0x85, 0xc0];
const TEST_AL: &[u8] = &[0x84, 0xc0];

#[test]
fn a_leftover_known_to_be_zero_does_not_make_an_int_a_byte() {
    for other_first in [false, true] {
        // mov eax, [rip + 0x100]: an `int`.
        let int = behind_a_tested_call(TEST_EAX, &[0x8b, 0x05, 0, 1, 0, 0], other_first);
        assert_whole(&int, true);
        // What the call returned, which was tested as an `int`.
        assert_whole(&behind_a_tested_call(TEST_EAX, &[], other_first), true);
        // movzx eax, byte [rip + 0x100]: a byte.
        let byte = behind_a_tested_call(TEST_AL, &[0x0f, 0xb6, 0x05, 0, 1, 0, 0], other_first);
        assert!(byte.contains("uint8_t sub_10100("), "{byte}");
        assert!(byte.contains(ASSUMED), "{byte}");
        // xor eax, eax: 0 is one too.
        let zero = behind_a_tested_call(TEST_EAX, XOR_EAX, other_first);
        assert!(zero.contains("uint8_t sub_10100("), "{zero}");
        assert!(zero.contains(ASSUMED), "{zero}");
    }
}

/// `xor ebx, ebx` in front of a loop that sets BL: EBX is 0 or 1 all the
/// time, and the function returns it whole. The caller of such a function in
/// a Windows library compares EAX.
#[test]
fn a_flag_set_in_a_loop_over_zero_is_whole() {
    // xor ecx, ecx; L: test ecx, ecx; jne out; cmp [rdi], esi; sete cl;
    // add rdi, 4; cmp rdi, rdx; jne L; out: mov eax, ecx; ret
    let body: &[u8] = &[
        0x31, 0xc9, 0x85, 0xc9, 0x75, 0x0e, 0x39, 0x37, 0x0f, 0x94, 0xc1, 0x48, 0x83, 0xc7, 4,
        0x48, 0x39, 0xd7, 0x75, 0xee, 0x89, 0xc8, 0xc3,
    ];
    let text = text(&[body]);
    assert!(text.contains("uint64_t sub_10100("), "{text}");
    assert!(!text.contains("left over from earlier code"), "{text}");
}

/// The same loop with a sum in ECX: what stands above CL is not zero, but it
/// belongs to the variable that goes round.
#[test]
fn a_sum_in_a_loop_whose_low_byte_is_written_is_whole() {
    // xor ecx, ecx; L: test ecx, ecx; jne out; add ecx, edx; cmp [rdi], esi;
    // sete cl; add rdi, 4; cmp rdi, rdx; jne L; out: mov eax, ecx; ret
    let body: &[u8] = &[
        0x31, 0xc9, 0x85, 0xc9, 0x75, 0x10, 0x01, 0xd1, 0x39, 0x37, 0x0f, 0x94, 0xc1, 0x48, 0x83,
        0xc7, 4, 0x48, 0x39, 0xd7, 0x75, 0xec, 0x89, 0xc8, 0xc3,
    ];
    let text = text(&[body]);
    assert!(text.contains("uint64_t sub_10100("), "{text}");
    assert!(!text.contains("left over from earlier code"), "{text}");
}

/// A function that computes with what stands above AX returns no more than
/// 16 bits, but it can be a `char`.
#[test]
fn a_part_that_is_computed_with_can_be_smaller() {
    // mov ax, [rdi]; lea eax, [rax + rax * 2]; ret
    let text = text(&[&[0x66, 0x8b, 0x07, 0x8d, 0x04, 0x40], RET]);
    assert!(text.contains("uint16_t sub_10100("), "{text}");
    assert!(text.contains("the result is ax, or al alone"), "{text}");
    assert!(!text.contains("rax &"), "{text}");
}

/// More values below the returns than the pass looks at: nothing is decided,
/// and the text keeps the whole register.
#[test]
fn a_result_of_too_many_values_is_whole() {
    // mov ecx, [rdi]; 140 times add ecx, esi; xor ecx, edx
    let mut long: Vec<u8> = vec![0x8b, 0x0f];
    for _ in 0..140 {
        long.extend([0x01, 0xf1, 0x31, 0xd1]);
    }
    // cmp edi, esi; je +3; mov al, 1; ret; mov eax, ecx; ret
    let parts: &[&[u8]] = &[
        &long,
        CMP_EDI_ESI,
        &[0x74, 3],
        MOV_AL_1,
        RET,
        &[0x89, 0xc8],
        RET,
    ];
    assert_whole(&text(parts), true);
}

/// The i386 conventions leave the rest of EAX undefined too. A convention
/// that passes an argument there is rare, and the text names what it takes
/// for left over. Such graphs do not select the profile bit by themselves
/// yet.
#[test]
fn a_byte_in_eax_is_the_result_of_32_bit_code() {
    let (text, status) = text_of(elf32(&[MOV_AL_1, RET].concat()), profile::current());
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(text.contains("uint8_t sub_10100("), "{text}");
    assert!(text.contains("return 1;"), "{text}");
    assert!(
        text.contains("what stands above it in eax is left over"),
        "{text}"
    );
}

/// A flag widened to an `int` and joined with a byte over an earlier value has
/// none of what stands above that byte: what comes of it is no byte.
/// `deflate_stored` of zlib returns 0, 1, 2 or 3 so.
#[test]
fn a_widened_flag_joined_with_a_leftover_byte_is_whole() {
    // mov eax, [rdx]; cmp eax, esi; sete al
    let byte: &[u8] = &[0x8b, 0x02, 0x39, 0xf0, 0x0f, 0x94, 0xc0];
    // xor ecx, ecx; cmp edi, esi; setae cl; and ecx, eax
    let flag: &[u8] = &[0x31, 0xc9, 0x39, 0xf7, 0x0f, 0x93, 0xc1, 0x21, 0xc1];
    // The same byte in edi, where the last instruction writes another
    // register: mov edi, [rdx]; cmp edi, esi; sete dil; xor ecx, ecx;
    // cmp r8d, edx; setae cl; and ecx, edi
    let other: &[u8] = &[
        0x8b, 0x3a, 0x39, 0xf7, 0x40, 0x0f, 0x94, 0xc7, 0x31, 0xc9, 0x41, 0x39, 0xd0, 0x0f, 0x93,
        0xc1, 0x21, 0xf9,
    ];
    // lea eax, [rcx + rcx] | mov eax, ecx
    for last in [&[0x8d, 0x04, 0x09][..], &[0x89, 0xc8]] {
        let whole = self::text(&[other, last, RET]);
        let header = whole.lines().find(|line| line.ends_with('{')).unwrap();
        assert!(header.starts_with("uint64_t sub_10100("), "{whole}");
        assert!(!whole.contains(ASSUMED), "{whole}");
        let text = text(&[byte, flag, last, RET]);
        let header = text.lines().find(|line| line.ends_with('{')).unwrap();
        assert!(header.starts_with("uint64_t sub_10100("), "{text}");
        assert!(!text.contains(ASSUMED), "{text}");
    }
    // cmp edi, esi; je +7; mov eax, 3; jmp to the ret; the rest
    let joined = text(&[
        CMP_EDI_ESI,
        &[0x74, 7],
        &[0xb8, 3, 0, 0, 0, 0xeb, 19],
        byte,
        flag,
        &[0x8d, 0x04, 0x09],
        RET,
    ]);
    let header = joined.lines().find(|line| line.ends_with('{')).unwrap();
    assert!(header.starts_with("uint64_t sub_10100("), "{joined}");
    assert!(!joined.contains(ASSUMED), "{joined}");
}

/// The width of the result says nothing about the parameters: one that is an
/// address, or that nothing reads, stays as wide as its register.
#[test]
fn a_byte_result_leaves_the_parameters_as_wide_as_they_are() {
    // cmp edx, [rdx]; sete al; ret
    let text = text(&[&[0x3b, 0x12, 0x0f, 0x94, 0xc0], RET]);
    let header = text.lines().find(|line| line.ends_with('{')).unwrap();
    assert!(
        header.starts_with("uint8_t sub_10100(uint64_t rdi, uint64_t rsi, uint64_t rdx"),
        "{text}"
    );
}

/// A bitwise operation on AL is one on RAX with a constant that leaves the
/// rest alone.
#[test]
fn a_bitwise_operation_on_the_low_byte_is_one_on_the_register() {
    // mov rax, [rdi]; xor al, 1 | or al, 2 | and al, 0xfd | not al; ret
    for (code, shown) in [
        (&[0x34, 1][..], "return *(uint64_t*)rdi ^ 1;"),
        (&[0x0c, 2], "return *(uint64_t*)rdi | 2;"),
        (
            &[0x24, 0xfd],
            "return *(uint64_t*)rdi & 0xfffffffffffffffd;",
        ),
        (&[0xf6, 0xd0], "return *(uint64_t*)rdi ^ 0xff;"),
    ] {
        let text = text(&[LOAD, code, RET]);
        assert!(text.contains(shown), "no {shown} in {text}");
        assert_whole(&text, false);
    }
}

/// Bits that nothing reads are not shown, wherever the byte goes.
#[test]
fn a_merge_read_in_its_low_part_is_that_part() {
    // cmp edi, esi; je +4; mov cl, [rdi]; jmp +2; mov cl, 3; mov [rsi], cl; ret
    let text = text(&[
        CMP_EDI_ESI,
        &[0x74, 4],
        &[0x8a, 0x0f],
        &[0xeb, 2],
        &[0xb1, 3],
        &[0x88, 0x0e],
        RET,
    ]);
    assert!(!text.contains(HIGH), "{text}");
}

/// A part of a function that goes on with RAX can mean the bits above AL that
/// another part made. The text shows all of it. EAX of 32-bit code is where GCC passes the first argument of a
/// function that only its own file calls, and its result can be small.
#[test]
fn a_function_that_goes_on_with_rax_keeps_all_of_it() {
    use super::entry_registers_tests::Piece::Code;
    use super::entry_registers_tests::{I386, Program, X86_64, parameters};
    // mov [rdi], rax; mov al, 1; ret, and without the first instruction
    let part = Program::new(
        X86_64,
        &[
            &[Code(&[0x48, 0x89, 0x07, 0xb0, 1, 0xc3])],
            &[Code(&[0xb0, 1, 0xc3])],
        ],
    );
    let text = part.text(0);
    assert_eq!(parameters(&text, 0), ["rdi"], "{text}");
    let received = |register| format!("{register} is read as the function received it");
    assert!(text.contains(&received("rax")), "{text}");
    assert!(text.contains("uint64_t f0("), "{text}");
    assert!(text.contains(HIGH), "{text}");
    let text = part.text(1);
    assert!(text.contains("uint8_t f1("), "{text}");
    // cmp dword [eax], 5; sete al; ret
    let part = Program::new(
        I386,
        &[&[Code(&[0x83, 0x38, 0x05, 0x0f, 0x94, 0xc0, 0xc3])]],
    );
    let text = part.text(0);
    assert!(parameters(&text, 0).is_empty(), "{text}");
    assert!(text.contains(&received("eax")), "{text}");
    assert!(text.contains("uint8_t f0("), "{text}");
    assert!(!text.contains("0xffffff00"), "{text}");
}

/// What an exception finds in RAX comes from the function it left.
#[test]
fn code_that_an_exception_lands_in_keeps_the_register() {
    let run = |landing_pad| {
        let code = elf(&[MOV_AL_1, RET].concat());
        text_entered(code, profile::current(), landing_pad).0
    };
    let text = run(true);
    assert!(text.contains(HIGH), "{text}");
    let text = run(false);
    assert!(!text.contains(HIGH), "{text}");
}
