//! Tests of the argument registers a callee may read. Bit `i` stands for
//! the `i`th integer argument register of the convention: Microsoft x64 RCX,
//! RDX, R8, R9. The masks are written from the instructions by hand.

use super::*;
use crate::decompile::callee_reads::StoredReads;
use crate::image::Image;
use crate::strings::fixtures;

const WIN64: CallConvention = CallConvention::MicrosoftX64;

/// The answer for the function at the entry of a PE file with `text`, and
/// the lower bound beside it.
fn answers(text: &[u8]) -> (Option<u32>, Option<u32>) {
    let scratch = fixtures::Scratch::new("may-read");
    let path = fixtures::write(&scratch.0, &fixtures::pe64_sections(text, &[0; 16]));
    let image = Image::open(&path).unwrap();
    let entry = image.info.entry.unwrap();
    let reads = StoredReads::of_image(image);
    (
        reads.argument_reads_at_most(entry, WIN64, |_| None),
        reads.argument_reads(entry, WIN64),
    )
}

fn at_most(text: &[u8]) -> Option<u32> {
    answers(text).0
}

/// `code` at the entry, and further functions behind it at multiples of
/// 0x20.
fn with(code: &[u8], others: &[&[u8]]) -> Vec<u8> {
    let mut text = vec![0xcc; 0x20 * (others.len() + 1)];
    text[..code.len()].copy_from_slice(code);
    for (index, other) in others.iter().enumerate() {
        text[0x20 * (index + 1)..][..other.len()].copy_from_slice(other);
    }
    text
}

#[test]
fn what_decides_nothing_is_no_read() {
    for (code, mask) in [
        // ret
        (&[0xc3][..], 0),
        // mov rax, [rcx]; ret
        (&[0x48, 0x8b, 0x01, 0xc3], 0b1),
        // xor edx, edx; mov eax, edx; ret
        (&[0x31, 0xd2, 0x89, 0xd0, 0xc3], 0),
        // mov rax, rdx; xor eax, eax; ret: the copy goes nowhere.
        (&[0x48, 0x89, 0xd0, 0x31, 0xc0, 0xc3], 0),
        // mov rax, r8; ret
        (&[0x4c, 0x89, 0xc0, 0xc3], 0b100),
        // mov al, dl; ret: the upper part of RAX is no argument.
        (&[0x88, 0xd0, 0xc3], 0b10),
        // mov [rsp + 8], rcx; ret
        (&[0x48, 0x89, 0x4c, 0x24, 0x08, 0xc3], 0b1),
        // cmp r9d, 5; jne +1; ret; ret
        (&[0x41, 0x83, 0xf9, 0x05, 0x75, 0x01, 0xc3, 0xc3], 0b1000),
        // test ecx, ecx; je +2; mov edx, eax; mov eax, edx; ret: RDX is
        // still the caller's on one way.
        (
            &[0x85, 0xc9, 0x74, 0x02, 0x89, 0xc2, 0x89, 0xd0, 0xc3],
            0b11,
        ),
    ] {
        assert_eq!(at_most(code), Some(mask), "{code:x?}");
    }
}

/// Nobody looked past these: any register may be read there.
#[test]
fn what_nobody_followed_reads_everything() {
    for code in [
        // jmp rax; an instruction the pinned lift leaves opaque.
        &[0xff, 0xe0][..],
        &[0x0f, 0x01, 0xfa, 0xc3],
    ] {
        assert_eq!(at_most(code), None, "{code:x?}");
    }
    // Nor past a call through a slot nothing is known of, though the body
    // set two of the registers itself: sub rsp, 40; mov ecx, 1; mov edx, 2;
    // call [rip + 0x100]; add rsp, 40; ret.
    let through = [
        0x48, 0x83, 0xec, 0x28, 0xb9, 1, 0, 0, 0, 0xba, 2, 0, 0, 0, 0xff, 0x15, 0, 1, 0, 0, 0x48,
        0x83, 0xc4, 0x28, 0xc3,
    ];
    assert_eq!(answers(&through), (None, Some(0)));
}

/// The caller's registers in place at a call belong to the function called,
/// as far as that one may read them.
#[test]
fn a_register_handed_on_is_read_where_the_next_function_may_read_it() {
    // sub rsp, 40; mov ecx, 1; call 0x20; add rsp, 40; ret
    let hands = [
        0x48, 0x83, 0xec, 0x28, 0xb9, 1, 0, 0, 0, 0xe8, 0x12, 0, 0, 0, 0x48, 0x83, 0xc4, 0x28, 0xc3,
    ];
    // The next reads RCX and R8, nothing, or nobody knows what.
    let reads: &[u8] = &[0x48, 0x89, 0xc8, 0x4c, 0x01, 0xc0, 0xc3]; // mov rax, rcx; add rax, r8
    assert_eq!(at_most(&with(&hands, &[reads])), Some(0b100));
    assert_eq!(at_most(&with(&hands, &[&[0xc3]])), Some(0));
    let (most, least) = answers(&with(&hands, &[&[0xff, 0xe0]]));
    assert_eq!((most, least), (Some(0b1110), Some(0)));
    // jmp 0x20: a jump to another function hands on all four.
    let jump = [0xe9, 0x1b, 0, 0, 0];
    assert_eq!(at_most(&with(&jump, &[reads])), Some(0b101));
}

/// `mov rax, r8` behind a call: the convention lets the callee change R8, so
/// nothing there says whose value it is. A compiler that saw the callee may
/// know that it did not.
#[test]
fn a_register_read_behind_a_call_may_still_be_the_callers() {
    // sub rsp, 40; mov ecx, 1; call 0x20; mov rax, r8; add rsp, 40; ret
    let code = [
        0x48, 0x83, 0xec, 0x28, 0xb9, 1, 0, 0, 0, 0xe8, 0x12, 0, 0, 0, 0x4c, 0x89, 0xc0, 0x48,
        0x83, 0xc4, 0x28, 0xc3,
    ];
    let (most, least) = answers(&with(&code, &[&[0xc3]]));
    assert_eq!((most, least), (Some(0b100), Some(0)));
}

/// On most CPUs the first argument register is the result as well. A
/// function that leaves it alone may return its argument, so it may read it;
/// the others it does not name it does not read.
#[test]
fn a_function_that_leaves_the_result_alone_may_return_its_argument() {
    use crate::decompile::ssa_build::tests::{constant, instruction, straight_line, write};
    use crate::decompile::ssa_build::{self, BuildOptions};
    use crate::ir::{Effect, LiftStatus};
    let run = |effects: Vec<Effect>| {
        let ir = straight_line(
            effects
                .into_iter()
                .enumerate()
                .map(|(index, effect)| {
                    instruction(0x1000 + 4 * index as u64, LiftStatus::Exact, vec![effect])
                })
                .collect(),
        );
        let build = ssa_build::build(&ir, &BuildOptions::default()).unwrap();
        let found = may_read(&build.function, CallConvention::Aapcs64, &[]);
        assert_eq!(found.own & found.result, 0);
        found.own | found.result
    };
    let ret = || Effect::Return { stack_pop_bytes: 0 };
    assert_eq!(run(vec![ret()]) & 0b11, 0b1);
    assert_eq!(run(vec![write("x9", constant(1)), ret()]) & 0b11, 0b1);
    assert_eq!(run(vec![write("x0", constant(1)), ret()]) & 0b11, 0);
}

/// `fadd d0, d0, d0; ret` returns the number, not the X0 it leaves alone, and
/// so does the function that jumps to it.
#[test]
fn a_function_that_returns_a_number_does_not_return_its_argument() {
    let body = |address| {
        Some(MayRead {
            own: 0,
            result: u32::from(address == 1),
            handed: if address == 2 {
                vec![(1, 0b11)]
            } else {
                vec![]
            },
        })
    };
    for entry in [1, 2] {
        assert_eq!(resolve(entry, body, |_| false), Some(0b1));
        assert_eq!(resolve(entry, body, |address| address == 1), Some(0));
    }
}

/// Every place past which nobody looked counts as a read, and a register
/// that only goes round in a circle is read by nobody.
#[test]
fn limits_count_as_reads_and_circles_do_not() {
    let body = |own: u32, handed: &[(u64, u32)]| {
        Some(MayRead {
            own,
            result: 0,
            handed: handed.to_vec(),
        })
    };
    // Two functions that hand R1 to each other; the second one reads R2.
    let circle = |address| match address {
        1 => body(0, &[(2, 0b110)]),
        2 => body(0b100, &[(1, 0b010)]),
        _ => None,
    };
    assert_eq!(resolve(1, circle, |_| false), Some(0b100));
    assert_eq!(resolve(3, circle, |_| false), None);
    assert_eq!(resolve(1, |_| None, |_| false), None);
    // A chain without an end reads at the first function nobody opens.
    let mut opened = 0;
    let endless = |address| {
        opened += 1;
        body(0, &[(address + 1, 0b1)])
    };
    assert_eq!(resolve(1, endless, |_| false), Some(0b1));
    assert!(opened <= super::super::callee_reads::MAX_DEPTH + 2);
    // Many functions, each asked for one register of its own: the budget
    // ends the search, and the rest counts.
    let mut opened = 0;
    let wide = |address| {
        opened += 1;
        match address {
            1 => body(0, &(2..100).map(|next| (next, 0b1)).collect::<Vec<_>>()),
            _ => body(0, &[]),
        }
    };
    assert_eq!(resolve(1, wide, |_| false), Some(0b1));
    assert!(opened <= super::super::callee_reads::MAX_BODIES);
}
