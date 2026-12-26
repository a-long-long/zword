use super::*;
use crate::decompile::callee_reads::StoredReads;
use crate::decompile::float_look::tests::program;

/// The arguments that the function at `entry` is seen to read, as a mask.
fn of(image: &Image, entry: u64, convention: CallConvention) -> u32 {
    (0..6)
        .filter(|place| reads(image, entry, convention, 1 << place))
        .fold(0, |mask, place| mask | 1 << place)
}

fn of_code(code: &[u8], convention: CallConvention) -> u32 {
    of(&program(code, 62, &[]), 0x1000, convention)
}

#[test]
fn the_instructions_say_what_is_read_for_certain() {
    let sysv = |code: &[u8]| of_code(code, CallConvention::SysvAmd64);
    // mov rax, [rdi+rsi*8]; ret
    assert_eq!(sysv(&[0x48, 0x8b, 0x04, 0xf7, 0xc3]), 0b11);
    // test edx, edx; je +4; cmp ecx, 1; ret; test esi, esi; ret: both ways.
    let ways = [
        0x85, 0xd2, 0x74, 4, 0x83, 0xf9, 0x01, 0xc3, 0x85, 0xf6, 0xc3,
    ];
    assert_eq!(sysv(&ways), 0b1110);
    // je +2; mov edi, eax; test edi, edi; ret: as it came on one of them.
    assert_eq!(sysv(&[0x74, 2, 0x89, 0xc7, 0x85, 0xff, 0xc3]), 0b1);
    // jmp -2: a loop of nothing.
    assert_eq!(sysv(&[0xeb, 0xfe]), 0);
    // xor edx, edx; mov rax, [rdx]; ret: its own value.
    assert_eq!(sysv(&[0x31, 0xd2, 0x48, 0x8b, 0x02, 0xc3]), 0);
    // mov rbx, rdx; ret, and with mov rax, [rbx+8] between them.
    assert_eq!(sysv(&[0x48, 0x89, 0xd3, 0xc3]), 0);
    let through_a_copy = [0x48, 0x89, 0xd3, 0x48, 0x8b, 0x43, 0x08, 0xc3];
    assert_eq!(sysv(&through_a_copy), 0b100);
    // mov [rdi], rsi; ret
    assert_eq!(sysv(&[0x48, 0x89, 0x37, 0xc3]), 0b11);
    // mov [rax], edx; ret: no variable argument list has a count for an
    // address, but a piece of a function that reads RAX is taken for one.
    assert_eq!(sysv(&[0x89, 0x10, 0xc3]), 0);
    // mov [rdi], rsi; test al, al; ret: the count, read behind it.
    assert_eq!(sysv(&[0x48, 0x89, 0x37, 0x84, 0xc0, 0xc3]), 0b1);
    // xor eax, eax; mov [r10], rsi; test al, al; ret: a value of its own.
    let own = [0x31, 0xc0, 0x49, 0x89, 0x32, 0x84, 0xc0, 0xc3];
    assert_eq!(sysv(&own), 0b10);
    // mov [rsp-8], rdi; push rsi; and edx, 0; ret: a save, and room.
    let saves = [0x48, 0x89, 0x7c, 0x24, 0xf8, 0x56, 0x83, 0xe2, 0x00, 0xc3];
    assert_eq!(sysv(&saves), 0);
    // call f; cmp edi, 1; ret; f: ret: what the function called left.
    let behind = [0xe8, 4, 0, 0, 0, 0x83, 0xff, 0x01, 0xc3, 0xc3];
    assert_eq!(sysv(&behind), 0);
    // mov rdx, rdi; call f; ret; f: test esi, edx; ret: handed on, and the
    // first one in the register of the third.
    let on = [0x48, 0x89, 0xfa, 0xe8, 1, 0, 0, 0, 0xc3, 0x85, 0xd6, 0xc3];
    assert_eq!(sysv(&on), 0b10);
    // test esi, esi; je +2; mov edi, eax; call f; ret; f: test edi, edi; ret:
    // on one of the ways F does not get what came in EDI.
    let either = [
        0x85, 0xf6, 0x74, 2, 0x89, 0xc7, 0xe8, 1, 0, 0, 0, 0xc3, 0x85, 0xff, 0xc3,
    ];
    assert_eq!(sysv(&either), 0b10);
    // mov rbx, rsi; call f; mov rax, [rbx]; ret; f: ret: kept over the call.
    let kept = [
        0x48, 0x89, 0xf3, 0xe8, 4, 0, 0, 0, 0x48, 0x8b, 0x03, 0xc3, 0xc3,
    ];
    assert_eq!(sysv(&kept), 0b10);
    // test r8d, r8d; ret
    let third = [0x45, 0x85, 0xc0, 0xc3];
    assert_eq!(of_code(&third, CallConvention::MicrosoftX64), 0b100);
    assert_eq!(of_code(&third, CallConvention::Aapcs64), 0);
}

/// The analysis of the whole body finds each of them, too.
#[test]
fn the_whole_body_reads_what_its_instructions_do() {
    let _taken = crate::decompile::callee_reads::taken_reads(true);
    let files: [&[u8]; 3] = [
        include_bytes!("../../tests/fixtures/float_results/float_results.x64"),
        include_bytes!("../../tests/fixtures/float_results/pointers.x64"),
        include_bytes!("../../tests/fixtures/float_calls/forwards.x64"),
    ];
    let mut found = 0;
    for bytes in files {
        let open = || Image::open_snapshot_bytes("first".as_ref(), bytes.into()).unwrap();
        let image = open();
        let reads = StoredReads::of_image(open());
        for &entry in image.function_extents().keys() {
            for convention in [CallConvention::SysvAmd64, CallConvention::MicrosoftX64] {
                let first = of(&image, entry, convention);
                if first == 0 {
                    continue;
                }
                let whole = reads.argument_reads(entry, convention);
                if let Some(whole) = whole {
                    assert_eq!(first & !whole, 0, "0x{entry:x} {first:b} {whole:b}");
                    found += 1;
                }
            }
        }
    }
    assert!(found > 20, "{found}");
}
