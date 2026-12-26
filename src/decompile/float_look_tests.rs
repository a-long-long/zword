use super::passing::{SHORT_WALK, STEPS_PER_CHECK, Settled};
use super::*;
use crate::analysis::AnalysisProfile;
use crate::decompile::callee_reads::StoredReads;
use crate::ir::CallConvention;

const X64: [&[u8]; 5] = [
    include_bytes!("../../tests/fixtures/float_results/float_results.x64"),
    include_bytes!("../../tests/fixtures/float_results/over_a_call.x64"),
    include_bytes!("../../tests/fixtures/float_results/pointers.x64"),
    include_bytes!("../../tests/fixtures/float_results/widths.x64"),
    include_bytes!("../../tests/fixtures/float_calls/forwards.x64"),
];
const A64: [&[u8]; 9] = [
    include_bytes!("../../tests/fixtures/arm_float_arguments/a64-formats.elf"),
    include_bytes!("../../tests/fixtures/arm_float_arguments/a64-O0.elf"),
    include_bytes!("../../tests/fixtures/arm_float_arguments/a64-O2.elf"),
    include_bytes!("../../tests/fixtures/float_results/handed_on.a64"),
    include_bytes!("../../tests/fixtures/float_results/over_a_call.a64"),
    include_bytes!("../../tests/fixtures/float_results/pointers.a64"),
    include_bytes!("../../tests/fixtures/float_calls/forwards.a64"),
    include_bytes!("../../tests/fixtures/result_addresses/calls.a64"),
    include_bytes!("../../tests/fixtures/noreturn/chain-clang-O2.a64"),
];

const A32: [&[u8]; 11] = [
    include_bytes!("../../tests/fixtures/arm_float_arguments/a32-O0.elf"),
    include_bytes!("../../tests/fixtures/arm_float_arguments/a32-O2.elf"),
    include_bytes!("../../tests/fixtures/arm_float_arguments/t32-O0.elf"),
    include_bytes!("../../tests/fixtures/arm_float_arguments/t32-O2.elf"),
    include_bytes!("../../tests/fixtures/float_results/conditions.a32"),
    include_bytes!("../../tests/fixtures/float_results/handed_on.a32"),
    include_bytes!("../../tests/fixtures/float_results/handed_on.t32"),
    include_bytes!("../../tests/fixtures/float_results/nested.t32"),
    include_bytes!("../../tests/fixtures/float_results/over_a_call.a32"),
    include_bytes!("../../tests/fixtures/float_results/pointers.a32"),
    include_bytes!("../../tests/fixtures/float_results/pointers.t32"),
];

/// The stubs of imports, which no symbol or unwind table names.
fn import_stubs(image: &Image, code: Code) -> Vec<u64> {
    let of_segment = |segment: &crate::image::Segment| {
        let end = segment.address + segment.file_size.min(segment.memory_size);
        (segment.address.next_multiple_of(4)..end).step_by(4)
    };
    let segments = image.info.segments.iter().filter(|one| one.executable);
    segments
        .flat_map(of_segment)
        .filter(|&at| is_import_stub(image, at, code))
        .collect()
}

fn is_import_stub(image: &Image, at: u64, code: Code) -> bool {
    crate::analysis::import_stub_slot(image, at).is_some()
        || code == Code::Arm32 && crate::decompile::callee_reads::is_arm32_plt_entry(image, at)
}

/// Where the look says no, the analysis of the function and of all it calls
/// says no as well.
fn compare(files: &[&[u8]], convention: CallConvention) -> (usize, usize, usize) {
    let code = Code::of(convention).unwrap();
    let (mut without, mut with, mut asked) = (0, 0, 0);
    for bytes in files {
        let open = || Image::open_snapshot_bytes("look".as_ref(), (*bytes).into()).unwrap();
        let found = compare_image(&open, convention, code);
        without += found.0;
        with += found.1;
        asked += found.2;
    }
    (without, with, asked)
}

fn compare_image(
    open: &dyn Fn() -> Image,
    convention: CallConvention,
    code: Code,
) -> (usize, usize, usize) {
    let (mut without, mut with, mut asked) = (0, 0, 0);
    let image = open();
    let looks = std::sync::Mutex::default();
    let reads = StoredReads::of_image(open());
    let stubs = import_stubs(&image, code);
    for &entry in image.function_extents().keys().chain(&stubs) {
        if !image.is_executable_address(entry) {
            continue;
        }
        let whole = |at| reads.vector_argument_reads(at, convention, &mut |_| None);
        let mut known = |at, asked: bool| {
            let reads = asked.then(|| whole(at)).flatten()?;
            let all = code == Code::Arm32 && reads.read != 0;
            let read = if all { u16::MAX } else { reads.read };
            Some((read, reads.result.floating()))
        };
        let current = AnalysisProfile::Current;
        let may = may_pass(&looks, &image, entry, code, current, &mut known);
        let full = whole(entry).is_some_and(crate::decompile::arm_vectors::Reads::passes);
        assert!(may || !full, "{convention:?} 0x{entry:x}");
        // Whatever was asked before.
        let alone = std::sync::Mutex::default();
        let alone = may_pass(&alone, &image, entry, code, current, &mut known);
        assert_eq!(alone, may, "{convention:?} 0x{entry:x}");
        without += usize::from(!may);
        with += usize::from(full);
        asked += usize::from(may && !full);
    }
    (without, with, asked)
}

#[test]
fn no_function_that_passes_a_number_is_ruled_out() {
    let found = compare(&X64, CallConvention::SysvAmd64);
    assert!(found.0 > 10 && found.1 > 40, "{found:?}");
    let found = compare(&A64, CallConvention::Aapcs64);
    assert!(found.0 > 10 && found.1 > 40, "{found:?}");
    let found = compare(&A32, CallConvention::Aapcs32Vfp);
    assert!(found.0 > 10 && found.1 > 40, "{found:?}");
    // Code of another convention: the look must be right about it all the same.
    let found = compare(&A64, CallConvention::GoInternalArm64);
    assert!(found.0 > 10 && found.1 > 40, "{found:?}");
}

/// Functions of [`row_of_calls`].
const ROW: usize = SHORT_WALK + 200;

/// Where the one at the place `function` starts.
fn in_row(function: usize) -> u64 {
    OFFSET + (function * 16) as u64
}

/// A program of functions that each call the next one, and the last one the
/// hundredth in front of it; that one ends with `last`.
fn row_of_calls(last: &[u8]) -> Image {
    let mut code = Vec::new();
    for function in 0..ROW {
        let (to, end) = match function + 1 < ROW {
            true => (function + 1, &[0xc3][..]),
            false => (ROW - 100, last),
        };
        let distance = in_row(to).wrapping_sub(in_row(function) + 5) as i32;
        code.push(0xe8);
        code.extend(distance.to_le_bytes());
        code.extend(end);
        code.resize((function + 1) * 16, 0xcc);
    }
    let functions: Vec<_> = (0..ROW).map(|function| (in_row(function), 16)).collect();
    program(&code, 62, &functions)
}

/// A walk ends soon after the run that asked is cancelled, says the careful
/// thing, and leaves no answer behind.
#[test]
fn a_cancelled_walk_ends_and_keeps_nothing() {
    use crate::decompile::cancel::{CancelToken, scoped};
    let image = row_of_calls(&[0xc3]);
    let looks = std::sync::Mutex::default();
    let ask = |cancel_at: usize, token: &CancelToken| {
        let mut seen = 0;
        let mut known = |_: u64, _: bool| {
            seen += 1;
            if seen == cancel_at {
                token.cancel();
            }
            None
        };
        let (code, analysis) = (Code::SysvAmd64, AnalysisProfile::Current);
        let ask = || may_pass(&looks, &image, in_row(0), code, analysis, &mut known);
        (scoped(Some(token.id()), ask), seen)
    };
    let (found, seen) = ask(300, &CancelToken::new());
    assert!(
        found && (300..300 + STEPS_PER_CHECK).contains(&seen),
        "{seen}"
    );
    // The next one comes to all of them, and has the right answer.
    let (found, seen) = ask(usize::MAX, &CancelToken::new());
    assert!(!found && seen >= ROW, "{seen}");
    assert_eq!(ask(usize::MAX, &CancelToken::new()), (false, 0));
}

/// A thousand functions and more that call each other in a row, the last one
/// some in front of it: each has the answer that it has where nothing was asked
/// before, whichever is asked first, a caller or one it calls, by one thread or
/// by several, and also where there is room for a few of the answers only. In
/// an image with much code that is a careful one for those with more than a
/// thousand behind them.
#[test]
fn a_long_row_of_calls_has_the_same_answers_in_any_order() {
    const COUNT: usize = ROW;
    let at = in_row;
    // ret; and cvtsi2sd xmm0, eax; ret
    for (last, number) in [
        (&[0xc3][..], false),
        (&[0xf2, 0x0f, 0x2a, 0xc0, 0xc3], true),
    ] {
        let image = row_of_calls(last);
        let ask = |looks: &std::sync::Mutex<Looks>, function: usize| {
            let mut known =
                |to: u64, asked: bool| asked.then_some((0, number && to == at(COUNT - 1)));
            may_pass(
                looks,
                &image,
                at(function),
                Code::SysvAmd64,
                AnalysisProfile::Current,
                &mut known,
            )
        };
        let some = [0, 1, 150, 199, 200, 700, COUNT - 100, COUNT - 1];
        let kinds: [(bool, fn() -> Settled); 4] = [
            (false, Settled::default),
            (false, || Settled::with_room(1)),
            (false, || Settled::with_room(64)),
            (true, Settled::of_a_large_image),
        ];
        for (large, passing) in kinds {
            let new = || {
                std::sync::Mutex::new(Looks {
                    passing: passing(),
                    ..Looks::default()
                })
            };
            let expected = |function: usize| number || (large && COUNT - function > SHORT_WALK);
            for first in some {
                let looks = new();
                assert_eq!(ask(&looks, first), expected(first), "{first}");
                for function in some.into_iter().rev().chain(some) {
                    let answer = ask(&looks, function);
                    assert_eq!(answer, expected(function), "{function} behind {first}");
                }
                let looks = &new();
                std::thread::scope(|scope| {
                    for thread in 0..3 {
                        scope.spawn(move || {
                            for &function in some.iter().cycle().skip(thread * 3).take(some.len()) {
                                let answer = ask(looks, function);
                                assert_eq!(answer, expected(function), "{function}");
                            }
                        });
                    }
                });
            }
        }
    }
}

/// A function that returns 0.0 clears the register, and writes no number.
#[test]
fn a_function_that_returns_zero_is_not_ruled_out() {
    let sysv = CallConvention::SysvAmd64;
    let a64 = CallConvention::Aapcs64;
    for (convention, machine, code) in [
        // pxor xmm0, xmm0; ret
        (sysv, 62, &[0x66, 0x0f, 0xef, 0xc0, 0xc3][..]),
        // xorps xmm0, xmm0; ret
        (sysv, 62, &[0x0f, 0x57, 0xc0, 0xc3]),
        // fmov d0, xzr; ret
        (a64, 183, &[0xe0, 0x03, 0x67, 0x9e, 0xc0, 0x03, 0x5f, 0xd6]),
        // movi d0, #0; ret
        (a64, 183, &[0x00, 0xe4, 0x00, 0x2f, 0xc0, 0x03, 0x5f, 0xd6]),
    ] {
        let open = || program(code, machine, &[(OFFSET, code.len() as u64)]);
        let found = compare_image(&open, convention, Code::of(convention).unwrap());
        assert_eq!(found, (0, 1, 0), "{code:x?}");
    }
}

/// Where the look says that nothing is left, following the code and what it
/// calls finds nothing either, except that it was not read to its end; then the
/// text of the function says so without this answer. `known`: the imports have
/// names; `declared`: what is declared of their results. The last number is
/// that of the import stubs which hand a number on.
fn compare_left(files: &[&[u8]], known: bool, declared: Option<bool>) -> (usize, usize, usize) {
    use crate::analysis::{AnalysisStatus, Limits};
    use crate::decompile::calls::FloatLane;
    use crate::decompile::hir::{PointerResult, ResultOf};
    use crate::decompile::return_uses::float_results::{FloatResult, Links, Shown};
    const NOT_READ: FloatResult = FloatResult::OfPointer(PointerResult {
        from: ResultOf::Callee,
        all: false,
    });
    let (mut without, mut with, mut of_stubs) = (0, 0, 0);
    for bytes in files {
        let open = || Image::open_snapshot_bytes("look".as_ref(), (*bytes).into()).unwrap();
        let image = open();
        let code = Code::of_image(&image).unwrap();
        let looks = std::sync::Mutex::default();
        let reads = StoredReads::of_image(open());
        let links = Links {
            pairs: true,
            exported: &|_| false,
            stubs: &|_| Vec::new(),
            takes: &|_, _| None,
            returns: &|_| (declared == Some(true)).then_some(FloatLane::Double),
            own: &|_| None,
            leaves: &|entry, jump| code != Code::SysvAmd64 || reads.leaves_by_pointer(entry, jump),
            named: &|_| known,
            untaken: &|_, _, _| false,
        };
        let stubs = import_stubs(&image, code);
        for &entry in image.function_extents().keys().chain(&stubs) {
            if !image.is_executable_address(entry) {
                continue;
            }
            let may = may_leave(&looks, &image, entry, code, &mut |at| match is_import_stub(
                &image, at, code,
            ) || !image
                .is_executable_address(at)
            {
                true => Last::of_import(code, declared, known),
                false => Last::Code(at),
            });
            let full = match code {
                Code::SysvAmd64 => {
                    let index = reads.caller_index().unwrap();
                    index.float_result(entry, Shown::TailCall, &links)
                }
                Code::Arm32 => reads
                    .arm32_place(entry)
                    .and_then(|place| reads.float_result_handed_on(place, &links)),
                _ => reads.float_result_handed_on(entry, &links),
            };
            let unread = || {
                let limits = Limits {
                    max_instructions: 1024,
                    max_blocks: 256,
                };
                let graph = crate::analysis::analyze_function(&image, entry, limits);
                full == Some(NOT_READ) && graph.unwrap().status != AnalysisStatus::Complete
            };
            assert!(
                may || full.is_none() || unread(),
                "{code:?} 0x{entry:x} {full:?}"
            );
            without += usize::from(!may);
            with += usize::from(full.is_some());
            of_stubs += usize::from(full.is_some() && stubs.contains(&entry));
        }
    }
    (without, with, of_stubs)
}

#[test]
fn no_function_that_leaves_a_number_is_ruled_out() {
    // In x86-64 code the name of an import settles nothing, and the callers
    // decide: these read the result of `exp`, however it is declared.
    for (files, least, by_callers) in [(&X64[..], 4, true), (&A64, 10, false), (&A32, 10, false)] {
        let found = [false, true].map(|known| compare_left(files, known, None));
        assert!(found[1].0 > least && found[1].1 > 5, "{found:?}");
        // Imports that are declared with a number, and without one.
        let found = compare_left(files, true, Some(true));
        assert!(found.2 > 0, "{found:?}");
        if !by_callers {
            assert_eq!(compare_left(files, true, Some(false)).2, 0);
        }
    }
}

/// What a function does is the same read from its start to its end, where its
/// instructions tell all the ways through it.
#[test]
fn a_function_read_to_its_end_does_what_its_ways_do() {
    let mut read = 0;
    for (bytes, code) in [
        (X64[0], Code::SysvAmd64),
        (X64[1], Code::SysvAmd64),
        (A64[2], Code::A64),
        (A64[8], Code::A64),
    ] {
        let image = Image::open_snapshot_bytes("look".as_ref(), bytes.into()).unwrap();
        for (&entry, &end) in image.function_extents() {
            let Some(found) = whole(&image, entry, code) else {
                continue;
            };
            assert!(found.reads == 0 && !found.leaves && !found.writes);
            // Behind a call that does not return, the ways go on in the next
            // function.
            let mut room = Room::default();
            if !steps(&image, entry, code, &mut room)
                || !room.found.steps.iter().all(|one| Some(one.0) < end)
            {
                continue;
            }
            let told = look(&image, entry, code);
            assert!(
                told.reads == 0 && !told.leaves && !told.writes,
                "0x{entry:x}"
            );
            let within = |some: &[u64], all: &[u64]| some.iter().all(|one| all.contains(one));
            let first = |look: &Look| look.first.iter().map(|&(to, _)| to).collect::<Vec<_>>();
            assert!(within(&first(&told), &first(&found)), "0x{entry:x}");
            assert!(within(&told.last, &found.last), "0x{entry:x}");
            assert!(within(&told.earlier, &found.last), "0x{entry:x}");
            assert!(!told.before, "0x{entry:x}");
            assert!(!told.unknown || found.unknown, "0x{entry:x}");
            assert!(found.keeps, "0x{entry:x}");
            read += 1;
        }
    }
    assert!(read > 10, "{read}");
}

fn looked_at(code: &[u8]) -> Look {
    looked_at_as(code, 62, Code::SysvAmd64)
}

fn looked_at_a64(words: &[u32]) -> Look {
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    looked_at_as(&code, 183, Code::A64)
}

fn looked_at_as(code: &[u8], machine: u64, convention: Code) -> Look {
    look(&file(code, machine, false), 0x1000, convention)
}

/// The same for code that a symbol names, with its size.
fn looked_at_named(code: &[u8], machine: u64, convention: Code) -> Look {
    look(&file(code, machine, true), 0x1000, convention)
}

/// A program of one function at 0x1000.
fn file(code: &[u8], machine: u64, named: bool) -> Image {
    let size = code.len() as u64;
    let functions = [(OFFSET, size)];
    let image = program(code, machine, if named { &functions } else { &[] });
    let end = named.then_some(Some(OFFSET + size));
    assert_eq!(image.function_extents().get(&OFFSET).copied(), end);
    image
}

const OFFSET: u64 = 0x1000;

/// A program with `code` at 0x1000 and a symbol for each of `functions`, given
/// by address and size.
pub(in crate::decompile) fn program(code: &[u8], machine: u64, functions: &[(u64, u64)]) -> Image {
    let mut bytes = vec![0; OFFSET as usize];
    let mut put = |at: usize, value: u64, size: usize| {
        bytes[at..at + size].copy_from_slice(&value.to_le_bytes()[..size]);
    };
    // The file header, and one segment of code at 0x1000.
    put(0, 0x0001_0102_464c_457f, 8);
    for (at, value) in [(16, 2), (18, machine), (52, 64), (54, 56), (56, 1)] {
        put(at, value, 2);
    }
    put(20, 1, 4);
    put(24, OFFSET, 8);
    put(32, 64, 8);
    put(64, 1 | 5 << 32, 8);
    let size = code.len() as u64;
    for (at, value) in [OFFSET, OFFSET, OFFSET, size, size, OFFSET]
        .into_iter()
        .enumerate()
    {
        put(72 + 8 * at, value, 8);
    }
    bytes.extend_from_slice(code);
    if !functions.is_empty() {
        // The symbols, the names, and the table of sections.
        const NAMES: &[u8] = b"\0f\0.text\0.symtab\0.strtab\0";
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        let symbols = bytes.len() as u64;
        bytes.extend([0; 24]);
        for &(at, size) in functions {
            for value in [1 | 0x12 << 32 | 1 << 48, at, size] {
                bytes.extend(value.to_le_bytes());
            }
        }
        let names = bytes.len() as u64;
        bytes.extend_from_slice(NAMES);
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        let table = bytes.len() as u64;
        let length = NAMES.len() as u64;
        // Name and type, flags, address, place, size, link, alignment and the
        // size of one entry.
        for section in [
            [0; 8],
            [3 | 1 << 32, 6, OFFSET, OFFSET, size, 0, 16, 0],
            [
                9 | 2 << 32,
                0,
                0,
                symbols,
                names - symbols,
                3 | 1 << 32,
                8,
                24,
            ],
            [17 | 3 << 32, 0, 0, names, length, 0, 1, 0],
        ] {
            bytes.extend(section.iter().flat_map(|value: &u64| value.to_le_bytes()));
        }
        bytes[40..48].copy_from_slice(&table.to_le_bytes());
        for (at, value) in [(58, 64u16), (60, 4), (62, 3)] {
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
    }
    Image::open_snapshot_bytes("look.elf".as_ref(), bytes.into()).unwrap()
}

/// Where a `switch` goes is not told by its jump, but the function has an end.
#[test]
fn a_switch_does_not_hide_that_a_function_has_no_number() {
    const RET: u32 = 0xd65f_03c0;
    let quiet = Look {
        keeps: true,
        ..Look::default()
    };
    let unknown = Look {
        unknown: true,
        ..quiet.clone()
    };
    // movsxd rax, [rdx+rax*4]; add rax, rdx; jmp rax; ret
    let mut code = vec![0x48, 0x63, 0x04, 0x82, 0x48, 0x01, 0xd0, 0xff, 0xe0, 0xc3];
    assert_eq!(looked_at(&code), Look::open());
    let named = |code: &[u8]| looked_at_named(code, 62, Code::SysvAmd64);
    assert_eq!(named(&code), quiet);
    // mov rax, [rdi]; mov rdi, rdx; jmp rax; ret: another function.
    let other = [0x48, 0x8b, 0x07, 0x48, 0x89, 0xd7, 0xff, 0xe0, 0xc3];
    assert_eq!(named(&other), unknown);
    // jmp [rax*8+8]; ret: perhaps another one.
    let table = [0xff, 0x24, 0xc5, 8, 0, 0, 0, 0xc3];
    assert_eq!(named(&table), unknown);
    // addsd xmm0, xmm1 behind the jump
    code.splice(9..9, [0xf2, 0x0f, 0x58, 0xc1]);
    assert_eq!(named(&code), Look::open());
    // jmp rax; nop: the last instruction goes on in the next function.
    assert_eq!(named(&[0xff, 0xe0, 0x90]), Look::open());
    // ldrb w8, [x9, x8]; adr x10, +8; add x10, x10, w8, uxtb #2; br x10; ret
    let mut code = [0x3868_6928, 0x1000_004a, 0x8b28_094a, 0xd61f_0140, RET];
    let named = |code: &[u32]| {
        let code: Vec<u8> = code.iter().flat_map(|word| word.to_le_bytes()).collect();
        looked_at_named(&code, 183, Code::A64)
    };
    assert_eq!(named(&code), quiet);
    // add x11, x10, w8, uxtb #2
    code[2] = 0x8b28_094b;
    assert_eq!(named(&code), unknown);
}

#[test]
fn the_instructions_say_what_a_function_may_do() {
    // addsd xmm0, xmm1; ret
    let found = looked_at(&[0xf2, 0x0f, 0x58, 0xc1, 0xc3]);
    assert!(found.reads != 0 && found.leaves);
    // ret: `double f(double x) { return x; }`, or it does nothing.
    let found = looked_at(&[0xc3]);
    assert!(found.keeps && found.reads == 0 && !found.leaves);
    // call +0; ret: what the function called leaves.
    let found = looked_at(&[0xe8, 0, 0, 0, 0, 0xc3]);
    assert!(!found.keeps && found.last == [0x1005]);
    // pxor xmm0, xmm0; movups [rdi], xmm0; ret: a structure is cleared.
    let found = looked_at(&[0x66, 0x0f, 0xef, 0xc0, 0x0f, 0x11, 0x07, 0xc3]);
    assert!(found.reads == 0 && !found.leaves && !found.writes);
    // movd xmm0, edi; movsd [rdi], xmm0; ret: a member is set.
    let found = looked_at(&[0x66, 0x0f, 0x6e, 0xc7, 0xf2, 0x0f, 0x11, 0x07, 0xc3]);
    assert!(found.reads == 0 && !found.leaves && found.writes);
    // movaps [rsp-24], xmm0; xor eax, eax; ret: a variable argument list.
    let found = looked_at(&[0x0f, 0x29, 0x44, 0x24, 0xe8, 0x31, 0xc0, 0xc3]);
    assert!(found.reads == 0 && !found.leaves);
    // test edi, edi; je +3; xorps xmm0, xmm0; ret: one of the two is handed back.
    let found = looked_at(&[0x85, 0xff, 0x74, 0x03, 0x0f, 0x57, 0xc0, 0xc3]);
    assert!(found.reads != 0 && found.leaves && found.writes);
    // call +5; call +0; ret: only the first gets the arguments, and only the
    // second one's result is left.
    let code = [0xe8, 5, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3];
    let found = looked_at(&code);
    assert_eq!(
        (found.first, found.last),
        (vec![(0x100a, 0xff)], vec![0x100a])
    );
    assert_eq!((found.earlier, found.before), (vec![0x100a], false));
    assert!(found.reads == 0 && !found.leaves);
    // cvtsi2sd xmm0, edi; call +1; ret; ret: the number does not outlast it.
    let found = looked_at(&[0xf2, 0x0f, 0x2a, 0xc7, 0xe8, 1, 0, 0, 0, 0xc3, 0xc3]);
    assert!(!found.leaves && !found.writes);
    assert_eq!(found.last, [0x100a]);
    // It does where the one it calls leaves the register alone.
    assert!(found.before && found.earlier.is_empty());
    // call rax; ret, and call [rip+0]; ret: the slot may be known.
    assert!(looked_at(&[0xff, 0xd0, 0xc3]).unknown);
    let found = looked_at(&[0xff, 0x15, 0, 0, 0, 0, 0xc3]);
    assert!(!found.unknown);
    assert_eq!(found.last, [0x1006]);
    // jmp [rax+8] goes to a function, and jmp [rax*8+8] may be a `switch`.
    let unknown = Look {
        unknown: true,
        ..Look::default()
    };
    assert_eq!(looked_at(&[0xff, 0x60, 8]), unknown);
    assert_eq!(looked_at(&[0xff, 0x24, 0xc5, 8, 0, 0, 0]), Look::open());
    // jmp rax may be a `switch`.
    assert_eq!(looked_at(&[0xff, 0xe0]), Look::open());
}

#[test]
fn the_arm64_instructions_say_what_a_function_may_do() {
    const RET: u32 = 0xd65f_03c0;
    // fadd d0, d0, d1
    let found = looked_at_a64(&[0x1e61_2800, RET]);
    assert!(found.reads != 0 && found.leaves);
    // movi v0.2d, #0; stp q0, q0, [x0]: a structure is cleared.
    let found = looked_at_a64(&[0x6f00_e400, 0xad00_0000, RET]);
    assert!(found.reads == 0 && !found.leaves);
    // ldr q1, [x1]; str q1, [x0]: one is copied.
    let found = looked_at_a64(&[0x3dc0_0021, 0x3d80_0001, RET]);
    assert!(found.reads == 0 && !found.leaves);
    // ld1 {v0.16b, …, v3.16b}, [x0]; cmeq v0.16b, v0.16b, v1.16b; umov w0,
    // v0.b[0]: bytes are compared.
    let compared = [0x4c40_2000, 0x6e21_8c00, 0x0e01_3c00, RET];
    let found = looked_at_a64(&compared);
    assert!(found.reads == 0 && !found.leaves && found.writes);
    // Without the load, they are what the caller put there.
    assert!(looked_at_a64(&compared[1..]).reads != 0);
    // Without the last instruction, what `cmeq` writes is left.
    assert!(looked_at_a64(&[compared[0], compared[1], RET]).leaves);
    // dup v0.16b, w1
    let found = looked_at_a64(&[0x4e01_0c20, RET]);
    assert!(found.reads == 0 && found.leaves);
    // stp q0, q1, [sp, #-32]!: a variable argument list.
    let found = looked_at_a64(&[0xadbf_07e0, RET]);
    assert!(found.reads == 0 && !found.leaves);
    // stp d8, d9, [sp, #-16]!; ldp d8, d9, [sp], #16: a save.
    let found = looked_at_a64(&[0x6dbf_27e8, 0x6cc1_27e8, RET]);
    assert!(found.reads == 0 && !found.leaves);
    // str d0, [x0]
    let found = looked_at_a64(&[0xfd00_0000, RET]);
    assert!(found.reads != 0 && !found.leaves);
    // scvtf d0, w0
    let found = looked_at_a64(&[0x1e62_0000, RET]);
    assert!(found.reads == 0 && found.leaves);
    // fcvtzs w0, d0
    let found = looked_at_a64(&[0x1e78_0000, RET]);
    assert!(found.reads != 0 && !found.leaves);
    // fcmp d2, #0.0
    let found = looked_at_a64(&[0x1e60_2048, RET]);
    assert!(found.reads != 0 && !found.leaves);
    // cbz x0, +8; fmov d0, #1.0; ret: one of the two is handed back.
    let found = looked_at_a64(&[0xb400_0040, 0x1e6e_1000, RET]);
    assert!(found.reads != 0 && found.leaves);
    // bl +8; bl +4; ret: only the first gets the arguments, and only the
    // second one's result is left.
    let found = looked_at_a64(&[0x9400_0002, 0x9400_0001, RET]);
    assert_eq!(
        (found.first, found.last),
        (vec![(0x1008, 0xff)], vec![0x1008])
    );
    assert!(found.reads == 0 && !found.leaves);
    // blr x8; ret
    let unknown = Look {
        unknown: true,
        ..Look::default()
    };
    assert_eq!(looked_at_a64(&[0xd63f_0100, RET]), unknown);
    // br x8 may be a `switch`.
    assert_eq!(looked_at_a64(&[0xd61f_0100]), Look::open());
    // ldr x8, [x0, #8]; seven times nop; br x8
    let mut code = vec![0xf940_0408];
    code.extend([0xd503_201f; 7]);
    code.push(0xd61f_0100);
    assert_eq!(looked_at_a64(&code), unknown);
    // ldr x8, [x0, x1, lsl #3] loads from a table.
    code[0] = 0xf861_7808;
    assert_eq!(looked_at_a64(&code), Look::open());
}

/// The code of an ARM32 file for one function in A32 or Thumb code.
fn looked_at_arm32(code: &[u8], thumb: bool) -> Look {
    const OFFSET: u32 = 0x1000;
    let mut bytes = vec![0; OFFSET as usize];
    let mut put = |at: usize, value: u32, size: usize| {
        bytes[at..at + size].copy_from_slice(&value.to_le_bytes()[..size]);
    };
    // The file header, and one segment of code at 0x1000.
    put(0, 0x464c_457f, 4);
    put(4, 0x0001_0101, 4);
    for (at, value) in [(16, 2), (18, 40), (40, 52), (42, 32), (44, 1)] {
        put(at, value, 2);
    }
    let size = code.len() as u32;
    for (at, value) in [
        (20, 1),
        (24, OFFSET | u32::from(thumb)),
        (28, 52),
        (36, 0x0500_0400),
    ] {
        put(at, value, 4);
    }
    for (at, value) in [1, OFFSET, OFFSET, OFFSET, size, size, 5, OFFSET]
        .into_iter()
        .enumerate()
    {
        put(52 + 4 * at, value, 4);
    }
    bytes.extend_from_slice(code);
    let image = Image::open_snapshot_bytes("look.elf".as_ref(), bytes.into()).unwrap();
    look(&image, OFFSET.into(), Code::Arm32)
}

#[test]
fn the_arm32_instructions_say_what_a_function_may_do() {
    const BX_LR: u32 = 0xe12f_ff1e;
    let a32 = |words: &[u32]| {
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        looked_at_arm32(&code, false)
    };
    let t32 = |halves: &[u16]| {
        let code: Vec<u8> = halves.iter().flat_map(|half| half.to_le_bytes()).collect();
        looked_at_arm32(&code, true)
    };
    let quiet = Look {
        keeps: true,
        ..Look::default()
    };
    let called = |to: u64| Look {
        first: vec![(to, 0xff)],
        last: vec![to],
        ..Look::default()
    };
    // add r0, r0, r1
    assert_eq!(a32(&[0xe080_0001, BX_LR]), quiet);
    // vadd.f64 d0, d0, d1
    let found = a32(&[0xee30_0b01, BX_LR]);
    assert!(found.reads != 0 && found.leaves && found.writes);
    // vpush {d8}; vpop {d8}: a save.
    assert_eq!(a32(&[0xed2d_8b02, 0xecbd_8b02, BX_LR]), quiet);
    // vmov.i32 q8, #0; vst1.32 {d16-d17}, [r0]: a structure is cleared.
    let code = [0xf2c0_0050, 0xf440_0a8f, BX_LR];
    assert_eq!(a32(&code), quiet);
    // cmp r0, #0; bxeq lr; vadd.f64 d0, d0, d1; bx lr
    let found = a32(&[0xe350_0000, 0x012f_ff1e, 0xee30_0b01, BX_LR]);
    assert!(found.reads != 0 && found.leaves);
    // cmp r0, #0; blne +8; bx lr; bx lr: on one path only.
    let code = [0xe350_0000, 0x1b00_0000, BX_LR, BX_LR];
    let found = a32(&code);
    assert!(found.keeps);
    assert_eq!(
        Look {
            keeps: false,
            ..found
        },
        called(0x100c)
    );
    // pop {r4, pc}; ldr pc, [sp], #4
    assert_eq!(a32(&[0xe8bd_8010]), quiet);
    assert_eq!(a32(&[0xe49d_f004]), quiet);
    // ldr pc, [pc, r3, lsl #2], and add pc, pc, r3, lsl #2: a `switch`.
    assert_eq!(a32(&[0xe79f_f103]), Look::open());
    assert_eq!(a32(&[0xe08f_f103]), Look::open());
    // blx r3
    assert!(a32(&[0xe12f_ff33, BX_LR]).unknown);
    // mla has another register where most instructions name their result.
    assert_eq!(a32(&[0xe020_f291, BX_LR]), quiet);

    // movs r0, #1; bx lr
    assert_eq!(t32(&[0x2001, 0x4770]), quiet);
    // cmp r0, #0; it eq; bxeq lr; vadd.f64 d0, d0, d1; bx lr
    let found = t32(&[0x2800, 0xbf08, 0x4770, 0xee30, 0x0b01, 0x4770]);
    assert!(found.reads != 0 && found.leaves);
    // ite eq; vmoveq.f64 d0, #1.0; movne r0, #1; bx lr: a number on one path,
    // what the caller put there on the other.
    let found = t32(&[0xbf0c, 0xeeb7, 0x0b00, 0x2001, 0x4770]);
    assert!(found.reads != 0 && found.leaves);
    // bl +4; pop {r4, pc}; nop: the callee stands behind it.
    let found = t32(&[0xf000, 0xf801, 0xbd10, 0x4770]);
    assert_eq!(found, called(0x1006));
    // tbb [pc, r0]
    assert_eq!(t32(&[0xe8df, 0xf000]), Look::open());
    // pop.w {r4, r5, pc}
    assert_eq!(t32(&[0xe8bd, 0x8030]), quiet);
    // vmov.i32 q8, #0; vst1.32 {d16-d17}, [r0]
    let code = [0xefc0, 0x0050, 0xf940, 0x0a8f, 0x4770];
    assert_eq!(t32(&code), quiet);
}
