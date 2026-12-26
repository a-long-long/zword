use super::*;
use crate::analysis::AnalysisProfile;
use crate::decompile::callee_reads::StoredReads;
use crate::decompile::calls::convention_for_image;
use crate::decompile::entry_registers::any_kind;
use crate::decompile::float_look::tests::program;

const FILES: [&[u8]; 12] = [
    include_bytes!("../../tests/fixtures/float_results/handed_on.a64"),
    include_bytes!("../../tests/fixtures/float_results/over_a_call.a64"),
    include_bytes!("../../tests/fixtures/float_results/pointers.a64"),
    include_bytes!("../../tests/fixtures/float_calls/forwards.a64"),
    include_bytes!("../../tests/fixtures/noreturn/chain-clang-O2.a64"),
    include_bytes!("../../tests/fixtures/noreturn/cycles-clang-O1.a64"),
    include_bytes!("../../tests/fixtures/result_addresses/calls.a64"),
    include_bytes!("../../tests/fixtures/result_addresses/stubs.a64"),
    include_bytes!("../../tests/fixtures/elf_plt/libplt-clang-O2.a64.so"),
    include_bytes!("../../tests/fixtures/stack_guard/reused-a64.so"),
    include_bytes!("../../tests/fixtures/void_callees/aarch64.so"),
    include_bytes!("../../tests/fixtures/macho_fixups/lld-arm64-chained.dylib"),
];

/// The functions of a file, how many of them the look settles, of how many the
/// bodies tell something, of how many the bodies say something else than what
/// their instructions show, and how many are shown to read a register.
fn compared(name: &str, bytes: &[u8], part: usize, parts: usize) -> [usize; 5] {
    let open = || Image::open_snapshot_bytes(name.as_ref(), bytes.into()).unwrap();
    let image = open();
    let reads = StoredReads::of_image(open());
    let (mut all, mut without, mut with, mut against, mut shown) = (0, 0, 0, 0, 0);
    let architecture = &image.info.architecture;
    let convention = convention_for_image(&image.info.format, architecture)
        .unwrap_or_else(super::super::tests::i386);
    let convention = any_kind(convention);
    let entries = image.function_extents().keys().skip(part).step_by(parts);
    for &entry in entries.filter(|&&entry| image.is_executable_address(entry)) {
        let nothing = super::super::nothing(&image, entry, convention);
        let profile = AnalysisProfile::Current;
        let full = reads.side_answer_of_bodies(&image, entry, convention, profile);
        if nothing && full.is_some() {
            println!("against the bodies: {name} 0x{entry:x} {full:?}");
            against += 1;
        }
        // What the instructions show to be read, the bodies say as well.
        if super::super::reads(&image, entry, convention) {
            shown += 1;
            crate::decompile::callee_reads::SIDE_BODIES_ALONE.with(|alone| alone.set(true));
            let alone = reads.side_answer_of_bodies(&image, entry, convention, profile);
            crate::decompile::callee_reads::SIDE_BODIES_ALONE.with(|alone| alone.set(false));
            if alone != full {
                println!("against the bodies, shown: {name} 0x{entry:x} {alone:?} {full:?}");
                against += 1;
            }
        }
        all += 1;
        without += usize::from(nothing);
        with += usize::from(full.is_some());
    }
    [all, without, with, against, shown]
}

/// Where the look says that there is nothing, the bodies say so as well.
#[test]
fn no_register_that_the_bodies_tell_of_is_ruled_out() {
    let (mut without, mut with) = (0, 0);
    for bytes in FILES {
        let found = compared("look", bytes, 0, 1);
        without += found[1];
        with += found[2];
        assert_eq!(found[3], 0);
    }
    assert!(without > 100 && with > 0, "{without} {with}");
}

/// The same of the files in the directory `ZWORD_LOOK_FILES`.
#[test]
#[ignore = "needs ZWORD_LOOK_FILES, a directory of AArch64 and x86 programs"]
fn no_register_of_a_real_program_is_ruled_out() {
    let directory = std::env::var_os("ZWORD_LOOK_FILES").expect("ZWORD_LOOK_FILES");
    let mut against = 0;
    for file in std::fs::read_dir(directory).unwrap() {
        let file = file.unwrap();
        let bytes = std::fs::read(file.path()).unwrap();
        let name = file.file_name().into_string().unwrap();
        let total = std::thread::scope(|scope| {
            let parts: Vec<_> = (0..6)
                .map(|part| {
                    let (name, bytes) = (&name, &bytes);
                    let work = move || compared(name, bytes, part, 6);
                    let builder = std::thread::Builder::new().stack_size(64 << 20);
                    builder.spawn_scoped(scope, work).unwrap()
                })
                .collect();
            let parts = parts.into_iter().map(|part| part.join().unwrap());
            parts.fold([0; 5], |all, part| {
                std::array::from_fn(|at| all[at] + part[at])
            })
        });
        println!(
            "{name}: functions, settled, with an answer, against it, shown to read: {total:?}"
        );
        against += total[3];
    }
    assert_eq!(against, 0);
}

fn settles(words: &[u32]) -> bool {
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let image = program(&code, 183, &[]);
    nothing(&image, 0x1000)
}

const RET: u32 = 0xd65f_03c0;
/// stp x29, x30, [sp, #-32]!
const FRAME: u32 = 0xa9be_7bfd;
/// ldp x29, x30, [sp], #32
const UNFRAME: u32 = 0xa8c2_7bfd;
/// str x19, [sp, #16], and ldr x19, [sp, #16]
const SAVE: u32 = 0xf900_0bf3;
const RESTORE: u32 = 0xf940_0bf3;
/// mov x19, x0
const KEEP: u32 = 0xaa00_03f3;
/// mov x29, sp
const SET_FRAME: u32 = 0x9100_03fd;
/// bl +4
const CALL: u32 = 0x9400_0001;

#[test]
fn a_register_that_is_saved_and_given_back_is_no_question() {
    assert!(settles(&[RET]));
    assert!(settles(&[
        FRAME, SAVE, SET_FRAME, KEEP, CALL, RESTORE, UNFRAME, RET
    ]));
    // Not given back, not saved, and saved behind the change.
    assert!(!settles(&[
        FRAME, SAVE, SET_FRAME, KEEP, CALL, UNFRAME, RET
    ]));
    assert!(!settles(&[KEEP, RET]));
    assert!(!settles(&[FRAME, KEEP, SAVE, RESTORE, UNFRAME, RET]));
    // Something else is stored where the register was: str x0, [sp, #16], and
    // str q0, [sp].
    let over = |word| settles(&[FRAME, SAVE, KEEP, word, RESTORE, UNFRAME, RET]);
    assert!(over(0xf900_07e0));
    assert!(!over(0xf900_0be0));
    assert!(!over(0x3d80_03e0 | 1 << 10));
    // ldr x20, [sp, #16]: another register gets it.
    assert!(!over(0xf940_0bf4));
    // The frame is not given up.
    assert!(!settles(&[FRAME, SAVE, KEEP, RESTORE, RET]));
    // Through the frame pointer: ldur x19, [x29, #16]; mov sp, x29
    assert!(settles(&[
        FRAME,
        SAVE,
        SET_FRAME,
        KEEP,
        0xf841_03b3,
        0x9100_03bf,
        UNFRAME,
        RET
    ]));
    // In a loop, the bodies take the second save for a read: cbnz x0, -16
    let twice = [FRAME, SAVE, KEEP, RESTORE, 0xb5ff_ffa0, UNFRAME, RET];
    assert!(!settles(&twice));
    // sub sp, sp, x9: a place that is not known.
    assert!(!settles(&[FRAME, 0xcb29_63ff, UNFRAME, RET]));
}

#[test]
fn a_register_that_is_read_is_a_question() {
    // mov x0, x8; str x9, [x0]; mov x0, x19; ldr x0, [x20]; br x8
    for read in [0xaa08_03e0, 0xf900_0009, 0xaa13_03e0, 0xf940_0280] {
        assert!(!settles(&[read, RET]), "{read:x}");
    }
    assert!(!settles(&[0xd61f_0100]));
    // str x19, [x0]: not its frame.
    assert!(!settles(&[0xf900_0013, RET]));
    // mov w8, #1; mov w0, w8; ret, and movk w8, #1 in its place
    assert!(settles(&[0x5280_0028, 0x2a08_03e0, RET]));
    assert!(!settles(&[0x7280_0028, 0x2a08_03e0, RET]));
    // bl; mov x0, x8: what the call left.
    assert!(settles(&[FRAME, CALL, 0xaa08_03e0, UNFRAME, RET]));
}

#[test]
fn what_is_made_for_the_caller_is_a_question() {
    // mov w8, #1, which nobody reads
    let made = 0x5280_0028;
    assert!(!settles(&[made, RET]));
    // In another block: cbz x0, +4
    assert!(settles(&[made, 0xb400_0020, RET]));
    // cmp x0, #1, subs x0, x0, #1 and subs x8, x0, #1
    assert!(!settles(&[0xf100_041f, RET]));
    assert!(settles(&[0xf100_0400, RET]));
    assert!(!settles(&[0xf100_0408, RET]));
    // cmp x0, #1; cset w0, eq
    assert!(settles(&[0xf100_041f, 0x1a9f_17e0, RET]));
    // fcmp s0, s1
    assert!(!settles(&[0x1e21_2000, RET]));
    // ldr x0, [x8], #8 behind adrp x8: the address counted up
    assert!(settles(&[0x9000_0008, 0xf840_8500, RET]));
}

/// An import stub, and a `switch`, which looks like one.
#[test]
fn a_jump_through_a_loaded_pointer_is_a_way_out() {
    // adrp x16; ldr x17, [x16, #8]; add x16, x16, #8; br x17
    let stub = [0x9000_0010, 0xf940_0611, 0x9100_2210, 0xd61f_0220];
    assert!(settles(&stub));
    // adrp x9; ldr x8, [x9, x0, lsl #3]; br x8
    assert!(!settles(&[0x9000_0009, 0xf860_7928, 0xd61f_0100]));
    // adrp x9; ldr x8, [x9]; add x8, x8, #8; br x8
    assert!(!settles(&[
        0x9000_0009,
        0xf940_0128,
        0x9100_2108,
        0xd61f_0100
    ]));
}

#[test]
fn a_function_behind_a_tail_jump_is_looked_at_alone() {
    let says = |second: &[u32]| {
        let first = [FRAME, SAVE, KEEP, RESTORE, UNFRAME, 0x1400_0001];
        let words = first.iter().chain(second);
        let code: Vec<u8> = words.flat_map(|word| word.to_le_bytes()).collect();
        let size = 4 * second.len() as u64;
        let image = program(&code, 183, &[(0x1000, 24), (0x1018, size)]);
        nothing(&image, 0x1000)
    };
    assert!(says(&[FRAME, SAVE, KEEP, RESTORE, UNFRAME, RET]));
    assert!(!says(&[KEEP, RET]));
    assert!(!says(&[0xaa08_03e0, RET]));
}

#[test]
fn an_instruction_that_is_not_known_leaves_it_open() {
    // udf #0; mrs x0, nzcv; svc #0; autib1716
    for word in [0, 0xd53b_4200, 0xd400_0001, 0xd503_21df] {
        assert!(!settles(&[word, RET]), "{word:x}");
    }
}
