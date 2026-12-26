//! Calls of `error` that do not return, on the CPUs that know them since
//! 0.2.5.

use super::super::grown_elf::{CODE, grown, renamed};
use super::super::{AnalysisProfile, AnalysisStatus, Limits, analyze_function_with_profile};
use super::*;
use crate::function_index::i386_elf::{self, Code, Linkage};

const LIMITS: Limits = Limits {
    max_instructions: 256,
    max_blocks: 64,
};
const NOW: AnalysisProfile = AnalysisProfile::Current;
const BEFORE: AnalysisProfile = AnalysisProfile::PreOutputs025;

fn open(bytes: Vec<u8>) -> Image {
    Image::open_snapshot_bytes("error.elf".as_ref(), bytes.into()).unwrap()
}

/// The warnings of the graph at `entry` about calls of `error`, and whether
/// the graph reaches a return.
fn calls(image: &Image, entry: u64, profile: AnalysisProfile) -> (Vec<String>, bool) {
    let graph = analyze_function_with_profile(image, entry, LIMITS, profile, None).unwrap();
    let says = |warning: &&String| warning.contains("nonzero status");
    let warnings = graph.warnings.iter().filter(says).cloned().collect();
    let mut records = graph.blocks.iter().flat_map(|block| &block.instructions);
    (warnings, records.any(|record| record.flow == "return"))
}

#[test]
fn error_ends_a_path_where_the_status_is_a_constant_other_than_zero() {
    use super::super::later_elf::{
        Function, MACHINES, Machine, Op, Starts, addresses, image, without_version,
    };
    const FUNCTIONS: [Function<'static>; 6] = [
        (
            "fails",
            &[
                Op::Toc,
                Op::Table,
                Op::Give(2),
                Op::Import("error"),
                Op::Back,
                Op::Return,
            ],
        ),
        // That function does not return, so a path ends at a call of it.
        ("caller", &[Op::Toc, Op::Call(0), Op::Back, Op::Return]),
        (
            "warns",
            &[
                Op::Toc,
                Op::Table,
                Op::Give(0),
                Op::Import("error"),
                Op::Back,
                Op::Return,
            ],
        ),
        // The status is two values.
        (
            "decides",
            &[
                Op::Toc,
                Op::Table,
                Op::IfArgument,
                Op::Give(1),
                Op::Import("error"),
                Op::Back,
                Op::Return,
            ],
        ),
        // It is what `puts` returned.
        (
            "behind_a_call",
            &[
                Op::Toc,
                Op::Table,
                Op::Give(1),
                Op::Import("puts"),
                Op::Back,
                Op::Import("error"),
                Op::Back,
                Op::Return,
            ],
        ),
        // The same status, and another function.
        (
            "says",
            &[
                Op::Toc,
                Op::Table,
                Op::Give(1),
                Op::Import("puts"),
                Op::Back,
                Op::Return,
            ],
        ),
    ];
    for machine in MACHINES {
        let at = addresses(machine, &FUNCTIONS);
        let file = open(image(machine, Starts::Both, &FUNCTIONS));
        if machine == Machine::Riscv32 {
            // The effects of its instructions are not read, so the status is
            // not known.
            assert_eq!(calls(&file, at[0], NOW), (Vec::new(), true));
            continue;
        }
        for (number, (name, _)) in FUNCTIONS.iter().enumerate() {
            let (warnings, returns) = calls(&file, at[number], NOW);
            assert_eq!(returns, number > 1, "{machine:?} {name}");
            assert_eq!(warnings.len(), usize::from(number == 0), "{warnings:?}");
            assert!(calls(&file, at[number], BEFORE).1, "{machine:?} {name}");
            // The answer for a plan made before does not stay for this one.
            assert_eq!(calls(&file, at[number], NOW).1, returns, "{name}");
        }
        let [warning] = &calls(&file, at[0], NOW).0[..] else {
            unreachable!()
        };
        assert!(
            warning.ends_with("error with the nonzero status 2 does not return (it calls exit)"),
            "{warning}"
        );
        // A copy of another register comes behind the constant.
        let copy = match machine {
            Machine::Riscv64 | Machine::Riscv32 => 0x0005_8513, // mv a0,a1
            _ => 0x7c83_2378,                                   // mr r3,r4
        };
        let code = [
            Op::Toc,
            Op::Table,
            Op::Give(1),
            Op::Word(copy),
            Op::Import("error"),
            Op::Back,
            Op::Return,
        ];
        let copies: [Function; 1] = [("copies", &code)];
        let file = open(image(machine, Starts::Both, &copies));
        let at = addresses(machine, &copies)[0];
        assert_eq!(calls(&file, at, NOW), (Vec::new(), true), "{machine:?}");
        // A constant in two parts.
        let [high, low] = match machine {
            // lui a0,0x12345; addiw a0,a0,0x678
            Machine::Riscv64 => [0x1234_5537, 0x6785_051b],
            // lui a0,0x12345; addi a0,a0,0x678
            Machine::Riscv32 => [0x1234_5537, 0x6785_0513],
            // lis r3,0x1234; ori r3,r3,0x5678
            _ => [0x3c60_1234, 0x6063_5678],
        };
        let code = [
            Op::Toc,
            Op::Table,
            Op::Word(high),
            Op::Word(low),
            Op::Import("error"),
            Op::Back,
            Op::Return,
        ];
        let parts: [Function; 1] = [("parts", &code)];
        let file = open(image(machine, Starts::Both, &parts));
        let (warnings, returns) = calls(&file, addresses(machine, &parts)[0], NOW);
        assert!(!returns, "{machine:?}");
        assert!(warnings[0].contains("status 305419896 "), "{warnings:?}");
        // An import without a version can be that of any library.
        let other = without_version(image(machine, Starts::Both, &FUNCTIONS), "error");
        let file = open(other);
        let first = addresses(machine, &FUNCTIONS)[0];
        assert_eq!(calls(&file, first, NOW), (Vec::new(), true), "{machine:?}");
        // The library has an `error` of its own, which can be anything.
        let own: [Function; 2] = [FUNCTIONS[0], ("error", &[Op::Return])];
        let file = open(image(machine, Starts::Both, &own));
        let at = addresses(machine, &own)[0];
        assert_eq!(calls(&file, at, NOW), (Vec::new(), true), "{machine:?}");
    }
}

/// A function that ends in such a call does not return, so its caller ends at
/// the call of it. With the status 0 it returns, and nobody knows what follows.
#[test]
fn a_function_that_ends_in_error_ends_the_path_of_its_caller() {
    use super::super::later_elf::{Function, MACHINES, Machine, Op, Starts, addresses, image};
    const fn fails(status: &'static [Op; 5]) -> Function<'static> {
        ("fails", status)
    }
    const TWO: [Op; 5] = [
        Op::Toc,
        Op::Table,
        Op::Give(2),
        Op::Import("error"),
        Op::Back,
    ];
    const ZERO: [Op; 5] = [
        Op::Toc,
        Op::Table,
        Op::Give(0),
        Op::Import("error"),
        Op::Back,
    ];
    let ends = |image: &Image, entry: u64| {
        let graph = analyze_function_with_profile(image, entry, LIMITS, NOW, None).unwrap();
        let open = |warning: &String| warning.starts_with("function end: ");
        let open = graph.warnings.iter().any(open);
        (graph.status == AnalysisStatus::Complete, open)
    };
    for machine in MACHINES {
        for (code, proven) in [(&TWO, true), (&ZERO, false)] {
            let functions = [
                fails(code),
                ("caller", &[Op::Toc, Op::Call(0), Op::Back]),
                ("outer", &[Op::Toc, Op::Call(1), Op::Back]),
                ("last", &[Op::Return]),
            ];
            let at = addresses(machine, &functions);
            let file = open(image(machine, Starts::Both, &functions));
            let proven = proven && machine != Machine::Riscv32;
            for entry in &at[..3] {
                assert_eq!(
                    ends(&file, *entry),
                    (proven, !proven),
                    "{machine:?} {entry:x}"
                );
            }
        }
    }
    for linkage in [Linkage::Fixed, Linkage::Independent] {
        for (status, proven) in [(2_u8, true), (0, false)] {
            // push status; call error
            let fails = |code: &mut Code| {
                code.put(&[0x6a, status]).call_import("error");
            };
            let functions: [i386_elf::Function; 3] = [
                ("fails", &fails),
                ("caller", &|code| {
                    code.call(0);
                }),
                ("last", &|code| {
                    code.put(&[0xc3]);
                }),
            ];
            let at = i386_elf::addresses(linkage, &functions);
            let bytes = i386_elf::image(linkage, false, i386_elf::Starts::Both, &functions);
            let file = open(bytes);
            for entry in &at[..2] {
                assert_eq!(
                    ends(&file, (*entry).into()),
                    (proven, !proven),
                    "{linkage:?}"
                );
            }
        }
    }
}

#[test]
fn an_i386_call_of_error_has_its_status_on_top_of_the_stack() {
    use i386_elf::{Function, Starts, addresses, image};
    fn end(code: &mut Code) {
        code.call_import("error").put(&[0xc3]);
    }
    const FUNCTIONS: [Function<'static>; 9] = [
        // push eax; push 0; push 1
        ("pushes", &|code| end(code.put(&[0x50, 0x6a, 0, 0x6a, 1]))),
        // mov [esp],1; mov [esp+4],0; mov [esp+8],eax
        ("stores", &|code| {
            code.put(&[0xc7, 0x04, 0x24, 1, 0, 0, 0]);
            code.put(&[0xc7, 0x44, 0x24, 4, 0, 0, 0, 0]);
            end(code.put(&[0x89, 0x44, 0x24, 8]))
        }),
        // push 1; mov ecx,edx: the word stays.
        ("goes_on", &|code| end(code.put(&[0x6a, 1, 0x89, 0xd1]))),
        // push 1; push 0
        ("zero", &|code| end(code.put(&[0x6a, 1, 0x6a, 0]))),
        // push 1; push eax
        ("other", &|code| end(code.put(&[0x6a, 1, 0x50]))),
        // push 1; mov [esp],eax
        ("over", &|code| end(code.put(&[0x6a, 1, 0x89, 0x04, 0x24]))),
        // push 1; mov [ecx],eax: it may be the same word.
        ("elsewhere", &|code| end(code.put(&[0x6a, 1, 0x89, 0x01]))),
        // push 1; mov [esp-2],eax: half of it is.
        ("half", &|code| {
            end(code.put(&[0x6a, 1, 0x89, 0x44, 0x24, 0xfe]))
        }),
        // push 1; sub esp,4
        ("deeper", &|code| end(code.put(&[0x6a, 1, 0x83, 0xec, 4]))),
    ];
    for linkage in [Linkage::Fixed, Linkage::Independent] {
        let at = addresses(linkage, &FUNCTIONS);
        let file = open(image(linkage, false, Starts::Both, &FUNCTIONS));
        for (number, (name, _)) in FUNCTIONS.iter().enumerate() {
            let (warnings, returns) = calls(&file, at[number].into(), NOW);
            assert_eq!(returns, number > 2, "{linkage:?} {name}: {warnings:?}");
            assert_eq!(warnings.is_empty(), returns, "{linkage:?} {name}");
            assert!(calls(&file, at[number].into(), BEFORE).1, "{name}");
        }
        let other = image(linkage, false, Starts::Both, &FUNCTIONS);
        let other = open(i386_elf::without_version(other, "error"));
        assert_eq!(calls(&other, at[0].into(), NOW), (Vec::new(), true));
    }
}

#[test]
fn an_error_the_file_defines_itself_ends_no_path() {
    // `die_msg` of both files calls `fputs`, which is `error` here. The
    // instructions in front of the call give it the status 1. `row` is the
    // import's row of the dynamic symbols, and `other` a function.
    let x64 = include_bytes!("../../tests/fixtures/noreturn/chain-clang-O2.x64");
    let a64 = include_bytes!("../../tests/fixtures/noreturn/chain-clang-O2.a64");
    // mov edi,1; nop: in place of the load of `stderr`
    let edi = [0xbf, 1, 0, 0, 0, 0x0f, 0x1f, 0x44, 0, 0];
    // mov w0,#1
    let w0 = [0x20, 0, 0x80, 0x52];
    for (file, at, status, row, entry, other, before) in [
        (&x64[..], 0x1071, &edi[..], 0x328, 0x1070, 0x1090_u64, 1),
        (&a64[..], 0x568, &w0[..], 0x2d8, 0x10558, 0x10578, 0),
    ] {
        let mut bytes = renamed(file, "fputs", "error");
        bytes[at..at + status.len()].copy_from_slice(status);
        // One without a version can be that of any library.
        let any = open(bytes.clone());
        assert!(calls(&any, entry, NOW).0.is_empty(), "{entry:x}");
        assert_eq!(calls(&any, entry, BEFORE).0.len(), before);
        bytes = grown(bytes, &[]);
        let import = open(bytes.clone());
        assert_eq!(calls(&import, entry, NOW).0.len(), 1);
        assert_eq!(calls(&import, entry, BEFORE).0.len(), before);
        assert_eq!(bytes[row + 6..row + 16], [0; 10]);
        bytes[row + 6] = 1;
        bytes[row + 8..row + 16].copy_from_slice(&other.to_le_bytes());
        let own = open(bytes);
        assert_eq!(own.elf_slot_definitions().len(), 1);
        assert!(calls(&own, entry, NOW).0.is_empty(), "{entry:x}");
        assert_eq!(calls(&own, entry, BEFORE).0.len(), before);
    }
}

#[test]
fn error_ends_a_path_in_aarch64_and_arm32_code() {
    // `die_msg`, with other instructions in place of the two loads before the
    // call at 0x1056c.
    const NOP: u32 = 0xd503_201f;
    let chain = include_bytes!("../../tests/fixtures/noreturn/chain-clang-O2.a64");
    for (words, status) in [
        // mov w0,#1; mov w0,wzr
        ([NOP, 0x5280_0020], Some(1_u32)),
        ([0x5280_0020, 0x2a1f_03e0], None),
        // mov w0,#-1; mov w1,w0
        ([0x1280_0000, 0x2a00_03e1], Some(u32::MAX)),
        // mov w0,#0x5678; movk w0,#0x1234,lsl #16, alone and as a pair
        ([0x528a_cf00, 0x72a2_4680], Some(0x1234_5678)),
        ([NOP, 0x72a2_4680], None),
        // mov w1,#1; mov w0,w1, and with a w1 that nothing sets
        ([0x5280_0021, 0x2a01_03e0], Some(1)),
        ([NOP, 0x2a01_03e0], None),
    ] {
        let mut bytes = grown(renamed(chain, "fputs", "error"), &[]);
        for (word, at) in words.into_iter().zip([0x564, 0x568]) {
            bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
        let image = open(bytes);
        let (warnings, _) = calls(&image, 0x10558, NOW);
        assert_eq!(warnings.len(), usize::from(status.is_some()), "{words:x?}");
        for (warning, status) in warnings.iter().zip(status) {
            let expected = format!("the nonzero status {status} ");
            assert!(warning.contains(&expected), "{warning}");
        }
        assert!(calls(&image, 0x10558, BEFORE).0.is_empty());
    }
    // `ends`: `mov r0,#4; bl exit` calls `abort`'s stub here, whose name is
    // `error`, as does the last call of the function with a status of its
    // caller.
    let arm = include_bytes!("../../tests/fixtures/arm32_plt/arm-ld.so");
    let mut bytes = grown(renamed(arm, "abort", "error"), &[]);
    let four = [4, 0, 0xa0, 0xe3];
    let at = bytes.windows(4).position(|word| word == four).unwrap() + 4;
    let call = |at: usize| 0xeb00_0000 | ((0x28c - (at as i32 + 8)) >> 2) as u32 & 0x00ff_ffff;
    bytes[at..at + 4].copy_from_slice(&call(at).to_le_bytes());
    let image = open(bytes.clone());
    let [warning] = &calls(&image, 0x2bc, NOW).0[..] else {
        panic!("not one call of error");
    };
    assert!(warning.contains("the nonzero status 4 "), "{warning}");
    assert!(calls(&image, 0x2bc, BEFORE).0.is_empty());
    // movne r0,#4: the status is that of the caller on the other path. And
    // blne: the path goes on behind the call.
    for (at, condition) in [(at - 4, 0x13), (at, 0x1b)] {
        let mut bytes = bytes.clone();
        bytes[at + 3] = condition;
        assert!(calls(&open(bytes), 0x2bc, NOW).0.is_empty(), "{at:x}");
    }
    // movw r0,#0x5678; movt r0,#0x1234, on the path to `pop {r4,pc}`
    for (at, word) in [
        (0x2c8, 0xe305_0678),
        (0x2cc, 0xe341_0234),
        (0x2d0, call(0x2d0)),
    ] {
        bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    let [warning] = &calls(&open(bytes), 0x2bc, NOW).0[..] else {
        panic!("not one call of error");
    };
    assert!(
        warning.contains("the nonzero status 305419896 "),
        "{warning}"
    );
}

/// The code at `entry` with the file it is in, whose `error` is an import with
/// a version of the C library, and the stub of that.
struct Tabled {
    file: &'static [u8],
    stub: u64,
    /// Code at an address, given that of the stub.
    code: fn(u64, u64, bool) -> Vec<u8>,
}

/// A bounds check, a jump over a table of three rows, and `error`:
///
/// ```text
///         if (n > 2) goto last;
///         goto *table[n];
/// one:    status = 1;
/// call:   error(status, ...);
///         return 5;
/// zero:   status = 0; goto call;
/// last:   return;
/// ```
///
/// The rows are `one`, `zero` and `last`. The path behind the check is `one`
/// instead where the call is to be `reached` without the table.
const TABLED: [Tabled; 2] = [
    Tabled {
        file: include_bytes!("../../tests/fixtures/noreturn/chain-clang-O2.x64"),
        stub: 0x1040,
        code: |at, stub, reached| {
            // cmp edi,2; ja last or one; mov eax,edi; lea rdx,[rip+table]
            // movsxd rax,[rdx+rax*4]; add rax,rdx; jmp rax
            // mov edi,1; call error; mov eax,5; ret
            // xor edi,edi; jmp to the call; ret
            let mut code = vec![0x83, 0xff, 2, 0x77, if reached { 0x12 } else { 0x26 }];
            code.extend([0x89, 0xf8, 0x48, 0x8d, 0x15, 0x1e, 0, 0, 0]);
            code.extend([0x48, 0x63, 0x04, 0x82, 0x48, 0x01, 0xd0, 0xff, 0xe0]);
            code.extend([0xbf, 1, 0, 0, 0, 0xe8]);
            code.extend(((stub as i64 - (at as i64 + 0x21)) as i32).to_le_bytes());
            code.extend([0xb8, 5, 0, 0, 0, 0xc3, 0x31, 0xff, 0xeb, 0xf1, 0xc3]);
            for row in [0x17, 0x27, 0x2b] {
                code.extend((row - 0x2c_i32).to_le_bytes());
            }
            code
        },
    },
    Tabled {
        file: include_bytes!("../../tests/fixtures/noreturn/chain-clang-O2.a64"),
        stub: 0x10620,
        code: |at, stub, reached| {
            let call = (stub as i64 - (at as i64 + 0x24)) >> 2;
            let words = [
                0x7100_081f,                                     // cmp w0,#2
                if reached { 0x5400_00e8 } else { 0x5400_01a8 }, // b.hi one or last
                0xd503_201f,                                     // nop
                0x1000_0188,                                     // adr x8,table
                0x1000_0089,                                     // adr x9,one
                0x3860_490a,                                     // ldrb w10,[x8,w0,uxtw]
                0x8b0a_0929,                                     // add x9,x9,x10,lsl #2
                0xd61f_0120,                                     // br x9
                0x5280_0020,                                     // one: mov w0,#1
                0x9400_0000 | call as u32 & 0x03ff_ffff,         // bl error
                0x5280_00a0,                                     // mov w0,#5
                0xd65f_03c0,                                     // ret
                0x2a1f_03e0,                                     // zero: mov w0,wzr
                0x17ff_fffc,                                     // b to the call
                0xd65f_03c0,                                     // last: ret
                0x0006_0400,                                     // the table
            ];
            words.into_iter().flat_map(u32::to_le_bytes).collect()
        },
    },
];

#[test]
fn a_status_that_only_one_path_sets_ends_none() {
    for (number, tabled) in TABLED.iter().enumerate() {
        for reached in [false, true] {
            let code = (tabled.code)(CODE, tabled.stub, reached);
            let bytes = grown(renamed(tabled.file, "fputs", "error"), &code);
            let image = open(bytes);
            let graph = analyze_function_with_profile(&image, CODE, LIMITS, NOW, None).unwrap();
            let warnings = &graph.warnings;
            assert!(graph.noreturn_calls().is_empty(), "{number}: {warnings:?}");
            let records = || graph.blocks.iter().flat_map(|block| &block.instructions);
            assert_eq!(
                records().filter(|record| record.flow == "return").count(),
                2
            );
            assert!(records().any(|record| record.jump_table.is_some()));
            assert_eq!(graph.status, AnalysisStatus::Complete, "{warnings:?}");
        }
    }
}

/// Behind each call of `error` is the next of these functions, so that every
/// round of refinement finds one more status that only one path sets.
#[test]
fn a_function_whose_calls_are_not_settled_in_time_says_so() {
    let tabled = &TABLED[0];
    // Without `mov eax,5; ret` behind the call: a jump over the rest.
    let one = (tabled.code)(CODE, tabled.stub, true).len() as u64;
    for (count, settled) in [(2, true), (12, false)] {
        let mut code = Vec::new();
        for number in 0..count {
            let mut part = (tabled.code)(CODE + number * one, tabled.stub, true);
            if number + 1 < count {
                // jmp to the next function, and nothing of the `ret`
                part[0x21] = 0xe9;
                part[0x22..0x26].copy_from_slice(&(one as u32 - 0x26).to_le_bytes());
            }
            code.extend(part);
        }
        let image = open(grown(renamed(tabled.file, "fputs", "error"), &code));
        let limits = Limits {
            max_instructions: 1024,
            max_blocks: 256,
        };
        let graph = analyze_function_with_profile(&image, CODE, limits, NOW, None).unwrap();
        let said = graph
            .warnings
            .iter()
            .any(|warning| warning.contains("not settled in 8"));
        assert_eq!(said, !settled, "{:?}", graph.warnings);
        assert_eq!(graph.status == AnalysisStatus::Complete, settled);
        // The last table was not looked at, and the call behind it ends.
        assert!(
            !settled || graph.noreturn_calls().is_empty(),
            "{:?}",
            graph.warnings
        );
    }
}
