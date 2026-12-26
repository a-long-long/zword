//! Calls that do not return in RISC-V and PowerPC ELF images, whose
//! graphs settle them since 0.2.5 (`settles_later_elf_calls`).

use super::later_elf::{Function, MACHINES, Machine, Op, Starts, addresses, image, stub_address};
use super::*;

const LIMITS: Limits = Limits {
    max_instructions: 256,
    max_blocks: 64,
};
/// What the function behind one that must not run into it returns.
const MARK: u16 = 0x3039;

fn open(bytes: Vec<u8>) -> Image {
    Image::open_snapshot_bytes("later.elf".as_ref(), bytes.into()).unwrap()
}

fn graph(image: &Image, entry: u64, profile: AnalysisProfile) -> FunctionGraph {
    analyze_function_with_profile(image, entry, LIMITS, profile, None).unwrap()
}

fn records(graph: &FunctionGraph) -> impl Iterator<Item = &InstructionRecord> {
    graph.blocks.iter().flat_map(|block| &block.instructions)
}

/// One past the last instruction of `graph`.
fn end(graph: &FunctionGraph) -> u64 {
    let ends = records(graph).map(|record| record.address + u64::from(record.size));
    ends.max().unwrap()
}

const FUNCTIONS: [Function<'static>; 8] = [
    // A function of the image that ends in a call of `abort`.
    (
        "dies",
        &[
            Op::Toc,
            Op::Table,
            Op::Import("puts"),
            Op::Back,
            Op::Import("abort"),
        ],
    ),
    ("after_dies", &[Op::Give(MARK), Op::Return]),
    // One that calls it, and one that calls that one.
    ("caller", &[Op::Toc, Op::Table, Op::Give(1), Op::Call(0)]),
    ("outer", &[Op::Toc, Op::Table, Op::Give(2), Op::Call(2)]),
    ("after_outer", &[Op::Give(MARK), Op::Return]),
    // A check that calls only where it fails.
    (
        "guarded",
        &[
            Op::Toc,
            Op::Table,
            Op::IfArgument,
            Op::Import("__stack_chk_fail"),
            Op::Return,
        ],
    ),
    // An import of which nothing is known, with code behind the call.
    (
        "unknown",
        &[
            Op::Toc,
            Op::Table,
            Op::Import("private_import"),
            Op::Back,
            Op::Return,
        ],
    ),
    ("last", &[Op::Return]),
];

/// A path ends at a call of an import that does not return and of a function
/// that ends in one, whatever says where the functions start. Before, each of
/// these ran on into the function behind it.
#[test]
fn a_path_ends_at_a_call_that_does_not_return() {
    for machine in MACHINES {
        for says in [Starts::Symbols, Starts::Unwind, Starts::Both] {
            let image = open(image(machine, says, &FUNCTIONS));
            let at = addresses(machine, &FUNCTIONS);
            for (number, next) in [(0, 1), (2, 3), (3, 4)] {
                let what = format!("{machine:?} {says:?} {}", FUNCTIONS[number].0);
                let new = graph(&image, at[number], AnalysisProfile::Current);
                assert_eq!(end(&new), at[next], "{what}: {:?}", new.warnings);
                let before = graph(&image, at[number], AnalysisProfile::PreOutputs025);
                assert!(end(&before) > at[next], "{what}");
            }
            // The call returns, or it is not known whether it does.
            for (number, next) in [(5, 6), (6, 7)] {
                let new = graph(&image, at[number], AnalysisProfile::Current);
                assert_eq!(end(&new), at[next]);
                let returns = records(&new).filter(|record| record.flow == "return");
                assert_eq!(returns.count(), 1, "{machine:?} {}", FUNCTIONS[number].0);
            }
        }
    }
}

/// Where nothing says that a function starts behind it, the call of `abort`
/// still ends the path, by its name alone.
#[test]
fn the_name_of_the_import_is_enough() {
    for machine in MACHINES {
        let image = open(image(machine, Starts::Neither, &FUNCTIONS));
        let at = addresses(machine, &FUNCTIONS);
        let new = graph(&image, at[0], AnalysisProfile::Current);
        if machine == Machine::Ppc32 {
            // The call of `puts` in front of it may be the end of a function,
            // and then `r30` is not known behind it.
            let stub = stub_address(machine, "abort", 0);
            let said = format!("enters the import stub 0x{stub:x}, and its slot is not known");
            assert!(new.warnings.iter().any(|warning| warning.contains(&said)));
            assert_eq!(new.status, AnalysisStatus::Partial);
            continue;
        }
        assert_eq!(end(&new), at[1], "{machine:?}");
        let [warning] = &new.warnings[..] else {
            panic!("{machine:?}: {:?}", new.warnings);
        };
        assert!(warning.contains("abort does not return"), "{warning}");
    }
}

/// A function of the image that is called `exit` and returns ends no path.
#[test]
fn a_function_named_exit_that_returns_ends_no_path() {
    const OWN: [Function<'static>; 4] = [
        ("exit", &[Op::Give(1), Op::Return]),
        ("caller", &[Op::Toc, Op::Call(0), Op::Back, Op::Return]),
        // One of whose code nothing is known to return.
        ("_exit", &[Op::Table, Op::Import("abort")]),
        ("other", &[Op::Toc, Op::Call(2), Op::Back, Op::Return]),
    ];
    for machine in MACHINES {
        let at = addresses(machine, &OWN);
        let image = open(image(machine, Starts::Both, &OWN));
        let returns = |number: usize| {
            let new = graph(&image, at[number], AnalysisProfile::Current);
            let returns = records(&new).filter(|record| record.flow == "return");
            returns.count()
        };
        assert_eq!((returns(1), returns(3)), (1, 0), "{machine:?}");
    }
}

/// `bl .+4` in the middle of a PowerPC function stays the jump it was.
#[test]
fn a_power_call_of_the_next_instruction_needs_a_declared_function() {
    const READS: [Function<'static>; 2] = [
        ("reads", &[Op::Word(0x4800_0005), Op::Return]),
        ("last", &[Op::Return]),
    ];
    for machine in [Machine::Ppc64, Machine::Ppc64Le, Machine::Ppc32] {
        for says in [Starts::Symbols, Starts::Unwind] {
            let at = addresses(machine, &READS);
            let image = open(image(machine, says, &READS));
            let new = graph(&image, at[0], AnalysisProfile::Current);
            assert_eq!(new.call_targets, [0_u64; 0], "{machine:?} {says:?}");
            assert!(records(&new).all(|record| record.flow != "call"));
            assert_eq!(end(&new), at[1], "{machine:?} {says:?}");
        }
    }
}

/// The table behind a function's code says that a call before it ends the
/// function, with nothing else that says where functions start. A call of a
/// function that is not proven never to return leaves the function `partial`,
/// with the reason, and its caller goes on.
#[test]
fn a_traceback_table_ends_a_function() {
    const TABLES: [Function<'static>; 6] = [
        // Nothing says whether the import returns.
        (
            "open",
            &[Op::Import("private_import"), Op::Back, Op::Traceback],
        ),
        (
            "calls_open",
            &[Op::Call(0), Op::Back, Op::Return, Op::Traceback],
        ),
        // The proof of the callee makes a call, so the site has to agree.
        (
            "dies",
            &[
                Op::Import("puts"),
                Op::Back,
                Op::Import("abort"),
                Op::Back,
                Op::Traceback,
            ],
        ),
        ("calls_dies", &[Op::Call(2), Op::Space, Op::Traceback]),
        (
            "through_register",
            &[Op::Word(0x4e80_0421), Op::Back, Op::Traceback],
        ),
        ("last", &[Op::Return, Op::Traceback]),
    ];
    for machine in [Machine::Ppc64, Machine::Ppc64Le] {
        let image = open(image(machine, Starts::Neither, &TABLES));
        let at = addresses(machine, &TABLES);
        let new = |number: usize| graph(&image, at[number], AnalysisProfile::Current);
        for number in [0, 4] {
            let graph = new(number);
            assert_eq!(end(&graph), at[number] + 4, "{:?}", graph.warnings);
            let ended = graph.warnings.iter().any(|warning| {
                warning.starts_with(FUNCTION_END_WARNING_PREFIX)
                    && warning.contains("traceback table")
            });
            assert!(ended, "{machine:?}: {:?}", graph.warnings);
        }
        assert_eq!(end(&new(1)), at[1] + 12, "{machine:?}");
        assert_eq!(end(&new(2)), at[2] + 12, "{machine:?}");
        let graph = new(3);
        assert_eq!(end(&graph), at[3] + 4, "{machine:?}");
        let [warning] = &graph.warnings[..] else {
            panic!("{machine:?}: {:?}", graph.warnings);
        };
        assert!(
            warning.starts_with(NORETURN_WARNING_PREFIX) && warning.contains("traceback table"),
            "{warning}"
        );
        // Plans from before 0.2.5 decode the table's first word.
        let before = super::later_elf_tests::graph(&image, at[0], AnalysisProfile::PreOutputs025);
        assert!(
            !before
                .warnings
                .iter()
                .any(|warning| { warning.starts_with(FUNCTION_END_WARNING_PREFIX) })
        );
    }
}

/// The stub says which slot it jumps through, and only the slot's relocation
/// whose it is.
#[test]
fn a_stub_has_the_slot_of_its_import() {
    for machine in MACHINES {
        let bytes = image(machine, Starts::Both, &FUNCTIONS);
        let opened = open(bytes.clone());
        let _scope = call_cycles::enter(true);
        let isa = InstructionSet::for_image(&opened).unwrap();
        let name = |image: &Image, import: &str, caller: usize| {
            let slot = stub_slot(image, stub_address(machine, import, caller), isa)?;
            image.noreturn_slot_name(slot)
        };
        for (import, caller) in [("abort", 0), ("__stack_chk_fail", 5)] {
            assert_eq!(
                name(&opened, import, caller).as_deref(),
                Some(import),
                "{machine:?}"
            );
        }
        assert_eq!(name(&opened, "private_import", 6), None);
        // Code that is no stub.
        let at = addresses(machine, &FUNCTIONS);
        assert_eq!(stub_slot(&opened, at[0], isa), None);
        // A stub without the instruction that saves the TOC pointer is one too.
        assert_eq!(
            stub_slot(&opened, stub_address(machine, "abort", 0) + 4, isa).is_some(),
            matches!(machine, Machine::Ppc64 | Machine::Ppc64Le)
        );
        // An analysis from before 0.2.5 knows none of them.
        let _scope = call_cycles::enter(false);
        assert_eq!(
            stub_slot(&opened, stub_address(machine, "abort", 0), isa),
            None
        );
    }
}

/// A call or a jump to the stub of a function that the image exports itself
/// says so, with the address of the function's code. A graph of an earlier
/// release says nothing, and neither does one of another import.
#[test]
fn a_stub_of_an_own_export_is_known_by_its_definition() {
    const CALLS: [Function<'static>; 4] = [
        ("other", &[Op::Table, Op::Import("puts"), Op::Return]),
        ("own_export", &[Op::Toc, Op::Give(MARK), Op::Return]),
        ("calls", &[Op::Toc, Op::Table, Op::Import("own_export")]),
        ("jumps", &[Op::Toc, Op::JumpToImport("own_export")]),
    ];
    for machine in MACHINES {
        let at = addresses(machine, &CALLS);
        let bytes = image(machine, Starts::Both, &CALLS);
        let opened = open(bytes.clone());
        let definitions = opened.elf_slot_definitions();
        let found: Vec<_> = definitions.values().collect();
        let [definition] = found[..] else {
            panic!("{machine:?}: {definitions:x?}")
        };
        assert_eq!(definition.name, "own_export");
        assert_eq!(definition.address, at[1], "{machine:?}");
        assert!(definition.interposable);
        let said = |entry: u64, profile| -> Vec<(u64, u64)> {
            let graph = graph(&opened, entry, profile);
            let found = graph.warnings.iter().filter_map(|w| parse_plt_export(w));
            found.map(|own| (own.stub, own.definition)).collect()
        };
        // The stub that functions of an even number call, and of an odd one:
        // the last has no caller, so 32-bit code does not know its slot.
        for (number, known) in [(2, true), (3, machine != Machine::Ppc32)] {
            let stub = stub_address(machine, "own_export", number);
            let expected = if known { vec![(stub, at[1])] } else { vec![] };
            let entry = at[number];
            assert_eq!(said(entry, AnalysisProfile::Current), expected);
            assert_eq!(said(entry, AnalysisProfile::PreOutputs025), []);
        }
        assert_eq!(said(at[0], AnalysisProfile::Current), []);
        // STV_PROTECTED: no other library can answer.
        let mut bound = bytes;
        // The size of a symbol and where its visibility stands.
        let (size, visibility) = match machine {
            Machine::Ppc32 | Machine::Riscv32 => (16, 13),
            _ => (24, 5),
        };
        bound[0x200 + later_elf::IMPORTS.len() * size + visibility] |= 3;
        let bound = open(bound);
        let mut found = bound.elf_slot_definitions().values();
        assert!(!found.next().unwrap().interposable, "{machine:?}");
    }
}

/// `r2` differs between the parts of an image that has more than one TOC, and
/// the distance in a stub is from the one of its part: no stub is known then.
#[test]
fn stubs_of_an_image_with_several_tocs_have_no_slot() {
    for machine in [Machine::Ppc64, Machine::Ppc64Le] {
        let at = addresses(machine, &FUNCTIONS);
        let mut bytes = image(machine, Starts::Both, &FUNCTIONS);
        assert_eq!(
            open(bytes.clone()).power_stubs().len(),
            2 * later_elf::IMPORTS.len(),
            "{machine:?}"
        );
        match machine {
            // The low half of `addi r2,r2,low` of the function `outer`.
            Machine::Ppc64Le => bytes[at[3] as usize + 4] ^= 0x10,
            // The second word of its descriptor.
            _ => bytes[0x2200 + 3 * 24 + 14] ^= 1,
        }
        let image = open(bytes);
        assert!(image.power_stubs().is_empty(), "{machine:?}");
        let new = graph(&image, at[0], AnalysisProfile::Current);
        // The end of the function's own range still ends the path, without a
        // word about the callee.
        assert_eq!(end(&new), at[1], "{machine:?}");
        assert!(
            new.warnings
                .iter()
                .any(|warning| warning.starts_with(FUNCTION_END_WARNING_PREFIX)),
            "{machine:?}: {:?}",
            new.warnings
        );
    }
}

/// The import stub of an ELFv1 library that is bound lazily ends in `cmpldi
/// r2,0; bnectr+; b`. Its jump through CTR has the `bctr` for the taken path
/// that the other path leads to. The same jump in other code has none, and
/// neither has one in a graph of an earlier release.
#[test]
fn a_lazily_bound_stub_jumps_or_binds_its_slot() {
    let machine = Machine::Ppc64;
    let [compare, jump] = [Op::Word(0x2822_0000), Op::Word(0x4ce2_0420)];
    let build = |stub: [u32; 5]| {
        let mut lazy = stub.map(Op::Word).to_vec();
        lazy.extend([compare, jump, Op::Jump(1)]);
        let functions: [Function<'_>; 4] = [
            ("lazy", &lazy),
            // li r0,7; and the code that binds a slot: mtctr r12; bctr
            ("entry", &[Op::Word(0x3800_0007), Op::Jump(2)]),
            (
                "resolver",
                &[Op::Space, Op::Word(0x7d89_03a6), Op::Word(0x4e80_0420)],
            ),
            ("no_stub", &[compare, jump, Op::Return]),
        ];
        let at = addresses(machine, &functions);
        (open(image(machine, Starts::Both, &functions)), at)
    };
    // The instructions of the stub of `puts` before its `bctr`.
    let words = |image: &Image| {
        let stub = stub_address(machine, "puts", 0);
        let bytes = image.read_code(stub, 20).unwrap();
        std::array::from_fn(|index| {
            u32::from_be_bytes(bytes[4 * index..4 * index + 4].try_into().unwrap())
        })
    };
    let (first, _) = build([0x6000_0000; 5]);
    let (image, at) = build(words(&first));
    let site = at[2] + 8;
    assert_eq!(image.power_lazy_jump(at[0] + 24), Some(site));
    let jump_of = |entry: u64, profile: AnalysisProfile| {
        let graph = graph(&image, entry, profile);
        let found = records(&graph).find(|record| record.flow == "conditional_branch");
        let open = graph
            .warnings
            .iter()
            .any(|warning| warning.starts_with("unrepresentable branch target"));
        (found.unwrap().successors.to_vec(), open)
    };
    let next = at[0] + 28;
    assert_eq!(
        jump_of(at[0], AnalysisProfile::Current),
        (vec![site, next], false)
    );
    assert_eq!(
        jump_of(at[0], AnalysisProfile::PreOutputs025),
        (vec![next], true)
    );
    assert_eq!(
        jump_of(at[3], AnalysisProfile::Current),
        (vec![at[3] + 8], true)
    );
}

/// A jump to another function's start, or to a stub, with the frame given
/// back is a tail call: the code there belongs to that function. One with the
/// frame still there, or with the address behind a call in the link register,
/// is followed as before.
#[test]
fn a_jump_with_the_callers_frame_leaves_the_function() {
    const JUMPS: [Function<'static>; 6] = [
        ("first", &[Op::Give(1), Op::Jump(4)]),
        (
            "after_a_call",
            &[Op::Toc, Op::Enter, Op::Call(4), Op::Leave, Op::Jump(4)],
        ),
        (
            "in_a_frame",
            &[Op::Toc, Op::Enter, Op::Call(4), Op::Jump(4)],
        ),
        (
            "to_a_stub",
            &[Op::Toc, Op::Give(2), Op::JumpToImport("puts")],
        ),
        ("other", &[Op::Toc, Op::Give(MARK), Op::Return]),
        // What makes the stub's slot known in 32-bit PowerPC code.
        ("calls", &[Op::Table, Op::Import("puts"), Op::Return]),
    ];
    for machine in MACHINES {
        let image = open(image(machine, Starts::Both, &JUMPS));
        let at = addresses(machine, &JUMPS);
        for (number, leaves) in [(0, true), (1, true), (2, false), (3, true)] {
            let what = format!("{machine:?} {}", JUMPS[number].0);
            let new = graph(&image, at[number], AnalysisProfile::Current);
            let tail = |warning: &&String| warning.starts_with(TAIL_JUMP_WARNING_PREFIX);
            let found = new.warnings.iter().filter(tail).count();
            assert_eq!(found, usize::from(leaves), "{what}: {:?}", new.warnings);
            if leaves {
                assert_eq!(end(&new), at[number + 1], "{what}");
            } else {
                assert!(end(&new) > at[number + 1], "{what}");
            }
            let before = graph(&image, at[number], AnalysisProfile::PreOutputs025);
            assert!(
                !before.warnings.iter().any(|warning| tail(&warning)),
                "{what}"
            );
        }
    }
}

/// The function a tail call enters at its local entry point expects the TOC
/// pointer its caller set. With another value in `r2` the jump is none. The
/// constant that gives back a large RISC-V frame takes two instructions.
#[test]
fn a_tail_call_hands_on_the_registers_of_the_caller() {
    use crate::decompile::calls::NoCallees;
    use crate::decompile::pipeline::{self, Context};
    use crate::decompile::{DecompilationStatus, profile};
    const JUMPS: [Function<'static>; 5] = [
        ("taken", &[Op::Toc, Op::Give(MARK), Op::Return]),
        ("hands_on", &[Op::Toc, Op::Give(1), Op::Jump(0)]),
        // `li r2,5`
        (
            "another",
            &[Op::Toc, Op::Word(0x3840_0005), Op::Give(1), Op::Jump(0)],
        ),
        // This one has no local entry point: the jump goes to its start.
        ("plain", &[Op::Give(MARK), Op::Return]),
        ("hands_on_to_plain", &[Op::Toc, Op::Give(1), Op::Jump(3)]),
    ];
    // A frame of 4 KiB and more, whose lowest word keeps `s0`.
    const LARGE: [Function<'static>; 2] = [
        ("taken", &[Op::Give(MARK), Op::Return]),
        (
            "hands_on",
            &[
                Op::Word(0xffff_f2b7), // lui t0,0xfffff
                Op::Word(0xff01_0113), // addi sp,sp,-16
                Op::Word(0x0202_8293), // addi t0,t0,32
                Op::Word(0x0081_3023), // sd s0,0(sp)
                Op::Word(0x0011_3423), // sd ra,8(sp)
                Op::Word(0x0051_0133), // add sp,sp,t0
                Op::Call(0),
                Op::Word(0x0000_12b7), // lui t0,1
                Op::Word(0xfe02_8293), // addi t0,t0,-32
                Op::Word(0x0051_0133), // add sp,sp,t0
                Op::Word(0x0081_3083), // ld ra,8(sp)
                Op::Word(0x0001_3403), // ld s0,0(sp)
                Op::Word(0x0101_0113), // addi sp,sp,16
                Op::Jump(0),
            ],
        ),
    ];
    let jumps = [Machine::Ppc64Le, Machine::Ppc64V2, Machine::Ppc64]
        .into_iter()
        .flat_map(|power| {
            [
                (power, &JUMPS[..], 1, DecompilationStatus::Complete),
                (power, &JUMPS[..], 2, DecompilationStatus::Partial),
                (power, &JUMPS[..], 4, DecompilationStatus::Complete),
            ]
        });
    let large = (
        Machine::Riscv64,
        &LARGE[..],
        1,
        DecompilationStatus::Complete,
    );
    for (machine, functions, number, status) in jumps.chain([large]) {
        let image = open(image(machine, Starts::Both, functions));
        let at = addresses(machine, functions);
        let graph = graph(&image, at[number], AnalysisProfile::Current);
        let context = Context::for_profile(profile::current());
        let output = pipeline::run_with(&graph, &context, &NoCallees);
        let text = output.decompilation.text();
        assert_eq!(output.decompilation.status, status, "{text}");
        let refused = status == DecompilationStatus::Partial;
        assert_eq!(text.contains("/* tail call */"), !refused, "{text}");
        assert_eq!(text.contains("__jump_unrecovered("), refused, "{text}");
    }
}

/// A 32-bit stub names its slot by the distance from the table its callers
/// have. There is no slot where they have different ones, or where none is
/// known, and the slot is still the one of the others where one is not known.
#[test]
fn a_32_bit_stub_has_the_slot_its_callers_agree_on() {
    const CALLS: [Function<'static>; 5] = [
        ("first", &[Op::Table, Op::Import("abort"), Op::Return]),
        ("other_file", &[Op::Table, Op::Import("abort"), Op::Return]),
        ("second", &[Op::Table, Op::Import("abort"), Op::Return]),
        ("third", &[Op::Table, Op::Import("puts"), Op::Return]),
        ("last", &[Op::Return]),
    ];
    let machine = Machine::Ppc32;
    let at = addresses(machine, &CALLS);
    let whole = image(machine, Starts::Both, &CALLS);
    let abort = stub_address(machine, "abort", 0);
    let slots = |bytes: Vec<u8>| open(bytes).power_stubs().clone();
    let found = slots(whole.clone());
    // The stub of each table, and that of `puts` for the odd functions.
    assert_eq!(found.len(), 3, "{found:x?}");
    let slot = found[&abort];
    assert_eq!(
        found.values().filter(|&&value| value == slot).count(),
        2,
        "{found:x?}"
    );
    // The low half of the last instruction that sets `r30`.
    let low = |function: usize| at[function] as usize + 18;
    let mut different = whole.clone();
    different[low(2) + 1] ^= 4;
    let file = open(different.clone());
    let found = slots(different);
    assert!(
        !found.contains_key(&abort) && found.len() == 2,
        "{found:x?}"
    );
    // Its callers are partial, and say why. Those of another are not.
    for (function, known) in [(0, false), (1, true), (2, false), (3, true)] {
        let graph = graph(&file, at[function], AnalysisProfile::Current);
        let said = |warning: &String| warning.contains("and its slot is not known");
        assert_ne!(graph.warnings.iter().any(said), known, "{function}");
        assert_eq!(graph.status == AnalysisStatus::Complete, known);
    }
    // `mflr r30` of the second caller becomes `nop`, then that of the first.
    let mut unknown = whole;
    let nop = 0x6000_0000_u32.to_be_bytes();
    unknown[at[2] as usize + 8..][..4].copy_from_slice(&nop);
    assert_eq!(slots(unknown.clone()).get(&abort), Some(&slot));
    unknown[at[0] as usize + 8..][..4].copy_from_slice(&nop);
    assert_eq!(slots(unknown).get(&abort), None);
}

/// The part of a function that a compiler puts behind another one (`f.cold`)
/// computes no table: it has the one of `f`, not that of the code in front of
/// it. Nor does a table count that something else overwrites.
#[test]
fn a_part_without_a_table_says_nothing_about_a_stub() {
    const PARTS: [Function<'static>; 5] = [
        ("first", &[Op::Table, Op::Import("abort"), Op::Return]),
        ("foreign", &[Op::Table, Op::Import("puts"), Op::Return]),
        // Of `first`, whose number is even as well.
        ("first.cold", &[Op::Import("abort")]),
        // li r30,0
        (
            "writes",
            &[
                Op::Table,
                Op::Word(0x3bc0_0000),
                Op::Import("puts"),
                Op::Return,
            ],
        ),
        ("last", &[Op::Return]),
    ];
    let machine = Machine::Ppc32;
    let slot = |index: u64| later_elf::SLOTS as u64 + index * 4;
    let expected = BTreeMap::from([
        (stub_address(machine, "abort", 0), slot(1)),
        (stub_address(machine, "puts", 1), slot(0)),
    ]);
    for says in [
        Starts::Both,
        Starts::Symbols,
        Starts::Unwind,
        Starts::Neither,
    ] {
        let image = open(image(machine, says, &PARTS));
        assert_eq!(image.power_stubs(), &expected, "{says:?}");
    }
}

/// The first traversal runs on behind the call of `abort` into the next
/// function, which itself ends in a call that is cut there. Nothing of that is
/// in the graph, so it has no gap.
#[test]
fn a_call_that_is_not_in_the_graph_leaves_it_complete() {
    const ENDS: [Function<'static>; 3] = [
        ("dies", &[Op::Toc, Op::Table, Op::Import("abort")]),
        ("enters", &[Op::Give(1), Op::Call(2)]),
        ("entered", &[Op::Return]),
    ];
    for machine in MACHINES {
        let at = addresses(machine, &ENDS);
        let image = open(image(machine, Starts::Both, &ENDS));
        let new = graph(&image, at[0], AnalysisProfile::Current);
        assert_eq!(end(&new), at[1], "{machine:?}: {:?}", new.warnings);
        assert_eq!(new.status, AnalysisStatus::Complete, "{machine:?}");
        // The call that is in its graph is the gap it was.
        let next = graph(&image, at[1], AnalysisProfile::Current);
        let cut = |warning: &String| warning.starts_with(FUNCTION_END_WARNING_PREFIX);
        let gap = next.warnings.iter().any(cut);
        assert_eq!(next.status == AnalysisStatus::Partial, gap, "{machine:?}");
        assert!(gap, "{machine:?}: {:?}", next.warnings);
    }
}

/// Clang's code has the distance to the table in a word of its own. A stub of
/// which no caller shows the table has no slot, and its callers are partial.
#[test]
fn a_table_whose_distance_is_in_the_code_names_the_stubs_too() {
    const PARTS: [Function<'static>; 4] = [
        (
            "first",
            &[Op::LoadedTable, Op::Import("puts"), Op::Import("abort")],
        ),
        ("other_file", &[Op::Table, Op::Import("puts"), Op::Return]),
        // Its caller's `r30` is not known.
        ("cold", &[Op::Import("private_import"), Op::Return]),
        ("last", &[Op::Return]),
    ];
    let machine = Machine::Ppc32;
    let at = addresses(machine, &PARTS);
    let stub = |name, number| stub_address(machine, name, number);
    let bytes = image(machine, Starts::Both, &PARTS);
    let opened = open(bytes.clone());
    let found: Vec<u64> = opened.power_stubs().keys().copied().collect();
    assert_eq!(found, [stub("puts", 0), stub("abort", 0), stub("puts", 1)]);
    let graph = |image: &Image, number: usize| {
        let graph = graph(image, at[number], AnalysisProfile::Current);
        let unknown = |warning: &String| warning.contains("its slot is not known");
        let said = graph.warnings.iter().any(unknown);
        (end(&graph), graph.status, said)
    };
    assert_eq!(graph(&opened, 0), (at[1], AnalysisStatus::Complete, false));
    assert_eq!(graph(&opened, 1), (at[2], AnalysisStatus::Complete, false));
    assert_eq!(graph(&opened, 2), (at[3], AnalysisStatus::Partial, true));
    // Code that the loader changes, or the program itself, says nothing.
    let mut patched = bytes.clone();
    later_elf::replace_a_tag(machine, &mut patched, 22, 0);
    let mut writable = bytes;
    // p_flags of the first segment.
    writable[52 + 24 + 3] |= 2;
    for bytes in [patched, writable] {
        let image = open(bytes);
        assert_eq!(image.power_stubs().len(), 1);
        assert!(graph(&image, 0).2);
    }
}

/// Where the tables that name the stubs contradict themselves, a function that
/// calls a stub is partial and says why.
#[test]
fn a_call_of_a_stub_without_a_name_is_said() {
    use crate::decompile::callees::CalleeNames;
    use crate::decompile::pipeline::signature_both_ways;
    let root = std::env::temp_dir().join(format!("zword-later-names-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    // The stubs of RV64 images are read with those of x86-64.
    for machine in MACHINES
        .into_iter()
        .filter(|&other| other != Machine::Riscv64)
    {
        let whole = image(machine, Starts::Both, &FUNCTIONS);
        let at = addresses(machine, &FUNCTIONS);
        let damaged = later_elf::with_two_symbol_tables(machine, whole.clone());
        for (bytes, read) in [(whole, true), (damaged, false)] {
            let path = root.join(format!("{machine:?}-{read}"));
            std::fs::write(&path, bytes).unwrap();
            let image = Image::open(&path).unwrap();
            let reason = image.import_stubs_unread();
            assert_eq!(reason.is_none(), read, "{machine:?} {reason:?}");
            let graph = graph(&image, at[0], AnalysisProfile::Current);
            let stub = stub_address(machine, "puts", 0);
            let said = |warning: &String| {
                warning.contains(&format!("enters the import stub 0x{stub:x}, and "))
                    && warning.contains("two values for its tag 0x6")
            };
            let warnings = &graph.warnings;
            assert_ne!(warnings.iter().any(said), read, "{machine:?} {warnings:?}");
            assert_eq!(
                graph.status == AnalysisStatus::Complete,
                read,
                "{machine:?}"
            );
            let names = CalleeNames::build(&image, Some((&root, &path)));
            let missing = |warning: &String| warning.starts_with("import names are missing: ");
            assert_ne!(names.warnings.iter().any(missing), read, "{machine:?}");
            if read {
                // The functions that call a stub answer their callers too.
                let known = at.iter().filter(|&&entry| {
                    let graph = self::graph(&image, entry, AnalysisProfile::Current);
                    signature_both_ways(&graph, &names).is_some()
                });
                // RV32 has no text to read one from.
                assert_eq!(
                    known.count() > 0,
                    machine != Machine::Riscv32,
                    "{machine:?}"
                );
            }
        }
        // A function that calls none is not touched.
        let image = open(later_elf::with_two_symbol_tables(
            machine,
            image(machine, Starts::Both, &FUNCTIONS),
        ));
        let last = graph(&image, at[7], AnalysisProfile::Current);
        assert_eq!(last.status, AnalysisStatus::Complete, "{machine:?}");
    }
    std::fs::remove_dir_all(&root).unwrap();
}

/// Hundreds of thousands of functions and thousands of segments: none looks at
/// every segment for the descriptor it may be.
#[test]
fn many_functions_and_many_segments_are_read_in_time() {
    const SYMBOLS: usize = 200_000;
    const SEGMENTS: usize = 4_000;
    /// Where the added functions and the other segments are.
    const ADDED: u64 = 0x100_0000;
    const OTHERS: u64 = 0x1000_0000;
    /// The number of the section `.text`.
    const TEXT: usize = 5;
    let machine = Machine::Ppc64;
    let mut bytes = image(machine, Starts::Both, &FUNCTIONS);
    let name = bytes
        .windows(7)
        .position(|window| window == b"\0abort\0")
        .unwrap()
        + 1;
    // The string table is that of the section behind the symbols.
    let half = |bytes: &[u8], at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
    let long = |bytes: &[u8], at: usize| {
        u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap()) as usize
    };
    let sections = long(&bytes, 40);
    let name = name - long(&bytes, sections + 2 * 64 + 24);
    bytes.resize(bytes.len().next_multiple_of(8), 0);
    let symbols = bytes.len();
    bytes.extend_from_slice(&[0; 24]);
    for index in 0..SYMBOLS as u64 {
        // STB_GLOBAL, STT_FUNC, in `.text`.
        bytes.extend((name as u32).to_be_bytes());
        bytes.extend([0x12, 0, 0, TEXT as u8]);
        bytes.extend((ADDED + index * 4).to_be_bytes());
        bytes.extend(4_u64.to_be_bytes());
    }
    let functions = bytes.len();
    for _ in 0..SYMBOLS {
        // blr
        bytes.extend(0x4e80_0020_u32.to_be_bytes());
    }
    let headers = bytes.len();
    let old = long(&bytes, 32);
    let count = usize::from(half(&bytes, 56));
    let rows = bytes[old..old + count * 56].to_vec();
    bytes.extend(rows);
    let mut segment = |place: usize, address: u64, in_file: u64, size: u64| {
        bytes.extend([0, 0, 0, 1, 0, 0, 0, 5]);
        for value in [place as u64, address, address, in_file, size, 8] {
            bytes.extend(value.to_be_bytes());
        }
    };
    let size = 4 * SYMBOLS as u64;
    segment(functions, ADDED, size, size);
    for index in 0..SEGMENTS as u64 {
        segment(0, OTHERS + index * 0x1000, 0, 0x100);
    }
    bytes[32..40].copy_from_slice(&(headers as u64).to_be_bytes());
    let all = (count + 1 + SEGMENTS) as u16;
    bytes[56..58].copy_from_slice(&all.to_be_bytes());
    // sh_addr, sh_offset and sh_size of `.text`, and the last two of the
    // symbols, the first section.
    let mut set = |section: usize, field: usize, value: u64| {
        let at = sections + 64 * section + field;
        bytes[at..at + 8].copy_from_slice(&value.to_be_bytes());
    };
    set(TEXT, 16, ADDED);
    set(TEXT, 24, functions as u64);
    set(TEXT, 32, size);
    set(1, 24, symbols as u64);
    set(1, 32, 24 * (SYMBOLS as u64 + 1));

    let image = open(bytes);
    let started = std::time::Instant::now();
    let names = image.noreturn_code_names();
    assert_eq!(names.len(), SYMBOLS);
    assert!(names.values().all(|name| name == "abort"));
    assert!(image.code_extents().len() >= SYMBOLS);
    let elapsed = started.elapsed();
    assert!(elapsed < std::time::Duration::from_secs(20), "{elapsed:?}");
}

/// A call of the next instruction reads its own address. It ends no path,
/// though nothing behind it returns, and calls nothing. It is a call where a
/// function is declared there.
#[test]
fn a_call_of_the_next_instruction_enters_no_function() {
    const READS: [Function<'static>; 2] = [
        (
            "reads",
            &[
                Op::Toc,
                Op::Table,
                Op::Here,
                Op::Import("puts"),
                Op::Back,
                Op::Import("abort"),
            ],
        ),
        ("last", &[Op::Return]),
    ];
    const ENDS: [Function<'static>; 3] = [
        ("ends", &[Op::Give(1), Op::Call(1)]),
        ("dies", &[Op::Table, Op::Import("abort")]),
        ("last", &[Op::Return]),
    ];
    for machine in MACHINES {
        for says in [Starts::Symbols, Starts::Unwind] {
            let what = format!("{machine:?} {says:?}");
            let at = addresses(machine, &READS);
            let new = graph(
                &open(image(machine, says, &READS)),
                at[0],
                AnalysisProfile::Current,
            );
            assert_eq!(end(&new), at[1], "{what}: {:?}", new.warnings);
            assert_eq!(new.call_targets.len(), 2, "{what}: {:x?}", new.call_targets);

            // The same call with a declared function behind it, on PowerPC
            // `bl .+4`.
            let at = addresses(machine, &ENDS);
            let image = open(image(machine, says, &ENDS));
            let new = graph(&image, at[0], AnalysisProfile::Current);
            assert_eq!(end(&new), at[1], "{what}: {:?}", new.warnings);
            assert_eq!(new.call_targets, [at[1]], "{what}");
            let calls = records(&new).filter(|record| record.flow == "call");
            assert_eq!(calls.count(), 1, "{what}");
            if !machine.is_riscv() {
                let old = graph(&image, at[0], AnalysisProfile::PreOutputs025);
                assert!(old.call_targets.iter().all(|&target| target != at[1]));
            }
        }
    }
}

/// The names a loader that believes every table of `bytes` binds the slots to:
/// that of the symbol whose row is the last to write the slot. None where
/// another row writes a part of it later.
fn bound(machine: Machine, bytes: &[u8]) -> BTreeMap<u64, String> {
    let word = if machine.wide() { 8 } else { 4 };
    let number = |bytes: &[u8]| {
        let next = |value: u64, &byte: &u8| value << 8 | u64::from(byte);
        if machine.big_endian() {
            bytes.iter().fold(0, next)
        } else {
            bytes.iter().rev().fold(0, next)
        }
    };
    let part = |at: usize, size: usize| bytes.get(at..at.checked_add(size)?);
    let field = |at: usize, size: usize| part(at, size).map_or(0, number);
    let (headers, count, size) = if machine.wide() {
        (32, 56, 56)
    } else {
        (28, 44, 32)
    };
    // p_type, p_offset, p_vaddr, p_filesz
    let places = if machine.wide() {
        [0, 8, 16, 32]
    } else {
        [0, 4, 8, 16]
    };
    let first = field(headers, word) as usize;
    let segments: Vec<[u64; 4]> = (0..field(count, 2) as usize)
        .map(|index| {
            let row = first.wrapping_add(index * size);
            places.map(|at| field(row.wrapping_add(at), if at == 0 { 4 } else { word }))
        })
        .collect();
    let read = |address: u64, size: usize| {
        let inside = |row: &&[u64; 4]| {
            let at = address.checked_sub(row[2]);
            row[0] == 1 && at.is_some_and(|at| at.saturating_add(size as u64) <= row[3])
        };
        let row = segments.iter().find(inside)?;
        let at = row[1].checked_add(address - row[2])?;
        part(usize::try_from(at).ok()?, size)
    };
    let Some(dynamic) = segments.iter().find(|row| row[0] == 2) else {
        return BTreeMap::new();
    };
    let mut tags = BTreeMap::new();
    for index in 0..64 {
        let row = dynamic[2].wrapping_add(index * 2 * word as u64);
        let Some(row) = read(row, 2 * word) else {
            break;
        };
        let (tag, value) = row.split_at(word);
        if number(tag) == 0 {
            break;
        }
        tags.insert(number(tag), number(value));
    }
    let tag = |tag| tags.get(&tag).copied().unwrap_or(0);
    let name = |symbol: u64| {
        let size = if machine.wide() { 24 } else { 16 };
        let row = read(
            tag(6).wrapping_add(symbol.wrapping_mul(size)),
            size as usize,
        )?;
        let start = tag(5).wrapping_add(number(&row[..4]));
        let letters = (0..64).map_while(|at| read(start.wrapping_add(at), 1).map(|byte| byte[0]));
        let letters: Vec<u8> = letters.take_while(|&byte| byte != 0).collect();
        String::from_utf8(letters).ok()
    };
    let row_size = 3 * word;
    let mut written = BTreeMap::new();
    let mut names = Vec::new();
    for index in 0..(tag(2) / row_size as u64).min(4096) {
        let Some(row) = read(tag(23).wrapping_add(index * row_size as u64), row_size) else {
            continue;
        };
        let (slot, info) = (number(&row[..word]), number(&row[word..2 * word]));
        let (symbol, kind) = if machine.wide() {
            (info >> 32, info & 0xffff_ffff)
        } else {
            (info >> 8, info & 0xff)
        };
        if kind == 0 {
            continue;
        }
        // A descriptor of ELFv1.
        let size = if machine == Machine::Ppc64 { 24 } else { word };
        for at in 0..size as u64 {
            written.insert(slot.wrapping_add(at), index);
        }
        // Those that write the address of the symbol: GLOB_DAT and JMP_SLOT,
        // or JUMP_SLOT, which has no addend, and the plain words of RISC-V.
        let (jump, plain): (u64, &[u64]) = if machine.is_riscv() {
            (5, &[1, 2])
        } else {
            (0, &[20, 21])
        };
        let plain = kind == jump || plain.contains(&kind) && number(&row[2 * word..]) == 0;
        names.extend(
            name(symbol)
                .filter(|_| plain)
                .map(|name| (index, slot, name)),
        );
    }
    let whole = |index, slot: u64| {
        (0..word as u64).all(|at| written.get(&slot.wrapping_add(at)) == Some(&index))
    };
    names.retain(|&(index, slot, _)| whole(index, slot));
    names
        .into_iter()
        .map(|(_, slot, name)| (slot, name))
        .collect()
}

/// An index or a table that says something else than the code does no harm: a
/// slot has the name the loader finds for it, or none, and a stub its own slot.
#[test]
fn damaged_tables_are_read_within_their_bounds() {
    let named = |image: &Image| -> BTreeMap<u64, String> {
        let slots = image.import_slots().iter();
        let slots = slots.filter_map(|(&slot, import)| {
            let (name, _) = import.name.as_ref()?;
            Some((slot, name.split('@').next()?.to_owned()))
        });
        slots.chain(image.loader_slots().clone()).collect()
    };
    let slots = |image: &Image, machine: Machine| -> Vec<Option<u64>> {
        let _scope = call_cycles::enter(true);
        let isa = InstructionSet::for_image(image).unwrap();
        let stubs = later_elf::IMPORTS
            .iter()
            .flat_map(|import| [0, 1].map(|number| stub_address(machine, import, number)));
        stubs.map(|stub| stub_slot(image, stub, isa)).collect()
    };
    for machine in MACHINES {
        let whole = image(machine, Starts::Both, &FUNCTIONS);
        let at = addresses(machine, &FUNCTIONS);
        let known = open(whole.clone());
        let (architecture, own_slots) = (&known.info.architecture, slots(&known, machine));
        assert_eq!(named(&known).len(), later_elf::IMPORTS.len());
        assert_eq!(named(&known), bound(machine, &whole), "{machine:?}");
        let mut wrong = Vec::new();
        for place in (0x200..0x2800).step_by(7).chain(0..0x200) {
            let mut bytes = whole.clone();
            bytes[place] ^= 0x80 >> (place % 8);
            let truth = bound(machine, &bytes);
            let Ok(image) = Image::open_snapshot_bytes("later.elf".as_ref(), bytes.into()) else {
                continue;
            };
            if image.info.format == "elf" && image.info.architecture == *architecture {
                for (slot, name) in named(&image) {
                    if truth.get(&slot) != Some(&name) {
                        wrong.push(format!("0x{place:x}: 0x{slot:x} {name}"));
                    }
                }
                // The headers can move the code, and the stubs and the
                // functions that call them are code.
                if place >= 0x200 && !(0x800..0x1000).contains(&place) {
                    for (slot, own) in slots(&image, machine).into_iter().zip(&own_slots) {
                        if slot.is_some() && slot != *own {
                            wrong.push(format!("0x{place:x}: stub of {slot:x?}, not {own:x?}"));
                        }
                    }
                }
            }
            image.power_stubs();
            image.elf_slot_definitions();
            image.unwind_cover();
            image.loader_definitions();
            let _ = analyze_function_with_profile(
                &image,
                at[0],
                LIMITS,
                AnalysisProfile::Current,
                None,
            );
        }
        assert!(wrong.is_empty(), "{machine:?}: {wrong:#?}");
    }
}
