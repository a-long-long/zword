use super::super::grown_elf::{CODE, define, grown};
use super::super::later_elf::{Function, MACHINES, Machine, Op, Starts, addresses, image};
use super::super::{AnalysisProfile, AnalysisStatus, Limits, analyze_function_with_profile};
use super::*;

const LIMITS: Limits = Limits {
    max_instructions: 256,
    max_blocks: 64,
};

/// What a call of such a function does in the graph of its caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    /// The path goes on behind it.
    GoesOn,
    /// It ends the path.
    Ends,
    /// It ends the path, and the graph is partial and says why.
    MayReturn,
}

fn open(bytes: Vec<u8>) -> Image {
    Image::open_snapshot_bytes("names.elf".as_ref(), bytes.into()).unwrap()
}

/// What the one call in the function at `caller` does.
fn call(image: &Image, caller: u64, profile: AnalysisProfile) -> Call {
    let graph = analyze_function_with_profile(image, caller, LIMITS, profile, None).unwrap();
    let returns = graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .any(|record| record.flow == "return");
    assert_ne!(graph.noreturn_calls().is_empty(), !returns);
    let says = |warning: &&String| {
        warning.starts_with("the code behind the call at 0x") && warning.ends_with(OPEN)
    };
    let said = graph.warnings.iter().filter(says).count();
    let partial = graph.status == AnalysisStatus::Partial;
    match (returns, said) {
        (true, 0) => Call::GoesOn,
        (false, 0) => {
            // A call through the slot itself has no target in the graph.
            let direct = !graph
                .warnings
                .iter()
                .any(|warning| warning.starts_with("unresolved indirect call"));
            assert!(!(partial && direct), "{:?}", graph.warnings);
            Call::Ends
        }
        (false, 1) => {
            assert!(partial);
            Call::MayReturn
        }
        _ => panic!("{:?}", graph.warnings),
    }
}

#[test]
fn a_program_may_define_some_of_the_names() {
    for name in ["abort", "exit", "quick_exit", "ExitProcess"] {
        assert!(free(name), "{name}");
    }
    for name in [
        "__stack_chk_fail",
        "_Exit",
        "_exit",
        "_ZSt9terminatev",
        "_longjmp",
        "longjmp",
        "runtime.throw",
    ] {
        assert!(!free(name), "{name}");
    }
}

/// The function `name` of a program for `machine` whose code is `code`, as a
/// direct call of it and one through its import stub take it. The functions
/// `helper` and `deep` stand behind it, with the numbers 3 and 4, and `last`,
/// which returns.
fn own(
    machine: Machine,
    name: &'static str,
    code: &'static [Op],
    helper: &'static [Op],
    deep: &'static [Op],
) -> [Call; 2] {
    let through: &[Op] = if name == "abort" {
        &[
            Op::Toc,
            Op::Table,
            Op::Import("abort"),
            Op::Back,
            Op::Return,
        ]
    } else {
        &[Op::Toc, Op::Table, Op::Call(0), Op::Back, Op::Return]
    };
    let functions: [Function; 6] = [
        (name, code),
        (
            "caller",
            &[Op::Toc, Op::Table, Op::Call(0), Op::Back, Op::Return],
        ),
        ("through", through),
        ("helper", helper),
        ("deep", deep),
        ("last", &[Op::Return]),
    ];
    let at = addresses(machine, &functions);
    let file = open(image(machine, Starts::Both, &functions));
    [1, 2].map(|caller| {
        let now = call(&file, at[caller], AnalysisProfile::Current);
        // On these CPUs plans made before 0.2.5 know no stub.
        if name == "abort" && caller == 2 {
            let before = AnalysisProfile::PreOutputs025;
            let before = analyze_function_with_profile(&file, at[2], LIMITS, before, None);
            assert!(before.unwrap().noreturn_calls().is_empty());
        }
        now
    })
}

#[test]
fn a_direct_call_and_one_through_the_stub_ask_the_same_code() {
    const RETURNS: &[Op] = &[Op::Return];
    for machine in MACHINES {
        let word = |riscv: u32, power: u32| {
            let word = if machine.is_riscv() { riscv } else { power };
            // The tests are few, and their code is to be constant.
            &*Box::leak(Box::new(Op::Word(word)))
        };
        let system = *word(0x0000_0073, 0x4400_0002);
        // jalr ra,0(t1) or bctrl
        let through_a_register = *word(0x0003_00e7, 0x4e80_0421);
        // jalr zero,0(t1) or bctr
        let jump = *word(0x0003_0067, 0x4e80_0420);
        let trap = *word(0xc000_1073, 0x7fe0_0008);
        let code = |ops: &[Op]| -> &'static [Op] { Box::leak(ops.to_vec().into_boxed_slice()) };
        let after = |op: Op| code(&[Op::Toc, op, Op::Return]);
        let calls = after(Op::Call(3));
        for (what, name, own_code, helper, deep, expected) in [
            ("returns", "abort", RETURNS, RETURNS, RETURNS, Call::GoesOn),
            (
                "faults",
                "abort",
                code(&[trap]),
                RETURNS,
                RETURNS,
                Call::Ends,
            ),
            (
                "asks the system",
                "abort",
                after(system),
                RETURNS,
                RETURNS,
                Call::MayReturn,
            ),
            // The name `_exit` is the implementation's.
            (
                "asks the system",
                "_exit",
                after(system),
                RETURNS,
                RETURNS,
                Call::Ends,
            ),
            (
                "calls what a register says",
                "abort",
                after(through_a_register),
                RETURNS,
                RETURNS,
                Call::MayReturn,
            ),
            (
                "jumps where a register says",
                "abort",
                code(&[jump]),
                RETURNS,
                RETURNS,
                Call::MayReturn,
            ),
            (
                "calls one that returns",
                "abort",
                calls,
                RETURNS,
                RETURNS,
                Call::GoesOn,
            ),
            (
                "calls one that faults",
                "abort",
                calls,
                code(&[trap]),
                RETURNS,
                Call::Ends,
            ),
            (
                "calls one that asks the system",
                "abort",
                calls,
                after(system),
                RETURNS,
                Call::MayReturn,
            ),
            (
                "jumps to one that returns",
                "abort",
                code(&[Op::Toc, Op::Jump(3)]),
                RETURNS,
                RETURNS,
                Call::GoesOn,
            ),
            (
                "calls two deep",
                "abort",
                calls,
                after(Op::Call(4)),
                RETURNS,
                Call::GoesOn,
            ),
            (
                "calls three deep",
                "abort",
                calls,
                after(Op::Call(4)),
                after(Op::Call(5)),
                Call::MayReturn,
            ),
            (
                "calls one that calls it",
                "abort",
                calls,
                after(Op::Call(0)),
                RETURNS,
                Call::MayReturn,
            ),
        ] {
            let found = own(machine, name, own_code, helper, deep);
            assert_eq!(found, [expected; 2], "{machine:?} {name} {what}");
        }
    }
}

/// `exit` of the fixtures, which is an import there, as a function of the
/// file: its row of the dynamic symbols gets a section and an address.
#[test]
fn x86_64_and_aarch64_ask_it_too() {
    const CALLER: u64 = CODE + 0x40;
    let x64 = include_bytes!("../../tests/fixtures/noreturn/chain-clang-O2.x64");
    let a64 = include_bytes!("../../tests/fixtures/noreturn/chain-clang-O2.a64");
    let words = |words: &[u32]| -> Vec<u8> {
        let bytes = words.iter().flat_map(|word| word.to_le_bytes());
        bytes.collect()
    };
    let x64_call = |to: u64| {
        let distance = (to as i64 - (CALLER as i64 + 5)) as i32;
        let mut code = vec![0xe8];
        code.extend(distance.to_le_bytes());
        // mov eax,5; ret
        code.extend([0xb8, 5, 0, 0, 0, 0xc3]);
        code
    };
    let a64_call = |to: u64| {
        let distance = (to as i64 - CALLER as i64) >> 2;
        // bl; mov w0,#5; ret
        words(&[
            0x9400_0000 | distance as u32 & 0x03ff_ffff,
            0x5280_00a0,
            0xd65f_03c0,
        ])
    };
    // call [rip+slot]; mov eax,5; ret
    let slot = |slot: u64| {
        let mut code = vec![0xff, 0x15];
        code.extend(((slot as i64 - (CALLER as i64 + 6)) as i32).to_le_bytes());
        code.extend([0xb8, 5, 0, 0, 0, 0xc3]);
        code
    };
    let x64_callers = [x64_call(CODE), x64_call(0x1030), slot(0x4010)];
    let a64_callers = [a64_call(CODE), a64_call(0x10610)];
    for (file, row, callers, codes) in [
        (
            &x64[..],
            0x310,
            &x64_callers[..],
            [
                // ret
                (vec![0xc3], Call::GoesOn),
                // mov eax,1; syscall; ret
                (vec![0xb8, 1, 0, 0, 0, 0x0f, 5, 0xc3], Call::MayReturn),
                // call rax; ret
                (vec![0xff, 0xd0, 0xc3], Call::MayReturn),
                // ud2
                (vec![0x0f, 0x0b], Call::Ends),
            ],
        ),
        (
            &a64[..],
            0x2a8,
            &a64_callers[..],
            [
                (words(&[0xd65f_03c0]), Call::GoesOn),
                // mov x8,#64; svc #0; ret
                (
                    words(&[0xd280_0808, 0xd400_0001, 0xd65f_03c0]),
                    Call::MayReturn,
                ),
                // blr x9; ret
                (words(&[0xd63f_0120, 0xd65f_03c0]), Call::MayReturn),
                // udf #0
                (words(&[0]), Call::Ends),
            ],
        ),
    ] {
        for (code, expected) in codes {
            for (number, caller) in callers.iter().enumerate() {
                let mut code = code.clone();
                code.resize(0x40, 0xcc);
                code.extend(caller);
                let mut bytes = grown(file.to_vec(), &code);
                define(&mut bytes, row, CODE);
                let image = open(bytes);
                let what = format!("{row:x} {number}");
                let current = AnalysisProfile::Current;
                assert_eq!(call(&image, CALLER, current), expected, "{what}");
                // The name alone counted before 0.2.5.
                let before = AnalysisProfile::PreOutputs025;
                assert_eq!(call(&image, CALLER, before), Call::Ends, "{what}");
            }
        }
    }
}
