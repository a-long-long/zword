//! Which argument registers a call takes, where only the code of the caller
//! says so (the 0.2.5 outputs): not the register the call goes through
//! (`calls::called_through`), and not one that may hold a temporary
//! (`calls::settled_arguments`).

use super::DecompilationStatus;
use super::calls::{
    Callee, CalleeSource, NoCallees, Prototype, Source, UsedReads, called_through, jumps_through,
};
use super::confidence::Confidence;
use super::pipeline::{self, Context};
use super::profile::{self, SemanticProfile};
use super::stack_arguments::StackReads;
use super::tail_paths_tests::{graph_of, name_tail_jumps};
use crate::analysis::FunctionGraph;
use crate::ir::{CallConvention, Effect, lift_function_for_profile};

/// One block at 0x1000: the bytes of each instruction in hex, and its flow.
fn body(format: &str, architecture: &str, code: &[(&str, &'static str)]) -> FunctionGraph {
    // A call through a register goes on behind itself, as any call does.
    let mut next = 0x1000;
    let behind: Vec<[u64; 1]> = code
        .iter()
        .map(|(bytes, _)| {
            next += bytes.len() as u64 / 2;
            [next]
        })
        .collect();
    let code: Vec<_> = code
        .iter()
        .zip(&behind)
        .map(|(&(bytes, flow), behind)| {
            let calls = flow.ends_with("call");
            (bytes, flow, if calls { &behind[..] } else { &[] })
        })
        .collect();
    let mut graph = graph_of(format, architecture, &[(0x1000, &code)]);
    if architecture == "arm" {
        graph.arm_mode = Some(crate::arm32::ArmMode::Arm);
    }
    graph
}

fn text(graph: &FunctionGraph, dispatcher: &'static SemanticProfile) -> String {
    text_with(graph, dispatcher, &NoCallees)
}

fn text_with(
    graph: &FunctionGraph,
    dispatcher: &'static SemanticProfile,
    callees: &dyn CalleeSource,
) -> String {
    pipeline::run_with(graph, &Context::for_profile(dispatcher), callees)
        .decompilation
        .text()
}

/// The arguments of the one call through a variable in `text`.
fn arguments(text: &str) -> &str {
    let (_, rest) = text
        .split_once("(*)())")
        .unwrap_or_else(|| panic!("{text}"));
    let (_, rest) = rest.split_once(")(").unwrap_or_else(|| panic!("{text}"));
    let (list, _) = rest
        .split_once(") /* arguments inferred")
        .or_else(|| rest.split_once(';'))
        .unwrap_or_else(|| panic!("{text}"));
    list
}

/// The settled arguments of that call, and those marked as ones the callee
/// may not take.
fn listed(text: &str) -> (Vec<&str>, Vec<&str>) {
    split(arguments(text))
}

/// The same of the one call of the function at 0x2000.
fn passed(text: &str) -> (Vec<&str>, Vec<&str>) {
    let (_, rest) = text
        .split_once("sub_2000(")
        .unwrap_or_else(|| panic!("{text}"));
    split(rest.split_once(')').unwrap().0)
}

/// The same where an argument may be a cast.
fn inferred(text: &str) -> (Vec<&str>, Vec<&str>) {
    let (_, rest) = text
        .split_once("sub_2000(")
        .unwrap_or_else(|| panic!("{text}"));
    split(rest.split_once(") /* arguments inferred").unwrap().0)
}

fn split(arguments: &str) -> (Vec<&str>, Vec<&str>) {
    let (marked, settled): (Vec<&str>, Vec<&str>) = arguments
        .split(", ")
        .filter(|argument| !argument.is_empty() && *argument != "/* unknown arguments */")
        .partition(|argument| argument.starts_with("/*?*/ "));
    let marked = marked
        .iter()
        .map(|argument| argument.trim_start_matches("/*?*/ "))
        .collect();
    (settled, marked)
}

/// The settled parameters in the header of `text`.
fn parameters(text: &str) -> String {
    header(text).0.join(", ")
}

/// Those, and the registers of the ones it marks.
fn header(text: &str) -> (Vec<&str>, Vec<&str>) {
    let (_, rest) = text.split_once("sub_1000(").unwrap();
    let (settled, marked) = split(rest.split_once(") {").unwrap().0);
    let name = |parameter: &&str| parameter.rfind([' ', '*']).map_or(0, |at| at + 1);
    let marked = marked.iter().map(|parameter| &parameter[name(parameter)..]);
    (settled, marked.collect())
}

/// `return p->table->get(p->state)` in the last instruction, or a call: the
/// pointer is in the register of an argument the source does not pass. A
/// register in front of it that the function never wrote may be one it hands
/// on: it is shown, marked, and makes no parameter.
#[test]
fn the_register_a_call_goes_through_is_no_argument() {
    for (format, architecture, code, passed, untouched) in [
        // ldr r3, [r0]; ldr r0, [r0, #4]; ldr r3, [r3, #0x18]; bx r3
        (
            "elf",
            "arm",
            &[
                ("003090e5", "next"),
                ("040090e5", "next"),
                ("183093e5", "next"),
                ("13ff2fe1", "indirect_branch"),
            ][..],
            1,
            &["arm_r1", "arm_r2"][..],
        ),
        // push {r4, lr}; ldr r3, [r0]; mov r1, #7; blx r3; pop {r4, pc}
        (
            "elf",
            "arm",
            &[
                ("10402de9", "next"),
                ("003090e5", "next"),
                ("0710a0e3", "next"),
                ("33ff2fe1", "indirect_call"),
                ("1080bde8", "return"),
            ],
            2,
            &["arm_r2"],
        ),
        // ldr x3, [x0]; mov w1, #5; br x3
        (
            "elf",
            "aarch64",
            &[
                ("030040f9", "next"),
                ("a1008052", "next"),
                ("60001fd6", "indirect_branch"),
            ],
            2,
            &["x2"],
        ),
        // ld a5, 0(a0); li a1, 3; jr a5
        (
            "elf",
            "riscv64",
            &[
                ("83370500", "next"),
                ("93053000", "next"),
                ("67800700", "indirect_branch"),
            ],
            2,
            &["a2", "a3", "a4"],
        ),
        // mov rcx, [rdi]; mov esi, 5; jmp rcx
        (
            "elf",
            "x86_64",
            &[
                ("488b0f", "next"),
                ("be05000000", "next"),
                ("ffe1", "indirect_branch"),
            ],
            2,
            &["rdx"],
        ),
        // mov r9, [rcx]; mov edx, 5; jmp r9
        (
            "pe",
            "x86_64",
            &[
                ("4c8b09", "next"),
                ("ba05000000", "next"),
                ("41ffe1", "indirect_branch"),
            ],
            2,
            &["r8"],
        ),
    ] {
        let body = body(format, architecture, code);
        let now = text(&body, profile::current());
        let (settled, marked) = listed(&now);
        assert_eq!(settled.len(), passed, "{architecture}: {now}");
        assert_eq!(marked, untouched, "{architecture}: {now}");
        let before = text(&body, profile::before_outputs_025());
        for register in untouched {
            assert!(
                !parameters(&now).contains(register),
                "{architecture}: {now}"
            );
            // Text of a plan of 0.2.4 keeps what it said, but for the jump
            // it did not model.
            assert!(
                parameters(&before).contains(register) || before.contains("__opaque("),
                "{architecture}: {before}"
            );
        }
        assert!(!before.contains("/*?*/"), "{architecture}: {before}");
    }
}

/// `fn(b)` in `f(fn, b)`: B goes into the first argument register, and the
/// second one still holds it when the call goes through a later one. It may
/// not be an argument there, but it is one, and so it is a parameter.
#[test]
fn a_parameter_passed_in_front_of_its_own_register_stays_one() {
    for (format, architecture, code, untouched, declared) in [
        // mov x2, x0; mov x0, x1; br x2
        (
            "elf",
            "aarch64",
            &[
                ("e20300aa", "next"),
                ("e00301aa", "next"),
                ("40001fd6", "indirect_branch"),
            ][..],
            &["x1"][..],
            ["x0", "x1"],
        ),
        // stp x29, x30, [sp, #-16]!; mov x2, x0; mov x0, x1; blr x2; ldp; ret
        (
            "elf",
            "aarch64",
            &[
                ("fd7bbfa9", "next"),
                ("e20300aa", "next"),
                ("e00301aa", "next"),
                ("40003fd6", "indirect_call"),
                ("fd7bc1a8", "next"),
                ("c0035fd6", "return"),
            ],
            &["x1"],
            ["x0", "x1"],
        ),
        // mov r3, r0; mov r0, r1; bx r3
        (
            "elf",
            "arm",
            &[
                ("0030a0e1", "next"),
                ("0100a0e1", "next"),
                ("13ff2fe1", "indirect_branch"),
            ],
            &["arm_r1", "arm_r2"],
            ["arm_r0", "arm_r1"],
        ),
        // push {r4, lr}; mov r3, r0; mov r0, r1; blx r3; pop {r4, pc}
        (
            "elf",
            "arm",
            &[
                ("10402de9", "next"),
                ("0030a0e1", "next"),
                ("0100a0e1", "next"),
                ("33ff2fe1", "indirect_call"),
                ("1080bde8", "return"),
            ],
            &["arm_r1", "arm_r2"],
            ["arm_r0", "arm_r1"],
        ),
        // mv a5, a0; mv a0, a1; jr a5
        (
            "elf",
            "riscv64",
            &[
                ("aa87", "next"),
                ("2e85", "next"),
                ("67800700", "indirect_branch"),
            ],
            &["a1", "a2", "a3", "a4"],
            ["a0", "a1"],
        ),
        // mov rdx, [rdi]; mov rdi, rsi; jmp rdx
        (
            "elf",
            "x86_64",
            &[
                ("488b17", "next"),
                ("4889f7", "next"),
                ("ffe2", "indirect_branch"),
            ],
            &["rsi"],
            ["rdi", "rsi"],
        ),
        // mov r8, [rcx]; mov rcx, rdx; jmp r8
        (
            "pe",
            "x86_64",
            &[
                ("4c8b01", "next"),
                ("4889d1", "next"),
                ("41ffe0", "indirect_branch"),
            ],
            &["rdx"],
            ["rcx", "rdx"],
        ),
    ] {
        let now = text(&body(format, architecture, code), profile::current());
        let (settled, marked) = listed(&now);
        assert_eq!(settled, [declared[1]], "{architecture}: {now}");
        assert_eq!(marked, untouched, "{architecture}: {now}");
        let names: Vec<&str> = header(&now)
            .0
            .iter()
            .filter_map(|parameter| parameter.rsplit([' ', '*']).next())
            .collect();
        assert_eq!(names, declared, "{architecture}: {now}");
    }
}

/// With branch protection a tail call jumps through X16 or X17: the pointer
/// goes there from the register it was in, and that one is no argument.
#[test]
fn a_jump_through_x16_goes_through_the_register_it_was_copied_from() {
    let shown =
        |code: &[(&str, &'static str)]| text(&body("elf", "aarch64", code), profile::current());
    // mov x2, x0; mov x0, x1
    const MOVED: [(&str, &str); 2] = [("e20300aa", "next"), ("e00301aa", "next")];
    // br x2
    let plain = shown(&[&MOVED[..], &[("40001fd6", "indirect_branch")]].concat());
    // mov x16, x2; br x16
    let copy = ("f00302aa", "next");
    let jump = ("00021fd6", "indirect_branch");
    assert_eq!(shown(&[&MOVED[..], &[copy, jump]].concat()), plain);
    // mov x17, x2; br x17
    let other = [("f10302aa", "next"), ("20021fd6", "indirect_branch")];
    assert_eq!(shown(&[&MOVED[..], &other].concat()), plain);
    // mov x16, x2; mov w2, #5; br x16: X2 is an argument again.
    let set = shown(&[&MOVED[..], &[copy, ("a2008052", "next"), jump]].concat());
    assert_eq!(arguments(&set), "x1, x1, 5", "{set}");
    // ldr x16, [x0]; mov x0, x1; br x16: the pointer was in no other one.
    let loaded = shown(&[("100040f9", "next"), MOVED[1], jump]);
    assert_eq!(arguments(&loaded), "x1", "{loaded}");
}

/// The settled arguments are the same whichever register the compiler puts
/// the pointer into: here RAX, which passes no argument, and RCX. Only RCX
/// says something about the registers in front of it that the function never
/// wrote: they may be arguments, and neither makes a parameter of them.
#[test]
fn the_choice_of_the_pointers_register_does_not_show() {
    let through =
        |load: &'static str, jump: &'static str, first: &[(&'static str, &'static str)]| {
            let mut code = first.to_vec();
            code.extend([(load, "next"), (jump, "indirect_branch")]);
            text(&body("elf", "x86_64", &code), profile::current())
        };
    // Nothing set; edi set; edi and edx set, with rsi as it was received.
    for (first, settled, marked) in [
        (&[][..], &[][..], &["rdi", "rsi", "rdx"][..]),
        (&[("bf01000000", "next")], &["1"], &["rsi", "rdx"]),
        (
            &[("bf01000000", "next"), ("ba03000000", "next")],
            &["1", "rsi", "3"],
            &[],
        ),
    ] {
        // mov rax, [0x4000]; jmp rax, and with rcx
        let plain = through("488b042500400000", "ffe0", first);
        let argument = through("488b0c2500400000", "ffe1", first);
        assert_eq!(listed(&argument), (settled.to_vec(), marked.to_vec()));
        if settled.is_empty() {
            assert!(!plain.contains("rdi"), "{plain}");
        } else {
            assert_eq!(listed(&plain), (settled.to_vec(), Vec::new()));
        }
        assert_eq!(parameters(&plain), parameters(&argument));
    }
}

/// Four functions as Clang 20 compiles them for RV64GC at -O2; what the
/// source passes stands beside each. The pointer is in A0, A1 or A2.
#[test]
fn what_clang_compiles_for_risc_v_reads_as_its_source() {
    // addi sp, sp, -16; sd ra, 8(sp)
    const ENTER: [(&str, &str); 2] = [("4111", "next"), ("06e4", "next")];
    // addi a0, a0, 1; ld ra, 8(sp); addi sp, sp, 16; ret
    const LEAVE: [(&str, &str); 4] = [
        ("0505", "next"),
        ("a260", "next"),
        ("4101", "next"),
        ("8280", "return"),
    ];
    let run = |middle: &[(&'static str, &'static str)]| {
        let code = [&ENTER[..], middle, &LEAVE[..]].concat();
        text(&body("elf", "riscv64", &code), profile::current())
    };
    // `o->ops->get(o->state) + 1`: ld a1, 0(a0); ld a0, 8(a0);
    // ld a1, 0(a1); jalr a1
    let now = run(&[
        ("0c61", "next"),
        ("0865", "next"),
        ("8c61", "next"),
        ("8295", "indirect_call"),
    ]);
    let (settled, marked) = listed(&now);
    assert_eq!((settled.len(), marked.len()), (1, 0), "{now}");
    assert!(!parameters(&now).contains(','), "{now}");
    // `o->ops->get2(o->state, x) + 1`: ld a2, 0(a0); ld a0, 8(a0);
    // ld a2, 8(a2); jalr a2. X stays in A1.
    let now = run(&[
        ("1061", "next"),
        ("0865", "next"),
        ("1066", "next"),
        ("0296", "indirect_call"),
    ]);
    let (settled, marked) = listed(&now);
    assert_eq!((settled.len(), marked), (1, vec!["a1"]), "{now}");
    assert!(!parameters(&now).contains(','), "{now}");
    // `cb(a, b) + 1` with the pointer as the third parameter: jalr a2
    let now = run(&[("0296", "indirect_call")]);
    let (settled, marked) = listed(&now);
    assert_eq!((settled.len(), marked), (0, vec!["a0", "a1"]), "{now}");
    assert_eq!(parameters(&now).split(", ").count(), 3, "{now}");
    // `o->ops->none()`: ld a0, 0(a0); ld a0, 16(a0); jalr a0
    let now = run(&[
        ("0861", "next"),
        ("0869", "next"),
        ("0295", "indirect_call"),
    ]);
    assert!(now.contains(")(/* unknown arguments */)"), "{now}");
    assert!(!parameters(&now).contains(','), "{now}");
}

/// `q(f, a)` with a word and a double under AAPCS32: R0, then R2:R3, and R1
/// is the gap between them, where the compiler puts the pointer. The gap is
/// no argument, and what follows it may be.
#[test]
fn a_pointer_in_the_gap_before_an_aligned_argument_leaves_what_follows() {
    // ldr r1, [r0]; ldr r0, [r0, #4]; bx r1
    const HAND_ON: [(&str, &str); 3] = [
        ("001090e5", "next"),
        ("040090e5", "next"),
        ("11ff2fe1", "indirect_branch"),
    ];
    // The double as it was received.
    let now = text(&body("elf", "arm", &HAND_ON), profile::current());
    let (settled, marked) = listed(&now);
    assert_eq!(settled.len(), 1, "{now}");
    assert_eq!(marked, ["arm_r2", "arm_r3"], "{now}");
    assert!(!parameters(&now).contains("arm_r2"), "{now}");
    // mov r2, #5; mov r3, #6: a value of the function's own.
    let mut set = vec![("0520a0e3", "next"), ("0630a0e3", "next")];
    set.extend(HAND_ON);
    let now = text(&body("elf", "arm", &set), profile::current());
    let (settled, marked) = listed(&now);
    assert_eq!(settled.len(), 1, "{now}");
    assert_eq!(marked, ["5", "6"], "{now}");
    // push {r4, lr}; sub sp, sp, #8; str r2, [sp]; str r3, [sp, #4];
    // ldr r1, [r0]; blx r1; add sp, sp, #8; pop {r4, pc}: a second double
    // follows on the stack.
    let stack = [
        ("10402de9", "next"),
        ("08d04de2", "next"),
        ("00208de5", "next"),
        ("04308de5", "next"),
        ("001090e5", "next"),
        ("31ff2fe1", "indirect_call"),
        ("08d08de2", "next"),
        ("1080bde8", "return"),
    ];
    let now = text(&body("elf", "arm", &stack), profile::current());
    let (settled, marked) = listed(&now);
    assert_eq!(settled.len() + marked.len(), 5, "{now}");
    assert!(!marked.contains(&"arm_r1"), "{now}");
    // push {r4, lr}; mov r4, r0; bl 0x2000; ldr r1, [r4]; mov r0, r4;
    // blx r1; pop {r4, pc}: the first call leaves nothing in R2 and R3.
    let after = [
        ("10402de9", "next"),
        ("0040a0e1", "next"),
        ("fc0300eb", "call"),
        ("001094e5", "next"),
        ("0400a0e1", "next"),
        ("31ff2fe1", "indirect_call"),
        ("1080bde8", "return"),
    ];
    let now = text(&body("elf", "arm", &after), profile::current());
    let (settled, marked) = listed(&now);
    assert_eq!((settled.len(), marked.len()), (1, 0), "{now}");
    // mov w2, #5; mov w3, #6; ldr x1, [x0]; br x1: AArch64 has no gaps.
    let a64 = [
        ("a2008052", "next"),
        ("c3008052", "next"),
        ("010040f9", "next"),
        ("20001fd6", "indirect_branch"),
    ];
    let now = text(&body("elf", "aarch64", &a64), profile::current());
    let (settled, marked) = listed(&now);
    assert_eq!((settled.len(), marked), (0, vec!["x0"]), "{now}");
}

/// A pointer that is handed over as well is an argument where it is handed
/// over: `return p->get(p->get)`.
#[test]
fn a_pointer_that_is_passed_on_is_an_argument() {
    // mov rax, [rdi]; mov rdi, rax; jmp rax
    let code = [
        ("488b07", "next"),
        ("4889c7", "next"),
        ("ffe0", "indirect_branch"),
    ];
    let shown = text(&body("elf", "x86_64", &code), profile::current());
    assert!(!arguments(&shown).is_empty(), "{shown}");
    // ldr r3, [r0]; mov r0, r3; bx r3
    let code = [
        ("003090e5", "next"),
        ("0300a0e1", "next"),
        ("13ff2fe1", "indirect_branch"),
    ];
    // R1 and R2 lie between the argument and the pointer, untouched.
    let shown = text(&body("elf", "arm", &code), profile::current());
    assert_eq!(
        arguments(&shown),
        "v1, /*?*/ arm_r1, /*?*/ arm_r2",
        "{shown}"
    );
    assert_eq!(parameters(&shown), "uint32_t arm_r0", "{shown}");
}

/// A declaration settles the count. It may take the register the call goes
/// through (`hook(1, hook)`), or end before it; nothing is marked.
#[test]
fn a_declaration_settles_the_count() {
    struct Declared(u8);
    impl CalleeSource for Declared {
        fn name(&self, _: u64) -> Option<String> {
            None
        }

        fn slot_name(&self, slot: u64) -> Option<String> {
            (slot == 0x3000).then(|| "hook".to_owned())
        }

        fn prototype(&self, callee: &Callee<'_>) -> Option<Prototype> {
            matches!(callee, Callee::Slot(0x3000)).then_some(Prototype {
                parameters: self.0,
                variadic: false,
                row: 4,
            })
        }
    }
    // mov rsi, [rip + 0x1ff9]; mov edi, 1; call rsi; ret
    let code = [
        ("488b35f91f0000", "next"),
        ("bf01000000", "next"),
        ("ffd6", "indirect_call"),
        ("c3", "return"),
    ];
    let graph = body("elf", "x86_64", &code);
    for declared in [1, 2] {
        let output = pipeline::run_with(
            &graph,
            &Context::for_profile(profile::current()),
            &Declared(declared),
        );
        let shown = output.decompilation.text();
        let calls = &output.emitted.as_ref().unwrap().calls.calls;
        assert_eq!(calls.len(), 1, "{shown}");
        assert_eq!(calls[0].arity, Source::Prototype, "{shown}");
        assert_eq!(calls[0].args.len(), usize::from(declared), "{shown}");
        assert!(
            calls[0]
                .args
                .iter()
                .all(|arg| arg.confidence == Confidence::High),
            "{shown}"
        );
    }
}

/// Only a whole register counts: a pointer read from memory leaves every
/// argument register to the arguments.
#[test]
fn a_pointer_in_memory_is_in_no_register() {
    let find_in = |graph: FunctionGraph| {
        let profile = profile::for_graph(profile::current(), &graph);
        let ir = lift_function_for_profile(&graph, profile);
        let jumps = jumps_through(&ir);
        let mut found = Vec::new();
        for instruction in ir.blocks.iter().flat_map(|block| &block.instructions) {
            for effect in &instruction.effects {
                let (Effect::Call { target }
                | Effect::AbiCall { target, .. }
                | Effect::Branch { target, .. }) = effect
                else {
                    continue;
                };
                let register = called_through(target, || &[]);
                if matches!(effect, Effect::Branch { .. }) {
                    assert_eq!(jumps.get(&instruction.address), register);
                }
                found.extend(register.map(|register| (instruction.address, register.to_string())));
            }
        }
        found
    };
    let find = |format: &str, architecture: &str, code: &[(&str, &'static str)]| {
        find_in(body(format, architecture, code))
    };
    // call [rdi + 8]; ret
    let memory = [("ff5708", "indirect_call"), ("c3", "return")];
    assert_eq!(find("elf", "x86_64", &memory), []);
    // call rdx; jmp rsi
    let registers = [("ffd2", "indirect_call"), ("ffe6", "indirect_branch")];
    let expected = [(0x1000, "rdx".to_owned()), (0x1002, "rsi".to_owned())];
    assert_eq!(find("elf", "x86_64", &registers), expected);
    // jalr a5; jr a5: `jalr` clears bit 0 of what the register holds
    let masked = [
        ("e7800700", "indirect_call"),
        ("67800700", "indirect_branch"),
    ];
    let expected = [(0x1000, "a5".to_owned()), (0x1004, "a5".to_owned())];
    assert_eq!(find("elf", "riscv64", &masked), expected);
    // jr 8(a5): the target is not what the register holds
    let behind = [("67808700", "indirect_branch")];
    assert_eq!(find("elf", "riscv64", &behind), []);
    // cmp r0, #0; bx r3; bx lr: a jump whose block has a successor
    let arm = |jump: &'static str| {
        let mut graph = graph_of(
            "elf",
            "arm",
            &[
                (
                    0x1000,
                    &[
                        ("000050e3", "next", &[0x1004]),
                        (jump, "indirect_branch", &[0x1008]),
                    ],
                ),
                (0x1008, &[("1eff2fe1", "return", &[])]),
            ],
        );
        graph.arm_mode = Some(crate::arm32::ArmMode::Arm);
        find_in(graph)
    };
    assert_eq!(arm("13ff2fe1"), [(0x1004, "arm_r3".to_owned())]);
    // bxne r3 is no jump of the IR. Where it becomes one, both ways of asking
    // have to agree on it.
    arm("13ff2f11");
}

/// What the code of the callee at 0x2000 says about its arguments: the
/// registers it reads and no others, those it reads as far as it was
/// followed, or those it reads at least, and which of these it only stores as
/// received, moves for a call or hands on through a pointer, and which others it
/// pushes where a call may take them. The function at 0x3000 is `helper`.
#[derive(Default)]
struct Reads {
    exact: Option<u32>,
    all: Option<u32>,
    least: Option<u32>,
    kept: u32,
    moved: u32,
    through: u32,
    open: u32,
    /// What it reads, asked behind a stub: [`Self::least`] says nothing.
    behind: u32,
    /// The parameters of the function that calls it.
    signature: u8,
    /// The words of its arguments on the stack that it reads.
    stack: u32,
    helper: Option<&'static str>,
}

impl CalleeSource for Reads {
    fn name(&self, address: u64) -> Option<String> {
        let helper = self.helper.filter(|_| address == 0x3000);
        helper.map(str::to_owned)
    }

    fn used_reads(&self, address: u64, _: CallConvention) -> Option<UsedReads> {
        let known = self.all.or(self.least);
        let known = known.or((self.behind != 0).then_some(self.behind));
        let registers = known.filter(|_| address == 0x2000)?;
        Some(UsedReads {
            registers,
            used: registers & !self.kept,
            moved: self.moved,
            through: self.through,
            open: self.open,
        })
    }

    fn stack_argument_reads(&self, address: u64, _: CallConvention) -> Option<StackReads> {
        (address == 0x2000).then_some(StackReads {
            registers: self.least.unwrap_or(0),
            slots: self.stack,
        })
    }

    fn forwarding_prototype(&self, _: u64, _: Option<u64>) -> Option<Prototype> {
        (self.signature != 0).then_some(Prototype {
            parameters: self.signature,
            variadic: false,
            row: 1,
        })
    }

    fn argument_reads(&self, address: u64, _: CallConvention) -> Option<u32> {
        let reads = self.least.map(|least| least | self.open);
        reads.filter(|_| address == 0x2000)
    }

    fn closed_argument_reads(&self, address: u64, _: CallConvention) -> Option<u32> {
        self.all.filter(|_| address == 0x2000)
    }

    fn argument_reads_at_most(&self, address: u64, _: CallConvention) -> Option<u32> {
        self.exact.filter(|_| address == 0x2000)
    }
}

/// `f(*p->next)` without optimization: the second argument register holds
/// the pointer on the way. Every register is written, so only the code of
/// the callee says that it takes one argument, and only where nothing else
/// can read a register that code leaves out.
#[test]
fn a_register_the_function_used_itself_is_dropped_where_the_callee_does_not_read_it() {
    for (architecture, code) in [
        // mov rsi, [rdi]; mov eax, [rsi]; mov edi, eax; call 0x2000; ret
        (
            "x86_64",
            &[
                ("488b37", "next"),
                ("8b06", "next"),
                ("89c7", "next"),
                ("e8f40f0000", "call"),
                ("c3", "return"),
            ][..],
        ),
        // stp x29, x30, [sp, #-16]!; ldr x1, [x0]; ldr w0, [x1];
        // bl 0x2000; ldp x29, x30, [sp], #16; ret
        (
            "aarch64",
            &[
                ("fd7bbfa9", "next"),
                ("010040f9", "next"),
                ("200040b9", "next"),
                ("fd030094", "call"),
                ("fd7bc1a8", "next"),
                ("c0035fd6", "return"),
            ],
        ),
    ] {
        let graph = body("elf", architecture, code);
        let run = |reads: Reads| text_with(&graph, profile::current(), &reads);
        let exact = |mask| {
            run(Reads {
                exact: Some(mask),
                ..Reads::default()
            })
        };
        // Without a word of the callee both are shown as arguments. Where
        // its code shows a read of the first alone, and leaves open what
        // else it hands on, the second is marked.
        for (least, expected) in [
            (None, (2, 0)),
            (Some(0), (2, 0)),
            (Some(0b1), (1, 1)),
            (Some(0b11), (2, 0)),
        ] {
            let now = run(Reads {
                least,
                ..Reads::default()
            });
            let (settled, marked) = passed(&now);
            assert_eq!((settled.len(), marked.len()), expected, "{now}");
        }
        // It reads the first alone; both; or neither: the first was set for
        // the call and for nothing else, and stays.
        for (mask, count) in [(0b1, 1), (0b11, 2), (0, 1), (0b1111, 2)] {
            let now = exact(mask);
            let (settled, marked) = passed(&now);
            assert_eq!((settled.len(), marked.len()), (count, 0), "{mask:b} {now}");
        }
        // A plan of an earlier release asks nothing.
        let reads = Reads {
            exact: Some(1),
            ..Reads::default()
        };
        let before = text_with(&graph, profile::before_outputs_025(), &reads);
        assert_eq!(passed(&before).0.len(), 2, "{before}");
    }
}

/// `g(); return *p->next` where the pointer is in the first argument
/// register: a callee that reads none takes none, and the call says so. It
/// is not a call whose arguments are unknown.
#[test]
fn a_callee_that_reads_nothing_takes_nothing() {
    // mov rdi, [rdi]; mov eax, [rdi]; mov [rip + 0x2000], eax; call 0x2000;
    // ret
    let code = [
        ("488b3f", "next"),
        ("8b07", "next"),
        ("890500200000", "next"),
        ("e8f00f0000", "call"),
        ("c3", "return"),
    ];
    let graph = body("elf", "x86_64", &code);
    let run = |exact| {
        text_with(
            &graph,
            profile::current(),
            &Reads {
                exact,
                ..Reads::default()
            },
        )
    };
    assert_eq!(passed(&run(None)).0.len(), 1);
    let now = run(Some(0));
    assert!(now.contains("sub_2000()"), "{now}");
}

/// `sum += exp(x)` under the hard-float convention: the compiler zeroes a
/// double through R2 and R3 in front of a call that takes D0 alone. The two
/// hold what the function needed itself, so nothing says that it hands R0
/// and R1 on, and they are no parameters of it.
#[test]
fn a_temporary_in_an_argument_register_is_no_evidence_of_arguments() {
    // push {r11, lr}; sub sp, sp, #16
    const ENTER: [(&str, &str); 2] = [("00482de9", "next"), ("10d04de2", "next")];
    // mov r2, #0; mov r3, #0
    const ZERO: [(&str, &str); 2] = [("0020a0e3", "next"), ("0030a0e3", "next")];
    // str r2, [sp, #8]; str r3, [sp, #12]
    const STORE: [(&str, &str); 2] = [("08208de5", "next"), ("0c308de5", "next")];
    // bl 0x2000; add sp, sp, #16; pop {r11, pc}
    const CALL: [(&str, &str); 3] = [
        ("f80300eb", "call"),
        ("10d08de2", "next"),
        ("0088bde8", "return"),
    ];
    let graph = body("elf", "arm", &[&ENTER[..], &ZERO, &STORE, &CALL].concat());
    let run = |reads: Reads| text_with(&graph, profile::current(), &reads);
    let now = run(Reads::default());
    let all = vec!["arm_r0", "arm_r1", "0", "0"];
    assert_eq!(passed(&now), (Vec::new(), all.clone()), "{now}");
    assert_eq!(parameters(&now), "", "{now}");
    let before = text(&graph, profile::before_outputs_025());
    assert_eq!(passed(&before), (all.clone(), Vec::new()), "{before}");
    assert_eq!(parameters(&before).split(", ").count(), 2, "{before}");

    // The callee's code settles it where it can be read: it takes three, it
    // takes none, or it takes R0 and perhaps more.
    let three = run(Reads {
        all: Some(0b111),
        ..Reads::default()
    });
    assert_eq!(passed(&three), (all[..3].to_vec(), Vec::new()), "{three}");
    assert_eq!(parameters(&three).split(", ").count(), 2, "{three}");
    let none = run(Reads {
        all: Some(0),
        ..Reads::default()
    });
    assert_eq!(passed(&none), (Vec::new(), Vec::new()), "{none}");
    assert_eq!(parameters(&none), "", "{none}");
    let least = run(Reads {
        least: Some(1),
        ..Reads::default()
    });
    assert_eq!(passed(&least), (all[..1].to_vec(), all[1..].to_vec()));
    assert_eq!(parameters(&least), "uint32_t arm_r0", "{least}");

    // Written again behind the stores, or never read: arguments, as before.
    for code in [
        [&ENTER[..], &STORE, &ZERO, &CALL].concat(),
        [&ENTER[..], &[("00f020e3", "next"); 2], &ZERO, &CALL].concat(), // nop
    ] {
        let now = text(&body("elf", "arm", &code), profile::current());
        assert_eq!(passed(&now), (all.clone(), Vec::new()), "{now}");
    }
}

/// `p->calls = 0; f(p, p->status)` in PowerPC code: the zero is in r9, the
/// seventh argument register, and r5 to r8 are as the function received them.
#[test]
fn a_temporary_of_power_code_is_no_evidence_of_arguments() {
    let little = |word: &str| {
        let bytes: Vec<&str> = (0..4).rev().map(|at| &word[2 * at..2 * at + 2]).collect();
        bytes.concat()
    };
    for (architecture, frame) in [
        // stwu r1, -32(r1); lwz r0, 36(r1)
        (
            crate::power::PPC32_ARCHITECTURE,
            ["9421ffe0", "90010024", "80010024"],
        ),
        // stdu r1, -32(r1); std r0, 48(r1); ld r0, 48(r1)
        (
            crate::power::PPC64LE_ARCHITECTURE,
            ["f821ffe1", "f8010030", "e8010030"],
        ),
    ] {
        let words = [
            (frame[0], "next"),
            ("7c0802a6", "next"), // mflr r0
            (frame[1], "next"),
            ("39200000", "next"), // li r9, 0
            ("91230060", "next"), // stw r9, 96(r3)
            ("88830006", "next"), // lbz r4, 6(r3)
            ("48000fe9", "call"), // bl 0x2000
            (frame[2], "next"),
            ("38210020", "next"), // addi r1, r1, 32
            ("7c0803a6", "next"), // mtlr r0
            ("4e800020", "return"),
        ];
        let bytes: Vec<String> = words
            .iter()
            .map(|(word, _)| match architecture {
                crate::power::PPC64LE_ARCHITECTURE => little(word),
                _ => (*word).to_owned(),
            })
            .collect();
        let code: Vec<(&str, &'static str)> = bytes
            .iter()
            .zip(&words)
            .map(|(bytes, &(_, flow))| (bytes.as_str(), flow))
            .collect();
        let graph = body("elf", architecture, &code);
        let count = |dispatcher, reads: Reads| {
            let text = text_with(&graph, dispatcher, &reads);
            let (settled, marked) = inferred(&text);
            (settled.len(), marked.len(), text)
        };
        let two = || Reads {
            all: Some(0b11),
            ..Reads::default()
        };
        let (settled, marked, text) = count(profile::current(), two());
        assert_eq!((settled, marked), (2, 0), "{text}");
        assert_eq!(header(&text).0.len(), 1, "{text}");
        let (settled, marked, text) = count(profile::current(), Reads::default());
        assert_eq!((settled, marked), (2, 5), "{text}");
        let (settled, marked, text) = count(profile::before_outputs_025(), two());
        assert_eq!((settled, marked), (7, 0), "{text}");
    }
}

/// `f(L, n)` with 8 bytes in `n` leaves a register empty in front of them, and
/// an earlier call left something there. Both words are shown, also where the
/// function only moved them from the result registers of that call. Where the
/// callee reads the register, or one behind it that the function set alone, the
/// list says that it is not whole, and the function is partial. Where nothing is
/// known of the callee it does not say so: most often nothing is missing. Two
/// registers that the function used itself are no argument.
#[test]
fn eight_bytes_behind_an_empty_register_are_arguments() {
    let used = |second: &'static str, third: &'static str, by: &'static str| {
        vec![
            ("10402de9", "next"), // push {r4, lr}
            ("0040a0e1", "next"), // mov r4, r0
            ("fc0700eb", "call"), // bl 0x3000
            (second, "next"),
            (third, "next"),
            (by, "next"),
            ("0400a0e1", "next"), // mov r0, r4
            ("f70300eb", "call"), // bl 0x2000
            ("1080bde8", "return"),
        ]
    };
    let arm = |second, third| used(second, third, "00f020e3");
    let power = |second: &'static str, third: &'static str| {
        vec![
            ("9421fff0", "next"), // stwu r1, -16(r1)
            ("7c0802a6", "next"), // mflr r0
            ("93e1000c", "next"), // stw r31, 12(r1)
            ("90010014", "next"), // stw r0, 20(r1)
            ("7c7f1b78", "next"), // mr r31, r3
            ("48001fed", "call"), // bl 0x3000
            (second, "next"),
            (third, "next"),
            ("7fe3fb78", "next"), // mr r3, r31
            ("48000fdd", "call"), // bl 0x2000
            ("80010014", "next"), // lwz r0, 20(r1)
            ("83e1000c", "next"), // lwz r31, 12(r1)
            ("38210010", "next"), // addi r1, r1, 16
            ("7c0803a6", "next"), // mtlr r0
            ("4e800020", "return"),
        ]
    };
    let ppc = crate::power::PPC32_ARCHITECTURE;
    let reads = |all: u32| Reads {
        all: Some(all),
        least: Some(all),
        ..Reads::default()
    };
    for (architecture, code, all, count, open) in [
        // mov r2, r0; mov r3, #0
        ("arm", arm("0020a0e1", "0030a0e3"), 0b1101, 3, false),
        // mov r2, r0; mov r3, r1
        ("arm", arm("0020a0e1", "0130a0e1"), 0b1101, 3, false),
        // The callee reads R1: it takes what the call left there, too, and that
        // has no name.
        ("arm", arm("0020a0e1", "0130a0e1"), 0b1111, 1, true),
        // str r1, [r4]; nop: here it has one.
        ("arm", arm("001084e5", "00f020e3"), 0b11, 2, false),
        // mov r2, #0; nop: nothing says what R1 holds.
        ("arm", arm("0020a0e3", "00f020e3"), 0b101, 1, true),
        // mr r5, r3; mr r6, r4
        (ppc, power("7c651b78", "7c862378"), 0b1101, 3, false),
        // stw r4, 0(r31); nop: R4 still holds the low word of the result.
        (ppc, power("909f0000", "60000000"), 0b11, 2, false),
        // nop; nop: the function does not read it, and it has no name.
        (ppc, power("60000000", "60000000"), 0b11, 1, true),
        // mr r5, r4; nop
        (ppc, power("7c852378", "60000000"), 0b101, 1, true),
    ] {
        let list = |callees: Reads| listed_and_open(architecture, &code, &callees);
        let (shown, unknown, text) = list(reads(all));
        assert_eq!((shown, unknown), (count, open), "{all:b}: {text}");
        let graph = body("elf", architecture, &code);
        let context = Context::for_profile(profile::current());
        let status = |callees: Reads| {
            let output = pipeline::run_with(&graph, &context, &callees);
            output.decompilation.status
        };
        if open {
            assert_eq!(status(reads(all)), DecompilationStatus::Partial, "{text}");
        }
        if count == 1 && all != 0b1111 {
            let (shown, unknown, text) = list(Reads::default());
            assert_eq!((shown, unknown), (1, false), "{text}");
        }
        // Nothing is known of the callee, or as much of it as was seen reads
        // R0: the pair says it in PowerPC code, and ARM32 code leaves it open.
        if count == 3 {
            let expected = if architecture == "arm" {
                (1, true)
            } else {
                (3, false)
            };
            for least in [None, Some(1)] {
                let (shown, unknown, text) = list(Reads {
                    least,
                    ..Reads::default()
                });
                assert_eq!((shown, unknown), expected, "{least:?}: {text}");
            }
        }
    }
    // mov r2, #1; mov r3, #2; strd r2, r3, [r4]
    let code = used("0120a0e3", "0230a0e3", "f020c4e1");
    for least in [None, Some(1)] {
        let callee = Reads {
            least,
            ..Reads::default()
        };
        let (shown, unknown, text) = listed_and_open("arm", &code, &callee);
        assert_eq!((shown, unknown), (1, false), "{least:?}: {text}");
    }
}

/// `f(a, 5)` where the function has a third parameter that it never touches:
/// it stands in R2 for the callee, too. Where the callee does not use it, or
/// only stores what is there, it is no argument, unless one follows.
#[test]
fn what_the_function_received_is_an_argument_where_the_callee_uses_it() {
    let code = [
        ("10402de9", "next"), // push {r4, lr}
        ("0510a0e3", "next"), // mov r1, #5
        ("fc0300eb", "call"), // bl 0x2000
        ("1080bde8", "return"),
    ];
    for (least, kept, count) in [
        (0b0011, 0, 2),
        (0b0111, 0, 3),
        (0b0111, 0b0100, 2),
        (0b1111, 0, 4),
        (0b1111, 0b1000, 3),
        (0b1011, 0, 4),
    ] {
        let callee = Reads {
            least: Some(least),
            kept,
            ..Reads::default()
        };
        let (shown, open, text) = listed_and_open("arm", &code, &callee);
        assert_eq!((shown, open), (count, false), "{least:b} {kept:b}: {text}");
    }
}

/// A function that only jumps to another one, which hands X1 and X2 on through
/// a pointer: they may be parameters of both.
#[test]
fn a_register_the_callee_hands_on_through_a_pointer_is_marked() {
    for (least, through, list) in [
        (0b0001, 0, "x0"),
        (0b0001, 0b0110, "x0, /*?*/ x1, /*?*/ x2"),
        (0b0011, 0b0100, "x0, x1, /*?*/ x2"),
        // X1 is none, and arguments leave no gap.
        (0b0001, 0b0100, "x0"),
    ] {
        let callee = Reads {
            least: Some(least),
            through,
            ..Reads::default()
        };
        let (_, _, text) = listed_and_open("aarch64", &[("00040014", "branch")], &callee);
        let call = format!("sub_2000({list}) /* arguments inferred */");
        assert!(text.contains(&call), "{text}");
    }
}

/// `f(1, 2, 3, 4)`: a word that the callee only pushes, and that a call in it
/// may take from the stack, has a mark, also where nothing else is known of the
/// callee. The registers it keeps for `va_arg` have none. Neither has one of
/// which only the mask says that it is read, as where the callee jumps on to a
/// function with a variable argument list.
#[test]
fn a_word_the_callee_pushes_for_a_call_is_marked_and_a_variable_argument_is_not() {
    struct Jumps;
    impl CalleeSource for Jumps {
        fn argument_reads(&self, address: u64, _: CallConvention) -> Option<u32> {
            (address == 0x2000).then_some(0b1111)
        }
    }
    let callee = |least, kept, open| Reads {
        least: Some(least),
        kept,
        open,
        ..Reads::default()
    };
    let code = [
        ("10402de9", "next"), // push {r4, lr}
        ("0100a0e3", "next"), // mov r0, #1
        ("0210a0e3", "next"), // mov r1, #2
        ("0320a0e3", "next"), // mov r2, #3
        ("0430a0e3", "next"), // mov r3, #4
        ("f90300eb", "call"), // bl 0x2000
        ("1080bde8", "return"),
    ];
    let graph = body("elf", "arm", &code);
    let run = |callees: &dyn CalleeSource| text_with(&graph, profile::current(), callees);
    for (text, expected) in [
        (run(&Jumps), (4, 0)),
        (run(&callee(0b1111, 0b1110, 0)), (4, 0)),
        (run(&callee(0b0111, 0, 0b1000)), (3, 1)),
        (run(&callee(0, 0, 0b1000)), (0, 4)),
    ] {
        let (settled, marked) = passed(&text);
        assert_eq!((settled.len(), marked.len()), expected, "{text}");
    }
    // It uses R2 and not R1: 8 bytes in R2 and R3, unless R3 is only pushed.
    for (callee, list) in [
        (
            callee(0b1101, 0b1000, 0),
            "arm_r0, /*?*/ arm_r1, arm_r2, arm_r3",
        ),
        (
            callee(0b0101, 0, 0b1000),
            "arm_r0, /*?*/ arm_r1, arm_r2, /*?*/ arm_r3",
        ),
    ] {
        let (_, _, text) = listed_and_open("arm", &[("fe0300ea", "branch")], &callee);
        let call = format!("sub_2000({list}) /* arguments inferred */");
        assert!(text.contains(&call), "{text}");
    }
}

/// A callee moves its arguments away before a jump through a table, and the code
/// behind that is not followed: they are arguments for certain.
#[test]
fn what_the_callee_moves_for_a_call_is_an_argument() {
    for (least, moved, list) in [
        (0b0010, 0, "/*?*/ arm_r0, arm_r1"),
        (0b0010, 0b0111, "arm_r0, arm_r1, arm_r2"),
        (0b0001, 0b0101, "arm_r0, /*?*/ arm_r1, arm_r2"),
        (0, 0b0001, "arm_r0"),
    ] {
        let callee = Reads {
            least: Some(least),
            moved,
            ..Reads::default()
        };
        let (_, _, text) = listed_and_open("arm", &[("fe0300ea", "branch")], &callee);
        let call = format!("sub_2000({list}) /* arguments inferred */");
        assert!(text.contains(&call), "{text}");
    }
}

/// A callee that moves two arguments, called where an earlier call left the
/// second one unknown: a list of the first alone would be wrong.
#[test]
fn an_argument_that_is_moved_and_not_known_leaves_the_list_open() {
    let code = [
        ("10402de9", "next"), // push {r4, lr}
        ("0040a0e1", "next"), // mov r4, r0
        ("fc0700eb", "call"), // bl 0x3000
        ("0400a0e1", "next"), // mov r0, r4
        ("1040bde8", "next"), // pop {r4, lr}
        ("f90300ea", "branch"),
    ];
    for (least, moved, shown) in [
        (0, 0b0001, "(arm_r0)"),
        (0, 0b0011, "(/* unknown arguments */)"),
        (0b0001, 0b0011, "(arm_r0 /* , more arguments unknown */)"),
    ] {
        let callee = Reads {
            least: Some(least),
            moved,
            ..Reads::default()
        };
        let mut graph = body("elf", "arm", &code);
        name_tail_jumps(&mut graph, &[(0x1014, 0x2000)]);
        let text = text_with(&graph, profile::current(), &callee);
        assert!(text.contains(&format!("sub_2000{shown}")), "{text}");
    }
}

/// `gzseek` jumps to `gzseek64(file, offset, whence)` through a stub: the list
/// has all that the code behind it reads, not only what that moves for a call.
/// A signature of the function that has more is believed.
#[test]
fn a_jump_through_a_stub_hands_on_all_that_the_callee_reads() {
    for (behind, signature, shown) in [
        (0b0111, 0, "(rdi, rsi, rdx) "),
        (0b0111, 3, "(rdi, rsi, rdx) "),
        (0b0001, 0, "(rdi) "),
        (0b0001, 3, "(/*?*/ rdi, /*?*/ rsi, /*?*/ rdx) "),
    ] {
        let callee = Reads {
            behind,
            signature,
            moved: 0b0001,
            ..Reads::default()
        };
        let mut graph = body("elf", "x86_64", &[("e9fb0f0000", "branch")]);
        name_tail_jumps(&mut graph, &[(0x1000, 0x2000)]);
        let text = text_with(&graph, profile::current(), &callee);
        assert!(text.contains(&format!("sub_2000{shown}")), "{text}");
    }
}

/// `f(t, key)` in a function of the parameters `(L, t, key)`, where the key has
/// 8 bytes: R1 is empty, and holds `t` still.
#[test]
fn eight_bytes_the_function_received_are_an_argument_behind_an_empty_register() {
    let code = [
        ("10402de9", "next"), // push {r4, lr}
        ("0100a0e1", "next"), // mov r0, r1
        ("fc0300eb", "call"), // bl 0x2000
        ("1080bde8", "return"),
    ];
    let after_a_call = [
        ("1c402de9", "next"), // push {r2, r3, r4, lr}
        ("0040a0e1", "next"), // mov r4, r0
        ("fc0700eb", "call"), // bl 0x3000
        ("0400a0e1", "next"), // mov r0, r4
        ("fa0300eb", "call"), // bl 0x2000
        ("1c80bde8", "return"),
    ];
    for (code, least, count) in [
        (&code[..], 0b1101, 3),
        // It takes one, or its code shows no more.
        (&code, 0b0001, 1),
        // What an earlier call left there is no parameter.
        (&after_a_call, 0b1101, 1),
    ] {
        let callee = Reads {
            least: Some(least),
            ..Reads::default()
        };
        let (shown, _, text) = listed_and_open("arm", code, &callee);
        assert_eq!(shown, count, "{least:b}: {text}");
    }
}

/// `f(p, a % b)` with 8 bytes in R2 and R3, where the division left them.
#[test]
fn a_remainder_that_is_handed_on_is_missed_in_the_list() {
    let code = [
        ("10402de9", "next"), // push {r4, lr}
        ("0040a0e1", "next"), // mov r4, r0
        ("fc0700eb", "call"), // bl 0x3000
        ("0400a0e1", "next"), // mov r0, r4
        ("fa0300eb", "call"), // bl 0x2000
        ("1080bde8", "return"),
    ];
    for (helper, least, missed) in [
        ("__aeabi_ldivmod", 0b1101, true),
        ("__aeabi_uldivmod", 0b1101, true),
        ("__aeabi_ldivmod", 0b0001, false),
        ("lua_checkstack", 0b1101, false),
    ] {
        let callee = Reads {
            least: Some(least),
            helper: Some(helper),
            ..Reads::default()
        };
        let (shown, open, text) = listed_and_open("arm", &code, &callee);
        assert_eq!((shown, open), (1, missed), "{helper} {least:b}: {text}");
    }
}

/// Behind a pointer there is no code that says which registers it takes. The list
/// ends in front of what an earlier call left in R1, and the function set R2
/// behind it: the list says that it is not whole, and the function is partial.
/// The helper that divides one integer by another takes both. Of another function
/// without code the list says nothing.
#[test]
fn a_list_is_short_without_code_to_look_at_only_behind_a_pointer() {
    let pointer = [
        ("10402de9", "next"), // push {r4, lr}
        ("0040a0e1", "next"), // mov r4, r0
        ("fc0300eb", "call"), // bl 0x2000
        ("0020a0e3", "next"), // mov r2, #0
        ("003094e5", "next"), // ldr r3, [r4]
        ("0400a0e1", "next"), // mov r0, r4
        ("33ff2fe1", "indirect_call"),
        ("1080bde8", "return"),
    ];
    let direct = [
        ("10402de9", "next"), // push {r4, lr}
        ("0040a0e1", "next"), // mov r4, r0
        ("fc0300eb", "call"), // bl 0x2000
        ("0020a0e3", "next"), // mov r2, #0
        ("0400a0e1", "next"), // mov r0, r4
        ("f90700eb", "call"), // bl 0x3000
        ("1080bde8", "return"),
    ];
    let reason =
        "a value in an argument register that may be an argument of the call is not rendered";
    for (code, helper, open) in [
        (&pointer[..], "f", Some(reason)),
        (
            &direct,
            "__aeabi_idiv",
            Some(
                "a register that the function called reads holds what an earlier call or instruction left there, which is not known",
            ),
        ),
        (&direct, "lua_error", None),
    ] {
        let callee = Reads {
            helper: Some(helper),
            ..Reads::default()
        };
        let graph = body("elf", "arm", code);
        let context = Context::for_profile(profile::current());
        let found = pipeline::run_with(&graph, &context, &callee).decompilation;
        let text = found.text();
        let more = text.contains("(arm_r0 /* , more arguments unknown */)");
        assert_eq!(more, open.is_some(), "{helper}: {text}");
        let unknowns = &found.unknowns;
        let said = |reason: &str| {
            let mut unknowns = unknowns.iter();
            unknowns.any(|unknown| unknown.reason.starts_with(reason))
        };
        assert!(open.is_none_or(said), "{helper}: {unknowns:?}");
        if open.is_some() {
            assert_eq!(found.status, DecompilationStatus::Partial, "{text}");
        }
    }
}

/// `f(a, b, c, d, -1)` in a function of four parameters: it sets no register,
/// and only the store in front of the call shows the fifth argument.
#[test]
fn an_argument_on_the_stack_behind_four_that_are_handed_on_is_listed() {
    let call = [
        ("04e02de5", "next"), // push {lr}
        ("0cd04de2", "next"), // sub sp, sp, #12
        ("00c0e0e3", "next"), // mvn ip, #0
        ("00c08de5", "next"), // str ip, [sp]
        ("fa0300eb", "call"), // bl 0x2000
        ("0cd08de2", "next"), // add sp, sp, #12
        ("04f09de4", "return"),
    ];
    let room = [
        ("08402de9", "next"), // push {r3, lr}
        ("fd0300eb", "call"), // bl 0x2000
        ("0880bde8", "return"),
    ];
    // The function got two arguments on the stack and writes the second to the
    // place of the first, which it read before.
    let jump = [
        ("04c09de5", "next"), // ldr ip, [sp, #4]
        ("00309de5", "next"), // ldr r3, [sp]
        ("00c08de5", "next"), // str ip, [sp]
        ("fb0300ea", "branch"),
    ];
    for (code, least, count) in [
        (&call[..], 0b1111, 5),
        // It takes three, and what is on the stack is something else.
        (&call, 0b0111, 3),
        (&room, 0b1111, 4),
        (&jump, 0b1111, 5),
    ] {
        for all in [None, Some(least)] {
            let callee = Reads {
                all,
                least: Some(least),
                ..Reads::default()
            };
            let (shown, _, text) = listed_and_open("arm", code, &callee);
            assert_eq!(shown, count, "{least:b} {all:?}: {text}");
        }
    }
}

/// A callee that pushes R3, to make room or for a call, does not show that all
/// four registers are taken. What the function itself pushed is then no argument
/// behind them, unless the code of the callee reads it.
#[test]
fn a_word_the_callee_only_pushes_brings_none_on_the_stack_with_it() {
    let code = [
        ("08402de9", "next"), // push {r3, lr}
        ("0100a0e3", "next"), // mov r0, #1
        ("0210a0e3", "next"), // mov r1, #2
        ("0320a0e3", "next"), // mov r2, #3
        ("0430a0e3", "next"), // mov r3, #4
        ("f90300eb", "call"), // bl 0x2000
        ("0880bde8", "return"),
    ];
    let graph = body("elf", "arm", &code);
    for (least, open, stack, list) in [
        (0b0111, 0b1000, 0, "1, 2, 3, /*?*/ 4"),
        (0, 0b1000, 0, "/*?*/ 1, /*?*/ 2, /*?*/ 3, /*?*/ 4"),
        (0b0111, 0b1000, 0b1, "1, 2, 3, 4, arm_r3"),
        // The list has the word before the callee is asked, and its mark stays.
        (0b1111, 0, 0, "1, 2, 3, 4, /*?*/ arm_r3"),
        (0b1111, 0, 0b1, "1, 2, 3, 4, /*?*/ arm_r3"),
    ] {
        let callee = Reads {
            least: Some(least),
            open,
            stack,
            ..Reads::default()
        };
        let text = text_with(&graph, profile::current(), &callee);
        let case = format!("{least:b} {open:b} {stack:b}: {text}");
        assert!(text.contains(&format!("({list})")), "{case}");
    }
}

/// The code of the callee says which words on the stack are arguments. 8 bytes
/// begin at an even one: they leave R3 empty, or a word in front of them. Where
/// no store for a word is found, the list says that it is not whole, and so
/// does the status.
#[test]
fn an_argument_on_the_stack_is_listed_where_the_callee_reads_it() {
    // f(a, b, x) hands on what is behind, or nothing, on the stack.
    let jump = [("fe0300ea", "branch")];
    let gap = [
        ("04e02de5", "next"), // push {lr}
        ("14d04de2", "next"), // sub sp, sp, #20
        ("00c0e0e3", "next"), // mvn ip, #0
        ("00c08de5", "next"), // str ip, [sp]
        ("08c08de5", "next"), // str ip, [sp, #8]
        ("0cc08de5", "next"), // str ip, [sp, #12]
        ("f80300eb", "call"), // bl 0x2000
        ("14d08de2", "next"), // add sp, sp, #20
        ("04f09de4", "return"),
    ];
    // The function gets 8 bytes in R2 and R3 and passes them on the stack.
    let moved = [
        ("10402de9", "next"), // push {r4, lr}
        ("08d04de2", "next"), // sub sp, sp, #8
        ("f020cde1", "next"), // strd r2, r3, [sp]
        ("0120a0e3", "next"), // mov r2, #1
        ("fa0300eb", "call"), // bl 0x2000
        ("08d08de2", "next"), // add sp, sp, #8
        ("1080bde8", "return"),
    ];
    // R3 is as the function got it: it may be an argument.
    let kept = [
        ("10402de9", "next"), // push {r4, lr}
        ("08d04de2", "next"), // sub sp, sp, #8
        ("0120e0e3", "next"), // mvn r2, #1
        ("00208de5", "next"), // str r2, [sp]
        ("0120a0e3", "next"), // mov r2, #1
        ("f90300eb", "call"), // bl 0x2000
        ("08d08de2", "next"), // add sp, sp, #8
        ("1080bde8", "return"),
    ];
    for (code, least, stack, count, open) in [
        (&jump[..], 0b1111, 0, 4, false),
        (&jump, 0b1111, 0b1, 4, true),
        (&gap, 0b1111, 0, 5, false),
        (&gap, 0b1111, 0b1, 5, false),
        (&gap, 0b1111, 0b1101, 7, false),
        (&gap, 0b1111, 0b1111, 5, true),
        (&moved, 0b0111, 0, 3, false),
        (&moved, 0b0111, 0b11, 5, false),
        (&moved, 0b0111, 0b111, 5, true),
        (&kept, 0b0111, 0, 3, false),
        (&kept, 0b0111, 0b1, 5, false),
    ] {
        let callee = Reads {
            all: Some(least),
            least: Some(least),
            stack,
            ..Reads::default()
        };
        let (shown, more, text) = listed_and_open("arm", code, &callee);
        let case = format!("{least:b} {stack:b}: {text}");
        assert_eq!((shown, more), (count, open), "{case}");
        let reason = "an argument on the stack that the function called reads is not rendered";
        assert_eq!(
            text.contains("/*?*/ arm_r3"),
            count == 5 && stack == 0b1 && code.len() == 8,
            "{case}"
        );
        let mut graph = body("elf", "arm", code);
        if code.len() == 1 {
            name_tail_jumps(&mut graph, &[(0x1000, 0x2000)]);
        }
        let context = Context::for_profile(profile::current());
        let found = pipeline::run_with(&graph, &context, &callee).decompilation;
        let said = found
            .unknowns
            .iter()
            .any(|unknown| unknown.reason == reason);
        assert_eq!(said, open, "{case}");
        // The text of 0.2.4 keeps its list.
        let before = text_with(&graph, profile::before_outputs_025(), &callee);
        assert!(!before.contains("more arguments unknown"), "{before}");
    }
}

/// GSL's `gsl_spline2d_eval_extrap_e(spline, x, y, xacc, yacc, z)` hands on two
/// numbers it does not use, and so does the function it calls, through a
/// pointer. Nothing shows them, but its code reads arguments on the stack and
/// none in R1 to R3, so it hands on what it does not use, and the text says that
/// there may be more. Elsewhere it says nothing: most functions that call
/// through a pointer take no number.
#[test]
fn a_number_that_is_only_handed_on_leaves_a_call_with_stack_arguments_open() {
    struct Pointer(Reads, u16, u8);

    impl CalleeSource for Pointer {
        fn arm32_vfp_arguments(&self) -> bool {
            true
        }

        fn argument_reads(&self, address: u64, convention: CallConvention) -> Option<u32> {
            self.0.argument_reads(address, convention)
        }

        fn used_reads(&self, address: u64, convention: CallConvention) -> Option<UsedReads> {
            self.0.used_reads(address, convention)
        }

        fn stack_argument_reads(&self, at: u64, convention: CallConvention) -> Option<StackReads> {
            self.0.stack_argument_reads(at, convention)
        }

        fn vector_argument_reads(
            &self,
            address: u64,
            _: CallConvention,
        ) -> Option<super::arm_vectors::Reads> {
            (address == 0x2000).then(|| super::arm_vectors::Reads {
                open: self.1,
                weak: self.2,
                ..Default::default()
            })
        }
    }
    let stored = [
        ("10402de9", "next"), // push {r4, lr}
        ("08d04de2", "next"), // sub sp, sp, #8
        ("00308de5", "next"), // str r3, [sp]
        ("0130a0e3", "next"), // mov r3, #1
        ("fa0300eb", "call"), // bl 0x2000
        ("08d08de2", "next"), // add sp, sp, #8
        ("1080bde8", "return"),
    ];
    // Another call behind it: bl 0x3000
    let twice = [
        ("10402de9", "next"),
        ("08d04de2", "next"),
        ("00308de5", "next"),
        ("0130a0e3", "next"),
        ("fa0300eb", "call"),
        ("f90700eb", "call"),
        ("08d08de2", "next"),
        ("1080bde8", "return"),
    ];
    let plain = [
        ("10402de9", "next"), // push {r4, lr}
        ("0130a0e3", "next"), // mov r3, #1
        ("fc0300eb", "call"), // bl 0x2000
        ("1080bde8", "return"),
    ];
    for (code, least, stack, may, weak, open) in [
        // The callee is only the call through a pointer, or calls others as well.
        (&stored[..], 0b1, 0b1, u16::MAX, 0, true),
        (&stored, 0b1, 0b1, u16::MAX, 0xff, true),
        (&stored, 0b11, 0b1, u16::MAX, 0, false),
        (&stored, 0b1, 0b1, 0, 0, false),
        (&stored, 0b1, 0, u16::MAX, 0, false),
        (&twice, 0b1, 0b1, u16::MAX, 0, false),
        (&plain, 0b1, 0, u16::MAX, 0, false),
    ] {
        let reads = Reads {
            least: Some(least),
            stack,
            ..Reads::default()
        };
        let callee = Pointer(reads, may, weak);
        let (_, more, text) = listed_and_open("arm", code, &callee);
        assert_eq!(more, open, "{least:b} {stack} {may:x} {weak:x}: {text}");
        let graph = body("elf", "arm", code);
        let context = Context::for_profile(profile::current());
        let found = pipeline::run_with(&graph, &context, &callee).decompilation;
        assert_eq!(found.unknowns.is_empty(), !open, "{text}");
        let before = text_with(&graph, profile::before_outputs_025(), &callee);
        assert!(!before.contains("more arguments unknown"), "{before}");
    }
}

/// How many arguments the call of 0x2000, or the last jump to it, lists, whether
/// it says that there may be more, and the text.
fn listed_and_open(
    architecture: &str,
    code: &[(&str, &'static str)],
    callees: &dyn CalleeSource,
) -> (usize, bool, String) {
    let mut graph = body("elf", architecture, code);
    if let Some((_, behind)) = code.split_last().filter(|(last, _)| last.1 == "branch") {
        let bytes: usize = behind.iter().map(|(bytes, _)| bytes.len() / 2).sum();
        name_tail_jumps(&mut graph, &[(0x1000 + bytes as u64, 0x2000)]);
    }
    let text = text_with(&graph, profile::current(), callees);
    let rest = text.split_once("sub_2000(");
    let (_, rest) = rest.unwrap_or_else(|| panic!("{text}"));
    let list = rest.lines().next().unwrap();
    let open = list.contains(" /* , more arguments unknown */)");
    let end = if open {
        " /* , more"
    } else {
        ") /* arguments inferred"
    };
    let shown = list.split_once(end).unwrap_or_else(|| panic!("{text}")).0;
    let shown = shown.split(", ").count();
    (shown, open, text)
}

/// A callee at 0x2000 that takes a number in its first floating-point
/// register, and whose integer registers [`Reads`] knows.
struct Number(Reads);

impl CalleeSource for Number {
    fn name(&self, _: u64) -> Option<String> {
        None
    }

    fn arm32_vfp_arguments(&self) -> bool {
        true
    }

    fn argument_reads(&self, address: u64, convention: CallConvention) -> Option<u32> {
        self.0.argument_reads(address, convention)
    }

    fn passes_floats(&self, address: u64, _: CallConvention) -> bool {
        address == 0x2000
    }

    fn vector_argument_reads(
        &self,
        address: u64,
        convention: CallConvention,
    ) -> Option<super::arm_vectors::Reads> {
        (address == 0x2000).then(|| super::arm_vectors::Reads {
            read: if convention == CallConvention::Aapcs32Vfp {
                0b11
            } else {
                1
            },
            double: 1,
            ..Default::default()
        })
    }
}

/// How many integers the call of 0x2000 in `text` is shown to pass, and how
/// many more the text marks.
fn integers(text: &str) -> (usize, usize) {
    let (_, rest) = text
        .split_once("sub_2000(")
        .unwrap_or_else(|| panic!("{text}"));
    let mut depth = 1;
    let end = rest.find(|one: char| {
        depth += i32::from(one == '(') - i32::from(one == ')');
        depth == 0
    });
    let (settled, marked) = split(&rest[..end.unwrap()]);
    assert!(
        settled
            .iter()
            .chain(&marked)
            .any(|one| one.contains("double")),
        "{text}"
    );
    let count = |list: Vec<&str>| list.iter().filter(|one| !one.contains("double")).count();
    (count(settled), count(marked))
}

/// `luaL_checkversion_(L, 136, 504.0)`: `mov x2, #0x407f800000000000; fmov
/// d0, x2`. X2 brought the number to D0 and is no argument of its own. With a
/// value behind it that was set for the call, X2 and what follows are marked.
/// Where the callee's code reads X2, or the function stores it, it stays. An
/// integer converted on the way, or one that was loaded, may be an argument as
/// well: it is marked.
#[test]
fn a_register_that_only_brought_a_number_is_no_argument() {
    type Row = (&'static str, &'static str);
    // stp x29, x30, [sp, #-16]!; mov x1, #0x88; movz x2, #0x8000, lsl #32;
    // movk x2, #0x407f, lsl #48; fmov d0, x2
    const A64: [Row; 5] = [
        ("fd7bbfa9", "next"),
        ("011180d2", "next"),
        ("0200d0d2", "next"),
        ("e20fe8f2", "next"),
        ("4000679e", "next"),
    ];
    // ldp x29, x30, [sp], #16; ret
    const A64_END: [Row; 2] = [("fd7bc1a8", "next"), ("c0035fd6", "return")];
    // push {r11, lr}; mov r1, #8; movw r2, #0; movt r2, #0x3f80;
    // mov r3, #0; vmov d0, r3, r2
    const A32: [Row; 6] = [
        ("00482de9", "next"),
        ("0810a0e3", "next"),
        ("002000e3", "next"),
        ("802f43e3", "next"),
        ("0030a0e3", "next"),
        ("103b42ec", "next"),
    ];
    // sub rsp, 8; mov esi, 0x88; movabs rdx, 0x407f800000000000;
    // movq xmm0, rdx
    const X64: [Row; 4] = [
        ("4883ec08", "next"),
        ("be88000000", "next"),
        ("48ba0000000000807f40", "next"),
        ("66480f6ec2", "next"),
    ];
    let run = |architecture, code: &[Row], least| {
        let graph = body("elf", architecture, code);
        let reads = Reads {
            least,
            ..Reads::default()
        };
        text_with(&graph, profile::current(), &Number(reads))
    };
    let a64 = |more: &[Row], least| {
        let start: usize = A64.len() + more.len();
        // bl 0x2000
        let call = (0x9400_0000u32 | (0x1000 - 4 * start as u32) / 4).to_le_bytes();
        let call: String = call.iter().map(|byte| format!("{byte:02x}")).collect();
        let code = [&A64[..], more, &[(call.as_str(), "call")][..], &A64_END].concat();
        let graph = body("elf", "aarch64", &code);
        let reads = Reads {
            least,
            ..Reads::default()
        };
        text_with(&graph, profile::current(), &Number(reads))
    };
    let mut rows = vec![
        (a64(&[], None), (2, 0)),
        // mov x3, #1
        (a64(&[("230080d2", "next")], None), (2, 2)),
        // The callee's code reads X2, or X0 alone.
        (a64(&[], Some(0b111)), (3, 0)),
        (a64(&[], Some(0b1)), (2, 0)),
        // str x2, [sp, #8]
        (a64(&[("e20700f9", "next")], None), (3, 0)),
    ];
    // stp x29, x30, [sp, #-16]!; mov x1, #0x88; mov x2, #1; scvtf d0, w2;
    // bl 0x2000
    let converted: [Row; 5] = [
        A64[0],
        A64[1],
        ("220080d2", "next"),
        ("4000621e", "next"),
        ("fc030094", "call"),
    ];
    // ldr x2, [x0]; fmov d0, x2
    let mut loaded = converted;
    (loaded[2].0, loaded[3].0) = ("020040f9", "4000679e");
    for code in [converted, loaded] {
        let code = [&code[..], &A64_END].concat();
        rows.push((run("aarch64", &code, None), (2, 1)));
        rows.push((run("aarch64", &code, Some(0b11)), (2, 1)));
        rows.push((run("aarch64", &code, Some(0b111)), (3, 0)));
    }
    // ldr x0, [x0]; fmov d0, x0; bl 0x2000: `f(d, bits)`, with X0 for both.
    let both: [Row; 4] = [
        A64[0],
        ("000040f9", "next"),
        ("0000679e", "next"),
        ("fd030094", "call"),
    ];
    let code = [&both[..], &A64_END].concat();
    rows.push((run("aarch64", &code, None), (0, 1)));
    // bl 0x2000; pop {r11, pc}
    let call = [("f80300eb", "call"), ("0088bde8", "return")];
    rows.push((run("arm", &[&A32[..], &call].concat(), None), (2, 0)));
    // call 0x2000; add rsp, 8; ret
    let call = [
        ("e8e30f0000", "call"),
        ("4883c408", "next"),
        ("c3", "return"),
    ];
    rows.push((run("x86_64", &[&X64[..], &call].concat(), None), (2, 0)));
    for (index, (text, expected)) in rows.iter().enumerate() {
        assert_eq!(integers(text), *expected, "row {index}: {text}");
    }
}

/// The same with the temporary several branches in front of the call, as
/// unoptimized code has it. One path on which the function used the
/// registers itself is enough: an argument is set on every path.
#[test]
fn a_temporary_set_in_an_earlier_block_is_no_evidence_either() {
    let run = |use_them: [(&'static str, &'static str); 2],
               between: (&'static str, &'static str)| {
        let entry = [
            ("00482de9", "next", &[][..]), // push {r11, lr}
            ("10d04de2", "next", &[]),     // sub sp, sp, #16
            ("0020a0e3", "next", &[]),     // mov r2, #0
            ("0030a0e3", "next", &[]),     // mov r3, #0
            (use_them[0].0, use_them[0].1, &[]),
            (use_them[1].0, use_them[1].1, &[]),
            ("00c09de5", "next", &[]), // ldr r12, [sp]
            ("00005ce3", "next", &[]), // cmp r12, #0
            ("0000000a", "conditional_branch", &[0x1024, 0x1028]), // beq 0x1028
        ];
        let between = [(between.0, between.1, &[0x1028][..])];
        let call = [
            ("f40300eb", "call", &[][..]), // bl 0x2000
            ("10d08de2", "next", &[]),     // add sp, sp, #16
            ("0088bde8", "return", &[]),   // pop {r11, pc}
        ];
        let mut graph = graph_of(
            "elf",
            "arm",
            &[(0x1000, &entry), (0x1024, &between), (0x1028, &call)],
        );
        graph.arm_mode = Some(crate::arm32::ArmMode::Arm);
        text(&graph, profile::current())
    };
    let all = vec!["arm_r0", "arm_r1", "0", "0"];
    // str r2, [sp, #8]; str r3, [sp, #12]
    let store = [("08208de5", "next"), ("0c308de5", "next")];
    let nop = ("00f020e3", "next");
    let now = run(store, nop);
    assert_eq!(passed(&now), (Vec::new(), all.clone()), "{now}");
    assert_eq!(parameters(&now), "", "{now}");
    // Nothing reads the two: they are set for the call.
    let now = run([nop, nop], nop);
    assert_eq!(passed(&now), (all.clone(), Vec::new()), "{now}");
    assert_eq!(parameters(&now).split(", ").count(), 2, "{now}");
    // One path alone uses them: strd r2, r3, [sp, #8].
    let now = run([nop, nop], ("f820cde1", "next"));
    assert_eq!(passed(&now), (Vec::new(), all), "{now}");
    assert_eq!(parameters(&now), "", "{now}");
}

/// `if (!n) { fail(1); return; } *out = n;`: the compiler moves `out` out of
/// the way of the 1 before it tests `n`. At the call it is still in the
/// second argument register, and only the other path reads it there.
#[test]
fn a_value_kept_for_the_other_path_is_an_argument_only_where_the_callee_reads_it() {
    type Row = (&'static str, &'static str, &'static [u64]);
    let x86_64 = |store: &'static str| {
        let entry: Vec<Row> = vec![
            ("4889fe", "next", &[]),                           // mov rsi, rdi
            ("bf01000000", "next", &[]),                       // mov edi, 1
            ("4885d2", "next", &[]),                           // test rdx, rdx
            ("7404", "conditional_branch", &[0x100d, 0x1011]), // je 0x1011
        ];
        let normal: Vec<Row> = vec![(store, "next", &[]), ("c3", "return", &[])];
        // call 0x2000; ret
        let fail: Vec<Row> = vec![("e8ea0f0000", "call", &[]), ("c3", "return", &[])];
        graph_of(
            "elf",
            "x86_64",
            &[(0x1000, &entry), (0x100d, &normal), (0x1011, &fail)],
        )
    };
    let aarch64 = |store: &'static str| {
        let entry: Vec<Row> = vec![
            ("fd7bbfa9", "next", &[]), // stp x29, x30, [sp, #-16]!
            ("e10300aa", "next", &[]), // mov x1, x0
            ("20008052", "next", &[]), // mov w0, #1
            ("820000b4", "conditional_branch", &[0x1010, 0x101c]), // cbz x2, 0x101c
        ];
        // ldp x29, x30, [sp], #16; ret
        let leave: [Row; 2] = [("fd7bc1a8", "next", &[]), ("c0035fd6", "return", &[])];
        let normal = [&[(store, "next", &[][..])][..], &leave].concat();
        // bl 0x2000
        let fail = [&[("f9030094", "call", &[][..])][..], &leave].concat();
        graph_of(
            "elf",
            "aarch64",
            &[(0x1000, &entry), (0x1010, &normal), (0x101c, &fail)],
        )
    };
    for (used, unused) in [
        // mov [rsi], rdx; mov [rcx], rdx
        (x86_64("488916"), x86_64("488911")),
        // str x2, [x1]; str x2, [x3]
        (aarch64("220000f9"), aarch64("620000f9")),
    ] {
        let count = |graph: &FunctionGraph, exact| {
            let reads = Reads {
                exact,
                ..Reads::default()
            };
            let now = text_with(graph, profile::current(), &reads);
            let (settled, marked) = passed(&now);
            assert!(marked.is_empty(), "{now}");
            settled.len()
        };
        assert_eq!(count(&used, Some(0b1)), 1);
        assert_eq!(count(&used, Some(0b11)), 2);
        // The callee's code does not say it.
        assert_eq!(count(&used, None), 2);
        // Nothing else reads it: it was set for the call, whose callee may
        // leave a parameter unread.
        assert_eq!(count(&unused, Some(0b1)), 2);
    }
}

/// `f(o->inner->state)` without optimization: the third argument register
/// holds the pointer on the way, the first one the argument, and the second
/// one was never written.
#[test]
fn a_pointer_on_the_way_to_an_argument_is_none_itself() {
    for (architecture, code, untouched, parameter) in [
        // mov rdx, [rdi]; mov rax, [rdx + 8]; mov rdi, rax; call 0x2000; ret
        (
            "x86_64",
            &[
                ("488b17", "next"),
                ("488b4208", "next"),
                ("4889c7", "next"),
                ("e8f10f0000", "call"),
                ("c3", "return"),
            ][..],
            "rsi",
            "rdi",
        ),
        // stp x29, x30, [sp, #-16]!; ldr x2, [x0]; ldr x0, [x2, #8];
        // bl 0x2000; ldp x29, x30, [sp], #16; ret
        (
            "aarch64",
            &[
                ("fd7bbfa9", "next"),
                ("020040f9", "next"),
                ("400440f9", "next"),
                ("fd030094", "call"),
                ("fd7bc1a8", "next"),
                ("c0035fd6", "return"),
            ],
            "x1",
            "x0",
        ),
        // addi sp, sp, -16; sd ra, 8(sp); ld a2, 0(a0); ld a0, 8(a2);
        // jal 0x2000; ld ra, 8(sp); addi sp, sp, 16; ret
        (
            "riscv64",
            &[
                ("4111", "next"),
                ("06e4", "next"),
                ("1061", "next"),
                ("0866", "next"),
                ("ef00907f", "call"),
                ("a260", "next"),
                ("4101", "next"),
                ("8280", "return"),
            ],
            "a1",
            "a0",
        ),
    ] {
        let now = text(&body("elf", architecture, code), profile::current());
        let (settled, marked) = passed(&now);
        assert_eq!((settled.len(), marked.len()), (1, 2), "{now}");
        assert_eq!(marked[0], untouched, "{now}");
        assert!(!parameters(&now).contains(','), "{now}");
        assert!(parameters(&now).ends_with(parameter), "{now}");
    }
    // The same through a pointer in R3: ldr r2, [r0]; ldr r3, [r0, #4];
    // ldr r0, [r2]; bx r3
    let code = [
        ("002090e5", "next"),
        ("043090e5", "next"),
        ("000092e5", "next"),
        ("13ff2fe1", "indirect_branch"),
    ];
    let now = text(&body("elf", "arm", &code), profile::current());
    let (settled, marked) = listed(&now);
    assert_eq!((settled.len(), marked.len()), (1, 2), "{now}");
    assert_eq!(marked[0], "arm_r1", "{now}");
    assert!(!parameters(&now).contains(','), "{now}");
}

/// The text names a register it only hands on, so the header has it, marked
/// as the argument is, and the answer lists it. The function is still
/// complete: nothing is missing from the text.
#[test]
fn the_header_marks_a_register_that_is_only_handed_on() {
    use super::confidence::{UncertainParameter, UncertainReason};
    use super::result_addresses::{Answer, ResultAddress};
    use super::summary::ParamPlace;
    /// What the code of the function itself does with X8 is asked like that of
    /// a callee: here it stores its result through it.
    struct ThroughX8;
    impl CalleeSource for ThroughX8 {
        fn name(&self, _: u64) -> Option<String> {
            None
        }

        fn result_address(&self, address: u64, _: bool) -> Option<Answer> {
            (address == 0x1000).then_some(Answer {
                address: ResultAddress::Stores,
                by_stub: false,
                result_read: false,
                swift: false,
            })
        }
    }
    let show = |format: &str, architecture: &str, code: &[(&str, &'static str)]| {
        let graph = body(format, architecture, code);
        let callees: &dyn CalleeSource = match architecture {
            "aarch64" => &ThroughX8,
            _ => &NoCallees,
        };
        let context = Context::for_profile(profile::current());
        let output = pipeline::run_with(&graph, &context, callees);
        let text = output.decompilation.text();
        let confidence = output.decompilation.confidence.unwrap();
        let summary = output.emitted.unwrap().summary;
        // A caller reads the settled ones alone.
        for param in &summary.params {
            assert!(
                !summary
                    .uncertain
                    .iter()
                    .any(|other| other.param.name == param.name),
                "{text}"
            );
        }
        (text, confidence.uncertain_parameters)
    };
    let handed_on = |register: &str| UncertainParameter {
        register: register.to_owned(),
        reason: UncertainReason::HandedOn,
    };
    // ldr r3, [r0]; mov r0, r3; bx r3
    let code = [
        ("003090e5", "next"),
        ("0300a0e1", "next"),
        ("13ff2fe1", "indirect_branch"),
    ];
    let (now, listed) = show("elf", "arm", &code);
    assert!(
        now.contains("arm_r0, /*?*/ uint32_t arm_r1, /*?*/ uint32_t arm_r2) {"),
        "{now}"
    );
    assert_eq!(listed, [handed_on("arm_r1"), handed_on("arm_r2")], "{now}");

    // mov rcx, [rdi]; mov esi, 5; jmp rcx: RSI is written and keeps the place
    // of RDX.
    let code = [
        ("488b0f", "next"),
        ("be05000000", "next"),
        ("ffe1", "indirect_branch"),
    ];
    let (now, listed) = show("elf", "x86_64", &code);
    assert_eq!(header(&now).1, ["rsi", "rdx"], "{now}");
    let place = UncertainParameter {
        register: "rsi".to_owned(),
        reason: UncertainReason::Position,
    };
    assert_eq!(listed, [place, handed_on("rdx")], "{now}");
    // Its JSON names the two reasons.
    assert_eq!(
        serde_json::to_string(&listed).unwrap(),
        r#"[{"register":"rsi","reason":"position"},{"register":"rdx","reason":"handed_on"}]"#
    );

    // str xzr, [x8]; ldr x3, [x0]; ldr x0, [x0, #8]; br x3: the address of the
    // result in front of the arguments has no place among them.
    let result = [
        ("1f0100f9", "next"),
        ("030040f9", "next"),
        ("000440f9", "next"),
        ("60001fd6", "indirect_branch"),
    ];
    let (now, listed) = show("elf", "aarch64", &result);
    let (settled, marked) = header(&now);
    let register = |parameter: &&str| parameter.trim_start_matches(|c| c != 'x').to_owned();
    assert!(settled.iter().map(register).eq(["x8", "x0"]), "{now}");
    assert_eq!(marked, ["x1", "x2"], "{now}");
    assert_eq!(listed, [handed_on("x1"), handed_on("x2")], "{now}");

    // A header without one says nothing, and neither does a plan of 0.2.4.
    let plain = body("elf", "x86_64", &[("4889f8", "next"), ("c3", "return")]);
    for (graph, dispatcher) in [
        (&plain, profile::current()),
        (&body("elf", "x86_64", &code), profile::before_outputs_025()),
    ] {
        let output = pipeline::run_with(graph, &Context::for_profile(dispatcher), &NoCallees);
        let confidence = output.decompilation.confidence.unwrap();
        assert_eq!(confidence.uncertain_parameters, []);
        let json = serde_json::to_string(&confidence).unwrap();
        assert!(!json.contains("uncertain"), "{json}");
        let summary = output.emitted.unwrap().summary;
        assert!(
            !serde_json::to_string(&summary)
                .unwrap()
                .contains("uncertain")
        );
        assert!(
            summary
                .params
                .iter()
                .all(|param| matches!(param.place, ParamPlace::Register(_)))
        );
    }
}
