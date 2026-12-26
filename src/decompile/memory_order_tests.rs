//! No access is printed on the other side of an instruction that orders the
//! accesses around it. Each case is given by its instruction bytes; the
//! expected text is worked out from the instructions, never from the output.

use super::super::DecompilationStatus;
use super::super::calls::NoCallees;
use super::super::eval::{check_refines, run_hir, run_ir};
use super::super::frame_stack_tests::{Named, block};
use super::super::pipeline::{Context, GraphSideInfo, build_options, native, run_owned_with};
use super::super::profile::{self, SemanticProfile};
use super::super::ssa_build::{self, BuildOptions};
use super::super::system_float_values_tests::graph;
use super::*;
use crate::analysis::FunctionGraph;
use crate::ir::{InstructionBytes, LiftStatus, lift_function_for_profile};

const ENTRY: u64 = 0x1_0000;

// `mov eax, [rdi+8]`, `mov ecx, [rdi+0xc]`, `add eax, ecx`, `mov eax, 3`.
const READ: &[u8] = &[0x8b, 0x47, 0x08];
const READ_AGAIN: &[u8] = &[0x8b, 0x4f, 0x0c];
const ADD: &[u8] = &[0x01, 0xc8];
const THREE: &[u8] = &[0xb8, 3, 0, 0, 0];
const RETURN: &[u8] = &[0xc3];
// `mov [rdi], esi`, `xchg [rdi], esi`, `lock and dword [rdi], 0`,
// `lock xadd [rdi], esi`.
const STORE: &[u8] = &[0x89, 0x37];
const EXCHANGE: &[u8] = &[0x87, 0x37];
const LOCK_CLEAR: &[u8] = &[0xf0, 0x83, 0x27, 0x00];
// `mov dword [rdi], 0`.
const CLEAR: &[u8] = &[0xc7, 0x07, 0, 0, 0, 0];
const LOCK_ADD: &[u8] = &[0xf0, 0x0f, 0xc1, 0x37];
const MFENCE: &[u8] = &[0x0f, 0xae, 0xf0];
const REX_MFENCE: &[u8] = &[0x48, 0x0f, 0xae, 0xf0];
const LFENCE: &[u8] = &[0x0f, 0xae, 0xe8];
const SFENCE: &[u8] = &[0x0f, 0xae, 0xf8];

fn shown_as(instructions: &[&[u8]], dispatcher: &'static SemanticProfile) -> String {
    let graph = graph("elf", "x86_64", ENTRY, &[(instructions, &[])]);
    shown_graph(&graph, dispatcher)
}

fn shown_graph(graph: &FunctionGraph, dispatcher: &'static SemanticProfile) -> String {
    let profile = profile::for_graph(dispatcher, graph);
    let ir = lift_function_for_profile(graph, profile);
    let side = GraphSideInfo::for_semantics(graph, profile, &NoCallees);
    let output = native(ir, side, profile, &build_options(profile), &NoCallees);
    let text = output.decompilation.text();
    assert_eq!(
        output.decompilation.status,
        DecompilationStatus::Complete,
        "{text}"
    );
    text
}

/// The statements of the function, without its declarations, each with the
/// base of a member access taken off: `field_8 = 3;`.
fn statements(text: &str) -> Vec<String> {
    let body = text.split_once(") {\n").expect("a function").1;
    body.lines()
        .map(|line| line.trim().replace("rdi->", ""))
        .filter(|line| line != "}" && !line.is_empty())
        .filter(|line| !is_declaration(line))
        .collect()
}

/// Of a slot or a global: `uint32_t local_8;`, `extern uint32_t g_20000;`.
fn is_declaration(line: &str) -> bool {
    let names = ["uint32_t local_", "uint64_t local_", "extern "];
    line.ends_with(';') && !line.contains('=') && names.iter().any(|name| line.starts_with(name))
}

#[track_caller]
fn expect(instructions: &[&[u8]], expected: &[&str]) {
    let text = shown_as(instructions, profile::current());
    assert_eq!(statements(&text), expected, "{text}");
}

#[test]
fn a_read_before_an_ordering_instruction_is_printed_before_it() {
    let read = "uint64_t v1 = field_8;";
    expect(
        &[READ, EXCHANGE, RETURN],
        &[read, "field_0 = rsi;", "return v1;"],
    );
    expect(
        &[READ, LOCK_CLEAR, RETURN],
        &[read, "field_0 = 0;", "return v1;"],
    );
    expect(
        &[READ, LOCK_ADD, RETURN],
        &[read, "field_0 = field_0 + rsi;", "return v1;"],
    );
    for (fence, name) in [
        (MFENCE, "__mfence();"),
        (REX_MFENCE, "__mfence();"),
        (LFENCE, "__lfence();"),
    ] {
        expect(
            &[READ, fence, STORE, RETURN],
            &[read, name, "field_0 = rsi;", "return v1;"],
        );
    }
    // SFENCE orders stores alone, and a plain store lets the read pass.
    expect(
        &[READ, SFENCE, STORE, RETURN],
        &["__sfence();", "field_0 = rsi;", "return field_8;"],
    );
    expect(
        &[READ, STORE, RETURN],
        &["field_0 = rsi;", "return field_8;"],
    );
}

#[test]
fn a_read_after_an_ordering_instruction_stays_after_it() {
    expect(
        &[EXCHANGE, READ, RETURN],
        &["field_0 = rsi;", "return field_8;"],
    );
    expect(
        &[LOCK_CLEAR, READ, RETURN],
        &["field_0 = 0;", "return field_8;"],
    );
    expect(
        &[STORE, MFENCE, READ, RETURN],
        &["field_0 = rsi;", "__mfence();", "return field_8;"],
    );
}

/// Two reads on the two sides are not one, and neither changes its side.
#[test]
fn reads_on_both_sides_keep_their_sides() {
    let read = "uint32_t v1 = field_8;";
    expect(
        &[READ, EXCHANGE, READ_AGAIN, ADD, RETURN],
        &[read, "field_0 = rsi;", "return v1 + field_c;"],
    );
    let text = shown_as(&[READ, MFENCE, READ_AGAIN, ADD, RETURN], profile::current());
    let lines = statements(&text);
    assert_eq!(lines.len(), 3, "{text}");
    assert!(lines[0].starts_with("uint32_t v1 = "), "{text}");
    assert_eq!(lines[1], "__mfence();", "{text}");
    assert!(lines[2].starts_with("return v1 + "), "{text}");
}

/// Stores of one value are chained into one statement, `a = b = 3`, which C
/// does not order. One that orders the others stands alone in its place.
#[test]
fn stores_around_an_ordering_instruction_are_not_chained() {
    let at = |offset: u8| [0xc7, 0x47, offset, 3, 0, 0, 0];
    let (fourth, eighth) = (at(4), at(8));
    expect(
        // `mov edx, 3` and `xchg [rdi], edx`.
        &[&[0xba, 3, 0, 0, 0], &fourth, &[0x87, 0x17], &eighth, RETURN],
        &["field_4 = 3;", "field_0 = 3;", "field_8 = 3;"],
    );
    for (fence, name) in [
        (MFENCE, "__mfence();"),
        (LFENCE, "__lfence();"),
        (SFENCE, "__sfence();"),
    ] {
        expect(
            &[&fourth, fence, &eighth, RETURN],
            &["field_4 = 3;", name, "field_8 = 3;"],
        );
    }
    expect(&[&fourth, &eighth, RETURN], &["field_4 = field_8 = 3;"]);
}

/// A plain store that the next one overwrites is left out where the slot is
/// the function's own, also over a fence. An `xchg` with the slot is not.
#[test]
fn a_store_that_orders_the_others_is_not_left_out() {
    // `mov dword [rsp-8], 3`, `mov dword [rsp-8], 4`, `xchg [rsp-8], eax`,
    // `mov eax, [rsp-8]`.
    let at = |value: u8| [0xc7, 0x44, 0x24, 0xf8, value, 0, 0, 0];
    let (three, four) = (at(3), at(4));
    let read: &[u8] = &[0x8b, 0x44, 0x24, 0xf8];
    let exchange: &[u8] = &[0x87, 0x44, 0x24, 0xf8];
    let with = ["local_8 = 3;", "local_8 = 4;", "return local_8;"];
    expect(&[THREE, exchange, &four, read, RETURN], &with);
    expect(&[&three, &four, read, RETURN], &with[1..]);
    expect(
        &[&three, MFENCE, &four, read, RETURN],
        &["__mfence();", "local_8 = 4;", "return local_8;"],
    );
}

/// The text of straight code that calls the functions `names`: `[0xe8, k]`
/// is a call of the k-th.
fn calling(format: &'static str, names: &'static [&'static str], code: &[&[u8]]) -> String {
    let context = Context::for_profile(profile::current());
    let output = run_owned_with(block(format, code), &context, &Named { format, names });
    assert!(output.fallback.is_none());
    output.decompilation.text()
}

/// The lines with an assignment.
fn assignments(text: &str) -> Vec<String> {
    let lines = statements(text).into_iter();
    lines.filter(|line| line.contains(" = ")).collect()
}

/// The line of `mov [rdi], esi`.
const STORED: &str = "*(uint32_t*)rdi = rsi;";

/// The text leaves out the store of a saved register, and of an argument
/// that is read back as itself. Written by an `xchg` they are shown.
#[test]
fn a_saved_register_that_orders_the_others_is_shown() {
    // `mov [rsp-8], rbx` or `xchg [rsp-8], rbx`; `mov [rdi], esi`;
    // `mov rbx, [rsp-8]`.
    let save = |opcode: u8| {
        let code: [&[u8]; 4] = [
            &[0x48, opcode, 0x5c, 0x24, 0xf8],
            STORE,
            &[0x48, 0x8b, 0x5c, 0x24, 0xf8],
            RETURN,
        ];
        assignments(&shown_as(&code, profile::current()))
    };
    assert_eq!(save(0x89), [STORED]);
    let shown = save(0x87);
    assert_eq!(shown.len(), 2, "{shown:?}");
    assert!(shown[0].ends_with(" = rbx;"), "{shown:?}");
    assert_eq!(shown[1], STORED);
    // The same with an argument, `rcx`, that is read back as the result.
    let spill = |opcode: u8| {
        let code: [&[u8]; 4] = [
            &[0x48, opcode, 0x4c, 0x24, 0xf8],
            STORE,
            &[0x48, 0x8b, 0x44, 0x24, 0xf8],
            RETURN,
        ];
        statements(&shown_as(&code, profile::current()))
    };
    assert_eq!(spill(0x89), [STORED, "return rcx;"]);
    assert_eq!(spill(0x87), ["local_8 = rcx;", STORED, "return local_8;"]);
}

/// The copy of a stack guard is left out as well, and shown when an `xchg`
/// writes it.
#[test]
fn a_stack_guard_that_orders_the_others_is_shown() {
    // The guard at fs:[0x28], copied to [rsp-0x10] and compared:
    // `mov rax, fs:[0x28]`, the copy, `mov [rdi], esi`, `mov rdx, [rsp-0x10]`,
    // `cmp rdx, fs:[0x28]`, `jne`, `mov eax, 3`, `ret`. A store stands for
    // the call of `__stack_chk_fail`.
    let guard = |opcode: u8| {
        let first: &[&[u8]] = &[
            &[0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0],
            &[0x48, opcode, 0x44, 0x24, 0xf0],
            STORE,
            &[0x48, 0x8b, 0x54, 0x24, 0xf0],
            &[0x64, 0x48, 0x3b, 0x14, 0x25, 0x28, 0, 0, 0],
            &[0x75, 0x06],
        ];
        let units: [(&[&[u8]], &[usize]); 3] = [
            (first, &[1, 2]),
            (&[THREE, RETURN], &[]),
            (&[CLEAR, RETURN], &[]),
        ];
        let graph = graph("elf", "x86_64", ENTRY, &units);
        let text = shown_graph(&graph, profile::current());
        // The check is left out of both, and both say so.
        assert!(
            text.contains("the stack canary at fs:0x28 is intact"),
            "{text}"
        );
        assert_eq!(
            text.contains("its copy in the frame"),
            opcode == 0x89,
            "{text}"
        );
        assignments(&text)
    };
    assert_eq!(guard(0x89), [STORED]);
    let shown = guard(0x87);
    assert_eq!(shown.len(), 2, "{shown:?}");
    assert_eq!(shown[1], STORED);
}

/// So are the store of a stack cookie, and that of a stack argument, which
/// the call shows.
#[test]
fn a_cookie_or_argument_that_orders_the_others_is_shown() {
    // A Microsoft x64 frame with a stack cookie at [rsp+0x38] and the fifth
    // argument of `MoveWindow` at [rsp+0x20], which the call shows.
    let frame = |cookie: u8, argument: u8| {
        calling(
            "pe",
            &["MoveWindow", "__security_check_cookie"],
            &[
                // sub rsp, 0x48; mov rax, [rip+0x2000]; xor rax, rsp
                &[0x48, 0x83, 0xec, 0x48],
                &[0x48, 0x8b, 0x05, 0x00, 0x20, 0x00, 0x00],
                &[0x48, 0x31, 0xe0],
                &[0x48, cookie, 0x44, 0x24, 0x38],
                // mov dword [rsp+0x28], 6; mov eax, 5; the argument
                &[0xc7, 0x44, 0x24, 0x28, 6, 0, 0, 0],
                &[0xb8, 5, 0, 0, 0],
                &[argument, 0x44, 0x24, 0x20],
                // mov ecx, 1; mov edx, 2; mov r8d, 3; mov r9d, 4
                &[0xb9, 1, 0, 0, 0],
                &[0xba, 2, 0, 0, 0],
                &[0x41, 0xb8, 3, 0, 0, 0],
                &[0x41, 0xb9, 4, 0, 0, 0],
                &[0xe8, 0],
                // xor eax, eax; mov rcx, [rsp+0x38]; xor rcx, rsp
                &[0x31, 0xc0],
                &[0x48, 0x8b, 0x4c, 0x24, 0x38],
                &[0x48, 0x31, 0xe1],
                &[0xe8, 1],
                // add rsp, 0x48
                &[0x48, 0x83, 0xc4, 0x48],
                RETURN,
            ],
        )
    };
    let plain = frame(0x89, 0x89);
    assert!(plain.contains("MoveWindow(1, 2, 3, 4, 5, 6)"), "{plain}");
    assert!(!plain.contains("= 5;"), "{plain}");
    let argument = frame(0x89, 0x87);
    assert!(argument.contains("= 5;"), "{argument}");
    let cookie = frame(0x87, 0x89);
    assert!(
        assignments(&cookie).len() > assignments(&plain).len(),
        "{plain}\n{cookie}"
    );
}

/// One store of 0 over two members of a structure is written as two, where
/// it does not order the others.
#[test]
fn a_store_that_orders_the_others_is_one_store() {
    let cleared = |store: &'static [u8]| {
        calling(
            "elf",
            &["tcgetattr"],
            &[
                // sub rsp, 0x98; the store to [rsp]
                &[0x48, 0x81, 0xec, 0x98, 0, 0, 0],
                store,
                // mov rsi, rsp; tcgetattr(edi, &t); add rsp, 0x98
                &[0x48, 0x89, 0xe6],
                &[0xe8, 0],
                &[0x48, 0x81, 0xc4, 0x98, 0, 0, 0],
                RETURN,
            ],
        )
    };
    // mov qword [rsp], 0; lock and qword [rsp], 0
    let plain = cleared(&[0x48, 0xc7, 0x04, 0x24, 0, 0, 0, 0]);
    let members = "local_98.c_iflag = local_98.c_oflag = 0;";
    assert!(plain.contains(members), "{plain}");
    let ordering = cleared(&[0xf0, 0x48, 0x83, 0x24, 0x24, 0]);
    assert!(ordering.contains(" = 0;"), "{ordering}");
    assert!(!ordering.contains("local_98.c_oflag"), "{ordering}");
}

/// The stack and the image are apart in memory, but not for the order in
/// which another processor sees the two accesses.
#[test]
fn a_read_of_the_image_does_not_pass_an_exchange_on_the_stack() {
    // `mov eax, [0x20000]`, `mov [rsp-8], ecx` or `xchg [rsp-8], ecx`.
    let shown = |opcode: u8| {
        let code: [&[u8]; 3] = [
            &[0x8b, 0x04, 0x25, 0x00, 0x00, 0x02, 0x00],
            &[opcode, 0x4c, 0x24, 0xf8],
            RETURN,
        ];
        let text = shown_as(&code, profile::current());
        let lines = statements(&text);
        let line = |part: &str| lines.iter().position(|line| line.contains(part));
        let (Some(read), Some(store)) = (line("g_20000"), line("local_8 = ")) else {
            panic!("{text}");
        };
        read < store
    };
    assert!(!shown(0x89));
    assert!(shown(0x87));
}

/// Nobody else sees a slot of the frame whose address never leaves the
/// function: its read is printed where its value is used, as before.
#[test]
fn a_read_of_a_private_slot_still_passes() {
    // `mov [rsp-8], edx`, `mov eax, [rsp-8]`.
    let save: &[u8] = &[0x89, 0x54, 0x24, 0xf8];
    let read: &[u8] = &[0x8b, 0x44, 0x24, 0xf8];
    let with = |between: &[u8]| shown_as(&[save, read, between, RETURN], profile::current());
    let plain = with(CLEAR);
    assert!(plain.contains("return local_8;"), "{plain}");
    assert_eq!(with(LOCK_CLEAR), plain);
    let fenced = with(MFENCE);
    assert_eq!(
        statements(&fenced),
        ["local_8 = rdx;", "__mfence();", "return local_8;"],
        "{fenced}"
    );
    // `imul eax, eax` reads the slot twice, behind the fence too.
    let squared = |fence: &[&[u8]]| {
        let mut code = vec![save, read];
        code.extend(fence);
        code.extend([&[0x0f, 0xaf, 0xc0], RETURN]);
        statements(&shown_as(&code, profile::current()))
    };
    let plain = squared(&[]);
    assert_eq!(plain.len(), 2, "{plain:?}");
    let fence = "__mfence();".to_owned();
    assert_eq!(
        squared(&[MFENCE]),
        [plain[0].clone(), fence, plain[1].clone()]
    );
}

/// A plan of version 0.2.4 keeps its text, which has the read behind the
/// exchange and no fence.
#[test]
fn an_earlier_plan_keeps_its_text() {
    let before = profile::before_outputs_025();
    for (ordering, plain) in [
        (vec![READ, LOCK_CLEAR, RETURN], vec![READ, CLEAR, RETURN]),
        (vec![READ, MFENCE, STORE, RETURN], vec![READ, STORE, RETURN]),
    ] {
        let text = shown_as(&ordering, before);
        assert_eq!(
            statements(&text),
            statements(&shown_as(&plain, before)),
            "{text}"
        );
        assert!(!text.contains("fence"), "{text}");
    }
}

/// What the text computes is still what the instructions compute.
#[test]
fn a_fence_changes_no_value() {
    for fence in [MFENCE, LFENCE, SFENCE] {
        let instructions = [READ, STORE, fence, READ_AGAIN, ADD, RETURN];
        let graph = graph("elf", "x86_64", ENTRY, &[(&instructions, &[])]);
        let profile = profile::for_graph(profile::current(), &graph);
        let ir = lift_function_for_profile(&graph, profile);
        let options = BuildOptions {
            observe_all_exits: true,
            memory_order: Cpu::of("x86_64"),
            ..build_options(profile)
        };
        let hir = ssa_build::build(&ir, &options).unwrap().function;
        assert_eq!(
            (0..hir.values.len() as u32)
                .filter(|&id| hir.fence(id).is_some())
                .count(),
            1
        );
        for seed in 1..9 {
            let expected = run_ir(&ir, seed, 16).unwrap();
            let built = run_hir(&hir, seed, 16).unwrap();
            check_refines(&expected, &built).unwrap();
        }
    }
}

/// The instructions told apart, by their bytes: the prefixes of an exchange,
/// its form with two registers, and the other instructions of `0F AE`.
#[test]
fn only_the_ordering_instructions_are_points() {
    let point = |effects: Vec<Effect>, bytes: &str| {
        Cpu::X86.point(&InstructionIr {
            address: ENTRY,
            size: bytes.len() as u32 / 2,
            bytes: InstructionBytes::from(bytes),
            status: LiftStatus::Exact,
            effects,
            pe_import: None,
        })
    };
    let full = Some(Point::Access(MemoryOrder::Full));
    let written = graph("elf", "x86_64", ENTRY, &[(&[STORE, RETURN], &[])]);
    let written = lift_function_for_profile(&written, profile::current());
    let store = || written.blocks[0].instructions[0].effects.clone();
    for exchange in [
        "8707",
        "4887442408",
        "664187442408",
        "658604250000",
        "f38707",
    ] {
        assert_eq!(point(store(), exchange), full, "{exchange}");
    }
    // `mov [rdi], esi`, `add [rdi+0x86], esi`, `mov dword [rdi], 0x87`.
    for plain in ["8937", "01b786000000", "c70787000000"] {
        assert_eq!(point(store(), plain), None, "{plain}");
    }
    assert_eq!(point(vec![Effect::Nop], "87db"), None);
    assert_eq!(point(vec![Effect::X86Lock], "f08327"), full);
    let fence = |bytes| point(vec![Effect::Nop], bytes);
    assert_eq!(fence("0faef0"), Some(Point::Fence(Fence::X86Mfence)));
    assert_eq!(fence("0faee8"), Some(Point::Fence(Fence::X86Lfence)));
    assert_eq!(fence("0faef8"), Some(Point::Fence(Fence::X86Sfence)));
    // A REX prefix changes nothing.
    assert_eq!(fence("480faef0"), Some(Point::Fence(Fence::X86Mfence)));
    assert_eq!(fence("410faee8"), Some(Point::Fence(Fence::X86Lfence)));
    // CLFLUSH, CLFLUSHOPT, TPAUSE, INCSSP, PAUSE and a plain NOP.
    for other in [
        "0fae3f",
        "480fae3f",
        "660fae3f",
        "660faef0",
        "66480faef0",
        "f3480faee8",
        "f00faef0",
        "f390",
        "90",
        "0fae7c2408",
    ] {
        assert_eq!(fence(other), None, "{other}");
    }
    assert_eq!(Cpu::of("aarch64"), None);
}
