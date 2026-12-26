//! Pushes of 32-bit x86 code that only make room (`i386_pushes`), from the
//! instruction bytes to the text.

use super::DecompilationStatus;
use super::pipeline::{Context, run};
use super::profile::{self, SemanticProfile};
use crate::analysis::{Block, FunctionGraph};
use crate::x86_32_abi::CalleeStack;
use crate::x86_32_abi::tests::{block, graph, pops, warn};

const START: u64 = 0x401000;
const CALLEE: u64 = 0x402000;

/// `call f`, aimed at [`CALLEE`] by [`blocks`].
const CALL: &[u8] = &[0xe8, 0xaa, 0xaa, 0xaa, 0xaa];
const PUSH_ECX: &[u8] = &[0x51];
const RET: &[u8] = &[0xc3];
/// lea eax, [esp]; push eax
const PASS_ADDRESS: &[u8] = &[0x8d, 0x04, 0x24, 0x50];
/// mov dword ptr [esp], 1
const SET: &[u8] = &[0xc7, 0x04, 0x24, 1, 0, 0, 0];
/// mov eax, [esp+4]; add esp, 8
const RESULT: &[u8] = &[0x8b, 0x44, 0x24, 0x04, 0x83, 0xc4, 0x08];
/// add esp, 8
const DROP_TWO: &[u8] = &[0x83, 0xc4, 0x08];
/// cmp dword ptr [esp+4], 0
const TEST: &[u8] = &[0x83, 0x7c, 0x24, 0x04, 0x00];

const DECLARED: &str = "uint32_t ecx; /* value at entry, no parameter */";
const ONE: &str = "1 push that only makes room not shown";

/// Blocks one behind the other, each with the numbers of its successors.
fn blocks(parts: &[(&[&[u8]], &[usize])]) -> Vec<Block> {
    let codes: Vec<Vec<u8>> = parts.iter().map(|(code, _)| code.concat()).collect();
    let starts: Vec<u64> = codes
        .iter()
        .scan(START, |next, code| {
            let start = *next;
            *next += code.len() as u64;
            Some(start)
        })
        .collect();
    let mut made = Vec::new();
    for ((mut code, &start), (_, successors)) in codes.into_iter().zip(&starts).zip(parts) {
        while let Some(at) = code.windows(5).position(|bytes| bytes == CALL) {
            let next = start + at as u64 + 5;
            code[at + 1..at + 5].copy_from_slice(&((CALLEE - next) as u32).to_le_bytes());
        }
        let successors: Vec<u64> = successors.iter().map(|&number| starts[number]).collect();
        made.push(block(start, &code, &successors));
    }
    made
}

/// A callee that is seen to read these stack words, of `words` it is given.
fn callee(words: u16, reads: u32) -> CalleeStack {
    let mut callee = pops(0);
    callee.stack_read = 4 * words;
    callee.reads = Some(reads);
    callee
}

fn shown(
    graph: &FunctionGraph,
    requested: &'static SemanticProfile,
) -> (DecompilationStatus, String) {
    let output = run(graph, &Context::for_profile(requested));
    (output.decompilation.status, output.decompilation.text())
}

/// The text of a complete function under the 0.2.5 outputs.
fn text(parts: &[(&[&[u8]], &[usize])], callee: &CalleeStack) -> String {
    let mut graph = graph(blocks(parts));
    warn(&mut graph, CALLEE, callee);
    let (status, text) = shown(&graph, profile::current());
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    text
}

fn header(text: &str) -> &str {
    text.lines()
        .find(|line| line.contains("sub_401000("))
        .expect("a function header")
}

#[test]
fn a_push_nothing_reads_is_counted_and_not_shown() {
    let one = callee(1, 1);
    let cases: [(&str, &[&[u8]]); 4] = [
        (
            "overwritten before its address goes to a call",
            &[PUSH_ECX, SET, PASS_ADDRESS, CALL, RESULT, RET],
        ),
        (
            // mov byte ptr [esp+3], 1; movzx eax, byte ptr [esp+3]; pop ecx
            "one byte of it written and read",
            &[
                PUSH_ECX,
                &[0xc6, 0x44, 0x24, 0x03, 0x01],
                &[0x0f, 0xb6, 0x44, 0x24, 0x03, 0x59],
                RET,
            ],
        ),
        (
            // push 1; call f; add esp, 8
            "above the arguments of a call",
            &[PUSH_ECX, &[0x6a, 0x01], CALL, DROP_TWO, RET],
        ),
        (
            // xor eax, eax; pop ecx
            "never used",
            &[PUSH_ECX, &[0x33, 0xc0, 0x59], RET],
        ),
    ];
    for (name, code) in cases {
        let text = text(&[(code, &[])], &one);
        assert!(!text.contains("ecx"), "{name}\n{text}");
        assert!(text.contains(ONE), "{name}\n{text}");
    }
}

#[test]
fn a_push_overwritten_on_one_path_and_dropped_on_the_other_is_not_shown() {
    // cmp dword ptr [esp+4], 0; push ecx; je L;
    // mov dword ptr [esp], 1; lea eax, [esp]; push eax; call f;
    // mov eax, [esp+4]; add esp, 8; ret; L: xor eax, eax; pop ecx; ret
    let long = (SET.len() + PASS_ADDRESS.len() + CALL.len() + RESULT.len() + RET.len()) as u8;
    let text = text(
        &[
            (&[TEST, PUSH_ECX, &[0x74, long]], &[1, 2]),
            (&[SET, PASS_ADDRESS, CALL, RESULT, RET], &[]),
            (&[&[0x33, 0xc0, 0x59], RET], &[]),
        ],
        &callee(1, 1),
    );
    assert!(!text.contains("ecx"), "{text}");
    assert!(text.contains(ONE), "{text}");
}

#[test]
fn a_push_whose_address_is_used_declares_its_register() {
    let one = callee(1, 1);
    // push ecx; lea eax, [esp]; push eax; call f; mov eax, [esp+4]; ...
    let at_once: &[(&[&[u8]], &[usize])] = &[(&[PUSH_ECX, PASS_ADDRESS, CALL, RESULT, RET], &[])];
    // cmp dword ptr [esp+4], 0; push ecx; je L; mov dword ptr [esp], 1;
    // L: lea eax, [esp]; push eax; call f; ...
    let on_one_path: &[(&[&[u8]], &[usize])] = &[
        (&[TEST, PUSH_ECX, &[0x74, SET.len() as u8]], &[1, 2]),
        (&[SET], &[2]),
        (&[PASS_ADDRESS, CALL, RESULT, RET], &[]),
    ];
    // The store comes behind the call.
    let too_late: &[(&[&[u8]], &[usize])] = &[(
        &[PUSH_ECX, PASS_ADDRESS, CALL, &[0x58], SET, &[0x59], RET],
        &[],
    )];
    for code in [at_once, on_one_path, too_late] {
        let text = text(code, &one);
        assert_eq!(text.matches(DECLARED).count(), 1, "{text}");
        assert_eq!(text.matches(" = ecx;").count(), 1, "{text}");
        assert!(!header(&text).contains("ecx"), "{text}");
        assert!(!text.contains("only make"), "{text}");
    }
}

#[test]
fn a_register_the_function_reads_is_a_parameter_and_declared_there_alone() {
    // cmp dword ptr [esp+4], 0; push ecx; je L; mov dword ptr [esp], 1;
    // L: mov eax, [esp]; pop ecx; ret
    let on_one_path: &[(&[&[u8]], &[usize])] = &[
        (&[TEST, PUSH_ECX, &[0x74, SET.len() as u8]], &[1, 2]),
        (&[SET], &[2]),
        (&[&[0x8b, 0x04, 0x24, 0x59], RET], &[]),
    ];
    // push ecx; call f; pop ecx; ret, where f reads the word
    let argument: &[(&[&[u8]], &[usize])] = &[(&[PUSH_ECX, CALL, &[0x59], RET], &[])];
    for code in [on_one_path, argument] {
        let text = text(code, &callee(1, 1));
        assert!(header(&text).contains("ecx"), "{text}");
        assert!(!text.contains("value at entry"), "{text}");
        assert!(!text.contains("only make"), "{text}");
    }
}

#[test]
fn a_marked_argument_declares_the_register_a_push_left_there() {
    // push edx; push ecx; call f; add esp, 8; ret
    let code: &[(&[&[u8]], &[usize])] = &[(&[&[0x52], PUSH_ECX, CALL, DROP_TWO, RET], &[])];
    let both = text(code, &callee(2, 0));
    assert!(both.contains("sub_402000(/*?*/ ecx, /*?*/ edx)"), "{both}");
    assert!(both.contains(DECLARED), "{both}");
    assert!(
        both.contains("uint32_t edx; /* value at entry, no parameter */"),
        "{both}"
    );
    assert!(!header(&both).contains("ecx"), "{both}");
    // f reads the first word: ECX is a parameter, EDX still is none.
    let one = text(code, &callee(2, 1));
    assert!(header(&one).contains("ecx"), "{one}");
    assert!(!one.contains(DECLARED), "{one}");
    assert!(
        one.contains("uint32_t edx; /* value at entry, no parameter */"),
        "{one}"
    );
}

/// ECX in front of the EDX of a callee that reads EDX alone.
#[test]
fn a_register_the_callee_leaves_out_is_declared_without_a_push_too() {
    let mut edx_alone = callee(0, 0);
    edx_alone.edx = true;
    // mov edx, [esp+4]; call f; ret
    let load: &[u8] = &[0x8b, 0x54, 0x24, 0x04];
    let plain = text(&[(&[load, CALL, RET], &[])], &edx_alone);
    assert!(plain.contains("sub_402000(/*?*/ ecx, "), "{plain}");
    assert_eq!(plain.matches(DECLARED).count(), 1, "{plain}");
    assert!(!header(&plain).contains("ecx"), "{plain}");
    // With a push that only makes room: push ecx; ...; pop ecx
    let pushed = text(
        &[(
            &[PUSH_ECX, &[0x8b, 0x54, 0x24, 0x08], CALL, &[0x59], RET],
            &[],
        )],
        &edx_alone,
    );
    assert_eq!(pushed.matches(DECLARED).count(), 1, "{pushed}");
    assert!(pushed.contains(ONE), "{pushed}");
    // A function that takes EDX has a place for ECX in its header, and one
    // that reads ECX has the parameter.
    let handing = text(&[(&[CALL, RET], &[])], &edx_alone);
    // mov edx, [ecx]; call f; ret
    let reading = text(&[(&[&[0x8b, 0x11], CALL, RET], &[])], &edx_alone);
    for text in [handing, reading] {
        assert!(header(&text).contains("ecx"), "{text}");
        assert!(!text.contains("value at entry"), "{text}");
    }
    // Of a callee that reads both, ECX is an argument and so a parameter.
    let mut both = edx_alone;
    both.ecx = true;
    let text = text(&[(&[load, CALL, RET], &[])], &both);
    assert!(header(&text).contains("ecx"), "{text}");
    assert!(!text.contains("value at entry"), "{text}");
}

#[test]
fn a_register_read_beside_the_push_is_not_said_to_be_no_parameter() {
    // test eax, eax; je L; L: push eax; lea ecx, [esp]; push ecx; call f;
    // add esp, 8; ret
    let mut graph = graph(blocks(&[
        (&[&[0x85, 0xc0, 0x74, 0x01]], &[1, 2]),
        (&[RET], &[]),
        (&[&[0x50, 0x8d, 0x0c, 0x24, 0x51], CALL, DROP_TWO, RET], &[]),
    ]));
    warn(&mut graph, CALLEE, &callee(1, 1));
    let (_, text) = shown(&graph, profile::current());
    assert!(text.contains("eax"), "{text}");
    assert!(!text.contains("value at entry"), "{text}");
}

#[test]
fn a_word_that_a_ret_takes_makes_no_room() {
    let one = callee(1, 1);
    let cases: [(&str, &[&[u8]]); 3] = [
        ("the return address", &[PUSH_ECX, RET]),
        // xor eax, eax; push 0x401000: it returns there, with ECX above.
        (
            "above the return address",
            &[PUSH_ECX, &[0x33, 0xc0, 0x68, 0, 0x10, 0x40, 0], RET],
        ),
        // xor eax, eax; ret 4
        ("a ret with a count", &[PUSH_ECX, &[0x33, 0xc0, 0xc2, 4, 0]]),
    ];
    for (name, code) in cases {
        let mut graph = graph(blocks(&[(code, &[])]));
        warn(&mut graph, CALLEE, &one);
        let text = shown(&graph, profile::current()).1;
        assert!(!text.contains("makes room"), "{name}\n{text}");
        assert!(text.contains(" = ecx;"), "{name}\n{text}");
        assert_eq!(text.matches(DECLARED).count(), 1, "{name}\n{text}");
    }
    // cmp dword ptr [esp+4], 0; push ecx; je L; pop ecx; ret; L: ret: only one
    // of two ways gives the word up.
    let mut graph = graph(blocks(&[
        (&[TEST, PUSH_ECX, &[0x74, 0x02]], &[1, 2]),
        (&[&[0x59], RET], &[]),
        (&[RET], &[]),
    ]));
    warn(&mut graph, CALLEE, &one);
    let text = shown(&graph, profile::current()).1;
    assert!(!text.contains("makes room"), "{text}");
    // Both ways give it up in front of one return.
    let both: &[(&[&[u8]], &[usize])] = &[
        // cmp dword ptr [esp+4], 0; push ecx; je +3
        (&[TEST, PUSH_ECX, &[0x74, 0x03]], &[1, 2]),
        // pop ecx; jmp +3
        (&[&[0x59, 0xeb, 0x03]], &[3]),
        // add esp, 4
        (&[&[0x83, 0xc4, 0x04]], &[3]),
        (&[&[0x33, 0xc0], RET], &[]),
    ];
    assert!(self::text(both, &one).contains(ONE));
}

#[test]
fn a_push_in_an_aligned_frame_is_followed_there() {
    // push ebp; mov ebp, esp; and esp, -8; push ecx
    let prologue: &[u8] = &[0x55, 0x8b, 0xec, 0x83, 0xe4, 0xf8, 0x51];
    // pop ecx; mov eax, [esp]; mov esp, ebp; pop ebp; ret
    let end: &[u8] = &[0x59, 0x8b, 0x04, 0x24, 0x8b, 0xe5, 0x5d, 0xc3];
    // mov eax, [ebp-8]: a word that may be the pushed one
    let through_ebp: &[u8] = &[0x8b, 0x45, 0xf8, 0x8b, 0xe5, 0x5d, 0xc3];
    let shown = |code: &[&[u8]]| {
        let mut graph = graph(blocks(&[(code, &[])]));
        warn(&mut graph, CALLEE, &callee(1, 1));
        shown(&graph, profile::current()).1
    };
    let text = shown(&[prologue, SET, PASS_ADDRESS, CALL, end]);
    assert!(!text.contains("ecx"), "{text}");
    assert!(text.contains(ONE), "{text}");
    let text = shown(&[prologue, PASS_ADDRESS, CALL, end]);
    assert_eq!(text.matches(DECLARED).count(), 1, "{text}");
    let text = shown(&[prologue, through_ebp]);
    assert!(text.contains(" = ecx;"), "{text}");
    assert!(!text.contains("value at entry"), "{text}");
}

#[test]
fn elf_code_leaves_the_push_out_and_says_nothing_of_the_register() {
    let shown = |code: &[&[u8]]| {
        let mut graph = graph(blocks(&[(code, &[])]));
        graph.format = "elf".to_owned();
        shown(&graph, profile::current()).1
    };
    // xor eax, eax; add esp, 4
    let text = shown(&[PUSH_ECX, &[0x33, 0xc0, 0x83, 0xc4, 0x04], RET]);
    assert!(!text.contains("ecx"), "{text}");
    assert!(text.contains(ONE), "{text}");
    // A static function of GCC may be given ECX.
    let text = shown(&[PUSH_ECX, PASS_ADDRESS, CALL, RESULT, RET]);
    assert!(text.contains(" = ecx;"), "{text}");
    assert!(!text.contains("value at entry"), "{text}");
}

#[test]
fn earlier_plans_keep_their_text() {
    let earlier = |code: &[&[u8]], callee: &CalleeStack| {
        let mut graph = graph(blocks(&[(code, &[])]));
        warn(&mut graph, CALLEE, callee);
        shown(&graph, profile::before_outputs_025()).1
    };
    // xor eax, eax; pop ecx
    let text = earlier(&[PUSH_ECX, &[0x33, 0xc0, 0x59], RET], &callee(1, 1));
    assert!(!text.contains("only make"), "{text}");
    let text = earlier(&[PUSH_ECX, PASS_ADDRESS, CALL, RESULT, RET], &callee(1, 1));
    assert!(text.contains(" = ecx;"), "{text}");
    assert!(!text.contains("value at entry"), "{text}");
    // mov edx, [esp+4]; call f; ret
    let mut edx_alone = callee(0, 0);
    edx_alone.edx = true;
    let text = earlier(&[&[0x8b, 0x54, 0x24, 0x04], CALL, RET], &edx_alone);
    assert!(!text.contains("value at entry"), "{text}");
}
