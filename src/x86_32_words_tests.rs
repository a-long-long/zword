//! What becomes of a pushed ECX or EDX, from instruction bytes: for the
//! function's own header and for its callers alike.

use super::*;
use I386Kind::{Cdecl, Fastcall, Stdcall, Thiscall};

const CALLEE: u64 = 0x402000;

/// A caller-clean callee that is seen to read these stack words.
fn reads(words: u32) -> CalleeStack {
    CalleeStack {
        stack_read: 4 * (32 - words.leading_zeros()) as u16,
        reads: Some(words),
        ..pops(0)
    }
}

/// The registers `blocks` take, as its own header says and as a caller of it
/// learns, when the function at [`CALLEE`] is `callee`.
fn takes(rule: ReadRule, blocks: Vec<Block>, callee: &CalleeStack) -> I386Kind {
    let mut graph = graph(blocks);
    warn(&mut graph, CALLEE, callee);
    let ir = crate::ir::lift_function_for_schema(&graph, crate::ir::I386_ABI_IR_SCHEMA_VERSION);
    let CallConvention::I386(own) = own_convention(rule, &ir, &Default::default()) else {
        panic!("a PE i386 function has an i386 convention");
    };
    let summary = summary_under(rule, &graph, &[(CALLEE, callee.clone())]);
    let seen = match (summary.ecx, summary.edx) {
        (_, true) => Fastcall,
        (true, false) => Thiscall,
        (false, false) if own.callee_pops > 0 => Stdcall,
        (false, false) => Cdecl,
    };
    assert_eq!(own.kind, seen, "{rule:?}: {:?}", summary.words());
    own.kind
}

/// `code` at 0x401000, whose `e8` operands are written as calls of `CALLEE`.
fn body(code: &[u8]) -> Vec<Block> {
    vec![block(0x401000, &calling(0x401000, code), &[])]
}

/// `code` with every `call 0xaaaaaaaa` aimed at [`CALLEE`].
fn calling(start: u64, code: &[u8]) -> Vec<u8> {
    let mut code = code.to_vec();
    while let Some(at) = code.windows(4).position(|bytes| bytes == [0xaa; 4]) {
        let next = start + at as u64 + 4;
        code[at..at + 4].copy_from_slice(&((CALLEE - next) as u32).to_le_bytes());
    }
    code
}

const CALL: [u8; 5] = [0xe8, 0xaa, 0xaa, 0xaa, 0xaa];

fn joined(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

#[test]
fn a_pushed_register_is_a_parameter_where_the_callee_reads_the_word() {
    // push edx; push ecx; call f; add esp, 8; ret
    let code = joined(&[&[0x52, 0x51], &CALL, &[0x83, 0xc4, 0x08, 0xc3]]);
    for (words, kind) in [
        (0b11, Fastcall),
        (0b01, Thiscall),
        (0b10, Fastcall),
        // Nothing says that the callee reads them.
        (0b00, Cdecl),
    ] {
        let callee = CalleeStack {
            stack_read: 8,
            ..reads(words)
        };
        assert_eq!(
            takes(ReadRule::Outputs025, body(&code), &callee),
            kind,
            "{words:#b}"
        );
        // Earlier versions took no push for a read.
        assert_eq!(takes(ReadRule::Before025, body(&code), &callee), Cdecl);
    }
    // A graph made before 0.2.5 does not say which words are read.
    let silent = CalleeStack {
        stack_read: 8,
        ..pops(0)
    };
    assert_eq!(takes(ReadRule::Outputs025, body(&code), &silent), Cdecl);
}

#[test]
fn a_callee_whose_code_was_not_followed_reads_no_word_for_certain() {
    let code = joined(&[&[0x51], &CALL, &[0x59, 0xc3]]);
    let unknown = CalleeStack {
        pops: Err("depth".to_owned()),
        reads: Some(0),
        ..CalleeStack::default()
    };
    assert_eq!(takes(ReadRule::Outputs025, body(&code), &unknown), Cdecl);
    // What was seen of it before the walk ended still counts.
    let seen = CalleeStack {
        reads: Some(1),
        stack_read: 4,
        ..unknown
    };
    let graph = graph(body(&code));
    assert!(summary_under(ReadRule::Outputs025, &graph, &[(CALLEE, seen)]).ecx);
}

/// `push ecx` for four bytes of stack.
#[test]
fn a_pushed_register_that_only_makes_room_is_no_parameter() {
    let one = reads(1);
    let cases: [(&str, Vec<u8>, I386Kind); 8] = [
        (
            "push ecx; mov dword ptr [esp], 1; mov eax, [esp]; pop ecx; ret",
            joined(&[
                &[0x51, 0xc7, 0x04, 0x24, 1, 0, 0, 0],
                &[0x8b, 0x04, 0x24, 0x59, 0xc3],
            ]),
            Cdecl,
        ),
        (
            "push ecx; mov eax, [esp]; pop ecx; ret",
            vec![0x51, 0x8b, 0x04, 0x24, 0x59, 0xc3],
            Thiscall,
        ),
        (
            "push ecx; and dword ptr [esp], 0; pop ecx; ret",
            vec![0x51, 0x83, 0x24, 0x24, 0x00, 0x59, 0xc3],
            Cdecl,
        ),
        (
            "push ecx; mov byte ptr [esp], 1; mov eax, [esp]; pop ecx; ret",
            joined(&[
                &[0x51, 0xc6, 0x04, 0x24, 1],
                &[0x8b, 0x04, 0x24, 0x59, 0xc3],
            ]),
            Cdecl,
        ),
        (
            "push ecx; lea eax, [esp]; push eax; call f; mov eax, [esp+4]; add esp, 8; ret",
            joined(&[
                &[0x51, 0x8d, 0x04, 0x24, 0x50],
                &CALL,
                &[0x8b, 0x44, 0x24, 0x04, 0x83, 0xc4, 0x08, 0xc3],
            ]),
            Cdecl,
        ),
        (
            "push ebp; mov ebp, esp; push ecx; push 1; call f; pop eax; mov eax, [ebp-4]; leave",
            joined(&[
                &[0x55, 0x8b, 0xec, 0x51, 0x6a, 0x01],
                &CALL,
                &[0x58, 0x8b, 0x45, 0xfc, 0xc9, 0xc3],
            ]),
            Thiscall,
        ),
        (
            "push ecx; add esp, 4; push 1; call f; mov eax, [esp]; pop ecx; ret",
            joined(&[
                &[0x51, 0x83, 0xc4, 0x04, 0x6a, 0x01],
                &CALL,
                &[0x8b, 0x04, 0x24, 0x59, 0xc3],
            ]),
            Cdecl,
        ),
        (
            // f takes the word above the one pushed for room.
            "push ecx; push 1; call f; add esp, 8; ret",
            joined(&[&[0x51, 0x6a, 0x01], &CALL, &[0x83, 0xc4, 0x08, 0xc3]]),
            Cdecl,
        ),
    ];
    for (name, code, kind) in cases {
        assert_eq!(
            takes(ReadRule::Outputs025, body(&code), &one),
            kind,
            "{name}"
        );
    }
}

/// Room on one path, a read of the entry value on the other.
#[test]
fn one_path_that_reads_the_word_is_enough() {
    // cmp dword ptr [esp+4], 0; push ecx; je L; mov dword ptr [esp], 1;
    // L: mov eax, [esp]; pop ecx; ret
    let head = [0x83, 0x7c, 0x24, 0x04, 0x00, 0x51];
    let store = [0xc7, 0x04, 0x24, 1, 0, 0, 0];
    let tail = [0x8b, 0x04, 0x24, 0x59, 0xc3];
    let blocks = |both: bool| {
        let first = if both {
            joined(&[&head, &store, &[0x74, 0x07]])
        } else {
            joined(&[&head, &[0x74, 0x07]])
        };
        let middle = 0x401000 + first.len() as u64;
        vec![
            block(0x401000, &first, &[middle, middle + 7]),
            block(middle, &store, &[middle + 7]),
            block(middle + 7, &tail, &[]),
        ]
    };
    let none = reads(0);
    assert_eq!(takes(ReadRule::Outputs025, blocks(false), &none), Thiscall);
    assert_eq!(takes(ReadRule::Outputs025, blocks(true), &none), Cdecl);
}

#[test]
fn a_pop_brings_the_entry_value_back() {
    // push ecx; call f; pop ecx; mov eax, [ecx]; ret, and without the read.
    let saved = joined(&[&[0x51], &CALL, &[0x59, 0x8b, 0x01, 0xc3]]);
    let unused = joined(&[&[0x51], &CALL, &[0x59, 0x8b, 0xc0, 0xc3]]);
    let nothing = reads(0);
    assert_eq!(
        takes(ReadRule::Outputs025, body(&saved), &nothing),
        Thiscall
    );
    assert_eq!(takes(ReadRule::Before025, body(&saved), &nothing), Cdecl);
    assert_eq!(takes(ReadRule::Outputs025, body(&unused), &nothing), Cdecl);
    // Into another register: push edx; pop esi; mov eax, [esi]; ret
    let moved = [0x52, 0x5e, 0x8b, 0x06, 0xc3];
    assert_eq!(
        takes(ReadRule::Outputs025, body(&moved), &nothing),
        Fastcall
    );
    // Of a callee whose stack effect is not known, the function's own text
    // goes by the pop behind the call and reads the register. What a caller
    // learns does not rest on that: the word is lost there.
    let unknown = CalleeStack {
        pops: Err("tail".to_owned()),
        ..nothing
    };
    let mut graph = graph(body(&saved));
    warn(&mut graph, CALLEE, &unknown);
    let ir = crate::ir::lift_function_for_schema(&graph, crate::ir::I386_ABI_IR_SCHEMA_VERSION);
    let CallConvention::I386(own) = own_convention(ReadRule::Outputs025, &ir, &Default::default())
    else {
        panic!("a PE i386 function has an i386 convention");
    };
    assert_eq!(own.kind, Thiscall);
    let summary = summary_of(&graph, &[(CALLEE, unknown)]);
    assert!(!summary.ecx && summary.pops.is_err(), "{summary:?}");
}

#[test]
fn a_register_handed_on_is_a_parameter_while_it_is_whole() {
    let takes_ecx = CalleeStack {
        ecx: true,
        ..reads(0)
    };
    // call f; ret
    let code = joined(&[&CALL, &[0xc3]]);
    assert_eq!(
        takes(ReadRule::Outputs025, body(&code), &takes_ecx),
        Thiscall
    );
    // mov ecx, 1; call f; ret
    let code = joined(&[&[0xb9, 1, 0, 0, 0], &CALL, &[0xc3]]);
    assert_eq!(takes(ReadRule::Outputs025, body(&code), &takes_ecx), Cdecl);
    // mov cl, 1; call f; ret: the function's own value of a byte parameter.
    let code = joined(&[&[0xb1, 0x01], &CALL, &[0xc3]]);
    assert_eq!(takes(ReadRule::Outputs025, body(&code), &takes_ecx), Cdecl);
    // mov cl, 1; push ecx; call f; pop ecx; ret
    let code = joined(&[&[0xb1, 0x01, 0x51], &CALL, &[0x59, 0xc3]]);
    assert_eq!(takes(ReadRule::Outputs025, body(&code), &reads(1)), Cdecl);
}

/// A jump into another function hands it what this one has not changed.
#[test]
fn what_a_tail_jump_hands_on_is_what_the_function_left() {
    let target = CalleeStack {
        ecx: true,
        edx: true,
        ..reads(0b101)
    };
    let jumping = |code: &[u8]| {
        let mut code = code.to_vec();
        code.push(0xe9);
        let next = 0x401000 + code.len() as u64 + 4;
        code.extend(((CALLEE - next) as u32).to_le_bytes());
        let graph = graph(vec![block(0x401000, &code, &[])]);
        summary_of(&graph, &[(CALLEE, target.clone())])
    };
    let plain = jumping(&[]);
    assert_eq!(
        (plain.ecx, plain.edx, plain.reads),
        (true, true, Some(0b101))
    );
    // mov ecx, 1; mov dword ptr [esp+0Ch], 2
    let changed = jumping(&[0xb9, 1, 0, 0, 0, 0xc7, 0x44, 0x24, 0x0c, 2, 0, 0, 0]);
    assert_eq!(
        (changed.ecx, changed.edx, changed.reads),
        (false, true, Some(0b001))
    );
}

#[test]
fn a_summary_names_the_stack_words_its_code_reads() {
    let words = |code: &[u8]| {
        let summary = summary_of(&graph(body(code)), &[(CALLEE, reads(1))]);
        assert_eq!(CalleeStack::parse(&summary.words()), Some(summary.clone()));
        summary.reads.expect("0.2.5 names the words")
    };
    // mov eax, [esp+8]; ret
    assert_eq!(words(&[0x8b, 0x44, 0x24, 0x08, 0xc3]), 0b10);
    // movzx eax, byte ptr [esp+5]; ret
    assert_eq!(words(&[0x0f, 0xb6, 0x44, 0x24, 0x05, 0xc3]), 0b01);
    // fld qword ptr [esp+4]; ret
    assert_eq!(words(&[0xdd, 0x44, 0x24, 0x04, 0xc3]), 0b11);
    // mov dword ptr [esp+4], 1; mov eax, [esp+4]; ret
    assert_eq!(
        words(&[
            0xc7, 0x44, 0x24, 0x04, 1, 0, 0, 0, 0x8b, 0x44, 0x24, 0x04, 0xc3
        ]),
        0
    );
    // or dword ptr [esp+4], -1; ret
    assert_eq!(words(&[0x83, 0x4c, 0x24, 0x04, 0xff, 0xc3]), 0);
    // push dword ptr [esp+4]; call f; pop ecx; ret
    assert_eq!(
        words(&joined(&[&[0xff, 0x74, 0x24, 0x04], &CALL, &[0x59, 0xc3]])),
        0b01
    );
    // Before 0.2.5 a summary says nothing of them.
    let graph = graph(body(&[0x8b, 0x44, 0x24, 0x08, 0xc3]));
    let before = summary_under(ReadRule::Before025, &graph, &[]);
    assert_eq!(before.reads, None);
    assert_eq!(before.words(), ["ret=0", "args=8"]);
    assert_eq!(
        summary_under(ReadRule::Outputs025, &graph, &[]).words(),
        ["ret=0", "args=8", "reads=0x2"]
    );
}

/// `push edx; push ecx; call [wcschr]`: a prototype counts the words.
#[test]
fn an_import_reads_what_its_prototype_counts() {
    let own = |code: &[u8], import: &str| {
        let graph = importing_graph(code, &[import]);
        let ir = crate::ir::lift_function_for_schema(&graph, crate::ir::I386_ABI_IR_SCHEMA_VERSION);
        let CallConvention::I386(own) =
            own_convention(ReadRule::Outputs025, &ir, &Default::default())
        else {
            panic!("a PE i386 function has an i386 convention");
        };
        let evidence = |slot: u64| import_evidence(&import_target(slot, import)).ok();
        let summary = summarize_graph(
            ReadRule::Outputs025,
            &graph,
            &|slot| slot == 0x402060,
            &evidence,
            &mut |_| panic!("no direct call"),
        );
        let seen = match (summary.ecx, summary.edx) {
            (_, true) => Fastcall,
            (true, false) => Thiscall,
            (false, false) => Cdecl,
        };
        assert_eq!(own.kind, seen, "{import}");
        own.kind
    };
    // push ecx; call [0x402060]; ret
    let sleep = [0x51, 0xff, 0x15, 0x60, 0x20, 0x40, 0, 0xc3];
    assert_eq!(own(&sleep, "Sleep"), Thiscall);
    // push ecx; push 1; call [0x402060]; pop ecx; ret: room beside it.
    let beside = [0x51, 0x6a, 1, 0xff, 0x15, 0x60, 0x20, 0x40, 0, 0x59, 0xc3];
    assert_eq!(own(&beside, "Sleep"), Cdecl);
    // push edx; push ecx; call [0x402060]; add esp, 8; ret
    let both = [
        0x52, 0x51, 0xff, 0x15, 0x60, 0x20, 0x40, 0, 0x83, 0xc4, 8, 0xc3,
    ];
    assert_eq!(own(&both, "wcschr"), Fastcall);
    // Of a variadic function the declared words are known, the rest not.
    assert_eq!(own(&both, "wsprintfW"), Fastcall);
    let declared = import_evidence(&import_target(0x402060, "wsprintfW")).unwrap();
    assert_eq!((declared.words, declared.reads), (None, 0b11));
}

/// The header and the call of `push edx; push ecx; call f`.
#[test]
fn the_text_declares_the_registers_it_passes() {
    use crate::decompile::pipeline::{Context, run};
    use crate::decompile::profile;
    let code = joined(&[&[0x52, 0x51], &CALL, &[0x83, 0xc4, 0x08, 0xc3]]);
    let mut graph = graph(body(&code));
    warn(&mut graph, CALLEE, &reads(0b11));
    for (requested, expected) in [
        (profile::current(), &["ecx", "edx"][..]),
        (profile::before_outputs_025(), &[][..]),
    ] {
        let output = run(&graph, &Context::for_profile(requested));
        let text = output.decompilation.text();
        let header = text
            .lines()
            .find(|line| line.contains("sub_401000("))
            .expect("a function header");
        assert_eq!(parameter_names(header), expected, "{text}");
        assert!(text.contains("sub_402000(ecx, edx)"), "{text}");
    }
}

/// `push edx; push ecx; call f` where nothing says that `f` reads a word.
#[test]
fn a_word_the_callee_may_not_read_is_marked_and_makes_no_parameter() {
    use crate::decompile::pipeline::{Context, run};
    use crate::decompile::profile;
    let code = joined(&[&[0x52, 0x51], &CALL, &[0x83, 0xc4, 0x08, 0xc3]]);
    // mov eax, [esp+4]; push eax; push ecx; call f; add esp, 8; ret
    let computed = joined(&[
        &[0x8b, 0x44, 0x24, 0x04, 0x50, 0x51],
        &CALL,
        &[0x83, 0xc4, 0x08, 0xc3],
    ]);
    let shown = |code: &[u8], words, requested| {
        let mut graph = graph(body(code));
        let callee = CalleeStack {
            stack_read: 8,
            ..reads(words)
        };
        warn(&mut graph, CALLEE, &callee);
        let output = run(&graph, &Context::for_profile(requested));
        let text = output.decompilation.text();
        let header = text
            .lines()
            .find(|line| line.contains("sub_401000("))
            .expect("a function header");
        let call = text
            .split_once("sub_402000(")
            .and_then(|(_, rest)| rest.split_once(')'))
            .expect("the call")
            .0;
        (parameter_names(header).join(", "), call.to_owned())
    };
    let now = profile::current();
    let pair = |params: &str, call: &str| (params.to_owned(), call.to_owned());
    assert_eq!(shown(&code, 0b11, now), pair("ecx, edx", "ecx, edx"));
    assert_eq!(shown(&code, 0b01, now), pair("ecx", "ecx, /*?*/ edx"));
    assert_eq!(shown(&code, 0b00, now), pair("", "/*?*/ ecx, /*?*/ edx"));
    // One of two words with the register is read.
    let twice = joined(&[&[0x51, 0x51], &CALL, &[0x83, 0xc4, 0x08, 0xc3]]);
    assert_eq!(shown(&twice, 0b01, now), pair("ecx", "ecx, /*?*/ ecx"));
    // A value the function has loaded was loaded to be passed.
    assert_eq!(
        shown(&computed, 0b00, now),
        pair("stack_4", "/*?*/ ecx, stack_4")
    );
    let before = profile::before_outputs_025();
    assert_eq!(shown(&code, 0b00, before), pair("", "ecx, edx"));
}

/// `call f; ret` where `f` reads EDX and not ECX. Its header has `ecx` in
/// front of `edx`, the place of the first register argument.
#[test]
fn a_register_the_callee_leaves_out_is_marked_and_makes_no_parameter() {
    use crate::decompile::pipeline::{Context, run};
    use crate::decompile::profile;
    let edx_alone = CalleeStack {
        edx: true,
        ..reads(0)
    };
    let both = CalleeStack {
        ecx: true,
        ..edx_alone.clone()
    };
    let now = ReadRule::Outputs025;
    let handing = joined(&[&CALL, &[0xc3]]);
    // mov edx, [esp+4]; call f; ret
    let loading = joined(&[&[0x8b, 0x54, 0x24, 0x04], &CALL, &[0xc3]]);
    assert_eq!(takes(now, body(&handing), &edx_alone), Fastcall);
    assert_eq!(takes(now, body(&loading), &edx_alone), Cdecl);
    assert_eq!(takes(now, body(&loading), &both), Thiscall);
    let shown = |code: &[u8], callee: &CalleeStack, requested| {
        let mut graph = graph(body(code));
        warn(&mut graph, CALLEE, callee);
        let output = run(&graph, &Context::for_profile(requested));
        let text = output.decompilation.text();
        let header = text.lines().find(|line| line.contains("sub_401000("));
        let names = parameter_names(header.expect("a function header")).join(", ");
        let call = text
            .split_once("sub_402000(")
            .and_then(|(_, rest)| rest.split_once(')'))
            .expect("the call")
            .0;
        format!("{names}: {call}")
    };
    let current = profile::current();
    assert_eq!(
        shown(&loading, &edx_alone, current),
        "stack_4: /*?*/ ecx, stack_4"
    );
    assert_eq!(
        shown(&loading, &both, current),
        "ecx, stack_4: ecx, stack_4"
    );
    // A function that takes EDX itself has the place of ECX too.
    assert_eq!(
        shown(&handing, &edx_alone, current),
        "ecx, edx: /*?*/ ecx, edx"
    );
    // push ecx; mov edx, [esp+8]; call f; pop ecx; ret, where f reads the
    // word: ECX is a parameter for it, and still a guess at its own place.
    let pushing = joined(&[&[0x51, 0x8b, 0x54, 0x24, 0x08], &CALL, &[0x59, 0xc3]]);
    let word_too = CalleeStack {
        edx: true,
        ..reads(1)
    };
    assert_eq!(
        shown(&pushing, &word_too, current),
        "ecx, stack_4: /*?*/ ecx, stack_4, ecx"
    );
    // The mark belongs to the outputs of 0.2.5, whatever the graph says.
    let before = CalleeStack {
        reads: None,
        ..edx_alone.clone()
    };
    for (callee, says) in [(before, false), (edx_alone, true)] {
        let text = shown(&loading, &callee, profile::before_outputs_025());
        assert!(text.ends_with(": ecx, stack_4"), "{text}");
        // A graph of 0.2.4 keeps the bytes of its lifted code.
        let mut graph = graph(body(&loading));
        warn(&mut graph, CALLEE, &callee);
        let version = crate::ir::I386_ABI_IR_SCHEMA_VERSION;
        let ir = crate::ir::lift_function_for_schema(&graph, version);
        let lifted = serde_json::to_string(&ir).expect("the lifted code");
        assert_eq!(lifted.contains("edx_alone"), says, "{lifted}");
    }
}

/// What a callee takes that no convention describes is not known, in the
/// function's own header and to its callers.
#[test]
fn a_callee_that_reads_other_registers_takes_none_for_certain() {
    let code = joined(&[&CALL, &[0xc3]]);
    let plain = CalleeStack {
        ecx: true,
        edx: true,
        ..reads(0)
    };
    // It stores every register, as MSVC's `_invoke_watson` does.
    let storing = CalleeStack {
        other: Some("ebx"),
        ..plain.clone()
    };
    let now = ReadRule::Outputs025;
    assert_eq!(takes(now, body(&code), &plain), Fastcall);
    assert_eq!(takes(now, body(&code), &storing), Cdecl);
}

/// `mov cx, [esp+4]; push ecx; call f`: a 16-bit argument.
#[test]
fn an_argument_of_a_few_bits_shows_them_and_names_the_rest() {
    use crate::decompile::pipeline::{Context, run};
    use crate::decompile::profile;
    let shown = |code: &[u8], callee: &CalleeStack, requested| {
        let mut graph = graph(body(code));
        warn(&mut graph, CALLEE, callee);
        let output = run(&graph, &Context::for_profile(requested));
        let text = output.decompilation.text();
        let header = text
            .lines()
            .find(|line| line.contains("sub_401000("))
            .expect("a function header");
        let call = text
            .lines()
            .find_map(|line| line.split_once("sub_402000("))
            .expect("the call")
            .1;
        assert!(!text.contains("esp"), "{text}");
        let names = parameter_names(header).join(", ");
        (names, call.to_owned(), text)
    };
    let now = profile::current();
    // mov cx, [esp+4]; push ecx; call f; pop ecx; ret
    let word = joined(&[&[0x66, 0x8b, 0x4c, 0x24, 0x04, 0x51], &CALL, &[0x59, 0xc3]]);
    let (header, call, _) = shown(&word, &reads(1), now);
    assert_eq!(header, "stack_4");
    assert!(
        call.starts_with("stack_4 /* upper 16 bits: ecx at entry */)"),
        "{call}"
    );
    let (_, call, text) = shown(&word, &reads(1), profile::before_outputs_025());
    assert!(!call.contains("at entry"), "{call}");
    assert!(text.contains("(ecx & 0xffff0000) | stack_4"), "{text}");
    // mov ecx, [esp+4]; mov dl, 1; call f; ret, with f a __fastcall
    let fastcall = CalleeStack {
        ecx: true,
        edx: true,
        ..reads(0)
    };
    let byte = joined(&[&[0x8b, 0x4c, 0x24, 0x04, 0xb2, 0x01], &CALL, &[0xc3]]);
    let (header, call, _) = shown(&byte, &fastcall, now);
    assert_eq!(header, "stack_4");
    assert!(
        call.starts_with("stack_4, 1 /* upper 24 bits: edx at entry */)"),
        "{call}"
    );
    // mov eax, [ecx]; mov cx, ax; push ecx; call f; pop ecx; ret: a function
    // that takes ECX may pass its upper half on purpose.
    let taken = joined(&[&[0x8b, 0x01, 0x66, 0x8b, 0xc8, 0x51], &CALL, &[0x59, 0xc3]]);
    let (header, _, text) = shown(&taken, &reads(1), now);
    assert_eq!(header, "ecx");
    assert!(text.contains("(ecx & 0xffff0000) | "), "{text}");
    assert!(!text.contains("at entry"), "{text}");
}
