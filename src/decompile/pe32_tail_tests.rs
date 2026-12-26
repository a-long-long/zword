//! Jumps of 32-bit Windows functions through an import's slot
//! (`calls::i386::import_tail_calls`, the 0.2.5 outputs).

use super::DecompilationStatus::{Complete, Partial};
use super::calls::CallTable;
use super::eval::{self, HirError};
use super::hir::Terminator;
use super::pipeline::{Context, Output, run};
use super::profile;
use crate::analysis::FunctionGraph;
use crate::x86_32_abi::tests::{block, graph, importing, importing_graph, parameter_names};

/// `jmp [0x402060]`, `jmp [0x402064]`: the first and the second import.
const JUMP: [u8; 6] = [0xff, 0x25, 0x60, 0x20, 0x40, 0x00];
const SECOND: [u8; 6] = [0xff, 0x25, 0x64, 0x20, 0x40, 0x00];

fn now(graph: &FunctionGraph) -> Output {
    run(graph, &Context::for_profile(profile::current()))
}

/// The jump of `graph` as the outputs before 0.2.5 show it.
fn before(graph: &FunctionGraph) {
    let output = run(graph, &Context::for_profile(profile::before_outputs_025()));
    let text = output.decompilation.text();
    assert!(text.contains("__jump_indirect("), "{text}");
    assert_eq!(output.decompilation.status, Partial, "{text}");
}

/// The parameters in the header of `text`.
fn parameters(text: &str) -> &str {
    let (_, rest) = text.split_once("sub_401000(").unwrap();
    rest.split_once(") {").unwrap().0
}

/// The line of `text` with the function's name and parameters.
fn header(text: &str) -> &str {
    let mut lines = text.lines();
    lines.find(|line| line.contains("sub_401000(")).unwrap()
}

fn with_jump(code: &[u8]) -> Vec<u8> {
    [code, &JUMP].concat()
}

/// What the call of `import` at the end of `text` passes. An expression has
/// a limited size, so a long list has variables for its last words: each is
/// answered by what it was set to.
fn passed<'a>(text: &'a str, import: &str) -> Vec<&'a str> {
    let (_, call) = text.split_once(&format!("return {import}(")).unwrap();
    let (list, _) = call.split_once("); /* tail call */").unwrap();
    let value = |arg: &'a str| match text.split_once(&format!(" {arg} = ")) {
        Some((_, set)) => set.split(';').next().unwrap(),
        None => arg,
    };
    list.split(", ").map(value).collect()
}

/// Why the function is partial.
fn reasons(output: &Output) -> Vec<&str> {
    assert_eq!(output.decompilation.status, Partial);
    let unknowns = output.decompilation.unknowns.iter();
    unknowns.map(|unknown| unknown.reason.as_str()).collect()
}

/// `first; je L; exits[0]; L: exits[1]` with the import slots `imports`.
fn two_exits(first: &[u8], exits: [&[u8]; 2], imports: &[&str]) -> FunctionGraph {
    let skipped = u8::try_from(exits[0].len()).unwrap();
    let first = [first, &[0x74, skipped]].concat();
    let next = 0x401000 + first.len() as u64;
    let last = next + exits[0].len() as u64;
    let blocks = vec![
        block(0x401000, &first, &[next, last]),
        block(next, exits[0], &[]),
        block(last, exits[1], &[]),
    ];
    importing(graph(blocks), imports)
}

/// `cmp dword [esp+4], 0`.
const TEST_WORD: [u8; 5] = [0x83, 0x7c, 0x24, 0x04, 0x00];

#[test]
fn a_jump_through_an_import_slot_calls_the_import_with_the_functions_arguments() {
    for (code, how) in [
        (with_jump(&[]), "one instruction"),
        // mov edi, edi; push ebp; mov ebp, esp; pop ebp
        (
            with_jump(&[0x8b, 0xff, 0x55, 0x8b, 0xec, 0x5d]),
            "a frame set up and taken down",
        ),
        // mov eax, [0x402060]; jmp eax
        (
            vec![0xa1, 0x60, 0x20, 0x40, 0x00, 0xff, 0xe0],
            "through a register",
        ),
    ] {
        // CloseHandle takes one word and removes it.
        let graph = importing_graph(&code, &["CloseHandle"]);
        before(&graph);
        let output = now(&graph);
        let text = output.decompilation.text();
        assert!(text.contains("return CloseHandle("), "{how}: {text}");
        assert!(text.contains("stack_4); /* tail call */"), "{how}: {text}");
        assert!(!text.contains("__jump_indirect"), "{how}: {text}");
        assert!(parameters(&text).ends_with(" stack_4"), "{how}: {text}");
        assert!(!parameters(&text).contains(','), "{how}: {text}");
        assert_eq!(
            output.decompilation.status, Complete,
            "{how}: {text}\n{:?}",
            output.decompilation.unknowns
        );
    }
}

#[test]
fn every_word_the_import_takes_is_a_parameter() {
    // `__stdcall` with three words by its decoration.
    let output = now(&importing_graph(&JUMP, &["_Unlisted@12"]));
    let text = output.decompilation.text();
    assert!(
        text.contains("stack_4, stack_8, stack_c); /* tail call */"),
        "{text}"
    );
    assert_eq!(parameters(&text).split(", ").count(), 3, "{text}");
    assert_eq!(output.decompilation.status, Complete, "{text}");
}

#[test]
fn an_import_without_parameters_gets_an_empty_list() {
    let output = now(&importing_graph(&JUMP, &["GetLastError"]));
    let text = output.decompilation.text();
    assert!(
        text.contains("return GetLastError(); /* tail call */"),
        "{text}"
    );
    assert_eq!(parameters(&text), "", "{text}");
    assert_eq!(output.decompilation.status, Complete, "{text}");
}

/// A header has twelve words from the stack at most (`CreateServiceW` takes
/// thirteen). The call shows what the import takes, and the function says
/// that its header does not.
#[test]
fn an_import_with_more_words_than_a_header_shows_keeps_the_function_partial() {
    for (name, words) in [("_Thirteen@52", 13), ("_Most@256", 64)] {
        let output = now(&importing_graph(&JUMP, &[name]));
        let expected = format!(
            "32-bit tail call: the import takes {words} words from the stack, and the header \
             shows 12 at most"
        );
        let text = output.decompilation.text();
        assert_eq!(reasons(&output), [expected], "{text}");
        assert_eq!(parameter_names(header(&text)).len(), 12, "{text}");
    }
}

#[test]
fn an_import_with_as_many_words_as_a_header_shows_is_whole() {
    let output = now(&importing_graph(&JUMP, &["_Twelve@48"]));
    let text = output.decompilation.text();
    assert_eq!(output.decompilation.status, Complete, "{text}");
    assert_eq!(parameter_names(header(&text)).len(), 12, "{text}");
}

/// A word the header has no name for is read through `esp`.
#[test]
fn an_import_gets_every_word_it_takes() {
    for (name, words) in [("_Twelve@48", 12), ("_Thirteen@52", 13), ("_Most@256", 64)] {
        let text = now(&importing_graph(&JUMP, &[name])).decompilation.text();
        let every: Vec<String> = (1..=words)
            .map(|word| match word {
                ..=12 => format!("stack_{:x}", 4 * word),
                _ => format!("*(uint32_t*)(esp + {:#x})", 4 * word),
            })
            .collect();
        assert_eq!(passed(&text, name), every, "{text}");
    }
}

/// A `double` comes back in ST0 and 64 bits in EDX and EAX. The header has
/// the 32 bits of EAX, so the function is not whole.
#[test]
fn a_result_or_argument_the_text_cannot_show_keeps_the_function_partial() {
    for (name, values) in [
        ("floor", "the import returns a floating-point value in ST0"),
        ("atof", "the import returns a floating-point value in ST0"),
        ("_wcstoui64", "the import returns 64 bits in EDX and EAX"),
        ("div", "the import returns 64 bits in EDX and EAX"),
        ("lldiv", "the import returns a structure"),
        ("_isnan", "the import takes a floating-point argument"),
    ] {
        let output = now(&importing_graph(&JUMP, &[name]));
        let text = output.decompilation.text();
        assert!(text.contains("stack_4"), "{text}");
        let expected = format!("32-bit tail call: {values}, which the text does not show");
        assert_eq!(reasons(&output), [expected], "{text}");
    }
    // A result of 32 bits or fewer, and none at all.
    for name in ["atoi", "toupper", "free"] {
        let output = now(&importing_graph(&JUMP, &[name]));
        let text = output.decompilation.text();
        assert_eq!(output.decompilation.status, Complete, "{text}");
    }
}

/// The first two dwords of a `__fastcall` are in ECX and EDX. The bytes of
/// its decoration say how many there are, and the function that jumps to it
/// takes those it did not set itself.
#[test]
fn the_registers_a_fastcall_import_takes_are_parameters() {
    // mov ecx, [esp+4]; mov ecx, 5
    let (loaded, set) = ([0x8b, 0x4c, 0x24, 0x04], [0xb9, 5, 0, 0, 0]);
    for (code, name, passed, taken) in [
        (&[][..], "@Foo@8", "(ecx, edx)", &["ecx", "edx"][..]),
        (&[], "@Foo@4", "(ecx)", &["ecx"]),
        (&[], "@Foo@0", "()", &[]),
        (&loaded, "@Foo@4", "(stack_4)", &["stack_4"]),
        (&set, "@Foo@4", "(5)", &[]),
    ] {
        let output = now(&importing_graph(&with_jump(code), &[name]));
        let text = output.decompilation.text();
        assert!(
            text.contains(&format!("{passed}; /* tail call */")),
            "{text}"
        );
        assert!(
            text.contains("i386_fastcall 1 (decorated name 1)"),
            "{text}"
        );
        assert_eq!(parameter_names(header(&text)), taken, "{text}");
        assert_eq!(output.decompilation.status, Complete, "{text}");
    }
    // EDX is the second parameter, also where ECX is none of the caller's.
    let output = now(&importing_graph(&with_jump(&set), &["@Foo@8"]));
    let text = output.decompilation.text();
    assert!(text.contains("(5, edx); /* tail call */"), "{text}");
    assert_eq!(parameter_names(header(&text)), ["ecx", "edx"], "{text}");
}

/// The jump is one exit of two, or the register is set on one path only.
#[test]
fn a_register_an_import_takes_on_one_path_is_a_parameter() {
    // The other exit: mov eax, 1; ret.
    let one: &[u8] = &[0xb8, 1, 0, 0, 0, 0xc3];
    let output = now(&two_exits(&TEST_WORD, [one, &JUMP], &["@Foo@8"]));
    let text = output.decompilation.text();
    let names = parameter_names(header(&text));
    assert_eq!(names, ["ecx", "edx", "stack_4"], "{text}");
    assert_eq!(output.decompilation.status, Complete, "{text}");
    // cmp dword [esp+4], 0; je L; mov ecx, 5; L: jmp [@Foo@4]
    let first = [&TEST_WORD[..], &[0x74, 0x05]].concat();
    let blocks = vec![
        block(0x401000, &first, &[0x401007, 0x40100c]),
        block(0x401007, &[0xb9, 5, 0, 0, 0], &[0x40100c]),
        block(0x40100c, &JUMP, &[]),
    ];
    let text = now(&importing(graph(blocks), &["@Foo@4"]))
        .decompilation
        .text();
    let names = parameter_names(header(&text));
    assert_eq!(names, ["ecx", "stack_4"], "{text}");
}

#[test]
fn a_word_the_function_writes_reaches_the_import() {
    // mov dword ptr [esp+4], 7; jmp [CloseHandle]
    let code = with_jump(&[0xc7, 0x44, 0x24, 0x04, 0x07, 0x00, 0x00, 0x00]);
    let output = now(&importing_graph(&code, &["CloseHandle"]));
    let text = output.decompilation.text();
    // The value itself, or the word after the assignment that is shown.
    assert!(
        text.contains("CloseHandle(7)") || text.contains("stack_4 = 7;"),
        "{text}"
    );
    // The function removes the word, so its caller passes one.
    assert!(parameters(&text).ends_with(" stack_4"), "{text}");
}

/// `call [0x402064]`, the second import, whose result goes to `words` of the
/// function's own arguments, and `jmp [0x402060]`, the first.
fn hands_on_a_result(words: &[u8], imports: [&str; 2]) -> String {
    let call: &[u8] = &[0xff, 0x15, 0x64, 0x20, 0x40, 0x00];
    let code = with_jump(&[call, words].concat());
    now(&importing_graph(&code, &imports)).decompilation.text()
}

/// The call is shown with its result, and the word is that result.
#[test]
fn a_word_a_call_returned_reaches_the_import() {
    // mov [esp+4], eax
    let text = hands_on_a_result(&[0x89, 0x44, 0x24, 0x04], ["_One@4", "_Nothing@0"]);
    assert_eq!(passed(&text, "_One@4"), ["_Nothing@0()"], "{text}");
}

/// What the call left in EDX is read only where a word of the import is set
/// to it.
#[test]
fn a_word_a_call_left_in_edx_reaches_the_import() {
    // mov [esp+8], edx
    let text = hands_on_a_result(&[0x89, 0x54, 0x24, 0x08], ["_Two@8", "_Nothing@0"]);
    let (_, rest) = text.split_once("_Nothing@0();").unwrap();
    let (named, rest) = rest.split_once(" = __result_edx();").unwrap();
    let name = named.split_whitespace().last().unwrap();
    assert!(rest.contains(&format!("stack_8 = {name};")), "{text}");
    assert!(
        rest.contains("return _Two@8(stack_4, stack_8); /* tail call */"),
        "{text}"
    );
}

#[test]
fn a_jump_with_the_stack_moved_stays_a_jump() {
    // push eax; jmp [CloseHandle]: the word on top is no return address.
    let code = with_jump(&[0x50]);
    let output = now(&importing_graph(&code, &["CloseHandle"]));
    let text = output.decompilation.text();
    assert!(text.contains("__jump_indirect("), "{text}");
    assert_eq!(output.decompilation.status, Partial, "{text}");
}

/// The import returns to the word on top of the stack. A function that may
/// have written it does not end at the jump.
#[test]
fn a_jump_behind_a_new_return_address_stays_a_jump() {
    let stays = |graph: &FunctionGraph| {
        let output = now(graph);
        let text = output.decompilation.text();
        let jump = text.contains("__jump_indirect(");
        assert_eq!(jump, !text.contains("CloseHandle("), "{text}");
        assert!(!jump || output.decompilation.status == Partial, "{text}");
        jump
    };
    let code = |code: &[u8]| importing_graph(&with_jump(code), &["CloseHandle"]);
    // mov dword [esp], 0x401020
    assert!(stays(&code(&[0xc7, 0x04, 0x24, 0x20, 0x10, 0x40, 0])));
    // mov byte [esp+3], 0; mov word [esp-1], ax
    assert!(stays(&code(&[0xc6, 0x44, 0x24, 0x03, 0])));
    assert!(stays(&code(&[0x66, 0x89, 0x44, 0x24, 0xff])));
    // mov dword [esp+ecx*4], 0: somewhere on the stack
    assert!(stays(&code(&[0xc7, 0x04, 0x8c, 0, 0, 0, 0])));
    // The words beside it, and a word another pointer names:
    // mov dword [esp-4], 0; mov dword [esp+4], 0; mov dword [ecx], 0
    assert!(!stays(&code(&[0xc7, 0x44, 0x24, 0xfc, 0, 0, 0, 0])));
    assert!(!stays(&code(&[0xc7, 0x44, 0x24, 0x04, 0, 0, 0, 0])));
    assert!(!stays(&code(&[0xc7, 0x01, 0, 0, 0, 0])));
    // sub esp, 0x20; mov edi, esp; mov ecx, WORDS; xor eax, eax; rep stosd;
    // add esp, 0x20: eight words end below the return address.
    let cleared = |words: u8| {
        code(&[
            0x83, 0xec, 0x20, 0x8b, 0xfc, 0xb9, words, 0, 0, 0, 0x33, 0xc0, 0xf3, 0xab, 0x83, 0xc4,
            0x20,
        ])
    };
    assert!(!stays(&cleared(8)));
    assert!(stays(&cleared(9)));
    // On one path of two: cmp dword [esp+4], 0; je L; mov dword [esp], 0;
    // L: jmp [CloseHandle]
    let first = [&TEST_WORD[..], &[0x74, 0x07]].concat();
    let blocks = vec![
        block(0x401000, &first, &[0x401007, 0x40100e]),
        block(0x401007, &[0xc7, 0x04, 0x24, 0, 0, 0, 0], &[0x40100e]),
        block(0x40100e, &JUMP, &[]),
    ];
    assert!(stays(&importing(graph(blocks), &["CloseHandle"])));
}

#[test]
fn an_import_without_a_declaration_is_named_and_keeps_the_function_partial() {
    let output = now(&importing_graph(&JUMP, &["NotDeclaredAnywhere"]));
    let text = output.decompilation.text();
    assert!(
        text.contains("NotDeclaredAnywhere(/* unknown arguments */)"),
        "{text}"
    );
    assert_eq!(
        reasons(&output),
        [
            "32-bit tail call: the words the import takes are not known: import \
          NotDeclaredAnywhere has no decoration or prototype"
        ]
    );
}

#[test]
fn a_jump_through_a_slot_that_is_no_import_stays_a_jump() {
    let graph = graph(vec![block(0x401000, &JUMP, &[])]);
    let output = now(&graph);
    let text = output.decompilation.text();
    assert!(text.contains("__jump_indirect("), "{text}");
    assert_eq!(output.decompilation.status, Partial, "{text}");
    // Its text is the one it had.
    let old = run(&graph, &Context::for_profile(profile::before_outputs_025()));
    assert_eq!(text, old.decompilation.text());
}

/// A function removes the same bytes at every exit. Two jumps to imports, or
/// a jump and a return, that say otherwise cannot both be read right.
#[test]
fn exits_that_remove_different_words_keep_the_function_partial() {
    // xor eax, eax; ret 4 and ret 8
    let (four, eight): (&[u8], &[u8]) = (&[0x33, 0xc0, 0xc2, 4, 0], &[0x33, 0xc0, 0xc2, 8, 0]);
    let differ = "32-bit tail call: the exits of the function remove different numbers of \
                  argument bytes (4 and 8)";
    for (exits, imports) in [
        ([&JUMP[..], &SECOND], &["_Two@8", "_One@4"][..]),
        ([four, &JUMP], &["_Two@8"]),
        ([&JUMP, eight], &["_One@4"]),
    ] {
        let output = now(&two_exits(&TEST_WORD, exits, imports));
        let text = output.decompilation.text();
        assert_eq!(reasons(&output), [differ], "{text}");
        // The calls show the words their imports take.
        for name in imports {
            let words = match *name {
                "_Two@8" => "(stack_4, stack_8); /* tail call */",
                _ => "(stack_4); /* tail call */",
            };
            assert!(text.contains(words), "{text}");
        }
    }
}

/// Exits that agree give the function the words they remove, also the ones
/// that it reads nowhere.
#[test]
fn exits_that_agree_give_the_function_its_words() {
    let eight: &[u8] = &[0x33, 0xc0, 0xc2, 8, 0];
    for (exits, imports) in [
        ([&JUMP[..], &SECOND], &["_Two@8", "_Zwei@8"][..]),
        ([eight, &JUMP], &["_Two@8"]),
    ] {
        let output = now(&two_exits(&TEST_WORD, exits, imports));
        let text = output.decompilation.text();
        let names = parameter_names(header(&text));
        assert_eq!(names, ["stack_4", "stack_8"], "{text}");
        assert_eq!(output.decompilation.status, Complete, "{text}");
    }
    // mov dword [esp+4], 7 and mov dword [esp+8], 7 in front of the jump: the
    // caller passes both words, whatever it writes there.
    let seven = |offset: u8| [0xc7, 0x44, 0x24, offset, 7, 0, 0, 0];
    let code = with_jump(&[seven(4), seven(8)].concat());
    let text = now(&importing_graph(&code, &["_Two@8"]));
    let text = text.decompilation.text();
    let names = parameter_names(header(&text));
    assert_eq!(names, ["stack_4", "stack_8"], "{text}");
}

/// Both evaluators compare the words a jump hands on with the stack it leaves.
/// A test that runs a function before and after a change notices a wrong one.
#[test]
fn the_evaluators_check_every_word_of_a_tail_call() {
    // mov dword [esp+8], 5
    let code = with_jump(&[0xc7, 0x44, 0x24, 0x08, 5, 0, 0, 0]);
    let output = now(&importing_graph(&code, &["_Three@12"]));
    let text = output.decompilation.text();
    assert_eq!(passed(&text, "_Three@12").len(), 3, "{text}");
    let emitted = output.emitted.as_ref().unwrap();
    let function = output.ssa.hir().unwrap();
    let as_printed = |calls: &CallTable| eval::run_tree(function, &emitted.tree, calls, 1, 100);
    eval::run_hir(function, 1, 16).unwrap();
    as_printed(&emitted.calls).unwrap();
    for (word, neighbour) in [(0, 1), (1, 2), (2, 0)] {
        let mut wrong = function.clone();
        let words = wrong
            .blocks
            .iter_mut()
            .find_map(|block| match &mut block.term {
                Terminator::TailCall { words, .. } => Some(words),
                _ => None,
            });
        let words = words.unwrap();
        words[word] = words[neighbour];
        let refused = eval::run_hir(&wrong, 1, 16);
        assert!(matches!(refused, Err(HirError::Invalid(_))), "{refused:?}");
        let mut calls = emitted.calls.clone();
        let args = &mut calls.calls[0].args;
        args[word].value = args[neighbour].value;
        let refused = as_printed(&calls);
        assert!(matches!(refused, Err(HirError::Invalid(_))), "{refused:?}");
    }
}
