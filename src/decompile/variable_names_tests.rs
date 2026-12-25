//! Bit 60: a variable never has a name the text prints for something else.
//! AArch64 prints its floating-point registers as `v0` to `v31`, and the
//! variables of the text are `v1`, `v2` and so on. Each case is a function
//! given by its instruction words, printed without the bit and with it.

use super::DecompilationStatus;
use super::loop_counter_names_tests::{ENTRY, Image, graph_for, run_with};
use super::pipeline::Output;
use super::profile;
use super::tokens::{EntityRef, TokenKind};
use crate::analysis::FunctionGraph;
use std::collections::BTreeMap;

const RET: u32 = 0xd65f_03c0;

/// Blocks of words, each with the address it jumps to and whether it also
/// falls into the next one.
fn graph(blocks: &[(&[u32], Option<(u64, bool)>)]) -> FunctionGraph {
    let bytes: Vec<Vec<[u8; 4]>> = blocks
        .iter()
        .map(|(words, _)| words.iter().map(|word| word.to_le_bytes()).collect())
        .collect();
    let slices: Vec<Vec<&[u8]>> = bytes
        .iter()
        .map(|block| block.iter().map(<[u8; 4]>::as_slice).collect())
        .collect();
    let parts: Vec<_> = slices
        .iter()
        .zip(blocks)
        .map(|(block, &(_, end))| (block.as_slice(), end))
        .collect();
    graph_for("aarch64", &parts)
}

fn both(graph: &FunctionGraph, image: &Image) -> (Output, Output) {
    let before = run_with(graph, profile::before_outputs_025(), image);
    let after = run_with(graph, profile::current(), image);
    assert!(!before.profile.has_outputs_025_later());
    assert_eq!(before.decompilation.status, after.decompilation.status);
    (before, after)
}

/// The numbers of the variables whose name the text also prints for
/// something else.
fn shared(output: &Output) -> Vec<u32> {
    let mut variables = std::collections::BTreeSet::new();
    let mut others = std::collections::BTreeSet::new();
    for line in &output.decompilation.lines {
        for token in &line.tokens {
            let start = token.start as usize;
            let text = &line.text[start..start + usize::from(token.len)];
            match (token.kind, token.entity) {
                (TokenKind::Local, Some(EntityRef::Variable { id })) => {
                    assert_eq!(text, format!("v{id}"));
                    variables.insert(id);
                }
                (TokenKind::Local, _) => {}
                _ => others.extend(text.strip_prefix('v').and_then(|n| n.parse::<u32>().ok())),
            }
        }
    }
    variables.intersection(&others).copied().collect()
}

/// The text with its variables numbered in the order they appear.
pub(super) fn renumbered(output: &Output) -> String {
    let mut numbers = BTreeMap::new();
    let mut text = String::new();
    for line in &output.decompilation.lines {
        let mut tokens: Vec<_> = line.tokens.iter().collect();
        tokens.sort_by_key(|token| token.start);
        let mut last = 0;
        for token in tokens {
            if let (TokenKind::Local, Some(EntityRef::Variable { id })) = (token.kind, token.entity)
            {
                let next = numbers.len();
                let number = *numbers.entry(id).or_insert(next);
                text.push_str(&line.text[last..token.start as usize]);
                text.push_str(&format!("local<{number}>"));
                last = token.start as usize + usize::from(token.len);
            }
        }
        text.push_str(&line.text[last..]);
        text.push('\n');
    }
    text
}

/// `double f(double x, double a, double b)` of the GNU Scientific Library's
/// `gsl_cdf_flat_P`, compiled with -O2: `if (x < a) return 0; if (x > b)
/// return 1; return (x - a) / (b - a);`.
fn flat() -> FunctionGraph {
    let end = ENTRY + 0x28;
    graph(&[
        // fmov d3, d0; movi d0, #0; fcmpe d3, d1; b.mi end
        (
            &[0x1e60_4003, 0x2f00_e400, 0x1e61_2070, 0x5400_00e4],
            Some((end, true)),
        ),
        // fcmpe d3, d2; fmov d0, #1.0; b.gt end
        (&[0x1e62_2070, 0x1e6e_1000, 0x5400_008c], Some((end, true))),
        // fsub d3, d3, d1; fsub d2, d2, d1; fdiv d0, d3, d2
        (&[0x1e61_3863, 0x1e61_3842, 0x1e62_1860], None),
        (&[RET], None),
    ])
}

#[test]
fn a_variable_is_never_called_like_a_register_of_the_text() {
    let (before, after) = both(&flat(), &Image(Vec::new()));
    let text = before.decompilation.text();
    assert!(text.contains("(uint128_t v0, uint128_t v1, uint128_t v2)"));
    assert!(text.contains("(src1=v1, src2=v1, fpcr=fpcr)"), "{text}");
    assert!(!shared(&before).is_empty(), "{text}");

    let text = after.decompilation.text();
    assert!(text.contains("(uint128_t v0, uint128_t v1, uint128_t v2)"));
    // The copy of `x` is `v3` now: `x - a`.
    assert!(text.contains("(src1=v3, src2=v1, fpcr=fpcr)"), "{text}");
    assert!(shared(&after).is_empty(), "{text}");
    // Nothing but the numbers changed.
    assert_eq!(renumbered(&before), renumbered(&after));
}

#[test]
fn a_function_whose_names_have_one_meaning_keeps_its_text() {
    for (words, variables) in [
        // fmul d1, d0, d0; fadd d0, d1, d1; ret: `v1` is the first variable
        // and no register the function received.
        (&[0x1e60_0801, 0x1e61_2820, RET][..], true),
        // fmul d0, d0, d1; ret: two parameters and no variable.
        (&[0x1e61_0800, RET], false),
        // ldr x1, [x0]; add x2, x1, #1; str x2, [x0]; mul x0, x1, x2; ret
        (
            &[0xf940_0001, 0x9100_0422, 0xf900_0002, 0x9b02_7c20, RET],
            true,
        ),
    ] {
        let (before, after) = both(&graph(&[(words, None)]), &Image(Vec::new()));
        let text = before.decompilation.text();
        assert_eq!(text.contains(" v1 = "), variables, "{text}");
        assert_eq!(after.decompilation.text(), text);
    }
}

/// The text printed again stands under the limits of one text: what the
/// printings before it used does not count, and a text that has no room is
/// cut and says so, as before. It is printed at most three times: as planned,
/// without folds, and with the other numbers.
#[test]
fn the_text_printed_again_has_the_room_of_one_text() {
    use super::MAX_TEXT_BYTES;
    use super::emit_text::{PRINTINGS, emit_recorded};
    use super::limits::Budget;
    let (before, after) = both(&flat(), &Image(Vec::new()));
    // The text with a name of `name` more bytes, and how often it is printed.
    let print = |output: &Output, name: usize, fold_fails: bool| {
        let info = output.emitted.as_ref().unwrap();
        let mut calls = info.calls.clone();
        calls.definition_name = (name > 0).then(|| "x".repeat("sub_1000".len() + name));
        PRINTINGS.set((fold_fails, 0));
        let (printed, _) = emit_recorded(
            &output.ir,
            output.ssa.hir().unwrap(),
            &calls,
            &info.summary,
            output.profile,
            &[],
            Budget::new(1 << 40),
            info.types.as_ref(),
        )
        .unwrap();
        let (_, times) = PRINTINGS.replace((false, 0));
        (printed, times)
    };
    let (plain, times) = print(&after, 0, false);
    assert_eq!(times, 2);
    // The tokens of one text are counted, not those of both printings.
    let (old, times) = print(&before, 0, false);
    assert_eq!((plain.stats, times), (old.stats, 1));
    let used: usize = plain
        .decompilation
        .lines
        .iter()
        .map(|line| line.text.len() + 1 + 16 * line.tokens.len())
        .sum();
    let room = MAX_TEXT_BYTES - 64 - used;
    for (output, fold_fails, expected) in [
        (&before, false, 1),
        (&before, true, 2),
        (&after, false, 2),
        (&after, true, 3),
    ] {
        let (full, times) = print(output, room, fold_fails);
        assert_eq!(times, expected);
        assert!(!full.decompilation.coverage.output_limited);
        assert_eq!(
            full.decompilation.lines.len(),
            plain.decompilation.lines.len()
        );
        assert_eq!(
            full.decompilation.text().contains("src1=v3, src2=v1"),
            std::ptr::eq(output, &after)
        );
        let (cut, times) = print(output, room + 1, fold_fails);
        assert_eq!(times, expected);
        assert!(cut.decompilation.coverage.output_limited);
        assert_eq!(cut.decompilation.status, DecompilationStatus::Partial);
    }
}

/// `v1=` labels an operand with the register the instruction reads it from.
#[test]
fn a_variable_is_not_called_like_the_label_of_an_operand() {
    // fmul d1, d0, d0; ucvtf d1, w0 into the lane of v1; fadd d0, d1, d1; ret
    let words = [0x1e60_0801, 0x6e61_d821, 0x1e61_2820, RET];
    let (_, after) = both(&graph(&[(&words, None)]), &Image(Vec::new()));
    let text = after.decompilation.text();
    for number in 1..32 {
        assert!(
            !text.contains(&format!("v{number}=")) || !text.contains(&format!(" v{number} = ")),
            "{text}"
        );
    }
}

/// The names of functions count as well, on every processor whose graphs
/// take the bit.
#[test]
fn a_variable_is_not_called_like_a_function_the_text_calls() {
    // mov ebx, [rdi]; call 0x2000; add eax, ebx; imul eax, ebx; ret
    let call = (0x2000 - (ENTRY as i64 + 7)) as i32;
    let mut bytes = vec![0xe8];
    bytes.extend(call.to_le_bytes());
    let code: [&[u8]; 6] = [
        &[0x8b, 0x1f],
        &bytes,
        &[0x01, 0xd8],
        &[0x0f, 0xaf, 0xc3],
        &[0x89, 0x05, 0x00, 0x10, 0x00, 0x00],
        &[0xc3],
    ];
    let mut graph = graph_for("x86_64", &[(&code, None)]);
    graph.blocks[0].instructions[1].flow = "call".into();
    // Only a text with such a name is read again to find its numbers.
    super::emit_text::TEXTS_READ_AGAIN.set(0);
    let (_, plain) = both(&graph, &Image(Vec::new()));
    let (_, other) = both(&graph, &Image(vec![(0x2000, "value")]));
    assert_eq!(super::emit_text::TEXTS_READ_AGAIN.get(), 0);
    assert!(other.decompilation.text().contains("value("));
    let (before, after) = both(&graph, &Image(vec![(0x2000, "v1")]));
    assert!(super::emit_text::TEXTS_READ_AGAIN.get() > 0);
    assert!(plain.decompilation.text().contains(" v1 = "));
    assert_eq!(shared(&before), [1], "{}", before.decompilation.text());
    assert!(shared(&after).is_empty(), "{}", after.decompilation.text());
    assert_eq!(renumbered(&before), renumbered(&after));
}

/// A symbol table can call every function of a program `v<n>`. Finding the
/// numbers left for the variables costs one look at each such name, not one
/// for each variable and name.
#[test]
fn many_functions_called_like_variables_are_looked_at_once() {
    use super::emit_text::NUMBERS_PASSED;
    let count = 300_usize;
    let graph = calls(count);
    let name = |n: usize| (0x2000 + 16 * n as u64, &*format!("v{}", n + 1).leak());
    let image = Image((0..count).map(name).collect());
    let before = run_with(&graph, profile::before_outputs_025(), &image);
    let text = before.decompilation.text();
    assert!(shared(&before).len() > 100, "{text}");
    NUMBERS_PASSED.set(0);
    let after = run_with(&graph, profile::current(), &image);
    assert_eq!(NUMBERS_PASSED.get(), count);
    assert!(shared(&after).is_empty(), "{}", after.decompilation.text());
    assert_eq!(renumbered(&before), renumbered(&after));
}

/// A number above those of all variables is taken as well: a variable that
/// makes room for a lower one moves up to it.
#[test]
fn a_variable_does_not_move_to_a_number_that_is_taken() {
    let numbers = |output: &Output| -> std::collections::BTreeSet<u32> {
        let tokens = output
            .decompilation
            .lines
            .iter()
            .flat_map(|line| &line.tokens);
        tokens
            .filter_map(|token| match (token.kind, token.entity) {
                (TokenKind::Local, Some(EntityRef::Variable { id })) => Some(id),
                _ => None,
            })
            .collect()
    };
    let graph = calls(4);
    let (_, plain) = both(&graph, &Image(Vec::new()));
    let last = numbers(&plain).len() as u32;
    assert!(last > 1, "{}", plain.decompilation.text());
    let all: std::collections::BTreeSet<u32> = (1..=last).collect();
    assert_eq!(numbers(&plain), all);
    // The last variable but one has the name of a function. The last moves up
    // by two, because the next number is the name of another function.
    let names = [last - 1, last + 1].map(|number| &*format!("v{number}").leak());
    let image = Image(vec![(0x2000, names[0]), (0x2010, names[1])]);
    let (before, after) = both(&graph, &image);
    assert_eq!(shared(&before), [last - 1]);
    let text = after.decompilation.text();
    assert!(shared(&after).is_empty(), "{text}");
    let moved: std::collections::BTreeSet<u32> = (1..last - 1).chain([last, last + 2]).collect();
    assert_eq!(numbers(&after), moved, "{text}");
}

/// mov ebx, [rdi]; `call 0x2000 + 16 * n; imul ebx, eax` again and again;
/// mov eax, ebx; ret
fn calls(count: usize) -> FunctionGraph {
    let mut code: Vec<Vec<u8>> = vec![vec![0x8b, 0x1f]];
    let mut at = ENTRY as i64 + 2;
    for n in 0..count {
        let mut call = vec![0xe8];
        call.extend(((0x2000 + 16 * n as i64 - (at + 5)) as i32).to_le_bytes());
        code.extend([call, vec![0x0f, 0xaf, 0xd8]]);
        at += 8;
    }
    code.extend([vec![0x89, 0xd8], vec![0xc3]]);
    let code: Vec<&[u8]> = code.iter().map(Vec::as_slice).collect();
    let mut graph = graph_for("x86_64", &[(&code, None)]);
    let calls = graph.blocks[0].instructions.iter_mut().skip(1).step_by(2);
    calls
        .take(count)
        .for_each(|record| record.flow = "call".into());
    graph
}

/// Code without a floating-point instruction can print such a name too: it
/// hands `x` and `y` on to `fmod` as it received them, or calls a function
/// that is named `v1`.
#[test]
fn code_without_a_vector_instruction_takes_the_numbers_as_well() {
    // ldr x1, [x0]; add x2, x1, #1; str x2, [x0]; str x1, [x0, #8]
    let body = [0xf940_0001, 0x9100_0422, 0xf900_0002, 0xf900_0401];
    let to = |address: u64| ((0x2000 - address) / 4) as u32;
    // b 0x2000
    let mut tail = body.to_vec();
    tail.push(0x1400_0000 | to(ENTRY + 16));
    let tail = graph(&[(&tail, Some((0x2000, false)))]);
    // stp x29, x30, [sp, #-16]!; the same; bl 0x2000; ldp x29, x30, [sp], #16
    let mut call = vec![0xa9bf_7bfd];
    call.extend(body);
    call.push(0x9400_0000 | to(ENTRY + 20));
    call.extend([0xa8c1_7bfd, RET]);
    let mut call = graph(&[(&call, None)]);
    call.blocks[0].instructions[5].flow = "call".into();
    for (graph, name) in [
        (&tail, "fmod"),
        (&call, "fmod"),
        (&tail, "v1"),
        (&call, "v1"),
    ] {
        let (before, after) = both(graph, &Image(vec![(0x2000, name)]));
        let text = before.decompilation.text();
        assert!(text.contains(" v1 = "), "{text}");
        assert!(text.contains(name), "{text}");
        if name == "v1" {
            assert_eq!(shared(&before), [1], "{text}");
        }
        assert!(after.profile.has_outputs_025_later());
        let text = after.decompilation.text();
        assert!(shared(&after).is_empty(), "{text}");
        // `fmod` takes two doubles: the text marks the integer registers.
        let marked = renumbered(&after);
        assert_eq!(marked.contains("fmod(/*?*/ x0"), name == "fmod", "{text}");
        assert_eq!(renumbered(&before), marked.replace("/*?*/ ", ""));
    }
}
