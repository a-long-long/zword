//! AArch64 functions that write a large result to the address in x8, and the
//! calls that pass one there. Such an address is the first parameter of the
//! function and the first argument of its calls. The callee may write the
//! object there, so nothing it held before is carried over the call. What any
//! other callee gets in x8 stands behind the arguments.

use std::fs;
use std::path::Path;
use std::process::Command;

#[path = "common/both_answers.rs"]
mod both_answers;
#[path = "common/native_fixtures.rs"]
mod fixtures;

const FIXTURE: &str = "result_addresses/calls.a64";
const STUBS: &str = "result_addresses/stubs.a64";
const REASON: &str =
    "x8 holds the address of a stack object that the call may write, and the text does not show it";
const INFERRED: &str =
    "x8 at 1 call is taken for an input of the function called, which is not known (inferred)";
const UNKNOWN: &str = "a register that the function called reads holds what an earlier call or \
                       instruction left there, which is not known";
const ONE_UNKNOWN: &str = "1 unknown values are read";
const COPIED: &str = "x8 at 1 call is set for a function that is not known, to a value that is \
                      not known, and is not shown";
const UNDECLARED: &str =
    "x8 is read as the function received it, and is not declared as a parameter";
const OBJECT_ONLY: &str = "a callee given a frame address touches only the object there";
const LEFTOVER: &str = "x8 at 1 call holds an address that was not set for the call; it is taken \
     for a leftover, though the function called is not known (inferred)";
const STUB: &str = "what a function called through a PLT stub does with x8 is read from its \
                    definition in this file, which another object can replace";
const X0_LEFT: &str = "what a return leaves in x0 or v0 is taken for a leftover, since the result \
                       is written through x8";
const V0_MISSING: &str = "floating-point return value is not rendered";
const X0_SHOWN: &str =
    "what a return shows is taken for a result beside the one written through x8, since";

/// The status, the text and the reasons of each function of a fixture, asked
/// alone and in a sweep.
fn answers_of(fixture: &str, names: &[&str]) -> Vec<(String, String, Vec<String>)> {
    both_answers::answers(fixture, names)
        .into_iter()
        .map(|(answer, reasons)| {
            let part = |key: &str| answer[key].as_str().expect("a text").to_owned();
            (part("status"), part("pseudocode"), reasons)
        })
        .collect()
}

fn answers(names: &[&str]) -> Vec<(String, String, Vec<String>)> {
    answers_of(FIXTURE, names)
}

/// The texts of functions that are complete.
fn complete(fixture: &str, names: &[&str]) -> Vec<String> {
    let answers = names.iter().zip(answers_of(fixture, names));
    answers
        .map(|(name, (status, text, reasons))| {
            assert_eq!(status, "complete", "{name}: {reasons:?} {text}");
            assert!(reasons.is_empty(), "{name}: {reasons:?}");
            text
        })
        .collect()
}

/// Checks that each function is complete, and that its call of the callee
/// passes the address of the slot in front of the arguments.
fn shown(cases: &[(&str, &str, &str)]) -> Vec<String> {
    let names: Vec<&str> = cases.iter().map(|case| case.0).collect();
    let texts = complete(FIXTURE, &names);
    for ((name, callee, offset), text) in cases.iter().zip(&texts) {
        let first = arguments(behind(text, callee))[0];
        assert!(reads(first, offset), "{name}: {first} in {text}");
        assert!(!text.contains("x8"), "{name}: {text}");
    }
    texts
}

/// What the last call of `callee` gets in x8 behind its arguments, or behind
/// the note that these are not known. Another register that the callee reads
/// can follow it.
fn input<'a>(text: &'a str, callee: &str) -> Option<&'a str> {
    arguments(behind(text, callee)).into_iter().find_map(|one| {
        let one = one.strip_prefix("/* unknown arguments */ ").unwrap_or(one);
        one.strip_prefix("x8=")
    })
}

/// Checks that each function is complete, and that its last call of the
/// callee shows the address of the slot in x8. Whether the callee is known to
/// read it or only taken to is `inferred`, and the text says so.
fn inputs(fixture: &str, cases: &[(&str, &str, &str)], inferred: bool) -> Vec<String> {
    let names: Vec<&str> = cases.iter().map(|case| case.0).collect();
    let texts = complete(fixture, &names);
    for ((name, callee, offset), text) in cases.iter().zip(&texts) {
        let shown = input(text, callee).unwrap_or_else(|| panic!("{name}: {text}"));
        assert!(reads(shown, offset), "{name}: {text}");
        assert_eq!(text.contains(INFERRED), inferred, "{name}: {text}");
        assert!(!text.contains("for a leftover"), "{name}: {text}");
    }
    texts
}

/// Checks that the text of each function says nothing of x8.
fn untouched(names: &[&str]) {
    for (name, text) in names.iter().zip(complete(FIXTURE, names)) {
        assert!(!text.contains("x8"), "{name}: {text}");
    }
}

/// What the text prints behind the call of `callee`.
fn behind<'a>(text: &'a str, callee: &str) -> &'a str {
    let at = text
        .rfind(&format!("{callee}("))
        .unwrap_or_else(|| panic!("no call of {callee}: {text}"));
    &text[at..]
}

/// What stands behind the arguments of that call.
fn after<'a>(text: &'a str, callee: &str) -> &'a str {
    let call = behind(text, callee);
    let last = arguments(call).pop().expect("a list");
    let list = last.as_ptr() as usize - call.as_ptr() as usize + last.len();
    &call[list..]
}

/// Whether `text` reads the slot at `offset`, under either way to print it.
fn reads(text: &str, offset: &str) -> bool {
    text.contains(&format!("sp - 0x{offset}")) || text.contains(&format!("local_{offset}"))
}

/// Whether `text` reads the two words that the callers store from `sp - 0x18`
/// on, each as a slot or as a field of one structure.
fn reads_both(text: &str) -> bool {
    reads(text, "18") && (reads(text, "10") || text.contains("local_18.field_8"))
}

/// The parts between the commas of the list that `text` opens first.
fn arguments(text: &str) -> Vec<&str> {
    let open = text.find('(').expect("a list") + 1;
    let (mut depth, mut from, mut found) = (0, open, Vec::new());
    for (at, letter) in text.char_indices().filter(|&(at, _)| at >= open) {
        match letter {
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            ')' => {
                found.push(text[from..at].trim());
                return found;
            }
            ',' if depth == 0 => {
                found.push(text[from..at].trim());
                from = at + 1;
            }
            _ => {}
        }
    }
    panic!("an open list: {text}");
}

/// The declaration of the function `name` in its own text.
fn declaration<'a>(text: &'a str, name: &str) -> &'a str {
    let named = format!("{name}(");
    text.lines()
        .find(|line| line.ends_with(") {") && line.contains(&named))
        .unwrap_or_else(|| panic!("no declaration of {name}: {text}"))
}

/// The names of the parameters that function declares.
fn parameters<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    let line = declaration(text, name);
    let list = &line[line.find(&format!("{name}(")).expect("the name")..];
    let parameters = arguments(list).into_iter();
    parameters
        .filter(|parameter| !matches!(*parameter, "" | "void"))
        .map(|parameter| parameter.rsplit([' ', '*']).next().expect("a name"))
        .collect()
}

/// The function stores through the address itself, behind a copy, a spill, a
/// call or round a loop, or another one it calls does.
#[test]
fn a_function_that_stores_through_x8_declares_it_first() {
    let cases: [(&str, &[&str]); 11] = [
        ("by_number", &["x8", "x0"]),
        ("by_first", &["x8", "x0"]),
        ("by_call", &["x8", "x0"]),
        ("by_load_and_jump", &["x8", "x0"]),
        // The function called in front does not touch x0, so what is stored is
        // what by_probe received.
        ("by_probe", &["x8", "x0"]),
        ("gets_by_first", &["x8"]),
        ("gets_by_second", &["x8", "x0"]),
        // Its call sets x1 alone. That is the second argument, so x0 is the
        // first one, and it is handed on as it came.
        ("gets_by_two", &["x8", "x0"]),
        ("gets_member", &["x8", "x0", "x1"]),
        ("gets_behind_saves", &["x8", "x0"]),
        ("gets_from_object", &["x8"]),
    ];
    let texts = complete(FIXTURE, &cases.map(|case| case.0));
    for ((name, expected), text) in cases.iter().zip(&texts) {
        assert_eq!(parameters(text, name), *expected, "{text}");
        assert!(declaration(text, name).starts_with("void "), "{text}");
        // It stores what x20 points to, as its caller left it. The convention
        // passes nothing there, so the header does not have it.
        let others: &[&str] = match *name {
            "gets_from_object" => &["x20"],
            _ => &[],
        };
        assert_eq!(undeclared(text), others, "{text}");
    }
    // The loop goes back to the first instruction, which counts as a jump to
    // the function: what it leaves in x0 is shown, with the reason.
    let row = &complete(FIXTURE, &["gets_row"])[0];
    assert_eq!(parameters(row, "gets_row"), ["x8", "x0"], "{row}");
    assert!(
        declaration(row, "gets_row").starts_with("uint64_t "),
        "{row}"
    );
    assert!(row.contains("since a caller may read x0"), "{row}");
    // What these take beside it depends on callees that are not here, on
    // floating-point registers, or on how many arguments the call had.
    for (name, (_, text, _)) in SOME.iter().zip(answers(&SOME)) {
        let parameters = parameters(&text, name);
        assert_eq!(parameters[0], "x8", "{text}");
        assert!(!parameters[1..].contains(&"x8"), "{text}");
        assert!(declaration(&text, name).starts_with("void "), "{text}");
    }
}

const SOME: [&str; 5] = [
    "gets_saved",
    "gets_spilled",
    "gets_by_copy",
    "gets_float",
    "gets_variadic",
];

/// A number in a floating-point register beside the address is no order of
/// parameters that the code leaves open.
#[test]
fn an_address_beside_a_float_leaves_no_order_open() {
    let text = &complete(FIXTURE, &["gets_float"])[0];
    assert_eq!(parameters(text, "gets_float").len(), 2, "{text}");
}

/// Nor is it a result that the text would have to show: the function received
/// it there, or the text shows what it was made for. One that is made and used
/// for nothing is not shown, and the function says so.
#[test]
fn a_float_left_in_v0_beside_the_address_is_no_result() {
    for name in ["gets_float", "gets_float_twice"] {
        let text = &complete(FIXTURE, &[name])[0];
        assert!(declaration(text, name).starts_with("void "), "{text}");
        assert!(!assumed(text, X0_LEFT), "{text}");
    }
    let (status, text, reasons) = &answers(&["gets_float_on_a_path"])[0];
    assert_eq!(status, "partial", "{text}");
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert!(reasons[0].contains(V0_MISSING), "{reasons:?}");
    assert_eq!(parameters(text, "gets_float_on_a_path")[0], "x8", "{text}");
}

/// Reading x8 is not enough: a fragment that was moved out of other code
/// finds there what that code had, with a name that says so or without. An
/// address handed to a function that is not known is no result address either.
/// Where the text shows the x8 of the caller, it says that nothing declares it.
#[test]
fn a_function_that_is_not_known_to_store_through_x8_declares_no_result_address() {
    // What reads it all the same says so, as of any other register that the
    // convention passes nothing in: the parameters, and what else it reads.
    let read: [(&str, &[&str], &[&str]); 8] = [
        ("hands_unknown", &[], &["x8"]),
        ("loads_only", &["x0"], &["x8"]),
        ("compares_only", &[], &["x8"]),
        ("OUTLINED_FUNCTION_0", &["x0"], &["x8"]),
        ("moved_temporary", &[], &["x11", "x8"]),
        ("moved_saved", &[], &["x23", "x8"]),
        ("moved_unsaved", &["x0"], &["x8"]),
        ("moved_count", &[], &["x8"]),
    ];
    let texts = answers(&read.map(|(name, ..)| name));
    for ((name, declared, others), (_, text, _)) in read.iter().zip(texts) {
        assert_eq!(parameters(&text, name), *declared, "{text}");
        assert_eq!(undeclared(&text), *others, "{text}");
    }
    // A call hands it on, to a function that reads it or to one that is not
    // known. That is no read of its own.
    let names = ["hands_loaded", "by_pointer", "by_import"];
    for (name, (_, text, _)) in names.iter().zip(answers(&names)) {
        assert!(!parameters(&text, name).contains(&"x8"), "{text}");
        let body = text.split_once(") {\n").expect("a body").1;
        let shown = !name.starts_with("by_");
        assert_eq!(body.contains("x8"), shown, "{text}");
        assert_eq!(text.contains(UNDECLARED), shown, "{text}");
    }
    untouched(&["by_scratch", "small", "over_small"]);
    // A parameter is declared.
    let text = &complete(FIXTURE, &["by_number"])[0];
    assert!(!text.contains(UNDECLARED), "{text}");
}

/// The registers that the text reads without declaring them, in the order of
/// their names.
fn undeclared(text: &str) -> Vec<&str> {
    const ONE: &str = " is read as the function received it, and is not declared as a parameter";
    const SEVERAL: &str =
        " are read as the function received them, and are not declared as parameters";
    let line = text
        .lines()
        .find_map(|line| line.strip_prefix("// assumes: "));
    let parts = line.unwrap_or_default().split("; ");
    let names = parts.filter_map(|part| part.strip_suffix(ONE).or(part.strip_suffix(SEVERAL)));
    let mut names: Vec<&str> = names.flat_map(|names| names.split(", ")).collect();
    names.sort_unstable();
    names
}

/// Whether the text says `part` in its line of assumptions.
fn assumed(text: &str, part: &str) -> bool {
    let mut lines = text.lines();
    lines.any(|line| line.starts_with("// assumes: ") && line.contains(part))
}

/// AAPCS64 returns nothing in x0 beside such a result, so what is there is
/// left over, unless something says otherwise. The text says which it is.
#[test]
fn a_value_in_x0_is_a_result_only_where_something_reads_it_or_makes_it_for_the_return() {
    let names = ["gets_saved", "gets_read_too", "gets_and_makes", "by_number"];
    let texts: Vec<String> = answers(&names).into_iter().map(|answer| answer.1).collect();
    let of = |at: usize| (names[at], &texts[at]);
    let (name, text) = of(0);
    assert!(declaration(text, name).starts_with("void "), "{text}");
    assert!(assumed(text, X0_LEFT), "{text}");
    for (at, why) in [(1, "a caller may read x0"), (2, "the function makes it")] {
        let (name, text) = of(at);
        assert!(!declaration(text, name).starts_with("void "), "{text}");
        assert!(assumed(text, &format!("{X0_SHOWN} {why}")), "{text}");
        assert_eq!(parameters(text, name)[0], "x8", "{text}");
    }
    // Nothing is in x0 but the argument, so there is nothing to say.
    let (_, text) = of(3);
    assert!(
        !text.contains(X0_LEFT) && !text.contains(X0_SHOWN),
        "{text}"
    );
}

/// Where what is in x0 is a leftover, the text does not say what a result in
/// x0 would rest on.
#[test]
fn a_function_that_ends_in_a_call_through_a_pointer_has_no_result_beside_the_one_in_memory() {
    for name in ["stores_then_jumps", "stores_then_calls"] {
        let text = &complete(FIXTURE, &[name])[0];
        assert!(declaration(text, name).starts_with("void "), "{text}");
        assert!(assumed(text, X0_LEFT), "{text}");
        assert!(!text.contains("the result is what"), "{text}");
    }
}

/// Swift can return a word in x0 beside a result in memory. The symbol table
/// says that it is Swift, and the text prints the decoded name.
#[test]
fn a_swift_function_can_return_both() {
    let why = format!("{X0_SHOWN} Swift can return both");
    for text in complete(FIXTURE, &["_$s4main4bothyyF", "_T04main3oldyyF"]) {
        assert!(assumed(&text, &why), "{text}");
        assert!(text.contains("return "), "{text}");
    }
    for text in complete(FIXTURE, &["gets_in_c", "T0_gets_in_c"]) {
        assert!(assumed(&text, X0_LEFT), "{text}");
        let body = text.split_once(") {").expect("a body").1;
        assert!(!body.contains("return "), "{text}");
    }
}

/// A caller that hands on what is in x0 does not read it, and that is not to
/// say that nobody does: who gets it there is not known. The result stays,
/// also where another caller ignores it.
#[test]
fn a_value_in_x0_that_a_caller_hands_on_stays_a_result() {
    let names = [
        "gets_handed_on",
        "gets_passed_on",
        "gets_jumped_to",
        "gets_read_on_a_path",
    ];
    for (name, (_, text, _)) in names.iter().zip(answers(&names)) {
        assert!(!declaration(&text, name).starts_with("void "), "{text}");
        assert!(
            text.contains(&format!("{X0_SHOWN} a caller may read x0")),
            "{text}"
        );
        assert!(!text.contains(X0_LEFT), "{text}");
        assert_eq!(parameters(&text, name)[0], "x8", "{text}");
    }
    let callers = ["hands_result_on", "ignores_result", "ignores_wrapper"];
    let texts = complete(FIXTURE, &callers);
    assert!(texts[0].contains("return gets_handed_on("), "{}", texts[0]);
    for text in &texts[1..] {
        assert!(text.contains("return 0;"), "{text}");
    }
}

/// A function that ends in a jump to one that is `void` and gets the same
/// address returns nothing either, also where a caller hands x0 on: C cannot
/// return what a `void` function gives. The other function can be known by its
/// PLT stub alone.
#[test]
fn a_jump_to_a_function_that_is_void_returns_nothing() {
    let mut texts = Vec::new();
    let names = ["by_jump", "by_steps_79", "over_and_out"];
    texts.extend(names.into_iter().zip(complete(FIXTURE, &names)));
    let names = ["gets_through_stub", "gets_handed_on_through_stub"];
    texts.extend(names.into_iter().zip(complete(STUBS, &names)));
    for (name, text) in texts {
        assert!(declaration(&text, name).starts_with("void "), "{text}");
        assert!(text.contains("; return; /* tail call */"), "{text}");
        assert!(!text.contains("return by_"), "{text}");
        assert!(!text.contains(X0_SHOWN), "{text}");
    }
}

/// A declaration and a call of one function list the same.
#[test]
fn a_call_passes_as_many_arguments_as_the_callee_declares() {
    let pairs = [
        ("over_number", "by_number"),
        ("over_first", "by_first"),
        ("over_jump", "by_jump"),
        ("over_call", "by_call"),
        ("over_first_argument", "gets_by_first"),
        ("over_filled", "by_load_and_jump"),
        ("by_jump", "by_number"),
        ("by_call", "by_jump"),
    ];
    let callers = complete(FIXTURE, &pairs.map(|pair| pair.0));
    let callees = complete(FIXTURE, &pairs.map(|pair| pair.1));
    for (((_, name), caller), callee) in pairs.iter().zip(&callers).zip(&callees) {
        let passed = arguments(behind(caller, name));
        let declared = parameters(callee, name);
        assert_eq!(passed.len(), declared.len(), "{caller}{callee}");
    }
}

/// A declaration of the callee ends the list of a call. The address in front
/// is none of its parameters, so it pushes no argument out.
#[test]
fn a_declared_callee_keeps_the_arguments_behind_the_address() {
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let input = input.join(FIXTURE);
    let scratch = fixtures::Scratch::new("result-addresses-declared");
    let run = |arguments: &[&str]| -> serde_json::Value {
        let output = Command::new(env!("CARGO_BIN_EXE_zword"))
            .args(&arguments[..1])
            .arg(&input)
            .args(&arguments[1..])
            .arg("--store")
            .arg(scratch.0.join("store"))
            .output()
            .expect("running zword");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{error}");
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let callee = run(&["decompile", "by_number"])["address"]
        .as_str()
        .unwrap()
        .to_owned();
    // The address is known to be one only where the size of the result is.
    run(&[
        "types-define",
        "--c",
        "struct three { long a; long b; long c; };",
    ]);
    // The function never reads the second parameter: that it is not shown is
    // no gap.
    for (declaration, arguments) in [
        ("struct three by_number(long x)", "x0);"),
        (
            "struct three by_number(long x, long y)",
            "x0) /* arguments inferred */;",
        ),
    ] {
        let apply = [
            "types-apply",
            "--address",
            &callee,
            "--signature",
            declaration,
        ];
        assert_eq!(run(&apply)["status"], "applied");
        let answer = run(&["decompile", "over_number"]);
        let text = answer["pseudocode"].as_str().unwrap();
        let call = format!("    by_number(&local_18, {arguments}\n");
        assert!(text.contains(&call), "{text}");
        assert_eq!(answer["status"], "complete", "{text}");
    }
}

#[test]
fn a_slot_whose_address_the_callee_gets_in_x8_is_loaded_again() {
    let cases = [
        ("over_number", "by_number", "18"),
        ("over_first", "by_first", "18"),
        ("over_jump", "by_jump", "18"),
        ("over_call", "by_call", "18"),
        ("over_length", "by_length", "18"),
        ("over_probe", "by_probe", "18"),
        ("over_probe_and_call", "by_probe_and_call", "18"),
        ("over_kept", "gets_saved", "18"),
        ("over_copied", "gets_by_copy", "18"),
        ("over_first_argument", "gets_by_first", "18"),
        ("over_steps", "by_steps_0", "18"),
    ];
    for ((name, callee, _), text) in cases.iter().zip(&shown(&cases)) {
        assert!(reads_both(after(text, callee)), "{name}: {text}");
    }
}

/// The shape of compiled code whose text took the branch on the fill pattern
/// of before the call: three words, a callee that hands x8 on.
#[test]
fn a_condition_is_not_decided_by_the_value_from_before_the_call() {
    let texts = shown(&[
        ("over_filled", "by_load_and_jump", "28"),
        ("over_branch", "by_number", "18"),
    ]);
    let filled = after(&texts[0], "by_load_and_jump");
    assert!(filled.contains("if (") && reads(filled, "28"), "{filled}");
    assert!(filled.contains("return 9;"), "{filled}");
    let branch = after(&texts[1], "by_number");
    assert!(branch.contains("if (") && reads(branch, "18"), "{branch}");
    assert!(branch.contains("return 7;"), "{branch}");
}

/// The callee gets the address of the object, so it can read what was stored
/// there: the store stays in the text, although nothing here reads it back.
#[test]
fn a_store_into_the_object_is_not_hidden() {
    let cases = [
        ("over_saved", "by_number", "20"),
        ("over_one_path", "by_number", "18"),
        ("over_unread", "by_number", "18"),
    ];
    for ((name, callee, offset), text) in cases.iter().zip(&shown(&cases)) {
        let call = text.rfind(&format!("{callee}(")).expect("the call");
        assert!(reads(&text[..call], offset), "{name}: {text}");
    }
}

/// The object is no field of the structure it lies in: its address goes to a
/// call of its own, and the condition reads what that call left.
#[test]
fn an_object_inside_a_structure_is_an_object_of_its_own() {
    let text = &complete(FIXTURE, &["over_part_of_structure"])[0];
    let first = arguments(self::behind(text, "by_load_and_jump"))[0];
    assert!(reads(first, "40"), "{text}");
    // Neither by_load_and_jump nor by_number, where it ends, writes x8, so the
    // address is still there at the next call. A compiler that knows that need
    // not set it again if the object is the result of both, so it is shown.
    let kept = input(text, "from_outside").unwrap_or_else(|| panic!("{text}"));
    assert!(reads(kept, "40"), "{text}");
    assert!(assumed(text, INFERRED), "{text}");
    assert!(!text.contains("for a leftover"), "{text}");
    let behind = after(text, "by_load_and_jump");
    let condition = behind.split_once("if (").expect("a condition").1;
    let condition = condition.split_once('\n').expect("a line").0;
    assert!(reads(condition, "40"), "{text}");
    assert!(!condition.contains("local_50"), "{text}");
    assert!(behind.contains("return 9;"), "{text}");
    // The address of the whole structure goes to the next call, which can
    // write the object inside it too: that is loaded again behind the call,
    // and what the text says of it rests on a stated assumption.
    let outer = after(text, "from_outside");
    assert!(reads(outer, "40"), "{text}");
    assert!(!outer.contains("x2") && !outer.contains("0xaaaa"), "{text}");
    assert!(text.contains(OBJECT_ONLY), "{text}");
}

/// One of two addresses, chosen by a branch or by seventy instructions, is
/// passed, and both objects are loaded again.
#[test]
fn a_choice_between_two_addresses_is_shown() {
    let names = ["over_either", "over_many"];
    for (name, text) in names.iter().zip(&complete(FIXTURE, &names)) {
        assert_eq!(arguments(behind(text, "by_number")).len(), 2, "{text}");
        let after = after(text, "by_number");
        assert!(reads(after, "48") && reads(after, "28"), "{name}: {text}");
    }
}

/// An address with a variable part is shown as any other value is, and so is
/// one that is not of the own stack. The whole frame stays memory where the
/// place is not known: nothing is carried over.
#[test]
fn an_address_that_is_no_slot_is_shown_too() {
    let texts = complete(FIXTURE, &["over_element", "over_parameter"]);
    let element = &texts[0];
    let first = arguments(behind(element, "by_number"))[0];
    assert!(reads(first, "60") && first.contains("x0"), "{element}");
    let after = after(element, "by_number");
    assert!(reads(after, "60") && !after.contains("x1"), "{element}");
    let first = arguments(behind(&texts[1], "by_number"))[0];
    assert!(first.contains("x1"), "{}", texts[1]);
}

#[test]
fn every_way_the_slot_reaches_the_call_counts() {
    let cases = [
        ("over_saved", "by_number", "20"),
        ("over_loop", "by_number", "18"),
        ("over_one_path", "by_number", "18"),
        ("over_beside", "by_number", "28"),
    ];
    for ((name, callee, offset), text) in cases.iter().zip(&shown(&cases)) {
        assert!(reads(after(text, callee), offset), "{name}: {text}");
    }
    // An object nothing reads again is written all the same, and so is one
    // in front of a jump out of the function.
    shown(&[
        ("over_unread", "by_number", "18"),
        ("over_and_out", "by_number", "20"),
    ]);
}

/// These read x8, but are not known to write a result there: the call shows
/// what they get behind the arguments, and they can write the object all the
/// same.
#[test]
fn a_callee_that_reads_x8_and_stores_nothing_is_shown_what_it_gets() {
    let cases = [
        ("over_loaded", "loads_only", "18"),
        ("over_outlined", "OUTLINED_FUNCTION_0", "18"),
        ("over_handed_unknown", "hands_unknown", "18"),
        ("over_moved_temporary", "moved_temporary", "18"),
        ("over_moved_saved", "moved_saved", "18"),
        ("over_moved_unsaved", "moved_unsaved", "18"),
        ("over_moved_count", "moved_count", "18"),
    ];
    let texts = inputs(FIXTURE, &cases, false);
    for ((name, callee, _), text) in cases.iter().zip(&texts) {
        assert!(reads_both(after(text, callee)), "{name}: {text}");
    }
}

/// So is any other value: a number, and the x8 the caller itself received.
/// Where a call in front left it unknown the function is partial, and the
/// reason names the callee, or the slot if it can be an address of the own
/// stack as well. by_probe_and_call never names x8 itself, and then the text
/// follows the convention, by which any function may change it. Its callee
/// declares the address first, so the text names an unknown there and the
/// other arguments keep their places.
#[test]
fn a_callee_that_reads_x8_is_shown_whatever_is_there() {
    let texts = complete(FIXTURE, &["over_number_compared", "hands_loaded"]);
    assert_eq!(input(&texts[0], "compares_only"), Some("3"), "{}", texts[0]);
    assert_eq!(input(&texts[1], "loads_only"), Some("x8"), "{}", texts[1]);
    assert!(!texts.iter().any(|text| text.contains(INFERRED)));
    // A dump of the registers, as `getcontext` makes one, asks for none.
    untouched(&["over_unknown_dumped"]);
    let partial = [
        (
            "over_unknown_loaded",
            format!("{UNKNOWN}: x8 for loads_only"),
        ),
        // It stores x9 beside it, which is as unknown, but only
        // x8 is asked for at a call.
        (
            "over_unknown_stored",
            format!("{UNKNOWN}: x8 for stores_two"),
        ),
        ("by_probe_and_call", format!("{UNKNOWN}: x8 for by_number")),
        (
            "over_slot_or_unknown",
            format!("{REASON}: sp - 0x18 (the callee reads x8)"),
        ),
    ];
    let answers = answers(&partial.each_ref().map(|case| case.0));
    for ((name, reason), (status, text, reasons)) in partial.iter().zip(answers) {
        assert_eq!(status, "partial", "{name}: {text}");
        assert!(!text.contains("x8="), "{name}: {text}");
        if *name == "by_probe_and_call" {
            assert_eq!(reasons, [reason.as_str(), ONE_UNKNOWN], "{name}: {text}");
            let passed = arguments(behind(&text, "by_number"));
            assert!(
                passed.len() == 2 && passed[0].starts_with("unknown_x8_") && passed[1] == "x0",
                "{name}: {text}"
            );
        } else {
            assert_eq!(reasons, [reason.as_str()], "{name}: {text}");
            assert!(!text.contains("unknown_x8_"), "{name}: {text}");
        }
    }
}

/// The same where one way to the call leaves x8 unknown and another has the
/// address of a stack object there: over_slot_or_unknown with a call of
/// by_number, which declares the address, in place of loads_only.
#[test]
fn an_address_that_one_way_leaves_unknown_keeps_its_place() {
    let input = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(FIXTURE);
    let mut bytes = fs::read(input).unwrap();
    // The code is mapped at a fixed distance from its place in the file.
    let (entry, callee, place) = (0x6794_u32, 0x43d0_u32, 0x5794_usize);
    let word = |bytes: &[u8], at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    // stp x0, x1, [sp, #24]; add x8, sp, #24; ...; bl loads_only
    let words = [2, 3, 6].map(|index| word(&bytes, place + index * 4));
    assert_eq!(words, [0xa901_87e0, 0x9100_63e8, 0x97ff_fe05]);
    let away = (callee.wrapping_sub(entry + 24) / 4) & 0x03ff_ffff;
    bytes[place + 24..place + 28].copy_from_slice(&(0x9400_0000 | away).to_le_bytes());
    let scratch = fixtures::Scratch::new("result-addresses-one-way");
    let patched = scratch.0.join("calls.a64");
    fs::write(&patched, bytes).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("decompile")
        .arg(&patched)
        .args(["over_slot_or_unknown", "--store"])
        .arg(scratch.0.join("store"))
        .output()
        .expect("running zword decompile");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{error}");
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let text = answer["pseudocode"].as_str().unwrap();
    assert_eq!(answer["status"], "partial", "{text}");
    let passed = arguments(behind(text, "by_number"));
    assert_eq!(passed[0], "unknown_x8_67ac", "{text}");
    assert!(passed.len() == 2 && !text.contains("x8="), "{text}");
}

/// A copy of a register, or one and a constant, set in x8 for a call into the
/// unknown is how a compiler passes an address there.
#[test]
fn an_address_from_elsewhere_that_is_set_for_a_call_is_shown() {
    for (name, bytes) in [
        ("sets_copy", ""),
        ("sets_member", "0x18"),
        ("sets_and_jumps", ""),
        ("over_outside", ""),
    ] {
        let text = &complete(FIXTURE, &[name])[0];
        assert!(text.contains(INFERRED), "{name}: {text}");
        let shown = input(text, "from_outside").unwrap_or_else(|| panic!("{name}: {text}"));
        // The note of a sum with a pointer to words says how many bytes.
        assert!(
            shown.contains("x1") && shown.contains(bytes),
            "{name}: {text}"
        );
    }
    let text = &complete(FIXTURE, &["sets_for_pointer"])[0];
    assert!(text.contains(INFERRED), "{text}");
    let shown = text.rsplit_once("x8=").expect("an input").1;
    let shown = shown.split_once('\n').expect("a line").0;
    assert!(shown.contains("x1"), "{text}");
}

/// A function that stores through x8 declares it itself, so the C export does
/// not. What a call gets there is a comment, since `x8=` would assign to a name
/// that nothing declares. No test here runs a C compiler: with a declaration of the
/// function called, GCC accepts this form and says of the other one that `x8`
/// is undeclared.
#[test]
fn the_c_export_shows_what_a_call_gets_in_x8_in_a_comment() {
    let scratch = fixtures::Scratch::new("result-addresses-emit-c");
    let input = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(FIXTURE);
    for name in ["over_import", "sets_copy", "loads_only", "by_number"] {
        let output = Command::new(env!("CARGO_BIN_EXE_zword"))
            .arg("decompile")
            .arg(&input)
            .args([name, "--emit-c", "--store"])
            .arg(scratch.0.join("store"))
            .output()
            .expect("running zword");
        let source = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{name}: {output:?}");
        let line = |line: &str| line == "extern uint64_t x8;";
        // It reads x8 and stores nothing through it, so its header does not
        // have x8 and the export declares it, as that of 0.2.4 did.
        let external = name == "loads_only";
        assert_eq!(source.lines().any(line), external, "{name}: {source}");
        assert!(!source.contains("x8="), "{name}: {source}");
        let passes = name.starts_with("over_") || name.starts_with("sets_");
        assert_eq!(source.contains("/* x8 = "), passes, "{name}: {source}");
    }
}

/// Any other instruction that sets x8 there made a number, and a value that is
/// an argument as well is shown once. A copy of what a call in front left
/// unknown cannot be shown, and the text says so.
#[test]
fn a_number_in_x8_at_a_call_into_the_unknown_is_not_shown() {
    let names = [
        "sets_number",
        "sets_loaded",
        "sets_low",
        "sets_counted",
        "sets_twice",
    ];
    untouched(&names);
    let text = &complete(FIXTURE, &["sets_unknown"])[0];
    assert!(text.contains(COPIED) && !text.contains("x8="), "{text}");
}

/// A library that is not linked with `-Bsymbolic` calls its own functions
/// through PLT stubs, a weak one too. The answer is that of the function in
/// this file, and the text says that another can take its place. The code of
/// an IFUNC only chooses a function, so its callee stays unknown.
#[test]
fn a_stub_stands_for_the_function_of_the_same_file() {
    let names = [
        "over_global",
        "over_weak",
        "over_protected",
        "over_scratch",
        "gets_through_stub",
    ];
    let texts = complete(STUBS, &names);
    for (name, text) in names.iter().zip(&texts) {
        let stub = *name != "over_protected";
        assert_eq!(text.contains(STUB), stub, "{name}: {text}");
    }
    for (callee, text) in ["by_global", "by_weak", "by_protected"].iter().zip(&texts) {
        let first = arguments(behind(text, callee))[0];
        assert!(reads(first, "18"), "{callee}: {text}");
        assert!(reads(after(text, callee), "18"), "{callee}: {text}");
    }
    let scratch = arguments(behind(&texts[3], "by_scratch"));
    assert!(
        !scratch.iter().any(|part| reads(part, "18")),
        "{}",
        texts[3]
    );
    let own = parameters(&texts[4], "gets_through_stub");
    assert_eq!(own, ["x8", "x0"], "{}", texts[4]);

    inputs(STUBS, &[("over_choice", "by_choice", "18")], true);
    // The code of a function says more than a declaration for its name.
    inputs(STUBS, &[("over_declared", "strlen", "18")], false);
}

/// A callee is not known when its own code does not settle the question: it
/// hands x8 to an import or a pointer, has a hole, goes on past the bound, or
/// reads x8 behind a call that may have written it. What was set there for the
/// call is shown, and the text says that this is inferred.
#[test]
fn a_callee_that_is_not_known_completely_counts_as_unknown() {
    let cases = [
        ("over_import", "from_outside", "18"),
        ("over_handed_import", "by_import", "18"),
        ("over_handed_pointer", "by_pointer", "18"),
        ("over_hole", "by_hole", "18"),
        ("over_written", "by_written", "18"),
        ("over_import_before", "by_import_before", "18"),
    ];
    let texts = inputs(FIXTURE, &cases, true);
    for ((name, callee, _), text) in cases.iter().zip(&texts) {
        assert!(reads_both(after(text, callee)), "{name}: {text}");
    }
    for (name, offset) in [("over_pointer", "18"), ("over_both", "38")] {
        let text = &complete(FIXTURE, &[name])[0];
        let shown = text.rsplit_once("x8=").expect("an input").1;
        let shown = shown.split_once('\n').expect("a line").0;
        assert!(reads(shown, offset), "{name}: {text}");
        assert!(text.contains(INFERRED), "{name}: {text}");
    }
}

/// An address that is set for the call is shown whatever comes behind it.
#[test]
fn an_address_set_for_a_call_into_the_unknown_is_shown_read_or_not() {
    let names = [
        "behind_part",
        "behind_from_below",
        "behind_rewritten",
        "behind_handed",
        "behind_part_handed",
        "behind_stored",
        "behind_returned",
        "behind_round",
        "behind_nothing",
        "behind_other",
        "over_unread_import",
        "behind_round_unread",
        "behind_named_again",
    ];
    for (name, text) in names.iter().zip(complete(FIXTURE, &names)) {
        assert!(text.contains("x8="), "{name}: {text}");
        assert!(text.contains("(inferred)"), "{name}: {text}");
        assert!(!text.contains("for a leftover"), "{name}: {text}");
    }
}

#[test]
fn an_address_put_in_x8_for_something_else_is_an_assumption() {
    let names = ["left_used", "left_from_above"];
    for (name, (status, text, reasons)) in names.iter().zip(answers(&names)) {
        assert_eq!(status, "complete", "{name}: {reasons:?} {text}");
        let assumed = text.lines().find(|line| line.starts_with("// assumes: "));
        assert!(
            assumed.is_some_and(|line| line.contains(LEFTOVER)),
            "{name}: {text}"
        );
        assert!(!text.contains("x8="), "{name}: {text}");
    }
    // Nothing reads the object there, so there is nothing to say.
    untouched(&["left_unread"]);
}

/// The call in front got the same address, but it was made again behind it, to
/// make an argument of. Rust does that where it drops the error in a result.
#[test]
fn an_address_that_is_made_again_for_an_argument_is_not_shown_again() {
    let text = &complete(FIXTURE, &["left_made_again"])[0];
    let first = arguments(behind(text, "by_load_and_jump"))[0];
    assert!(reads(first, "20"), "{text}");
    assert!(!text.contains("x8="), "{text}");
    assert!(assumed(text, LEFTOVER), "{text}");
}

/// The callee's own code, or its declaration, says that it takes no address
/// in x8. One graph is partial, but every path in it writes x8 first.
#[test]
fn a_callee_that_takes_no_address_changes_nothing() {
    untouched(&[
        "over_scratch",
        "over_scratch_later",
        "over_length_scratch",
        "over_hole_behind",
        "over_ring",
        "over_ring_back",
        "over_probe_alone",
        "over_known_import",
        "over_allocation",
    ]);
}

/// The answers about callees are shared between the workers of a sweep.
#[test]
fn a_sweep_says_the_same_with_one_worker_and_with_eight() {
    let input = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(FIXTURE);
    let rows = |workers: &str| {
        let scratch = fixtures::Scratch::new(&format!("result-addresses-{workers}"));
        let export = scratch.0.join("sweep.tsv");
        let output = Command::new(env!("CARGO_BIN_EXE_zword"))
            .arg("sweep-export")
            .arg(&input)
            .arg("--output")
            .arg(&export)
            .arg("--store")
            .arg(scratch.0.join("sweep"))
            .args(["--workers", workers])
            .output()
            .expect("running zword sweep-export");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let rows = fs::read_to_string(&export).unwrap();
        // The address, the status and the text.
        let mut rows: Vec<Vec<String>> = rows
            .lines()
            .map(|row| row.split('\t').take(3).map(str::to_owned).collect())
            .collect();
        rows.sort();
        rows
    };
    let one = rows("1");
    assert!(one.len() > 100, "{} rows", one.len());
    assert!(one == rows("8"));
}
