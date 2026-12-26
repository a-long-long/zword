//! Floating-point arguments of AArch64 and ARM32 calls on compiled code
//! (`tests/fixtures/arm_float_arguments`, built from the source beside
//! them; see their README).
//!
//! The expected arguments, their classes, widths and order are the
//! parameter lists in `calls.c`. How many integer arguments a callee of the
//! image takes is not this layer's question; where the text shows another
//! number, [`INTEGERS_OFF`] says so, call by call. A function that is complete
//! shows every floating-point argument; one whose callee is not known marks
//! what it shows and is partial.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

#[path = "common/native_fixtures.rs"]
mod fixtures;

const HARD: [&str; 6] = [
    "a64-O0.elf",
    "a64-O2.elf",
    "a32-O0.elf",
    "a32-O2.elf",
    "t32-O0.elf",
    "t32-O2.elf",
];

fn decompile(scratch: &fixtures::Scratch, file: &str, function: &str) -> (String, String) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/arm_float_arguments")
        .join(file);
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(["decompile", path.to_str().unwrap(), function, "--store"])
        .arg(scratch.0.join("store"))
        .args(["--budget-ms", "600000"])
        .output()
        .expect("running zword");
    assert!(
        output.status.success(),
        "{file} {function}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let answer: Value = serde_json::from_slice(&output.stdout).expect("JSON output");
    (
        answer["pseudocode"].as_str().expect("pseudocode").into(),
        match answer["status"].as_str().expect("status") {
            "complete" => "complete".into(),
            status => {
                format!("{status} {}", reasons(scratch, &answer))
            }
        },
    )
}

/// Why the answer is not complete.
fn reasons(scratch: &fixtures::Scratch, answer: &Value) -> Value {
    let field = |value: &Value| value.as_str().expect("a field").to_owned();
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("read-decompilation-diagnostics")
        .arg(field(&answer["binary_id"]))
        .arg(field(&answer["address"]))
        .arg(field(&answer["decompilation"]["artifact_id"]))
        .arg("--store")
        .arg(scratch.0.join("store"))
        .output()
        .expect("running zword");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut page: Value = serde_json::from_slice(&output.stdout).expect("JSON output");
    assert_ne!(page["unknown_count"], 0, "{page}");
    page["unknowns"].take()
}

/// The arguments of the call of `callee` in `text`.
fn arguments(text: &str, callee: &str) -> Vec<String> {
    // The function's own header is the only line that is not indented and
    // may name it (`recurse`, and `call_printf` for `printf`).
    let start = text
        .match_indices(&format!("{callee}("))
        .find(|(at, _)| {
            let line = text[..*at].rfind('\n').map_or(0, |end| end + 1);
            let before = text[..*at].bytes().next_back();
            text[line..].starts_with(' ')
                && !before.is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
        .unwrap_or_else(|| panic!("no call of {callee} in\n{text}"))
        .0
        + callee.len()
        + 1;
    let (mut depth, mut from, mut found) = (0usize, start, Vec::new());
    for (at, byte) in text.bytes().enumerate().skip(start) {
        match byte {
            b'(' | b'[' => depth += 1,
            b')' if depth == 0 => {
                found.push(text[from..at].trim().to_owned());
                break;
            }
            b')' | b']' => depth -= 1,
            b',' if depth == 0 => {
                found.push(text[from..at].trim().to_owned());
                from = at + 1;
            }
            _ => {}
        }
    }
    found.retain(|argument| !argument.is_empty());
    found
}

fn is_float(argument: &str) -> bool {
    ["/*double*/", "/*float*/", "/*s", "/*d", "/*q", "/*v"]
        .iter()
        .any(|label| argument.trim_start_matches("/*?*/ ").starts_with(label))
}

/// The widths of the floating-point arguments of `shown`: `d`, `f`, or `?`
/// for one that is marked, unknown or of no width.
fn widths(shown: &[String]) -> String {
    shown
        .iter()
        .filter(|argument| is_float(argument))
        .map(|argument| match argument {
            _ if argument.contains("unknown") => '?',
            _ if argument.starts_with("/*double*/") => 'd',
            _ if argument.starts_with("/*float*/") => 'f',
            _ => '?',
        })
        .collect()
}

/// Calls whose text has another number of integer arguments than the callee
/// takes, and by how many. A core register the caller wrote for itself counts
/// as one too many; one it hands on as it received it, behind the last one it
/// wrote, is missing. Each is a defect of the integer list.
const INTEGERS_OFF: &[(&str, &str, isize)] = &[
    ("a32-O2.elf", "call_mixed", 2),
    ("t32-O2.elf", "call_mixed", 2),
    ("apple-O2.dylib", "call_mixed", -1),
    ("windows-O2.dll", "call_mixed", -1),
];

/// `kinds` with as many `i` as the text shows today.
fn shown_today(file: &str, function: &str, kinds: &str) -> String {
    let floats = kinds.trim_start_matches('i');
    let off = INTEGERS_OFF
        .iter()
        .find(|row| (row.0, row.1) == (file, function))
        .map_or(0, |row| row.2);
    let integers = (kinds.len() - floats.len()).checked_add_signed(off);
    "i".repeat(integers.expect("a count")) + floats
}

/// Every call shows the arguments `kinds` (`i`, and the widths of the
/// floating-point ones, which come last), and the caller does not say that
/// one is missing. It may be partial for its own result.
fn assert_floats(label: &str, files: &[&str], cases: &[(&str, &str, &str)]) {
    let scratch = fixtures::Scratch::new(label);
    let mut wrong = String::new();
    for file in files {
        for &(function, callee, kinds) in cases {
            let expected = shown_today(file, function, kinds);
            let floats = expected.trim_start_matches('i');
            let integers = expected.len() - floats.len();
            let (text, status) = decompile(&scratch, file, function);
            let shown = arguments(&text, callee);
            let placed = shown.len() == integers + floats.len()
                && widths(&shown) == floats
                && widths(&shown[integers..]) == floats;
            let settled = !status.contains("call argument is not rendered");
            if !placed || !settled {
                wrong += &format!("{file} {function}: {status}, {shown:?} in\n{text}\n");
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

/// Every call shows exactly the arguments `kinds` (`d`, `f`, and `i` for an
/// integer), no floating-point one marked, in a complete function.
fn assert_calls(label: &str, files: &[&str], cases: &[(&str, &str, &str)]) {
    let scratch = fixtures::Scratch::new(label);
    let mut wrong = String::new();
    for file in files {
        for &(function, callee, kinds) in cases {
            let (text, status) = decompile(&scratch, file, function);
            let shown = arguments(&text, callee);
            let found: String = shown
                .iter()
                .map(|argument| match argument {
                    _ if is_float(argument) => widths(std::slice::from_ref(argument)),
                    _ => "i".into(),
                })
                .collect();
            let marked = shown
                .iter()
                .any(|argument| is_float(argument) && argument.starts_with("/*?*/"));
            if status != "complete" || found != shown_today(file, function, kinds) || marked {
                wrong += &format!("{file} {function}: {status}, {shown:?} in\n{text}\n");
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

#[test]
fn a_callee_of_the_image_gets_what_its_body_reads() {
    assert_floats(
        "arm-floats-direct",
        &HARD,
        &[
            ("call_doubles", "add", "dd"),
            ("call_float", "half", "f"),
            ("call_mixed", "mixed", "iidf"),
            ("call_struct", "length", "ddd"),
            ("call_tail", "add", "dd"),
            ("hand_on", "mixed", "iidf"),
        ],
    );
    let pair = [("call_struct_floats", "area", "ff")];
    let others = HARD.into_iter().filter(|file| *file != "a64-O2.elf");
    assert_floats("arm-floats-pair", &others.collect::<Vec<_>>(), &pair);
    assert_calls("arm-floats-pair-apple", &["apple-O2.dylib"], &pair);
    // Without a32-O2, whose `bxeq lr` is not modeled: no register behind it
    // is known there.
    assert_floats(
        "arm-floats-recurse",
        &[
            "a64-O0.elf",
            "a64-O2.elf",
            "a32-O0.elf",
            "t32-O0.elf",
            "t32-O2.elf",
        ],
        &[("recurse", "recurse", "id")],
    );
    assert_calls(
        "arm-floats-complete",
        &["a64-O2.elf", "apple-O2.dylib"],
        &[
            ("call_doubles", "add", "dd"),
            ("call_float", "half", "f"),
            ("call_mixed", "mixed", "iidf"),
            ("call_struct", "length", "ddd"),
            ("call_tail", "add", "dd"),
        ],
    );
}

/// GCC takes the second `float` of the structure `area` receives out of X0 with
/// `ushr d0, d0, #32`, which is not modeled: `area` may read an integer behind it.
/// The call shows both numbers and says that more may be missing.
#[test]
fn numbers_alone_are_no_list_where_the_callee_is_not_read_to_its_end() {
    let scratch = fixtures::Scratch::new("arm-floats-not-read");
    let (text, status) = decompile(&scratch, "a64-O2.elf", "call_struct_floats");
    let (numbers, _) = text
        .split_once(" /* , more arguments unknown */)")
        .unwrap_or_else(|| panic!("{text}"));
    let shown = arguments(&format!("{numbers})"), "area");
    assert_eq!((shown.len(), widths(&shown).as_str()), (2, "ff"), "{text}");
    assert!(
        status.contains("floating-point call argument is not rendered"),
        "{status}"
    );
}

#[test]
fn an_import_gets_its_declared_parameters_in_order() {
    assert_calls(
        "arm-floats-import",
        // The calls of the Windows file go through stubs of the linker.
        &[
            "a64-O0.elf",
            "a64-O2.elf",
            "apple-O2.dylib",
            "windows-O2.dll",
        ],
        &[
            ("call_import", "sin", "d"),
            ("call_import_mixed", "ldexp", "di"),
            ("call_import_floats", "atan2f", "ff"),
        ],
    );
}

/// The linker's stubs of the Windows file, as functions of their own: what
/// the import takes passes through, and is their parameters. Of the last
/// nothing is declared.
#[test]
fn an_import_stub_shows_the_parameters_of_its_import() {
    let scratch = fixtures::Scratch::new("arm-floats-stub");
    for (stub, import, kinds) in [
        ("0x1800013c4", "atan2f", "ff"),
        ("0x1800013d0", "ldexp", "di"),
        ("0x1800013dc", "sin", "d"),
    ] {
        let (text, status) = decompile(&scratch, "windows-O2.dll", stub);
        let shown = arguments(&text, import);
        let found: String = shown
            .iter()
            .map(|argument| match is_float(argument) {
                true => widths(std::slice::from_ref(argument)),
                false => "i".into(),
            })
            .collect();
        assert_eq!(found, kinds, "{text}");
        assert_eq!(status, "complete", "{text}");
        // The header has the declared order too.
        if kinds == "di" {
            assert!(text.contains("(uint128_t v0, uint64_t x0) {"), "{text}");
        }
    }
    let (text, _) = decompile(&scratch, "windows-O2.dll", "0x1800013e8");
    assert!(text.contains("(/* unknown arguments */)"), "{text}");
}

/// The callees hand what they got to `exp` and `pow`, whose declarations say
/// that they take no integer: the numbers are all the callees take.
#[test]
fn a_declared_number_fills_no_integer_register() {
    let files = ["a64-library.elf", "a32-library.elf", "t32-library.elf"];
    let cases = [
        ("grown_half", "grown", "d"),
        ("raised_half", "raised", "dd"),
    ];
    assert_floats("arm-floats-library", &files, &cases);
}

#[test]
fn a_format_string_gives_the_floats_of_a_variadic_call() {
    assert_calls(
        "arm-floats-printf",
        &["a64-O0.elf", "a64-O2.elf"],
        &[("call_printf", "printf", "iidd")],
    );
    // Apple passes every variable argument on the stack.
    assert_calls(
        "arm-floats-printf-apple",
        &["apple-O2.dylib"],
        &[("call_printf", "printf", "iidd")],
    );
}

/// Numbers the function received and names nowhere (`formats.c`): the
/// constant format string asks for their registers.
#[test]
fn a_format_string_asks_for_received_numbers() {
    let files = ["a64-formats.elf"];
    assert_calls(
        "arm-floats-received",
        &files,
        &[
            ("one", "printf", "id"),
            ("two", "printf", "idd"),
            ("none", "printf", "ii"),
        ],
    );
    assert_floats(
        "arm-floats-received-kept",
        &files,
        &[("kept", "printf", "id")],
    );
    let scratch = fixtures::Scratch::new("arm-floats-received-mixed");
    // At the call before, of which nothing is known, `x` still stands in V0:
    // `unknown_import(x)` is the same code. That call, at 0x404, has the
    // note, and the call of `printf`, at 0x41c, none.
    let (text, status) = decompile(&scratch, files[0], "later");
    let shown = arguments(&text, "printf");
    assert_eq!(
        (shown.len(), widths(&shown[1..]).as_str()),
        (2, "d"),
        "{text}"
    );
    let noted = |address: u64| {
        status.contains(&format!(
            "{{\"address\":{address},\"reason\":\"floating-point call argument is not rendered\"}}"
        ))
    };
    assert_eq!((noted(0x404), noted(0x41c)), (true, false), "{status}");
    let (text, _) = decompile(&scratch, files[0], "mixed");
    let shown = arguments(&text, "printf");
    assert_eq!(shown.len(), 4, "{text}");
    assert_eq!(widths(&shown[2..3]), "d", "{text}");
    assert_eq!(widths(&shown), "d", "{text}");
    // The format is a parameter: nothing says that there is a number.
    let (text, _) = decompile(&scratch, files[0], "given");
    assert!(!text.contains("/*double*/"), "{text}");
    // The call before left the register, and nothing is known of it.
    let (text, status) = decompile(&scratch, files[0], "left");
    assert!(
        status != "complete" || widths(&arguments(&text, "printf")) == "d",
        "{text}"
    );
}

/// Windows for AArch64: the same registers for a call with a prototype, and
/// a variadic function takes every argument in the integer registers, a
/// `double` as its 64 bits.
#[test]
fn a_windows_call_shows_its_arguments_and_a_variadic_one_keeps_all() {
    assert_calls(
        "arm-floats-windows",
        &["windows-O2.dll"],
        &[
            ("call_doubles", "add", "dd"),
            ("call_float", "half", "f"),
            ("call_mixed", "mixed", "iidf"),
            ("call_struct", "length", "ddd"),
            ("call_struct_floats", "area", "ff"),
            ("call_tail", "add", "dd"),
            ("call_printf", "printf", "iiii"),
        ],
    );
}

/// The callee takes more than the registers hold, is variadic, is not
/// known, or is reached through a pointer.
#[test]
fn a_call_that_may_lose_an_argument_is_not_complete() {
    let scratch = fixtures::Scratch::new("arm-floats-open");
    let mut wrong = String::new();
    for file in HARD.into_iter().chain(["apple-O2.dylib", "windows-O2.dll"]) {
        for function in ["call_nine", "call_unknown", "call_pointer"] {
            let (text, status) = decompile(&scratch, file, function);
            if status == "complete" {
                wrong += &format!("{file} {function}: {status}\n{text}\n");
            }
        }
    }
    for file in ["a64-O0.elf", "a64-O2.elf", "apple-O2.dylib"] {
        let (text, status) = decompile(&scratch, file, "call_own_variadic");
        if status == "complete" {
            wrong += &format!("{file} call_own_variadic: {status}\n{text}\n");
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

/// `whole` takes two integers, whatever the caller computed in V0 before;
/// `second` does not read its first parameter, which is then marked.
#[test]
fn a_register_the_callee_does_not_read_is_no_argument() {
    let scratch = fixtures::Scratch::new("arm-floats-unread");
    for file in HARD {
        let (text, _) = decompile(&scratch, file, "leftover");
        let shown = arguments(&text, "whole");
        assert!(
            !shown
                .iter()
                .any(|argument| is_float(argument) && !argument.starts_with("/*?*/")),
            "{file}: {text}"
        );
    }
    for file in ["a64-O2.elf", "a32-O2.elf", "t32-O2.elf"] {
        let (text, _) = decompile(&scratch, file, "unread");
        let shown = arguments(&text, "second");
        assert_eq!(shown.len(), 2, "{file}: {text}");
        assert!(shown[0].starts_with("/*?*/"), "{file}: {text}");
        assert!(!shown[1].starts_with("/*?*/"), "{file}: {text}");
    }
}

/// A library calls its own functions through import stubs. The code behind the
/// stub says which integers and which numbers the call passes: a list that has the
/// numbers alone would hide the pointer in front of them. `ratio` takes none.
/// `draw_through` and `draw_direct` only hand it on.
#[test]
fn a_call_through_a_stub_of_the_file_shows_the_integers_as_well() {
    let files = ["a64-plt.elf", "a32-plt.elf", "t32-plt.elf"];
    let cases = [
        ("draw_again", "draw", "idd"),
        ("pick_again", "pick", "iid"),
        ("draw_unit", "draw", "idd"),
        ("draw_twice", "draw", "idd"),
        ("through_again", "draw_through", "idd"),
        ("direct_again", "draw_direct", "idd"),
        ("ratio_again", "ratio", "dd"),
        ("one_over", "ratio", "dd"),
    ];
    assert_floats("arm-floats-own-stubs", &files, &cases);
    let scratch = fixtures::Scratch::new("arm-floats-own-stubs-first");
    for (file, first) in files.iter().zip(["x0", "arm_r0", "arm_r0"]) {
        for (function, callee, _) in &cases[..6] {
            let (text, _) = decompile(&scratch, file, function);
            assert_eq!(arguments(&text, callee)[0], first, "{file}: {text}");
        }
    }
}

/// `above` hands its integer on by a call without a stub. What is in R1 to R3
/// at the call of `stop` is no argument.
#[test]
fn an_integer_that_the_callee_hands_on_is_an_argument() {
    let scratch = fixtures::Scratch::new("arm-floats-chain");
    for file in ["a32-chain.elf", "t32-chain.elf"] {
        let (text, status) = decompile(&scratch, file, "above_next");
        assert_eq!(status, "complete", "{file}: {text}");
        assert_eq!(arguments(&text, "above").len(), 1, "{file}: {text}");
        let (text, _) = decompile(&scratch, file, "limited");
        let shown = arguments(&text, "stop");
        assert_eq!(shown[0], "arm_r0", "{file}: {text}");
        let marked = |argument: &String| argument.starts_with("/*?*/");
        assert!(shown[1..].iter().all(marked), "{file}: {text}");
    }
}

/// `long_name` jumps to `short_name`, which pushes R3 only to make room. What
/// the caller left in R3 is no argument of `long_name` for certain.
#[test]
fn a_push_behind_a_jump_is_no_read_for_certain() {
    let scratch = fixtures::Scratch::new("arm-floats-push");
    for file in ["a32-chain.elf", "t32-chain.elf"] {
        let (text, _) = decompile(&scratch, file, "name_of");
        let shown = arguments(&text, "long_name");
        let marked = |argument: &String| argument.starts_with("/*?*/");
        assert!(shown.len() >= 3, "{file}: {text}");
        assert!(!shown[..3].iter().any(marked), "{file}: {text}");
        assert!(shown[3..].iter().all(marked), "{file}: {text}");
    }
}

/// `same_name` hands on three registers, the first of which `short_name` does
/// not use. In the Thumb file that one pushes R3 to make room, and a call in it
/// might take the word from the stack: a fourth one, with a mark in the call and
/// in the header.
#[test]
fn a_push_that_only_makes_room_adds_no_certain_argument() {
    let scratch = fixtures::Scratch::new("arm-floats-room");
    for file in ["a32-chain.elf", "t32-chain.elf"] {
        let (text, status) = decompile(&scratch, file, "same_name");
        assert_eq!(status, "complete", "{file}: {text}");
        let shown = arguments(&text, "short_name");
        let pushed = usize::from(file == "t32-chain.elf");
        let expected = ["arm_r1", "arm_r2", "/*?*/ arm_r3"];
        assert_eq!(shown[1..], expected[..2 + pushed], "{file}: {text}");
        let marked = text.matches("/*?*/ uint32_t arm_r3").count();
        assert_eq!(marked, pushed, "{file}: {text}");
        let named = text.matches("arm_r3").count();
        assert_eq!(named, 2 * pushed, "{file}: {text}");
    }
}

/// `checked` leaves a word of its own in R3 when it calls `wrong`, which has
/// three arguments, and `put_sum` leaves one in R1, which is empty in front of
/// an argument of 8 bytes. Both stay in the list, with a mark. What the callee
/// reads has none. (`put_sum` of the Thumb file pushes R3 to make room, and that
/// word is shown behind the four, with a mark.)
#[test]
fn a_word_the_callee_shows_no_use_of_is_marked() {
    let scratch = fixtures::Scratch::new("arm-floats-left");
    for file in ["a32-chain.elf", "t32-chain.elf"] {
        for (function, callee, left) in [("checked", "wrong", 3), ("put_sum", "put", 1)] {
            let (text, status) = decompile(&scratch, file, function);
            assert_eq!(status, "complete", "{file}: {text}");
            let shown = arguments(&text, callee);
            assert!(shown.len() >= 4, "{file}: {text}");
            for (index, argument) in shown.iter().enumerate() {
                let marked = argument.starts_with("/*?*/");
                assert_eq!(marked, index == left || index >= 4, "{file}: {text}");
            }
        }
    }
}

/// `report` uses its last argument only where it jumps to a handler, through a
/// pointer: that one is in the list without a mark, as the others are. (In the
/// Thumb file the word that `failed` pushes to make room is marked behind it.)
#[test]
fn a_register_handed_on_through_a_pointer_is_an_argument() {
    let scratch = fixtures::Scratch::new("arm-floats-handler");
    for file in ["a32-chain.elf", "t32-chain.elf"] {
        let (text, status) = decompile(&scratch, file, "failed");
        assert_eq!(status, "complete", "{file}: {text}");
        let shown = arguments(&text, "report");
        assert_eq!(shown[2..4], ["0xc", "4"], "{file}: {text}");
        let marked = |argument: &String| argument.starts_with("/*?*/");
        assert!(!shown[..4].iter().any(marked), "{file}: {text}");
        assert!(shown[4..].iter().all(marked), "{file}: {text}");
    }
}

/// Soft-float code passes the bits in r0 to r3: no vector argument.
#[test]
fn soft_float_calls_keep_their_integer_arguments() {
    let scratch = fixtures::Scratch::new("arm-floats-soft");
    for file in ["s32-O0.elf", "s32-O2.elf"] {
        for (function, callee) in [("call_doubles", "add"), ("call_float", "half")] {
            let (text, _) = decompile(&scratch, file, function);
            assert!(
                !arguments(&text, callee).iter().any(|a| is_float(a)),
                "{file} {function}: {text}"
            );
        }
    }
}

/// The same calls under a declaration of the callee. R0, R2 and R3 are all of
/// `(Slot *, long long)`, and lack the argument in R1 of a function that has one.
#[test]
fn a_declaration_knows_which_register_a_call_leaves_empty() {
    let scratch = fixtures::Scratch::new("arm-pairs-declared");
    let run = |arguments: &[&str]| -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_zword"))
            .args(arguments)
            .arg("--store")
            .arg(scratch.0.join("store"))
            .output()
            .expect("running zword");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{arguments:?}: {error}");
        serde_json::from_slice(&output.stdout).expect("JSON output")
    };
    for file in ["a32-pairs.elf", "t32-pairs.elf", "s32-pairs.elf"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/arm_float_arguments")
            .join(file);
        let path = path.to_str().unwrap();
        let callee = run(&["decompile", path, "put"]);
        let callee = callee["address"].as_str().unwrap();
        for (declaration, status) in [
            ("void put(void *slot, long long value)", "complete"),
            ("void put(void *slot, int kind, long long value)", "partial"),
        ] {
            let mut apply = vec!["types-apply", path, "--address", callee];
            apply.extend(["--signature", declaration]);
            assert_eq!(run(&apply)["stored"], true);
            let answer = run(&["decompile", path, "put_size"]);
            let text = answer["pseudocode"].as_str().unwrap();
            assert_eq!(arguments(text, "put").len(), 3, "{file}: {text}");
            assert_eq!(answer["status"], status, "{file} {declaration}: {text}");
        }
    }
}

/// An argument of 8 bytes behind one word is in R2 and R3 on ARM32, and R1 is
/// empty (`pairs.c`). The callers know nothing of R1, which an earlier call
/// may have changed.
#[test]
fn eight_bytes_behind_an_empty_register_are_arguments() {
    let scratch = fixtures::Scratch::new("arm-pairs");
    for file in ["a32-pairs.elf", "t32-pairs.elf", "s32-pairs.elf"] {
        for (function, callee, count) in [
            ("put_size", "put", 3),
            ("name_size", "put_named", 3),
            ("sum_size", "put_sum", 5),
            ("kind_of", "kind", 1),
        ] {
            let (text, status) = decompile(&scratch, file, function);
            let shown = arguments(&text, callee);
            assert_eq!(shown.len(), count, "{file} {function}: {text}");
            assert_eq!(status, "complete", "{file} {function}: {text}");
            assert!(!text.contains("unknown"), "{file} {function}: {text}");
        }
        // The high word is the sign of the low one.
        let (text, _) = decompile(&scratch, file, "put_size");
        let shown = arguments(&text, "put");
        assert_eq!(shown[0], "arm_r0", "{file}: {text}");
        assert!(shown[2].contains(">> 31"), "{file}: {text}");

        // Nobody knows what `keep_value` takes. What a call left in R1 is not
        // known where `copy` hands it on in R3.
        let open: &[&str] = match file {
            "s32-pairs.elf" => &["keep_size"],
            _ => &["keep_size", "copy"],
        };
        for function in open {
            let (text, status) = decompile(&scratch, file, function);
            assert!(text.contains("more arguments unknown"), "{file}: {text}");
            assert!(
                status.starts_with("partial")
                    && status.contains("a value in an argument register that may be an argument"),
                "{file} {function}: {status}"
            );
        }
    }
}

/// In 32-bit code an offset of 8 bytes is in two registers, not in the one of
/// its number (`offsets.c`), so neither it nor what is behind it says the type
/// of a register.
#[test]
fn a_declared_offset_of_eight_bytes_types_no_single_register() {
    let scratch = fixtures::Scratch::new("arm-offsets");
    for file in ["a32-offsets.elf", "t32-offsets.elf"] {
        for (function, callee) in [("gzseek", "gzseek64"), ("crc32_combine", "crc32_combine64")] {
            let (text, _) = decompile(&scratch, file, function);
            let header = text
                .lines()
                .find(|line| line.contains(&format!(" {function}(")))
                .unwrap();
            assert!(!header.contains("off64_t"), "{file}: {text}");
            assert!(header.contains("arm_r3"), "{file}: {text}");
            // `whence` is on the stack, as the function received it.
            const OPEN: &str = " /* , more arguments unknown */";
            assert_eq!(text.contains(OPEN), function == "gzseek", "{file}: {text}");
            let listed = text.replace(OPEN, "");
            assert_eq!(arguments(&listed, callee).len(), 4, "{file}: {text}");
        }
    }
}
