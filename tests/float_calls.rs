//! The floats-and-saves layer on compiled code (`tests/fixtures/float_calls`,
//! built from the sources beside them; see their README).
//!
//! - A System V AMD64 call shows the XMM arguments its callee reads, after
//!   the integer ones, and a `double` result in XMM0 is returned where the
//!   function's own `pop rax` only drops an alignment push.
//! - An alignment `push rax` prints no store.
//! - A Microsoft x64 save of XMM6-XMM15 is hidden like an integer register's
//!   save and is no field of a frame object.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/float_calls")
        .join(name)
}

fn decompile(scratch: &fixtures::Scratch, file: &str, function: &str) -> (String, String) {
    let path = fixture(file);
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(["decompile", path.to_str().unwrap(), function, "--store"])
        .arg(scratch.0.join("store"))
        .answer()
        .expect("running zword");
    assert!(
        output.status.success(),
        "{file} {function}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let answer: Value = serde_json::from_slice(&output.stdout).expect("JSON output");
    (
        answer["pseudocode"]
            .as_str()
            .expect("pseudocode")
            .to_owned(),
        answer["status"].as_str().expect("status").to_owned(),
    )
}

#[test]
fn system_v_calls_show_their_floating_point_arguments() {
    let scratch = fixtures::Scratch::new("float-calls-sysv");
    // blend(0.75, n, 2.0f): the integer argument the callee reads, then its
    // XMM0 and XMM1, and the double the function returns in XMM0.
    let (text, status) = decompile(&scratch, "floats.so", "call_blend");
    assert!(text.contains("blend(rdi, /*double*/ "), "{text}");
    assert!(text.contains(", /*float*/ "), "{text}");
    assert!(!text.contains("unknown arguments"), "{text}");
    assert!(text.contains("/*double*/ uint64_t call_blend("), "{text}");
    assert!(!text.contains("return rax"), "{text}");
    assert_eq!(status, "complete", "{text}");
    // hyp(a, 3.0): the caller hands its own XMM0 on and sets XMM1.
    let (text, status) = decompile(&scratch, "floats.so", "use_hyp");
    assert!(text.contains("use_hyp(uint128_t xmm0)"), "{text}");
    assert!(
        text.contains("hyp(/*double*/ (uint64_t)xmm0, /*double*/ "),
        "{text}"
    );
    assert!(text.contains("__result_xmm0()"), "{text}");
    assert!(!text.contains("return rax"), "{text}");
    assert_eq!(status, "complete", "{text}");
    // A tail jump hands its XMM arguments on the same way.
    let (text, status) = decompile(&scratch, "floats.so", "call_third");
    assert!(text.contains("third(/*double*/ "), "{text}");
    assert!(text.contains("/* tail call */"), "{text}");
    assert_eq!(status, "complete", "{text}");
}

/// The arguments of the first call of `callee` in `text`.
fn call_arguments(text: &str, callee: &str) -> Vec<String> {
    let call = format!("{callee}(");
    let rest = text
        .lines()
        .filter(|line| line.starts_with(' ') && !line.trim_start().starts_with("//"))
        .find_map(|line| {
            let (before, rest) = line.split_once(&call)?;
            (!before.ends_with(|last: char| last.is_alphanumeric() || last == '_')).then_some(rest)
        })
        .unwrap_or_else(|| panic!("no call of {callee}: {text}"));
    let (mut depth, mut found) = (0, vec![String::new()]);
    for character in rest.chars() {
        match character {
            ')' if depth == 0 => break,
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                found.push(String::new());
                continue;
            }
            _ => {}
        }
        found.last_mut().expect("never empty").push(character);
    }
    found.retain(|argument| !argument.trim().is_empty());
    found
}

/// `handed.c`: the caller writes none of these arguments itself. It received
/// them, or the call before left them. Its own parameters stand in its header
/// as well. The numbers are those of the declarations in the source.
#[test]
fn an_argument_the_caller_never_writes_is_shown() {
    let scratch = fixtures::Scratch::new("float-calls-handed");
    for (function, callee, floats, all, parameters) in [
        ("own", "sum", 2, 2, 2),
        ("own_mixed", "scale", 1, 2, 1),
        // The callee takes them only to hand them on: to a function, and to
        // an import that has a declaration.
        ("own_through", "through", 2, 2, 2),
        ("own_raised", "raised", 2, 2, 2),
        ("through", "sum", 2, 2, 2),
        ("raised", "pow", 2, 2, 2),
        // Behind six integer registers and before the stack.
        ("own_seven", "seven", 1, 8, 1),
        ("nested", "sum", 2, 2, 2),
        ("nested", "root", 1, 1, 2),
        ("nested_pair", "turn", 2, 2, 0),
        ("plain", "ints", 0, 2, 0),
        ("integers_first", "ints", 0, 2, 1),
    ] {
        for file in ["handed-O0.so", "handed-O2.so"] {
            let (text, status) = decompile(&scratch, file, function);
            let shown = call_arguments(&text, callee);
            let float = |argument: &&String| {
                ["/*double*/", "/*float*/", "/*xmm"]
                    .iter()
                    .any(|label| argument.trim_start().starts_with(label))
            };
            assert_eq!(shown.len(), all, "{file} {function}: {text}");
            assert_eq!(
                shown.iter().filter(float).count(),
                floats,
                "{file} {function}: {text}"
            );
            let header = text
                .lines()
                .find(|line| line.ends_with(") {"))
                .unwrap_or_else(|| panic!("{text}"));
            assert_eq!(
                header.matches(" xmm").count(),
                parameters,
                "{file} {function}: {text}"
            );
            assert!(!text.contains("unknown arguments"), "{file}: {text}");
            assert!(!text.contains("/* forwarded */"), "{file}: {text}");
            // The registers do not say in which order the function takes an
            // integer and a number of its own.
            if !["own_mixed", "own_seven", "integers_first"].contains(&function) {
                assert_eq!(status, "complete", "{file} {function}: {text}");
            }
        }
    }
}

/// `forwards.c`: the callee does not touch the argument. It hands it to one
/// of many functions, or only leaves it in its register for a call through a
/// pointer.
#[test]
fn an_argument_the_callee_only_hands_on_is_not_left_out() {
    let scratch = fixtures::Scratch::new("float-calls-forwards");
    // `forty` calls more functions than are looked at one by one.
    for (file, function, callee, register) in [
        ("forwards.x64", "use_ten", "ten", "xmm0"),
        ("forwards.x64", "use_forty", "forty", "xmm0"),
        ("forwards.a64", "use_ten", "ten", "v0"),
    ] {
        let (text, status) = decompile(&scratch, file, function);
        let shown = call_arguments(&text, callee);
        assert_eq!(shown.len(), 2, "{file} {function}: {text}");
        assert!(shown[1].contains(register), "{file} {function}: {text}");
        let header = format!("{function}(uint128_t {register}) {{");
        assert!(text.contains(&header), "{file}: {text}");
        assert_eq!(status, "complete", "{file} {function}: {text}");
    }
    // `feed` reads its first number, and the caller also stores the second
    // one: nothing in `feed` says that the pointer's function takes it.
    for file in ["forwards.x64", "forwards.a64"] {
        let (text, status) = decompile(&scratch, file, "store_and_feed");
        assert!(text.contains("more arguments unknown"), "{file}: {text}");
        assert_eq!(status, "partial", "{file}: {text}");
    }
}

/// The entry of the procedure linkage table of `pow`, as a function of its
/// own: `jmp` through a bound slot hands on what the declaration names. Of
/// `unknown_import` nothing is declared.
#[test]
fn a_linkage_table_entry_shows_the_parameters_of_its_import() {
    let scratch = fixtures::Scratch::new("float-calls-plt");
    for file in ["handed-O0.so", "handed-O2.so"] {
        let (text, status) = decompile(&scratch, file, "pow_plt");
        let shown = call_arguments(&text, "pow");
        assert_eq!(shown.len(), 2, "{text}");
        assert!(
            shown
                .iter()
                .all(|argument| argument.trim_start().starts_with("/*double*/")),
            "{text}"
        );
        assert!(
            text.contains("pow_plt(uint128_t xmm0, uint128_t xmm1)"),
            "{text}"
        );
        assert_eq!(status, "complete", "{text}");
        let (text, _) = decompile(&scratch, file, "unknown_import_plt");
        assert!(text.contains("(/* unknown arguments */)"), "{text}");
    }
}

#[test]
fn an_alignment_push_prints_no_store() {
    let scratch = fixtures::Scratch::new("float-calls-push");
    for function in ["call_ints", "call_blend", "use_hyp"] {
        let (text, _) = decompile(&scratch, "floats.so", function);
        assert!(!text.contains("= rax;"), "{function}: {text}");
        assert!(
            text.contains("the stack-alignment push of rax not shown"),
            "{function}: {text}"
        );
    }
    // `push rbx` saves a preserved register, as before.
    let (text, _) = decompile(&scratch, "floats.so", "keep");
    assert!(text.contains("saves of rbx not shown"), "{text}");
    assert!(!text.contains("stack-alignment"), "{text}");
}

#[test]
fn microsoft_x64_xmm_saves_are_hidden() {
    let scratch = fixtures::Scratch::new("float-calls-xmm-saves");
    for (function, saved) in [("keep6", "xmm7, xmm6"), ("keep67", "xmm8, xmm7, xmm6")] {
        let (text, status) = decompile(&scratch, "saves_win.dll", function);
        for register in ["xmm6", "xmm7", "xmm8"] {
            assert!(
                !text.contains(&format!("= {register};")),
                "{function}: {text}"
            );
        }
        assert!(
            text.contains(&format!("saves of {saved} not shown")),
            "{function}: {text}"
        );
        // The frame object the callee is given holds the array alone.
        assert!(!text.contains("uint128_t field_"), "{function}: {text}");
        assert_eq!(status, "complete", "{function}: {text}");
    }
}
