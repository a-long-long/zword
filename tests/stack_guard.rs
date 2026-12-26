//! The registers the stack protector uses are no arguments
//! (`tests/fixtures/stack_guard`, built from the source beside them; see
//! their README). What each callee takes is what `guard.c` declares.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

#[path = "common/native_fixtures.rs"]
mod fixtures;

/// The files, with the address of the first import stub and the size of one.
const AARCH64: [(&str, u64, u64); 2] = [("a64-O0.so", 0x450, 16), ("a64-O2.so", 0x450, 16)];
const OTHERS: [(&str, u64, u64); 6] = [
    ("a32-O0.so", 0x298, 12),
    ("a32-O2.so", 0x298, 12),
    ("t32-O0.so", 0x298, 12),
    ("t32-O2.so", 0x298, 12),
    ("ppc32-O0.elf", 0x1000_05c0, 16),
    ("ppc32-O2.elf", 0x1000_0520, 16),
];

/// What the stubs of every file import, in their order.
const IMPORTS: [&str; 6] = [
    "none",
    "__stack_chk_fail",
    "evaluate",
    "one",
    "report",
    "three",
];

/// `text` with the name of the import where a call goes to a stub by its
/// address.
fn with_names(mut text: String, first: u64, size: u64) -> String {
    for (index, import) in (0..).zip(IMPORTS) {
        let stub = first + index * size;
        text = text.replace(&format!("sub_{stub:x}("), &format!("{import}("));
    }
    text
}

fn decompile(scratch: &fixtures::Scratch, file: &str, function: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/stack_guard")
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
    answer["pseudocode"].as_str().expect("pseudocode").into()
}

/// The arguments of the call of `callee` in `text`, without the
/// floating-point ones.
fn integers(text: &str, callee: &str) -> Vec<String> {
    let call = format!("{callee}(");
    let start = text
        .match_indices(&call)
        .find(|(at, _)| {
            let line = text[..*at].rfind('\n').map_or(0, |end| end + 1);
            let in_name = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
            text[line..].starts_with(' ') && !text.as_bytes()[..*at].last().is_some_and(in_name)
        })
        .unwrap_or_else(|| panic!("no call of {callee} in\n{text}"))
        .0
        + call.len();
    let (mut depth, mut from, mut found) = (0usize, start, Vec::new());
    for (at, byte) in text.bytes().enumerate().skip(start) {
        match byte {
            b'(' | b'[' => depth += 1,
            b')' | b',' if depth == 0 => {
                found.push(text[from..at].trim().to_owned());
                from = at + 1;
                if byte == b')' {
                    break;
                }
            }
            b')' | b']' => depth -= 1,
            _ => {}
        }
    }
    found.retain(|argument| {
        !argument.is_empty()
            && !argument.contains("/*double*/")
            && argument != "/* unknown arguments */"
    });
    found
}

/// GCC 15 writes no zero for an argument where the stack protector has just
/// cleared the register, and leaves an argument that came in the right
/// register alone. The callee's own code says which it takes. What the calls
/// pass stands in front of each function in `reused-*.s`.
#[test]
fn a_register_the_stack_protector_used_passes_what_the_callee_reads() {
    let scratch = fixtures::Scratch::new("stack-guard-reused");
    let mut wrong = Vec::new();
    // `&` stands for the address of the local.
    for (file, function, callee, expected) in [
        ("reused-a64.so", "load_text", "load", "x0, 1, &, x3, x4"),
        ("reused-a64.so", "length", "count", "x0, x1"),
        ("reused-a64.so", "begin", "check", "x0, 1, 0"),
        // It hands the third on through the stub of `check`.
        ("reused-a64.so", "begin_save", "save", "x0, 1, 0"),
        // Nothing says what these take.
        ("reused-a64.so", "ask", "outside", "/*?*/ x0, /*?*/ x1"),
        ("reused-a64.so", "put", "placed", "x0, 0, &"),
        // X3 is behind the arguments, and is stored as well.
        ("reused-a64.so", "put_first", "placed", "0, x0, &, 5"),
        // It stores every register, for its variable arguments.
        ("reused-a64.so", "complain", "fail", "x0, which"),
        // Behind the check at the end, which leaves X2 to X4 behind.
        ("reused-a64.so", "last", "outside", "x0, 1"),
        ("reused-a32.so", "load_text", "load", "arm_r0, &, arm_r2"),
        ("reused-a32.so", "length", "count", "arm_r0, arm_r1"),
        ("reused-a32.so", "begin", "check", "arm_r0, 1, 0"),
        // It reads all four registers, as one with variable arguments does.
        (
            "reused-a32.so",
            "begin_four",
            "four",
            "arm_r0, 1, 2, /*?*/ 0",
        ),
        (
            "reused-a32.so",
            "ask",
            "outside",
            "/*?*/ arm_r0, /*?*/ arm_r1",
        ),
        ("reused-a32.so", "put", "placed", "arm_r0, 0, &"),
        ("reused-a32.so", "complain", "fail", "arm_r0, arm_r0 + 4"),
        ("reused-a32.so", "last", "outside", "arm_r0, 1"),
        // The zero in RDX or RSI is the program's.
        ("reused-x64.so", "begin", "check", "rdi, 1, 0"),
        ("reused-x64.so", "ask", "outside", "rdi, rsi, 0"),
        ("reused-x64.so", "put", "placed", "rdi, 0, rsp - 0x20"),
        // The difference in RDX is not.
        ("reused-x64.so", "last", "outside", "rdi, 1"),
    ] {
        let text = decompile(&scratch, file, function);
        let shown = integers(&text, callee);
        let expected: Vec<&str> = expected.split(", ").collect();
        let same = |(shown, expected): (&String, &&str)| match *expected {
            "&" => shown.contains("&local_"),
            "which" => shown.contains("0x"),
            expected => shown == expected,
        };
        // What the callee takes as it came is a parameter; what it only may
        // take is a doubtful one.
        let header = text
            .lines()
            .find(|line| line.ends_with('{') && line.contains(function));
        let mut registers = expected
            .iter()
            .map(|argument| argument.trim_start_matches("/*?*/ "))
            .filter(|argument| argument.contains(['x', 'r']) && !argument.contains(' '));
        let named =
            header.is_some_and(|header| registers.all(|register| header.contains(register)));
        if shown.len() != expected.len() || !shown.iter().zip(&expected).all(same) || !named {
            wrong.push(format!("{file} {function} {callee}: {shown:?}\n{text}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn the_registers_of_the_stack_protector_are_no_arguments() {
    check("stack-guard", &AARCH64);
}

/// 32-bit code sets the guard through the last register that can hold an
/// argument here, R3 or r9, and clears it there. What an unoptimized function
/// left in it since, and the registers it only hands on, can still be shown.
#[test]
fn the_registers_of_the_stack_protector_are_no_arguments_in_32_bit_code() {
    check("stack-guard-32", &OTHERS);
}

fn check(name: &str, files: &[(&str, u64, u64)]) {
    let scratch = fixtures::Scratch::new(name);
    let mut wrong = Vec::new();
    for &(file, first, size) in files {
        for (function, callee, declared) in [
            ("buffer", "one", 1),
            ("handed", "three", 3),
            ("copied", "three", 3),
            ("number", "evaluate", 1),
            ("number", "report", 4),
            // (Its call of `one` shows a second argument, a register `first`
            // used for an address of its own.)
            ("first", "none", 0),
        ] {
            let text = with_names(decompile(&scratch, file, function), first, size);
            let shown = integers(&text, callee);
            // The zero of the source stays.
            let zero = function != "copied" || shown.get(1).is_some_and(|zero| zero == "0");
            let count = if file.starts_with("a64") {
                shown.len() == declared
            } else {
                shown.len() >= declared
                    && !shown[declared..]
                        .iter()
                        .any(|argument| argument.trim_start_matches("/*?*/ ") == "0")
            };
            // The guard went through the first register of AArch64 code, so
            // the call has no argument. 32-bit code uses another one, and the
            // first still holds `wanted`.
            let none = callee != "none" || !file.starts_with("a64") || text.contains("none()");
            if !count || !zero || !none {
                wrong.push(format!("{file} {function} {callee}: {shown:?}\n{text}"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
