//! The return-types layer drops a result every caller ignores; the reply and
//! the pseudocode must say so (tester report H2).
//!
//! The image is one function at the entry that calls a second one and
//! overwrites RAX on its return path, so what the second function leaves in
//! RAX is something no caller in the image can read. Whether it is dropped
//! depends on the second function too: what it used RAX for and left there is,
//! a value it wrote for the return alone is not.

use std::process::Command;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

/// The entry function calls `sub_1020` and discards what it leaves in RAX.
/// `sub_1020` is `callee`.
fn image(callee: &[u8; 6]) -> Vec<u8> {
    let mut code = vec![0x90_u8; 0x26];
    // 0x1000: call 0x1020 (rel32 = 0x1020 - 0x1005).
    code[0] = 0xe8;
    code[1..5].copy_from_slice(&0x1b_i32.to_le_bytes());
    // 0x1005: mov eax, 0.
    code[5..10].copy_from_slice(&[0xb8, 0, 0, 0, 0]);
    // 0x100a: ret.
    code[10] = 0xc3;
    code[0x20..0x26].copy_from_slice(callee);
    fixtures::elf64_code(&code)
}

/// mov eax, [rdi]; mov [rsi], eax; ret; nop: RAX only carried the value.
const COPIES: [u8; 6] = [0x8b, 0x07, 0x89, 0x06, 0xc3, 0x90];
/// mov eax, 7; ret: nothing but a return reads RAX.
const RETURNS_SEVEN: [u8; 6] = [0xb8, 7, 0, 0, 0, 0xc3];

/// One decompile call against a fresh store, as JSON (`text` false) or as
/// the rendered pseudocode (`text` true).
fn decompile(scratch: &fixtures::Scratch, callee: &[u8; 6], text: bool) -> String {
    let path = scratch.0.join("ignored-result");
    std::fs::write(&path, image(callee)).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_zword"));
    command
        .arg("decompile")
        .arg(&path)
        .arg("0x1020")
        .arg("--store")
        .arg(scratch.0.join("store"));
    if text {
        command.arg("--text");
    }
    let output = command.answer().expect("running zword decompile");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

#[test]
fn a_dropped_return_is_disclosed_in_the_reply_and_the_text() {
    let scratch = fixtures::Scratch::new("dropped-return");
    let answer: serde_json::Value =
        serde_json::from_str(&decompile(&scratch, &COPIES, false)).expect("JSON output");
    let returns = &answer["decompilation"]["returns"];
    assert_eq!(returns["dropped"], true, "{answer}");
    assert_eq!(returns["type"], "void", "{answer}");
    assert_eq!(returns["source"], "callers", "{answer}");
    assert_eq!(returns["via"], serde_json::json!(["0x1000"]), "{answer}");
    assert!(
        answer["pseudocode"]
            .as_str()
            .is_some_and(|text| text.contains("void sub_1020")),
        "{answer}"
    );
    let text = decompile(&scratch, &COPIES, true);
    assert!(
        text.contains(
            "the return value is not shown: every call in the image (1 site) overwrites the \
             result registers before reading them"
        ),
        "{text}"
    );
}

#[test]
fn a_value_written_for_the_return_alone_stays_when_every_caller_ignores_it() {
    let scratch = fixtures::Scratch::new("ignored-value");
    let answer: serde_json::Value =
        serde_json::from_str(&decompile(&scratch, &RETURNS_SEVEN, false)).expect("JSON output");
    assert!(answer["decompilation"].get("returns").is_none(), "{answer}");
    let text = answer["pseudocode"].as_str().expect("pseudocode");
    assert!(text.contains("uint64_t sub_1020"), "{answer}");
    assert!(text.contains("return 7"), "{answer}");
    let text = decompile(&scratch, &RETURNS_SEVEN, true);
    assert!(!text.contains("the return value is not shown"), "{text}");
}

#[test]
fn a_read_return_keeps_its_value_and_carries_no_disclosure() {
    // The entry function returns what the callee left: `call 0x1020; ret`.
    let mut code = vec![0x90_u8; 0x26];
    code[0] = 0xe8;
    code[1..5].copy_from_slice(&0x1b_i32.to_le_bytes());
    code[5] = 0xc3;
    code[0x20..0x25].copy_from_slice(&[0xb8, 7, 0, 0, 0]);
    code[0x25] = 0xc3;
    let scratch = fixtures::Scratch::new("read-return");
    let path = scratch.0.join("read-result");
    std::fs::write(&path, fixtures::elf64_code(&code)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("decompile")
        .arg(&path)
        .arg("0x1020")
        .arg("--store")
        .arg(scratch.0.join("store"))
        .answer()
        .expect("running zword decompile");
    assert!(output.status.success());
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON output");
    let text = answer["pseudocode"].as_str().expect("pseudocode");
    // The value is kept: the function's result type and value are printed.
    assert!(text.contains("uint64_t sub_1020"), "{answer}");
    assert!(text.contains("return 7"), "{answer}");
    assert!(answer["decompilation"].get("returns").is_none(), "{answer}");
    assert!(!text.contains("the return value is not shown"), "{answer}");
}
