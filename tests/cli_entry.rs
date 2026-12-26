//! The CLI `decompile` accepts the image entry and a PE export, as the MCP
//! tool does (tester report L8).

use std::process::Command;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

#[test]
fn the_cli_decompiles_the_image_entry() {
    let scratch = fixtures::Scratch::new("cli-entry");
    let path = scratch.0.join("entry-only");
    // One `ret` at the entry (0x1000).
    std::fs::write(&path, fixtures::elf64_code(&[0xc3])).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("decompile")
        .arg("--entry")
        .arg(&path)
        .arg("--store")
        .arg(scratch.0.join("store"))
        .answer()
        .expect("running zword decompile --entry");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON output");
    assert_eq!(answer["address"], "0x1000", "{answer}");
    assert_eq!(answer["address_match"], "image_entry", "{answer}");
    // The entry's body is one `ret`: semantic row 83 cannot tell whether it
    // returns a floating-point argument it received, so the answer is
    // partial rather than claiming a complete `void` function.
    assert_eq!(answer["status"], "partial", "{answer}");
}

#[test]
fn a_function_argument_and_entry_are_refused_together() {
    let scratch = fixtures::Scratch::new("cli-entry-conflict");
    let path = scratch.0.join("entry-only");
    std::fs::write(&path, fixtures::elf64_code(&[0xc3])).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("decompile")
        .arg(&path)
        .arg("0x1000")
        .arg("--entry")
        .arg("--store")
        .arg(scratch.0.join("store"))
        .output()
        .expect("running zword decompile");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot be used"), "{stderr}");
}

/// The most likely first command. The answer names the commands that work
/// instead of only refusing this one.
#[test]
fn decompile_without_a_function_says_what_to_type() {
    let scratch = fixtures::Scratch::new("cli-no-function");
    let path = scratch.0.join("entry-only");
    std::fs::write(&path, fixtures::elf64_code(&[0xc3])).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("decompile")
        .arg(&path)
        .arg("--store")
        .arg(scratch.0.join("store"))
        .output()
        .expect("running zword decompile");
    assert_eq!(output.status.code(), Some(1));
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON output");
    assert_eq!(answer["status"], "error", "{answer}");
    let message = answer["message"].as_str().unwrap();
    for command in [
        "`zword decompile FILE FUNCTION --text`",
        "`zword decompile FILE --entry --text`",
        "`zword sweep-export FILE --output functions.tsv`",
    ] {
        assert!(message.contains(command), "{message}");
    }
}
