//! The valid-C layer (profile bit 40) through the `zword` CLI on small
//! synthetic x86-64 ELF images: exact division and multiplication print as
//! C operators, the x87 register-clearing sequence is modeled, and an
//! unknown argument list is a comment. The expected text follows from the
//! instructions, not from the tool's output.

use std::{path::Path, process::Command};

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

fn decompile(code: &[u8], label: &str) -> Value {
    let scratch = fixtures::Scratch::new(label);
    let store = scratch.0.join("store");
    let image = fixtures::write(&scratch.0, &fixtures::elf64_code(code));
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(["decompile", image.to_str().unwrap(), "0x1000", "--store"])
        .arg(Path::new(&store))
        .answer()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(stdout.trim()).unwrap()
}

fn text(reply: &Value) -> String {
    reply["pseudocode"].as_str().unwrap_or_default().to_owned()
}

#[test]
fn a_sign_extended_dividend_divides_and_takes_the_remainder_as_c_does() {
    // mov eax, edi; cdq; idiv esi; ret
    let quotient = text(&decompile(
        &[0x89, 0xf8, 0x99, 0xf7, 0xfe, 0xc3],
        "valid-c-idiv",
    ));
    assert!(quotient.contains("(int32_t)"), "{quotient}");
    assert!(quotient.contains(" / "), "{quotient}");
    assert!(!quotient.contains("__x86_divide"), "{quotient}");
    // mov eax, edi; cdq; idiv esi; mov eax, edx; ret
    let remainder = text(&decompile(
        &[0x89, 0xf8, 0x99, 0xf7, 0xfe, 0x89, 0xd0, 0xc3],
        "valid-c-irem",
    ));
    assert!(remainder.contains(" % "), "{remainder}");
    assert!(!remainder.contains(").rdx"), "{remainder}");
    // mov rax, rdi; xor edx, edx; div rsi; ret: unsigned, 64-bit.
    let unsigned = text(&decompile(
        &[0x48, 0x89, 0xf8, 0x31, 0xd2, 0x48, 0xf7, 0xf6, 0xc3],
        "valid-c-div",
    ));
    assert!(unsigned.contains("(uint64_t)"), "{unsigned}");
    assert!(unsigned.contains(" / "), "{unsigned}");
    assert!(!unsigned.contains("__x86_divide"), "{unsigned}");
}

#[test]
fn the_high_half_of_a_wide_product_is_the_wider_product_shifted_down() {
    // mov rax, rdi; mul rsi; mov rax, rdx; ret
    let high = text(&decompile(
        &[0x48, 0x89, 0xf8, 0x48, 0xf7, 0xe6, 0x48, 0x89, 0xd0, 0xc3],
        "valid-c-mulhi",
    ));
    assert!(high.contains("unsigned __int128"), "{high}");
    assert!(high.contains(">> 64"), "{high}");
    assert!(!high.contains(").rdx"), "{high}");
}

#[test]
fn the_x87_clearing_sequence_changes_nothing_the_text_shows() {
    // mov eax, edi; fldz; fldz; fstp st(0); fstp st(0); ret
    let reply = decompile(
        &[
            0x89, 0xf8, 0xd9, 0xee, 0xd9, 0xee, 0xdd, 0xd8, 0xdd, 0xd8, 0xc3,
        ],
        "valid-c-x87",
    );
    let text = text(&reply);
    assert!(!text.contains("__opaque"), "{text}");
    assert!(text.contains("return"), "{text}");
    assert_eq!(reply["decompilation"]["status"], "complete", "{reply}");
}

#[test]
fn an_unknown_argument_list_is_a_comment() {
    // call 0x2000 (outside the image); ret
    let text = text(&decompile(
        &[0xe8, 0xfb, 0x0f, 0x00, 0x00, 0xc3],
        "valid-c-unknown",
    ));
    assert!(text.contains("sub_2000(/* unknown arguments */)"), "{text}");
    assert!(!text.contains("(?)"), "{text}");
}
