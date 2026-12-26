//! PE x64 switches Clang builds for `x86_64-w64-windows-gnu` (issue #16),
//! through the CLI: a jump table of signed 32-bit offsets from the table,
//! read with `movsxd` and added to the table's address.
//!
//! The fixtures are in `tests/fixtures/pe_clang_switch/` (see its README for
//! the source, compiler and flags). The expected cases come from the source
//! and the Clang listing, never from zword's output.

use std::process::Command;

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/pe_clang_switch"
);

fn zword(args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .answer()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "zword {args:?} failed: {}{}",
        stdout,
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(stdout.trim()).unwrap_or_else(|error| panic!("{error}: {stdout}"))
}

/// Decompile the named export in a fresh store, then read it again.
fn decompile(test: &str, opt: &str) -> (Value, String) {
    let root = fixtures::Scratch::new(&format!("pe-switch-{test}-{opt}"));
    let store = root.0.join("store").to_str().unwrap().to_owned();
    let path = format!("{FIXTURES}/switch-{opt}.dll");
    let args = [
        "decompile",
        &path,
        "adjust_sample",
        "--no-pdb",
        "--detail",
        "full",
        "--store",
        &store,
    ];
    let first = zword(&args);
    let again = zword(&args);
    assert_eq!(first["pseudocode"], again["pseudocode"]);
    assert_eq!(
        first["decompilation"]["artifact_id"],
        again["decompilation"]["artifact_id"]
    );
    let text = first["pseudocode"]
        .as_str()
        .unwrap_or_else(|| panic!("{first}"))
        .to_owned();
    (first, text)
}

fn has(text: &str, needle: &str) {
    assert!(text.contains(needle), "missing {needle:?} in:\n{text}");
}

fn lacks(text: &str, needle: &str) {
    assert!(!text.contains(needle), "unexpected {needle:?} in:\n{text}");
}

/// `-O2`: `and ecx, 7` is the only bound and the table has a row for each
/// of the eight values it leaves (the source's default is row 7). The
/// dispatch is a switch on the masked selector with a case for every value
/// and no default, each case returning what the source returns for it,
/// and the function is complete.
#[test]
fn a_masked_table_without_a_guard_is_a_switch_on_the_mask() {
    let (answer, text) = decompile("masked", "O2");
    assert_eq!(answer["graph"]["status"], "complete", "{answer}");
    assert_eq!(answer["decompilation"]["status"], "complete", "{text}");
    assert_eq!(answer["decompilation"]["unknown_count"], 0);
    lacks(&text, "__jump_indirect");
    lacks(&text, "default:");
    has(&text, "switch (rcx & 7) {");
    // The two LEAs for channel 1 form five times the reading,
    // then add twice that to the original reading.
    for (value, result) in [
        (0, "rdx | 0x52"),
        (1, "rdx + (rdx + rdx * 4) * 2"),
        (2, "rdx - 0x39"),
        (3, "rdx & 0x733"),
        (4, "rdx ^ 0x2914"),
        (5, "(rdx + 2) * rdx"),
        (6, "rdx + 0x5b"),
        (7, "rdx >> 5"),
    ] {
        has(&text, &format!("case {value}:\n        return {result};"));
    }
}

/// `-O0`: Clang's guard is `sub eax, 6; ja default` and the dispatch reads
/// the selector back from the frame slot the guard's block stored it to.
/// The table is followed: seven cases and the default, each computing what
/// the source returns. The table's evidence takes for granted that the
/// slot still holds the selector when the dispatch reads it, so the text
/// stays partial for that one jump.
#[test]
fn an_unoptimized_table_read_through_a_frame_slot_is_a_switch() {
    let (answer, text) = decompile("unoptimized", "O0");
    assert_eq!(answer["graph"]["status"], "complete", "{answer}");
    assert_eq!(answer["decompilation"]["status"], "partial", "{text}");
    assert_eq!(answer["decompilation"]["unknown_count"], 1);
    lacks(&text, "__jump_indirect");
    has(&text, "switch (");
    for (value, result) in [
        ("case 0:", "| 0x52;"),
        ("case 1:", "* 0xb;"),
        ("case 2:", "- 0x39;"),
        ("case 3:", "& 0x733;"),
        ("case 4:", "^ 0x2914;"),
        ("case 5:", "* (local_c + 2);"),
        ("case 6:", "+ 0x5b;"),
        ("default:", ">> 5;"),
    ] {
        let at = text
            .find(value)
            .unwrap_or_else(|| panic!("missing {value:?} in:\n{text}"));
        let line = text[at..].lines().nth(1).unwrap_or_default();
        assert!(line.ends_with(result), "{value} {line:?} in:\n{text}");
    }
    has(&text, "case 5:");
}
