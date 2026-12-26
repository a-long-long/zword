//! Results that callers hand on (`tests/fixtures/handed_on`) or ignore
//! (`tests/fixtures/caller_gaps`): `decompile` and a sweep answer alike, and a
//! result some caller may read is shown.

use std::fs;
use std::path::Path;
use std::process::Command;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

#[test]
fn decompile_and_a_sweep_keep_the_results_behind_a_jump() {
    compare(
        "handed_on",
        &[
            ("count1", false),
            ("count2", false),
            ("count3", false),
            ("count4", false),
            ("count5", false),
            ("level4_1", false),
            ("level4_4", false),
            ("jump4", false),
            ("pair", false),
            ("same", false),
            ("relay", false),
            ("relay_up", false),
            // Nobody reads what `alone` returns, but its last instructions make
            // it for the return alone. `alone_1` only leaves it where it is.
            ("alone", false),
            ("alone_1", true),
            ("_start", true),
        ],
    );
}

#[test]
fn decompile_and_a_sweep_settle_the_same_results() {
    compare(
        "caller_gaps",
        &[
            ("inside", true),
            ("inside_unknown", false),
            ("entered", false),
            ("counted", true),
            ("scaled", false),
            ("halves", false),
        ],
    );
}

fn compare(fixture: &str, functions: &[(&str, bool)]) {
    let input = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("tests/fixtures/{fixture}/{fixture}.x64"));
    let input = input.to_str().unwrap();
    let scratch = fixtures::Scratch::new(fixture);
    let export = scratch.0.join("sweep.tsv");
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(["sweep-export", input, "--output"])
        .arg(&export)
        .arg("--store")
        .arg(scratch.0.join("sweep"))
        .args(["--workers", "2"])
        .output()
        .expect("running zword sweep-export");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rows = fs::read_to_string(&export).unwrap();
    for &(name, void) in functions {
        let output = Command::new(env!("CARGO_BIN_EXE_zword"))
            .args(["decompile", input, name, "--store"])
            .arg(scratch.0.join("one"))
            .answer()
            .expect("running zword decompile");
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let answer: Value = serde_json::from_slice(&output.stdout).expect("JSON output");
        let text = answer["pseudocode"]
            .as_str()
            .unwrap_or_else(|| panic!("{name}: no pseudocode in {answer}"));
        let address = answer["address"].as_str().expect("an address");
        let row = rows
            .lines()
            .find(|row| row.starts_with(&format!("{address}\t")))
            .unwrap_or_else(|| panic!("no {address} row: {rows}"));
        let encoded = row.split('\t').nth(2).expect("a pseudocode column");
        let swept = String::from_utf8(STANDARD.decode(encoded).unwrap()).unwrap();
        assert_eq!(swept.trim_end(), text.trim_end(), "{name}");
        // `same` returns a `double` it never names: its text shows no value
        // and says so.
        if name == "same" {
            assert_eq!(answer["status"], "partial", "{text}");
            assert!(text.contains("xmm0 may hold a floating-point result"));
        } else {
            assert_eq!(text.contains(&format!("void {name}(")), void, "{text}");
        }
    }
}
