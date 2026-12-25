//! What `decompile` answers for some functions of an image, after checking
//! that a sweep of the image gives the same status and pseudocode.

use std::fs;
use std::path::Path;
use std::process::Command;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;

#[path = "ask_again.rs"]
mod ask_again;
#[path = "native_fixtures.rs"]
mod fixtures;

use ask_again::Answer;

/// The answers for `names`, functions of `tests/fixtures/{fixture}`, each
/// with the reasons for what its text leaves open.
pub fn answers(fixture: &str, names: &[&str]) -> Vec<(Value, Vec<String>)> {
    let input = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    let input = input.to_str().unwrap();
    let scratch = fixtures::Scratch::new(&fixture.replace(['/', '.', '_'], "-"));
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
    let mut answers = Vec::new();
    for &name in names {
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
        let text = answer["pseudocode"].as_str().unwrap_or_else(|| {
            let errors = String::from_utf8_lossy(&output.stderr);
            panic!("{fixture} {name} without pseudocode: {answer} {errors}")
        });
        let address = answer["address"].as_str().expect("an address");
        let row = rows
            .lines()
            .find(|row| row.starts_with(&format!("{address}\t")))
            .unwrap_or_else(|| panic!("no {address} row: {rows}"));
        let mut columns = row.split('\t').skip(1);
        let status = columns.next().expect("a status column");
        let encoded = columns.next().expect("a pseudocode column");
        let swept = String::from_utf8(STANDARD.decode(encoded).unwrap()).unwrap();
        assert_eq!(swept.trim_end(), text.trim_end(), "{fixture} {name}");
        assert_eq!(answer["status"], status, "{fixture} {name}");
        let entry = u64::from_str_radix(address.trim_start_matches("0x"), 16).unwrap();
        let reasons = zword::decomp_store::read_decompilation_diagnostics(
            &scratch.0.join("one"),
            answer["binary_id"].as_str().expect("a binary ID"),
            entry,
            answer["decompilation"]["artifact_id"]
                .as_str()
                .expect("an artifact ID"),
        )
        .unwrap();
        let reasons = reasons
            .into_iter()
            .map(|unknown| unknown.reason.to_string());
        answers.push((answer, reasons.collect()));
    }
    answers
}
