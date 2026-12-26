//! A register that cleared a buffer is no result
//! (`tests/fixtures/cleared_buffer`, built from the source beside the files;
//! see their README). What each function returns is what `cleared.c` says.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

#[path = "common/native_fixtures.rs"]
mod fixtures;

const FILES: [&str; 4] = ["a64-O2.so", "a64-Os.so", "x64-O2.so", "x64-Os.so"];

fn decompile(scratch: &fixtures::Scratch, file: &str, function: &str) -> (String, String) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cleared_buffer")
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
    let field = |name: &str| answer[name].as_str().expect("a string").to_owned();
    (field("status"), field("pseudocode"))
}

#[test]
fn a_function_without_a_result_is_whole() {
    let scratch = fixtures::Scratch::new("cleared-buffer");
    for file in FILES {
        for function in ["watch", "watch_other"] {
            let (status, text) = decompile(&scratch, file, function);
            assert!(
                text.contains(&format!("void {function}(")),
                "{file}: {text}"
            );
            assert_eq!(status, "complete", "{file} {function}: {text}");
        }
    }
}

#[test]
fn a_floating_point_result_is_not_lost() {
    let scratch = fixtures::Scratch::new("cleared-buffer-result");
    for file in FILES {
        let (_, text) = decompile(&scratch, file, "keep");
        assert!(!text.contains("void keep("), "{file}: {text}");
    }
}
