//! Floating-point arguments and results of Microsoft x64 calls on compiled
//! code (`tests/fixtures/win64_floats`, built from the source beside them;
//! see their README).
//!
//! - A call of a library function the image binds passes what the function's
//!   declaration says: a floating-point parameter N is in XMM N, every other
//!   one in the integer register N.
//! - A join of what two calls left in XMM0 is one variable that each path
//!   sets from its own call.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

/// The statements of `function` and its status.
fn decompile(scratch: &fixtures::Scratch, file: &str, function: &str) -> (String, String) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/win64_floats")
        .join(file);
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

const FILES: [&str; 2] = ["calls-O2.dll", "calls-Os.dll"];

/// Each function holds the calls listed, is complete and names nothing
/// unknown.
fn assert_calls(label: &str, cases: &[(&str, &[&str])]) {
    let scratch = fixtures::Scratch::new(label);
    let mut wrong = String::new();
    for file in FILES {
        for (function, calls) in cases {
            let (text, status) = decompile(&scratch, file, function);
            let shown = calls.iter().all(|call| text.contains(call));
            if !shown || status != "complete" || text.contains("unknown") {
                wrong += &format!("{file} {function}: {status}, expected {calls:?} in\n{text}\n");
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

#[test]
fn one_floating_point_parameter_is_in_xmm0() {
    assert_calls(
        "win64-floats-one",
        &[
            ("one_tail", &["floor(/*double*/ (uint64_t)xmm0)"]),
            ("one_second", &["floor(/*double*/ (uint64_t)xmm1)"]),
            ("one_loaded", &["ceil(/*double*/ rdx["]),
            ("one_float", &["cosf(/*float*/ (uint32_t)"]),
            (
                "nested",
                &[
                    "sin(/*double*/ (uint64_t)xmm0)",
                    "floor(/*double*/ (uint64_t)v1)",
                ],
            ),
        ],
    );
}

#[test]
fn two_floating_point_parameters_are_in_xmm0_and_xmm1() {
    assert_calls(
        "win64-floats-two",
        &[
            (
                "two_swapped",
                &["pow(/*double*/ (uint64_t)xmm1, /*double*/ (uint64_t)xmm0)"],
            ),
            (
                "two_from_memory",
                &["atan2(/*double*/ rcx->field_8, /*double*/ rcx->field_0)"],
            ),
            // XMM1 is the caller's own second parameter, handed on in place.
            (
                "two_after_int",
                &["fmod(/*double*/ (uint64_t)xmm2, /*double*/ (uint64_t)xmm1)"],
            ),
            (
                "two_floats",
                &["powf(/*float*/ rcx->field_c, /*float*/ rcx->field_8)"],
            ),
        ],
    );
}

#[test]
fn an_integer_parameter_after_a_floating_point_one_is_in_rdx() {
    assert_calls(
        "win64-floats-mixed",
        &[
            (
                "mixed_int",
                &["ldexp(/*double*/ (uint64_t)xmm1, (uint32_t)(rcx + 3))"],
            ),
            ("mixed_pointer", &["frexp(/*double*/ (uint64_t)xmm1, rcx)"]),
            ("mixed_local", &["modf(/*double*/ (uint64_t)xmm0, "]),
        ],
    );
}

/// Each path sets the variable the join reads from its own call, right
/// after it.
#[test]
fn a_join_of_two_results_in_xmm0_keeps_both() {
    let scratch = fixtures::Scratch::new("win64-floats-joins");
    let mut wrong = String::new();
    for (function, calls) in [
        ("join_calls", &["sin(", "cos("][..]),
        ("join_floats", &["sinf(", "cosf("]),
        ("join_three", &["sin(", "cos(", "sqrt("]),
        ("join_loop", &["sin(", "cos(", "floor("]),
    ] {
        let (text, status) = decompile(&scratch, "calls-Os.dll", function);
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        // The variable each call's result goes to.
        let set: Vec<Option<&str>> = calls
            .iter()
            .map(|call| {
                let at = lines.iter().position(|line| line.starts_with(call))?;
                let result = lines[at + 1].strip_suffix(" = __result_xmm0();")?;
                result.rsplit(' ').next()
            })
            .collect();
        let one = set[0].is_some() && set.iter().all(|name| *name == set[0]);
        if !one || status != "complete" || text.contains("unknown") {
            wrong += &format!("{function}: {status} {set:?}\n{text}\n");
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

/// A path that loads or computes the value is not named after a call.
#[test]
fn a_join_with_a_value_that_is_no_result_names_only_the_call() {
    let scratch = fixtures::Scratch::new("win64-floats-arms");
    for file in FILES {
        let (text, status) = decompile(&scratch, file, "join_load");
        assert_eq!(status, "complete", "{text}");
        assert_eq!(text.matches("__result_xmm0()").count(), 1, "{text}");
        assert!(text.contains("r8[1]"), "{text}");
        let (text, status) = decompile(&scratch, file, "join_overwritten");
        assert_eq!(status, "complete", "{text}");
        assert_eq!(text.matches("__result_xmm0()").count(), 2, "{text}");
        assert!(text.contains("__x86_float_bits64_add__xmm0("), "{text}");
    }
}

/// A variadic callee keeps the inferred list: its floating-point arguments
/// are in the integer registers too. A callee without a floating-point
/// parameter is shown as before.
#[test]
fn variadic_and_integer_callees_keep_their_lists() {
    let scratch = fixtures::Scratch::new("win64-floats-controls");
    for file in FILES {
        let (text, _) = decompile(&scratch, file, "variadic");
        assert!(text.contains(", (uint64_t)rcx, (uint64_t)xmm1)"), "{text}");
        let (text, status) = decompile(&scratch, file, "integers");
        assert!(text.contains("abs(rcx - 7)"), "{text}");
        assert_eq!(status, "complete", "{text}");
    }
}
