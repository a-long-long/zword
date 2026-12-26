//! Issue #4: `sweep-run --all` on a large arm64 Mach-O aborted the whole
//! process with a stack overflow, and so did a one-call decompilation of the
//! function it stopped on.
//!
//! The emitter lays out a short region again where a loop body jumps to it
//! (`copy_region`). Inside the copy, where both arms of a branch meet again
//! (the branch's post-dominator), the copy goes on from that block once. In
//! the function below that block lies behind the branch on a cycle that no
//! arm takes: both arms leave the copy first (one leaves the loop, one
//! continues it). The copy laid out the same blocks again from there, met
//! the same branch, and recursed until the stack ran out. A process abort
//! cannot be isolated, so the sweep could neither record the candidate nor
//! go on.
//!
//! The image is synthetic: one x86-64 function with the control flow of the
//! function a sweep stopped on, reduced while the defect remained.

use std::path::Path;
use std::process::{Command, Output};

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

/// ```text
/// P: cmp rcx, 1; je D          ; the entry
/// S: jmp A                     ; the copied region: S, A, L
/// L: cmp rdx, 2; je D
/// M: cmp rsi, 3; je D          ; the loop header
/// O: cmp rdi, 4; je S          ; the jump that is laid out as a copy
/// G: jmp M
/// D: nop                       ; where the loop exits
/// A: cmp r8, 5; je L           ; every path from L meets here
/// R: ret
/// ```
/// Laid out inside the loop at M, the copy of S, A, L reaches the branch
/// at L, whose post-dominator is A, already copied; both arms of L leave the
/// copy first (D exits the loop, M continues it). The copy went on from A
/// again, without end.
fn image() -> Vec<u8> {
    let mut code = Vec::new();
    let mut fixups: Vec<(usize, &str)> = Vec::new();
    let mut labels: Vec<(&str, usize)> = Vec::new();
    let mut jump = |code: &mut Vec<u8>, opcode: &[u8], target: &'static str| {
        code.extend_from_slice(opcode);
        fixups.push((code.len(), target));
        code.extend_from_slice(&[0; 4]);
    };
    let (jmp, je) = (&[0xe9][..], &[0x0f, 0x84][..]);
    labels.push(("P", code.len()));
    code.extend_from_slice(&[0x48, 0x83, 0xf9, 0x01]); // cmp rcx, 1
    jump(&mut code, je, "D");
    labels.push(("S", code.len()));
    jump(&mut code, jmp, "A");
    labels.push(("L", code.len()));
    code.extend_from_slice(&[0x48, 0x83, 0xfa, 0x02]); // cmp rdx, 2
    jump(&mut code, je, "D");
    labels.push(("M", code.len()));
    code.extend_from_slice(&[0x48, 0x83, 0xfe, 0x03]); // cmp rsi, 3
    jump(&mut code, je, "D");
    code.extend_from_slice(&[0x48, 0x83, 0xff, 0x04]); // cmp rdi, 4
    jump(&mut code, je, "S");
    jump(&mut code, jmp, "M");
    labels.push(("D", code.len()));
    code.push(0x90); // nop
    labels.push(("A", code.len()));
    code.extend_from_slice(&[0x49, 0x83, 0xf8, 0x05]); // cmp r8, 5
    jump(&mut code, je, "L");
    code.push(0xc3); // ret
    for (at, target) in fixups {
        let (_, to) = labels.iter().find(|(name, _)| *name == target).unwrap();
        let relative = *to as i32 - (at as i32 + 4);
        code[at..at + 4].copy_from_slice(&relative.to_le_bytes());
    }
    fixtures::elf64_code(&code)
}

fn zword(store: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(arguments)
        .arg("--store")
        .arg(store)
        .answer()
        .expect("running zword")
}

fn assert_success(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} ended with {:?}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_region_copy_that_returns_to_its_own_blocks_does_not_abort_decompile() {
    let scratch = fixtures::Scratch::new("region-copy-cycle-decompile");
    let path = scratch.0.join("region-copy-cycle");
    std::fs::write(&path, image()).unwrap();
    let path = path.to_str().unwrap();
    let store = scratch.0.join("store");
    let output = zword(&store, &["decompile", path, "0x1000"]);
    assert_success(&output, "decompile");
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON output");
    // The layout is made without the readable-structure layer's join there:
    // the function is still decompiled whole.
    assert_eq!(answer["decompilation"]["status"], "complete", "{answer}");
    let pseudocode = answer["pseudocode"].as_str().expect("pseudocode");
    assert!(pseudocode.contains("sub_1000("), "{pseudocode}");
}

#[test]
fn a_region_copy_that_returns_to_its_own_blocks_does_not_abort_a_sweep() {
    let scratch = fixtures::Scratch::new("region-copy-cycle-sweep");
    let path = scratch.0.join("region-copy-cycle");
    std::fs::write(&path, image()).unwrap();
    let store = scratch.0.join("store");
    let prepared = zword(&store, &["sweep-prepare", path.to_str().unwrap()]);
    assert_success(&prepared, "sweep-prepare");
    let plan: serde_json::Value = serde_json::from_slice(&prepared.stdout).unwrap();
    let (binary, sweep) = (
        plan["binary_id"].as_str().unwrap(),
        plan["sweep_id"].as_str().unwrap(),
    );
    for arguments in [
        vec!["sweep-run", binary, sweep, "--max-candidates", "1"],
        vec!["sweep-run", binary, sweep, "--all"],
    ] {
        let run = zword(&store, &arguments);
        assert_success(&run, &arguments.join(" "));
    }
    let page = zword(&store, &["sweep-page", binary, sweep]);
    assert_success(&page, "sweep-page");
    let page: serde_json::Value = serde_json::from_slice(&page.stdout).unwrap();
    let entry = page["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["candidate"]["address"] == 0x1000)
        .expect("the entry is a candidate");
    assert_eq!(entry["result"]["status"], "complete", "{entry}");
    assert_eq!(
        entry["result"]["decompilation_status"], "complete",
        "{entry}"
    );
}
