//! The opt-in C view through the executable. The fixtures are data only.
//! These tests neither compile nor execute the emitted text.

use std::process::{Command, Output};

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;
#[path = "common/onecall_fixtures.rs"]
mod onecall;

struct Cli {
    scratch: fixtures::Scratch,
}

impl Cli {
    fn new(image: &[u8]) -> Self {
        let scratch = fixtures::Scratch::new("emit-c");
        std::fs::write(scratch.0.join("image"), image).unwrap();
        Self { scratch }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_zword"));
        command
            .current_dir(&self.scratch.0)
            .arg(args[0])
            .arg("--store")
            .arg(self.scratch.0.join("store"))
            .args(&args[1..]);
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).answer().expect("running zword")
    }

    fn stdout(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        serde_json::from_str(&self.stdout(args)).expect("JSON reply")
    }

    fn refused(&self, args: &[&str], code: i32, reason: &str) {
        let mut command = self.command(&[&["decompile", "--emit-c"][..], args].concat());
        // "preparing" is what the test of an unfinished reply is about.
        let output = if reason == "preparing" {
            command.output()
        } else {
            command.answer()
        }
        .expect("running zword");
        assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(
            error.contains("--emit-c") && error.contains(reason),
            "{args:?}: {error}"
        );
    }
}

#[test]
fn c_wraps_the_original_text_and_leaves_targeted_and_sweep_pins_alone() {
    // mov [rdi], rsp; xor eax, eax; ret. Only rsp is free in this body.
    let cli = Cli::new(&fixtures::elf64_code(&[0x48, 0x89, 0x27, 0x31, 0xc0, 0xc3]));
    let prepared = cli.json(&["sweep-prepare", "image", "--max-scan-bytes", "0"]);
    let id = prepared["binary_id"].as_str().unwrap();
    let sweep = prepared["sweep_id"].as_str().unwrap();
    let done = cli.json(&["sweep-run", id, sweep, "--all", "--workers", "1"]);
    assert_eq!(done["stop_reason"], "finished");
    let page = || cli.json(&["sweep-page", id, sweep]);
    let saved = page();
    let row = &saved["entries"][0]["result"];
    assert_eq!(row["address"], 0x1000);
    assert!(row["graph_artifact_id"].is_string());
    assert!(row["decompilation_artifact_id"].is_string());

    let answer = || cli.json(&["decompile", id, "0x1000"]);
    let before = answer();
    let body = "uint64_t sub_1000(uint64_t rdi) {\n    *(uint64_t*)rdi = rsp;\n    return 0;\n}\n";
    assert_eq!(before["detail"], "brief");
    assert_eq!(before["analysis_status"], "complete", "{before}");
    assert_eq!(before["pseudocode"], body);
    assert!(before["decompilation"]["graph_artifact_id"].is_string());
    assert!(before["decompilation"]["artifact_id"].is_string());

    let source = cli.stdout(&["decompile", "image", "0x1000", "--emit-c"]);
    let header = source.strip_suffix(body).expect("exact pseudocode suffix");
    assert!(header.starts_with("/* Zword C export"), "{source}");
    assert!(header.contains("inferred pseudocode"), "{source}");
    assert!(header.contains("architecture: x86_64"), "{source}");
    assert!(header.contains("analysis_status: complete"), "{source}");
    for include in [
        "#include <stdint.h>",
        "#include <stdbool.h>",
        "#include <stddef.h>",
    ] {
        assert!(header.lines().any(|line| line == include), "{source}");
    }
    let declarations: Vec<_> = header
        .lines()
        .filter(|line| line.starts_with("extern "))
        .collect();
    assert_eq!(declarations, ["extern uint64_t rsp;"]);
    assert_eq!(source.matches(body).count(), 1);

    assert_eq!(cli.stdout(&["decompile", id, "0x1000", "--text"]), body);
    assert_eq!(answer(), before);
    assert_eq!(page(), saved);
}

#[test]
fn a_computed_data_address_uses_only_the_exact_unedited_page() {
    // Point the fixture's RIP-relative lea at unnamed, writable .data.
    // The next instruction is at 0x400107, so this computes 0x7002a0.
    let mut image = fixtures::elf64();
    image[0x103..0x107].copy_from_slice(&0x300199u32.to_le_bytes());
    let cli = Cli::new(&image);
    let before = cli.json(&["decompile", "image", "0x400100"]);
    let id = before["binary_id"].as_str().unwrap();
    let body = before["pseudocode"].as_str().unwrap();
    assert!(body.contains("return (uint64_t)&g_7002a0;"), "{body}");
    let source = cli.stdout(&["decompile", id, "0x400100", "--emit-c"]);
    let header = source.strip_suffix(body).expect("exact pseudocode suffix");
    assert!(
        header.contains("#define g_7002a0 *((void *)(uintptr_t)0x7002a0ULL)\n"),
        "{header}"
    );
    assert_eq!(cli.stdout(&["decompile", id, "0x400100", "--text"]), body);
    let after = cli.json(&["decompile", id, "0x400100"]);
    assert_eq!(after["pseudocode"], before["pseudocode"]);
    assert_eq!(
        after["decompilation"]["artifact_id"],
        before["decompilation"]["artifact_id"]
    );

    let edit = cli.json(&[
        "annotate",
        id,
        "--kind",
        "address_comment",
        "--address",
        "0x400100",
        "--value",
        "check the data address",
    ]);
    assert_eq!(edit["status"], "applied");
    let edited = cli.stdout(&["decompile", id, "0x400100", "--text"]);
    assert!(edited.contains("// check the data address"), "{edited}");
    let shown = cli.stdout(&["decompile", id, "0x400100", "--emit-c"]);
    assert!(!shown.strip_suffix(&edited).unwrap().contains("#define "));
    let plain = cli.stdout(&["decompile", id, "0x400100", "--emit-c", "--no-annotations"]);
    assert_eq!(plain, source);
}

#[test]
fn arm_export_uses_the_pinned_register_width_and_keeps_the_parameter_local() {
    // ELF32, EM_ARM. Give .text and its start symbol the same two ARM
    // instructions: add r0, r0, sp; bx lr.
    let mut image = fixtures::elf32();
    image[18..20].copy_from_slice(&40_u16.to_le_bytes());
    image[0x23c..0x240].copy_from_slice(&8_u32.to_le_bytes());
    image[0x158..0x15c].copy_from_slice(&8_u32.to_le_bytes());
    image[0x100..0x108].copy_from_slice(&[0x0d, 0x00, 0x80, 0xe0, 0x1e, 0xff, 0x2f, 0xe1]);
    let cli = Cli::new(&image);
    let body = cli.stdout(&["decompile", "image", "start", "--text"]);
    assert!(body.contains("return arm_r0 + arm_r13;"), "{body}");
    let source = cli.stdout(&["decompile", "image", "start", "--emit-c"]);
    let header = source.strip_suffix(&body).expect("exact ARM pseudocode");
    assert!(header.contains("architecture: arm"), "{header}");
    assert!(header.contains("extern uint32_t arm_r13;"), "{header}");
    assert!(!header.contains("arm_r0"), "{header}");
}

#[test]
fn saved_comments_follow_the_selected_view_and_its_byte_budget() {
    let cli = Cli::new(&fixtures::elf64_code(&[0x31, 0xc0, 0xc3]));
    let before = cli.json(&["decompile", "image", "0x1000"]);
    let id = before["binary_id"].as_str().unwrap();
    let plain = before["pseudocode"].as_str().unwrap();
    let edit = cli.json(&[
        "annotate",
        id,
        "--kind",
        "address_comment",
        "--address",
        "0x1000",
        "--value",
        "résumé rsp",
    ]);
    assert_eq!(edit["status"], "applied");
    let body = cli.stdout(&["decompile", id, "0x1000", "--text"]);
    assert!(body.contains("// résumé rsp"), "{body}");
    assert_eq!(body.lines().count(), plain.lines().count());
    let source = cli.stdout(&["decompile", id, "0x1000", "--emit-c"]);
    let header = source
        .strip_suffix(&body)
        .expect("exact annotated pseudocode");
    assert!(
        !header.contains("rsp"),
        "a comment declared a register: {header}"
    );

    // This budget fits exactly the saved lines, before the comment.
    let limit = plain.len().to_string();
    cli.refused(&[id, "0x1000", "--max-bytes", &limit], 1, "--max-bytes");
    let without = cli.stdout(&[
        "decompile",
        id,
        "0x1000",
        "--emit-c",
        "--no-annotations",
        "--max-bytes",
        &limit,
    ]);
    assert!(without.ends_with(plain), "{without}");
    assert!(!without.contains("résumé"));
}

#[test]
fn a_step_of_a_typed_pointer_is_exported_in_bytes() {
    // mov eax, [rsi + rdi*4]; ret. Under the saved signature C would
    // scale that four-byte step again by the size of a uint32_t.
    let mut code = [0x90; 16];
    code[..4].copy_from_slice(&[0x8b, 0x04, 0xbe, 0xc3]);
    let cli = Cli::new(&fixtures::elf64_code(&code));
    let plain = cli.stdout(&["decompile", "image", "0x1000", "--text"]);
    assert!(plain.contains("rsi + rdi * 4"), "{plain}");
    let applied = cli.json(&[
        "types-apply",
        "image",
        "--address",
        "0x1000",
        "--signature",
        "uint32_t f(uint64_t n, uint32_t *out)",
    ]);
    assert_eq!(applied["status"], "applied", "{applied}");
    let typed = cli.json(&["decompile", "image", "0x1000"]);
    assert_eq!(typed["status"], "complete", "{typed}");
    assert!(typed["types"]["pointer_steps"]["unresolved"].is_null());
    let source = cli.stdout(&["decompile", "image", "0x1000", "--emit-c"]);
    assert!(source.contains("(char*)out + n * 4"), "{source}");
    let source = cli.stdout(&["decompile", "image", "0x1000", "--no-types", "--emit-c"]);
    assert!(source.ends_with(&plain), "{source}");
}

#[test]
fn a_function_declared_void_exports_no_value() {
    // 0x1000: call 0x1010; ret. 0x1010: lea rax, [rdi + 4]; ret.
    let mut code = [0x90; 32];
    code[..6].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]);
    code[16..21].copy_from_slice(&[0x48, 0x8d, 0x47, 0x04, 0xc3]);
    let cli = Cli::new(&fixtures::elf64_code(&code));
    let plain = cli.stdout(&["decompile", "image", "0x1010", "--text"]);
    assert!(plain.contains("return rdi + 4;"), "{plain}");
    for (address, name) in [("0x1010", "last"), ("0x1000", "first")] {
        let signature = format!("void {name}(uint64_t n)");
        let args = ["types-apply", "image", "--address", address];
        let applied = cli.json(&[&args[..], &["--signature", &signature]].concat());
        assert_eq!(applied["status"], "applied", "{applied}");
    }
    let last = cli.stdout(&["decompile", "image", "0x1010", "--emit-c"]);
    let (_, body) = last.split_once("void last(uint64_t n) {").unwrap();
    assert!(
        body.contains("return;") && !body.contains("return "),
        "{last}"
    );
    let first = cli.json(&["decompile", "image", "0x1000"]);
    let text = first["pseudocode"].as_str().unwrap();
    assert!(text.contains("(n)"), "{text}");
    assert!(!text.contains("return "), "{text}");
}

#[test]
fn complete_text_can_describe_partial_analysis() {
    // A bare ret leaves the return type uncertain.
    let cli = Cli::new(&fixtures::elf64_code(&[0xc3]));
    let reply = cli.json(&["decompile", "image", "--entry"]);
    assert_eq!(reply["status"], "partial");
    assert_eq!(reply["complete_text"], true);
    let source = cli.stdout(&["decompile", "image", "--entry", "--emit-c"]);
    assert!(source.contains("analysis_status: partial"), "{source}");
    assert!(source.ends_with(reply["pseudocode"].as_str().unwrap()));
    assert!(!source.contains("extern "));

    // call 0x2000; ret. The target is outside the image. The text covers
    // all instructions, but the call uses an inferred convention.
    let cli = Cli::new(&fixtures::elf64_code(&[0xe8, 0xfb, 0x0f, 0, 0, 0xc3]));
    let args = ["decompile", "image", "0x1000", "--assume-entry"];
    let reply = cli.json(&args);
    assert_eq!(reply["status"], "complete");
    assert_eq!(reply["analysis_status"], "partial");
    let warning = reply["entry_warning"].as_str().unwrap();
    let output = cli.run(&[&args[..], &["--emit-c"]].concat());
    assert!(output.status.success(), "{output:?}");
    let source = String::from_utf8(output.stdout).unwrap();
    assert!(source.contains(" status: complete"), "{source}");
    assert!(source.contains("analysis_status: partial"), "{source}");
    assert!(source.ends_with(reply["pseudocode"].as_str().unwrap()));
    assert!(!source.contains(warning));
    assert!(String::from_utf8(output.stderr).unwrap().contains(warning));
}

#[test]
fn no_source_for_conflicts_unfinished_work_or_pages() {
    let cli = Cli::new(&fixtures::elf64_code(&[0x31, 0xc0, 0xc3]));
    for flag in ["--text", "--evidence"] {
        cli.refused(&["image", "0x1000", flag], 2, flag);
    }
    // A cold full request first builds the function index. A zero budget
    // then defers the decompilation.
    cli.refused(
        &["image", "0x1000", "--detail", "full", "--budget-ms", "0"],
        1,
        "preparing",
    );
    let page = cli.json(&["decompile", "image", "0x1000", "--max-bytes", "1"]);
    assert_eq!(page["complete_text"], false);
    assert_eq!(page["next_offset"], 1);
    assert_eq!(page["pseudocode"], "uint64_t sub_1000() {\n");
    cli.refused(&["image", "0x1000", "--max-bytes", "1"], 1, "--max-bytes");
    cli.refused(&["image", "0x1000", "--offset", "1"], 1, "--offset");
    cli.refused(&["image", "missing"], 1, "not_found");
    cli.refused(&["missing.bin", "main"], 1, "missing.bin");
}

#[test]
fn startup_errors_respect_the_end_of_options() {
    // This setting is checked on every platform before parsing arguments.
    let cli = Cli::new(&fixtures::elf64());
    let fail = |args: &[&str]| {
        let output = cli
            .command(args)
            .env("ZWORD_TRUST_WINDOWS_SIDS", "invalid")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        output
    };
    let export = fail(&["decompile", "image", "main", "--emit-c"]);
    assert!(export.stdout.is_empty());
    assert!(
        String::from_utf8(export.stderr)
            .unwrap()
            .contains("ZWORD_TRUST_WINDOWS_SIDS")
    );
    // A positional filename after -- does not opt in, even on error.
    let positional = fail(&["decompile", "--", "--emit-c", "main"]);
    let reply: Value = serde_json::from_slice(&positional.stdout).unwrap();
    assert_eq!(reply["status"], "error");
    assert!(
        reply["message"]
            .as_str()
            .unwrap()
            .contains("ZWORD_TRUST_WINDOWS_SIDS")
    );
}

#[test]
fn no_source_for_an_unsupported_image_or_a_pe_export_without_one_target() {
    Cli::new(&[0x5a; 128]).refused(&["image", "0x1000"], 1, "unsupported");
    let export = ["image", "--export", "pe_entry"];
    // PE32+ export directory size below 40 bytes, name count beyond the
    // scan bound, or the two distinct targets sharing one name RVA.
    for (at, value, status) in [
        (0x10c, 39, "failed"),
        (0x480 + 24, u32::MAX, "partial"),
        (0x4c4, 0x20e0, "ambiguous"),
    ] {
        let mut pe = onecall::pe(fixtures::pe64());
        pe[at..at + 4].copy_from_slice(&value.to_le_bytes());
        Cli::new(&pe).refused(&export, 1, status);
    }
}
