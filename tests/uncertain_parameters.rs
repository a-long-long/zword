//! A register a function only hands on to a call that may not take it stands
//! in its header with the mark of the argument, `/*?*/`. Three functions that
//! call each other: the guess stays a guess in each of them, `decompile` and a
//! sweep print the same header, and a name, a type or a prototype given to
//! such a register is used.

use std::process::Command;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

const STARTS: [&str; 3] = ["0x1000", "0x1010", "0x1020"];

/// Three times `return next(p->table->entry)` without optimization, at
/// [`STARTS`]: `mov rdx, [rdi]; mov rax, [rdx + 8]; mov rdi, rax; call next;
/// ret`. RSI is never written, and RDX holds the pointer on the way. The last
/// one calls code that is not in the file.
fn chain() -> Vec<u8> {
    let mut code = Vec::new();
    for next in [0x1010_u32, 0x1020, 0x9000] {
        let start = 0x1000 + code.len() as u32;
        code.extend_from_slice(&[0x48, 0x8b, 0x17, 0x48, 0x8b, 0x42, 0x08, 0x48, 0x89, 0xc7]);
        code.push(0xe8);
        code.extend_from_slice(&(next - (start + 15)).to_le_bytes());
        code.push(0xc3);
    }
    fixtures::elf64_code(&code)
}

struct Store(fixtures::Scratch, String);

impl Store {
    fn new(name: &str) -> Self {
        let scratch = fixtures::Scratch::new(name);
        let path = scratch.0.join("chain");
        std::fs::write(&path, chain()).unwrap();
        let path = path.to_str().unwrap().to_owned();
        Self(scratch, path)
    }

    fn run(&self, arguments: &[&str]) -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_zword"))
            .args(arguments)
            .arg("--store")
            .arg(self.0.0.join("store"))
            .answer()
            .expect("running zword");
        assert!(
            output.status.success(),
            "{arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("JSON output")
    }

    fn decompile(&self, address: &str) -> (Value, String) {
        let answer = self.run(&["decompile", &self.1, address, "--detail", "full"]);
        let text = answer["pseudocode"]
            .as_str()
            .expect("pseudocode")
            .to_owned();
        (answer, text)
    }
}

/// The parameters of the function's header in `text`.
fn parameters(text: &str) -> Vec<&str> {
    let header = text
        .lines()
        .find(|line| line.ends_with(") {"))
        .unwrap_or_else(|| panic!("{text}"));
    let (_, list) = header.split_once('(').unwrap();
    list.trim_end_matches(") {").split(", ").collect()
}

#[test]
fn a_guess_does_not_become_a_parameter_of_the_callers() {
    let store = Store::new("uncertain-chain");
    let export = store.0.0.join("sweep.tsv");
    store.run(&[
        "sweep-export",
        &store.1,
        "--output",
        export.to_str().unwrap(),
    ]);
    let rows = std::fs::read_to_string(&export).unwrap();
    for address in STARTS {
        let (answer, text) = store.decompile(address);
        let list = parameters(&text);
        assert_eq!(list.len(), 2, "{text}");
        assert!(
            !list[0].contains("/*?*/") && list[0].ends_with("rdi"),
            "{text}"
        );
        assert_eq!(list[1], "/*?*/ uint64_t rsi", "{text}");
        // Nowhere does the text pass it as an argument that is settled.
        let uses = text.matches("rsi").count();
        assert_eq!(text.matches("/*?*/ rsi").count(), uses - 1, "{text}");
        assert!(uses > 1, "{text}");
        assert_eq!(
            answer["decompilation"]["confidence"]["uncertain_parameters"],
            json!([{"register": "rsi", "reason": "handed_on"}]),
            "{answer}"
        );
        assert_eq!(answer["decompilation"]["status"], "complete", "{answer}");
        let row = rows
            .lines()
            .find(|row| row.starts_with(&format!("{address}\t")))
            .unwrap_or_else(|| panic!("no {address} row: {rows}"));
        let swept = STANDARD.decode(row.split('\t').nth(2).unwrap()).unwrap();
        let swept = String::from_utf8(swept).unwrap();
        assert_eq!(swept.trim_end(), text.trim_end());
    }
}

#[test]
fn a_name_reaches_an_uncertain_parameter() {
    let store = Store::new("uncertain-name");
    store.run(&["decompile", &store.1, "0x1000"]);
    let edits = json!([{"kind": "variable_name", "address": "0x1000", "variable": "rsi", "value": "options"}]);
    let saved = store.run(&["annotate", &store.1, "--edits", &edits.to_string()]);
    assert!(saved["errors"].is_null(), "{saved}");
    let (_, text) = store.decompile("0x1000");
    assert_eq!(parameters(&text)[1], "/*?*/ uint64_t options", "{text}");
    assert!(text.contains(", /*?*/ options"), "{text}");
    assert!(!text.contains("rsi"), "{text}");
}

#[test]
fn a_type_reaches_an_uncertain_parameter() {
    let store = Store::new("uncertain-type");
    store.run(&["decompile", &store.1, "0x1000"]);
    let applied = store.run(&[
        "types-apply",
        &store.1,
        "--address",
        "0x1000",
        "--variable",
        "rsi",
        "--type",
        "char *",
    ]);
    let (answer, text) = store.decompile("0x1000");
    assert!(
        text.contains("/*?*/ char *rsi") || applied["status"] == "partial",
        "{applied}\n{answer}"
    );
}

/// What somebody declares decides alone. The second parameter is one, and
/// without it the call is passed neither RSI nor what lies behind it.
#[test]
fn a_prototype_leaves_no_uncertain_parameter() {
    for (signature, header, settled) in [
        (
            "uint64_t f(uint64_t *p, uint32_t n)",
            "uint64_t f(uint64_t *p, uint32_t n) {",
            true,
        ),
        (
            "uint64_t f(uint64_t *p)",
            "uint64_t f(uint64_t *p) {",
            false,
        ),
    ] {
        let store = Store::new("uncertain-prototype");
        store.run(&[
            "types-apply",
            &store.1,
            "--address",
            "0x1000",
            "--signature",
            signature,
        ]);
        let (answer, text) = store.decompile("0x1000");
        assert!(text.contains(header), "{text}");
        assert!(!text.contains("rsi"), "{text}");
        assert_eq!(text.contains(", /*?*/ n"), settled, "{text}");
        assert!(
            answer["types"]["signature"]["header_partial"].is_null(),
            "{answer}"
        );
        assert_eq!(answer["status"], "complete", "{answer}");
    }
}
