//! Calls of the next instruction in x86-64 images (`call $+5; pop rax`),
//! through the CLI. They only read their own address: no function starts
//! behind one. `fixtures/own_address/README.md` lists the code.

use std::{fs, process::Command};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

struct Case {
    name: &'static str,
    bytes: &'static [u8],
    /// The import that does not return, as the text names it.
    ends: &'static str,
    /// Functions that read their own address: the start, the address behind
    /// the call, the instructions, and whether the function ends at `ends`.
    readers: [(u64, u64, u64, bool); 2],
    /// Each function that is called, with its callers.
    callers: &'static [(u64, u64)],
}

const CASES: [Case; 2] = [
    Case {
        name: "elf",
        bytes: include_bytes!("fixtures/own_address/x86_64.elf"),
        ends: "abort(",
        readers: [
            (0x40_1000, 0x40_1005, 8, true),
            (0x40_1040, 0x40_1045, 8, false),
        ],
        callers: &[(0x40_1040, 0x40_1060)],
    },
    Case {
        name: "pe",
        bytes: include_bytes!("fixtures/own_address/x86_64.exe"),
        ends: "ExitProcess(",
        readers: [
            (0x1_4000_1000, 0x1_4000_1009, 10, true),
            (0x1_4000_1050, 0x1_4000_1059, 10, false),
        ],
        callers: &[
            (0x1_4000_1000, 0x1_4000_1070),
            (0x1_4000_1050, 0x1_4000_1070),
        ],
    },
];

/// An address as the CLI writes it, a number or `0x` and digits.
fn number(value: &Value) -> u64 {
    let digits = |text: &str| u64::from_str_radix(text.trim_start_matches("0x"), 16).ok();
    let number = value.as_u64().or_else(|| value.as_str().and_then(digits));
    number.unwrap_or_else(|| panic!("no address: {value}"))
}

struct Cli {
    scratch: fixtures::Scratch,
    input: String,
}

impl Cli {
    fn new(case: &Case, test: &str) -> Self {
        let scratch = fixtures::Scratch::new(&format!("own-address-{}-{test}", case.name));
        let path = scratch.0.join(case.name);
        fs::write(&path, case.bytes).unwrap();
        let input = path.to_str().unwrap().to_owned();
        Self { scratch, input }
    }

    fn json(&self, arguments: &[&str]) -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_zword"))
            .args(arguments)
            .arg("--store")
            .arg(self.scratch.0.join("store"))
            .answer()
            .expect("running zword");
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        serde_json::from_slice(&output.stdout).expect("JSON reply")
    }

    /// The address and the text of every function, as a sweep stores them.
    fn exported(&self) -> Vec<(u64, String)> {
        let export = self.scratch.0.join("export.tsv");
        let output = Command::new(env!("CARGO_BIN_EXE_zword"))
            .args(["sweep-export", &self.input, "--store"])
            .arg(self.scratch.0.join("sweeps"))
            .arg("--output")
            .arg(&export)
            .args(["--workers", "1"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        fs::read_to_string(&export)
            .unwrap()
            .lines()
            .filter_map(|row| {
                let mut cells = row.split('\t');
                let address = number(&cells.next()?.into());
                let text = STANDARD.decode(cells.nth(1)?).ok()?;
                Some((address, String::from_utf8(text).unwrap().trim().to_owned()))
            })
            .collect()
    }
}

/// The graph goes on behind the call to the end of the function, and does
/// not name the address there as a function it calls. In the PE file every
/// path behind the call ended there before: the code behind it was lost.
#[test]
fn code_goes_on_behind_a_call_that_reads_its_own_address() {
    for case in &CASES {
        let cli = Cli::new(case, "graph");
        for (start, behind, instructions, ends) in case.readers {
            let address = format!("0x{start:x}");
            let saved = cli.json(&["analyze", &cli.input, "--address", &address]);
            let what = format!("{} {address}: {saved}", case.name);
            assert_eq!(saved["instruction_count"], instructions, "{what}");
            let [binary, artifact] = ["binary_id", "artifact_id"].map(|key| saved[key].as_str());
            let graph = cli.json(&[
                "read",
                binary.unwrap(),
                &address,
                "--artifact-id",
                artifact.unwrap(),
            ]);
            let targets = graph["call_targets"].as_array().unwrap();
            assert!(!targets.iter().any(|to| number(to) == behind), "{what}");
            let reply = cli.json(&["decompile", &cli.input, &address]);
            let text = reply["pseudocode"].as_str().unwrap();
            assert_eq!(text.contains(case.ends), ends, "{what}: {text}");
        }
    }
}

/// No function starts behind such a call: not in a sweep, whose text is that
/// of the function alone, and not in the indexes that `callees` and
/// `callers` read. The calls of functions stay.
#[test]
fn a_call_of_the_next_instruction_starts_no_function() {
    for case in &CASES {
        let cli = Cli::new(case, "starts");
        let swept = cli.exported();
        for (start, behind, _, _) in case.readers {
            let address = format!("0x{start:x}");
            let row = swept.iter().find(|row| row.0 == start);
            assert!(!swept.iter().any(|row| row.0 == behind), "{address}");
            let reply = cli.json(&["decompile", &cli.input, &address]);
            let alone = reply["pseudocode"].as_str().unwrap().trim();
            assert_eq!(row.unwrap().1, alone, "{address}");
            let callees = cli.json(&["callees", &cli.input, &address]);
            let rows = callees["callees"].to_string();
            assert!(!rows.contains(&format!("{behind:x}")), "{callees}");
        }
        for &(function, caller) in case.callers {
            let reply = cli.json(&["callers", &cli.input, &format!("0x{function:x}")]);
            let rows = reply["callers"].as_array().unwrap();
            assert_eq!(rows.len(), 1, "{reply}");
            let caller = format!("{caller:x}");
            assert!(rows[0].to_string().contains(&caller), "{reply}");
        }
    }
}
