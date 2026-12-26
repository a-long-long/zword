//! Calls of imported functions, and calls that do not return, in RISC-V and
//! PowerPC ELF images, through the CLI. `common/later_elf.rs` writes
//! the images; their bytes and the CLI's C output are data only.

use std::{fs, process::Command};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

#[path = "common/later_elf.rs"]
mod later_elf;
use later_elf::{Function, MACHINES, Machine, Op, Starts, addresses, image, stub_address};

/// What the functions behind those that must not run into them return.
const MARK: u16 = 12345;

const FUNCTIONS: [Function<'static>; 11] = [
    (
        "dies",
        &[
            Op::Toc,
            Op::Table,
            Op::Import("puts"),
            Op::Back,
            Op::Import("abort"),
        ],
    ),
    ("after_dies", &[Op::Give(MARK), Op::Return]),
    ("caller", &[Op::Toc, Op::Table, Op::Give(1), Op::Call(0)]),
    ("after_caller", &[Op::Give(MARK), Op::Return]),
    (
        "guarded",
        &[
            Op::Toc,
            Op::Table,
            Op::IfArgument,
            Op::Import("__stack_chk_fail"),
            Op::Return,
        ],
    ),
    (
        "unknown",
        &[
            Op::Toc,
            Op::Table,
            Op::Import("private_import"),
            Op::Back,
            Op::Return,
        ],
    ),
    // The function reads its own address and ends in a call of `abort`.
    (
        "reads",
        &[
            Op::Toc,
            Op::Table,
            Op::Here,
            Op::Import("puts"),
            Op::Back,
            Op::Import("abort"),
        ],
    ),
    // The last instruction calls the function laid out right behind it, on
    // PowerPC with `bl .+4`.
    ("enters", &[Op::Give(1), Op::Call(8)]),
    ("entered", &[Op::Give(7), Op::Return]),
    // The last instruction jumps to another function, whose local entry point
    // expects the TOC pointer this one set.
    ("taken", &[Op::Toc, Op::Give(9), Op::Return]),
    ("hands_on", &[Op::Toc, Op::Give(5), Op::Jump(9)]),
];

struct Cli {
    scratch: fixtures::Scratch,
}

impl Cli {
    fn new(name: &str) -> Self {
        Self {
            scratch: fixtures::Scratch::new(&format!("later-elf-{name}")),
        }
    }

    fn write(&self, name: &str, image: &[u8]) -> String {
        let path = self.scratch.0.join(name);
        fs::write(&path, image).unwrap();
        path.to_str().unwrap().to_owned()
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

    fn text(&self, input: &str, address: u64) -> String {
        let reply = self.json(&["decompile", input, &format!("0x{address:x}")]);
        let text = reply["pseudocode"].as_str();
        text.unwrap_or_else(|| panic!("no pseudocode: {reply}"))
            .to_owned()
    }

    fn status(&self, input: &str, address: u64) -> Value {
        self.json(&["decompile", input, &format!("0x{address:x}")])["status"].clone()
    }

    /// The address and the text of every function, as a sweep stores them.
    fn exported(&self, input: &str) -> Vec<(u64, String)> {
        let export = self.scratch.0.join("export.tsv");
        let _ = fs::remove_file(&export);
        let output = Command::new(env!("CARGO_BIN_EXE_zword"))
            .args(["sweep-export", input, "--store"])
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
                let mut fields = row.split('\t');
                let address = fields.next()?.trim_start_matches("0x");
                let address = u64::from_str_radix(address, 16).ok()?;
                let text = STANDARD.decode(fields.nth(1)?).ok()?;
                Some((address, String::from_utf8(text).unwrap()))
            })
            .collect()
    }
}

/// How often a text calls each import, and whether it has the code of the
/// function behind.
fn shown(text: &str) -> ([usize; 4], bool) {
    let calls = ["puts(", "abort(", "__stack_chk_fail(", "private_import("];
    let mark = text.contains("12345") || text.contains("0x3039");
    (calls.map(|call| text.matches(call).count()), mark)
}

/// A call has the name of the import its stub reaches and ends the function
/// where that import does not return, alone and in a sweep. A sweep of these
/// formats lays out branches in another order than the command for one
/// function, so the test compares the calls and where a function ends; once
/// both have one layout it is to compare the whole text.
#[test]
fn calls_have_the_names_of_the_imports_and_end_the_function() {
    let cli = Cli::new("names");
    for machine in MACHINES {
        for says in [Starts::Symbols, Starts::Unwind, Starts::Both] {
            let what = format!("{machine:?} {says:?}");
            let input = cli.write(
                &format!("{machine:?}-{says:?}"),
                &image(machine, says, &FUNCTIONS),
            );
            if machine == Machine::Riscv32 {
                // This code is not lifted, and the text says so. Its graphs
                // are whole, except where a call that can return is the last
                // instruction.
                for ((name, _), address) in FUNCTIONS.iter().zip(addresses(machine, &FUNCTIONS)) {
                    let reply = cli.json(&["decompile", &input, &format!("0x{address:x}")]);
                    let graph = if *name == "enters" {
                        "partial"
                    } else {
                        "complete"
                    };
                    assert_eq!(reply["graph"]["status"], graph, "{what} {name}: {reply}");
                    assert_eq!(reply["status"], "partial", "{what}: {reply}");
                    let text = reply["pseudocode"].to_string();
                    assert!(
                        text.contains("RV32 lifting is not modelled"),
                        "{what}: {text}"
                    );
                }
                continue;
            }
            let swept = cli.exported(&input);
            for ((name, _), address) in FUNCTIONS.iter().zip(addresses(machine, &FUNCTIONS)) {
                let text = cli.text(&input, address);
                let calls: &[&str] = match *name {
                    "dies" | "reads" => &["puts(", "abort("],
                    "guarded" => &["__stack_chk_fail("],
                    "unknown" => &["private_import("],
                    _ => &[],
                };
                for call in calls {
                    assert_eq!(text.matches(call).count(), 1, "{what} {name}: {text}");
                }
                if *name == "enters" {
                    let callee = addresses(machine, &FUNCTIONS)[8];
                    let calls = ["entered(".to_owned(), format!("sub_{callee:x}(")];
                    let calls = calls.iter().map(|call| text.matches(call).count());
                    assert_eq!(calls.sum::<usize>(), 1, "{what}: {text}");
                    assert!(!text.contains("return 7"), "{what}: {text}");
                }
                if *name == "hands_on" {
                    // Without a name the text has the address the jump has:
                    // the local entry point, behind two instructions.
                    let local = if machine == Machine::Ppc64Le { 8 } else { 0 };
                    let callee = addresses(machine, &FUNCTIONS)[9] + local;
                    let calls = ["taken(".to_owned(), format!("sub_{callee:x}(")];
                    let calls = calls.iter().map(|call| text.matches(call).count());
                    assert_eq!(calls.sum::<usize>(), 1, "{what}: {text}");
                    assert!(text.contains("/* tail call */"), "{what}: {text}");
                    assert!(!text.contains("return 9"), "{what}: {text}");
                    let status = cli.status(&input, address);
                    assert_eq!(status, "complete", "{what}: {text}");
                }
                let mark = shown(&text).1;
                assert_eq!(mark, name.starts_with("after"), "{what} {name}: {text}");
                let row = swept.iter().find(|(start, _)| *start == address);
                let (_, row) = row.unwrap_or_else(|| panic!("{what} {name}: not swept"));
                assert_eq!(shown(row), shown(&text), "{what} {name}: {row}\n{text}");
            }
            let stub = cli.text(&input, stub_address(machine, "abort", 0));
            assert!(stub.contains("abort"), "{what}: {stub}");
        }
    }
}

/// `callers` of an import finds the functions that call its stub, and
/// `find-function` the stub.
#[test]
fn the_index_has_the_names_of_the_stubs() {
    let cli = Cli::new("index");
    for machine in MACHINES {
        let input = cli.write(
            &format!("{machine:?}"),
            &image(machine, Starts::Both, &FUNCTIONS),
        );
        let callers = cli.json(&["callers", &input, "private_import"]).to_string();
        assert!(callers.contains("\"unknown\""), "{machine:?}: {callers}");
        assert!(!callers.contains("\"dies\""), "{machine:?}: {callers}");
        let found = cli.json(&["find-function", &input, "abort"]).to_string();
        let stub = format!("0x{:x}\"", stub_address(machine, "abort", 0));
        assert!(found.contains(&stub), "{machine:?} {stub}: {found}");
    }
}
