//! Calls of a library's own exports through their import stubs, in ELF images
//! for i386, RISC-V and PowerPC, through the CLI. `common/later_elf.rs` and
//! `common/i386_elf.rs` write the images; their bytes and the CLI's C output
//! are data only. `elf_plt_exports.rs` tests the same for x86-64 and AArch64.

use std::{fs, process::Command};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

#[path = "common/i386_elf.rs"]
mod i386_elf;
use i386_elf::Linkage;

#[path = "common/later_elf.rs"]
mod later_elf;
use later_elf::{MACHINES, Machine, Op};

/// `own_export` returns a number. `calls` calls it through its stub and
/// `jumps` jumps there. `other` calls an import in the same way.
const FUNCTIONS: [later_elf::Function<'static>; 5] = [
    (
        "calls",
        &[
            Op::Toc,
            Op::Table,
            Op::Import("own_export"),
            Op::Back,
            Op::Return,
        ],
    ),
    // The 32-bit PowerPC functions of odd numbers have stubs of their own.
    ("own_export", &[Op::Toc, Op::Give(7), Op::Return]),
    ("jumps", &[Op::Toc, Op::JumpToImport("own_export")]),
    ("space", &[Op::Return]),
    (
        "other",
        &[
            Op::Toc,
            Op::Table,
            Op::Import("private_import"),
            Op::Back,
            Op::Return,
        ],
    ),
];

/// push ebx; sub esp, 8; call of the stub; add esp, 8; pop ebx; ret
fn i386_call(code: &mut i386_elf::Code, import: &str) {
    code.put(&[0x53, 0x83, 0xec, 8]).table(0);
    code.call_import(import).put(&[0x83, 0xc4, 8, 0x5b, 0xc3]);
}

fn i386_functions() -> [i386_elf::Function<'static>; 5] {
    [
        // mov ebx, [esp]; ret
        ("thunk", &|code| {
            code.put(&[0x8b, 0x1c, 0x24, 0xc3]);
        }),
        ("calls", &|code| i386_call(code, "own_export")),
        // mov eax, 7; ret
        ("own_export", &|code| {
            code.put(&[0xb8, 7, 0, 0, 0, 0xc3]);
        }),
        ("jumps", &|code| {
            code.jump_to_import("own_export");
        }),
        ("other", &|code| i386_call(code, "private_import")),
    ]
}

/// An image to ask: its name, its bytes, and the addresses of `own_export`
/// and of its stub.
struct Case {
    name: String,
    bytes: Vec<u8>,
    definition: u64,
    stub: u64,
}

fn cases() -> Vec<Case> {
    let later = MACHINES.map(|machine: Machine| Case {
        name: format!("{machine:?}"),
        bytes: later_elf::image(machine, later_elf::Starts::Both, &FUNCTIONS),
        definition: later_elf::addresses(machine, &FUNCTIONS)[1],
        stub: later_elf::stub_address(machine, "own_export", 0),
    });
    let i386 = [Linkage::Fixed, Linkage::Independent].map(|linkage| Case {
        name: format!("i386 {linkage:?}"),
        bytes: i386_elf::image(linkage, false, i386_elf::Starts::Both, &i386_functions()),
        definition: i386_elf::addresses(linkage, &i386_functions())[2].into(),
        stub: i386_elf::stub_address(linkage, "own_export").into(),
    });
    later.into_iter().chain(i386).collect()
}

struct Cli {
    scratch: fixtures::Scratch,
    input: String,
}

impl Cli {
    fn new(case: &Case, topic: &str) -> Self {
        let name = case.name.replace(' ', "-");
        let scratch = fixtures::Scratch::new(&format!("own-exports-{topic}-{name}"));
        let path = scratch.0.join("library.so");
        fs::write(&path, &case.bytes).unwrap();
        let input = path.to_str().unwrap().to_owned();
        Self { scratch, input }
    }

    fn output(&self, arguments: &[&str]) -> Vec<u8> {
        let output = Command::new(env!("CARGO_BIN_EXE_zword"))
            .args(arguments)
            .arg("--store")
            .arg(self.scratch.0.join("store"))
            .answer()
            .expect("running zword");
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        output.stdout
    }

    fn ask(&self, command: &str, subject: &str) -> Value {
        let answer = self.output(&[command, &self.input, subject]);
        serde_json::from_slice(&answer).expect("JSON reply")
    }

    /// The warnings of the graph that a reply of `decompile` was made from.
    fn evidence(&self, reply: &Value) -> Vec<String> {
        let field = |value: &Value| value.as_str().unwrap().to_owned();
        let graph = self.output(&[
            "read",
            &field(&reply["binary_id"]),
            &field(&reply["address"]),
            "--artifact-id",
            &field(&reply["decompilation"]["graph_artifact_id"]),
        ]);
        let graph: Value = serde_json::from_slice(&graph).expect("JSON reply");
        let warnings = graph["warnings"].as_array().expect("graph warnings");
        warnings.iter().map(field).collect()
    }
}

/// The call has the name of the symbol, alone and in a sweep, and the graph
/// says where it is defined and that another library can answer it. The jump
/// is a tail call whose result is that of the function.
#[test]
fn a_call_of_an_own_export_has_its_name() {
    for case in cases() {
        let what = &case.name;
        let cli = Cli::new(&case, "name");
        let calls = cli.ask("decompile", "calls");
        let text = calls["pseudocode"].as_str().expect("pseudocode");
        // The code of 32-bit RISC-V has a graph and no pseudocode.
        let lifted = what != "Riscv32";
        let named = text.matches("own_export(").count();
        assert_eq!(named, usize::from(lifted), "{what}: {text}");
        if !lifted {
            assert_eq!(calls["status"], "partial", "{what}: {calls}");
            assert!(
                text.contains("RV32 lifting is not modelled"),
                "{what}: {text}"
            );
        }
        assert!(!text.contains("sub_"), "{what}: {text}");
        // What an i386 call passes on the stack is not known, and the text
        // does not say that it is nothing.
        assert!(!text.contains("own_export()"), "{what}: {text}");
        let expected = format!("plt export: stub 0x{:x} jumps through slot 0x", case.stub);
        let known = format!(
            ", bound to the symbol own_export, which this image defines at 0x{:x}; the call is a \
             call to the symbol: another object's definition may answer it at run time",
            case.definition
        );
        let said = cli.evidence(&calls);
        assert!(
            said.iter()
                .any(|line| line.starts_with(&expected) && line.ends_with(&known)),
            "{what}: {said:?}"
        );
        // The evidence is no gap: the function has the status of the one that
        // calls an import.
        let other = cli.ask("decompile", "other");
        assert_eq!(calls["status"], other["status"], "{what}: {calls}");
        assert!(
            !cli.evidence(&other)
                .iter()
                .any(|line| line.starts_with("plt export")),
            "{what}: {other}"
        );

        let jumps = cli.ask("decompile", "jumps");
        let jump = jumps["pseudocode"].as_str().expect("pseudocode");
        // Nothing says yet what a jump out of i386 code hands on.
        if what.starts_with("i386") {
            let expected = format!("__jump_unrecovered(0x{:x})", case.stub);
            assert!(jump.contains(&expected), "{what}: {jump}");
            assert_eq!(jumps["status"], "partial", "{what}: {jumps}");
        } else {
            assert_eq!(jump.contains("own_export("), lifted, "{what}: {jump}");
        }
        assert!(!jump.contains("sub_"), "{what}: {jump}");
        assert!(!jump.contains("own_export()"), "{what}: {jump}");
        if lifted && !what.starts_with("i386") {
            assert!(jump.contains("return own_export("), "{what}: {jump}");
            assert!(jump.contains("/* tail call"), "{what}: {jump}");
        }

        let export = cli.scratch.0.join("export.tsv");
        let export = export.to_str().unwrap();
        cli.output(&[
            "sweep-export",
            &cli.input,
            "--output",
            export,
            "--workers",
            "1",
        ]);
        let rows = fs::read_to_string(export).unwrap();
        for (reply, text) in [(&calls, text), (&jumps, jump)] {
            let address = reply["address"].as_str().unwrap();
            let row = rows
                .lines()
                .map(|line| line.split('\t').collect::<Vec<_>>())
                .find(|row| row[0] == address)
                .unwrap_or_else(|| panic!("{what}: no row for {address}"));
            let swept = String::from_utf8(STANDARD.decode(row[2]).unwrap()).unwrap();
            assert_eq!(swept.trim(), text.trim(), "{what}");
        }
    }
}

/// `callers` and `callees` attach the calls to the function.
#[test]
fn callers_and_callees_follow_the_plt_stub() {
    let mut wrong = Vec::new();
    for case in cases() {
        let what = &case.name;
        let cli = Cli::new(&case, "callers");
        let callers = cli.ask("callers", "own_export");
        let rows = callers["callers"].as_array().expect("callers");
        for (name, via) in [("calls", "call_through_plt"), ("jumps", "jump_through_plt")] {
            let row = rows.iter().find(|row| row["name"] == name);
            if row.is_none_or(|row| row["via"] != via) {
                wrong.push(format!("{what}: {name} is no caller {via}: {callers}"));
            }
        }
        if callers["total"] != 2 {
            wrong.push(format!("{what}: not two callers: {callers}"));
            continue;
        }
        assert_eq!(callers["plt"]["symbol"], "own_export", "{what}: {callers}");
        assert_eq!(callers["plt"]["interposable"], true, "{what}: {callers}");

        let callees = cli.ask("callees", "calls");
        let stub = format!("0x{:x}", case.stub);
        let rows = callees["callees"].as_array().expect("callees");
        let row = rows.iter().find(|row| row["address"] == stub.as_str());
        let row = row.unwrap_or_else(|| panic!("{what}: the stub is no callee: {callees}"));
        let own = &row["plt_stub_of"];
        assert_eq!(own["name"], "own_export", "{what}: {callees}");
        let definition = format!("0x{:x}", case.definition);
        assert_eq!(own["address"], definition.as_str(), "{what}: {callees}");
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
