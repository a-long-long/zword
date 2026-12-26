//! Calls of imported functions, and calls that do not return, in i386 ELF
//! images, through the CLI. `common/i386_elf.rs` writes the images; their
//! bytes and the CLI's C output are data only.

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
use i386_elf::{Code, Function, Linkage, REL_PLT, RELATIVE, Starts};

const LINKAGES: [Linkage; 2] = [Linkage::Fixed, Linkage::Independent];
const THUNK: usize = 0;
const LOCAL: usize = 1;
const READS_ITSELF: usize = 3;
const TARGET: usize = 4;

/// What [`marker`] adds, and what `dead` and `unknown` return.
const MARK: u32 = 12345;
const KEPT: u32 = 54321;

fn shows(text: &str, number: u32) -> bool {
    text.contains(&number.to_string()) || text.contains(&format!("0x{number:x}"))
}

/// The next function of each one that must not run into it.
fn marker(code: &mut Code) {
    // mov eax, [esp+4]; add eax, MARK; ret
    code.put(&[0x8b, 0x44, 0x24, 4, 5]);
    code.put(&MARK.to_le_bytes()).put(&[0xc3]);
}

/// push ebx; sub esp, 8; call of the import; mov eax, KEPT; add esp, 8;
/// pop ebx; ret
fn calls_and_goes_on(code: &mut Code, import: &str) {
    code.put(&[0x53, 0x83, 0xec, 8]).table(THUNK);
    code.call_import(import).put(&[0xb8]);
    code.put(&KEPT.to_le_bytes());
    code.put(&[0x83, 0xc4, 8, 0x5b, 0xc3]);
}

fn functions() -> [Function<'static>; 15] {
    [
        // mov ebx, [esp]; ret
        ("thunk", &|code| {
            code.put(&[0x8b, 0x1c, 0x24, 0xc3]);
        }),
        // What GCC links in as `__stack_chk_fail_local`: push ebx;
        // sub esp, 8; call __stack_chk_fail
        ("local", &|code| {
            code.put(&[0x53, 0x83, 0xec, 8]).table(THUNK);
            code.call_import("__stack_chk_fail");
        }),
        ("after_local", &marker),
        // As Clang reads its own address: push ebx; sub esp, 20; call +0;
        // pop ebx; push [esp+28]; call puts; add esp, 16; call abort
        ("reads_itself", &|code| {
            code.put(&[0x53, 0x83, 0xec, 20, 0xe8, 0, 0, 0, 0, 0x5b]);
            code.put(&[0xff, 0x74, 0x24, 28]).call_import("puts");
            code.put(&[0x83, 0xc4, 16]).call_import("abort");
        }),
        ("target", &marker),
        // push ebx; sub esp, 20; push [esp+28]; call puts; add esp, 16;
        // call abort
        ("stops", &|code| {
            code.put(&[0x53, 0x83, 0xec, 20]).table(THUNK);
            code.put(&[0xff, 0x74, 0x24, 28]).call_import("puts");
            code.put(&[0x83, 0xc4, 16]).call_import("abort");
        }),
        ("after_stops", &marker),
        // sub esp, 28; mov eax, [esp+32]; test eax, eax; je +4;
        // add esp, 28; ret; call local
        ("guarded", &|code| {
            code.put(&[0x83, 0xec, 28, 0x8b, 0x44, 0x24, 32, 0x85, 0xc0]);
            code.put(&[0x74, 4, 0x83, 0xc4, 28, 0xc3]).call(LOCAL);
        }),
        ("after_guarded", &marker),
        // sub esp, 12; add esp, 12; jmp target
        ("tail", &|code| {
            code.put(&[0x83, 0xec, 12, 0x83, 0xc4, 12]).jump(TARGET);
        }),
        // call +0; pop ecx; jmp target
        ("here", &|code| {
            code.put(&[0xe8, 0, 0, 0, 0, 0x59]).jump(TARGET);
        }),
        ("dead", &|code| calls_and_goes_on(code, "abort")),
        ("unknown", &|code| calls_and_goes_on(code, "private_import")),
        // mov ecx, [esp+4]; xor eax, eax; test ecx, ecx; jle +7;
        // add eax, ecx; sub ecx, 1; jne -7; ret
        ("counts", &|code| {
            code.put(&[0x8b, 0x4c, 0x24, 4, 0x31, 0xc0, 0x85, 0xc9, 0x7e, 7]);
            code.put(&[0x01, 0xc8, 0x83, 0xe9, 1, 0x75, 0xf9, 0xc3]);
        }),
        // push esi; push ebx; sub esp, 4; mov esi, [esp+16]; test esi, esi;
        // jle +17; sub esp, 12; push esi; call puts; add esp, 16;
        // sub esi, 1; jne -17; add esp, 4; pop ebx; pop esi; ret
        ("repeats", &|code| {
            code.put(&[0x56, 0x53, 0x83, 0xec, 4]).table(THUNK);
            code.put(&[0x8b, 0x74, 0x24, 16, 0x85, 0xf6, 0x7e, 17]);
            code.put(&[0x83, 0xec, 12, 0x56]).call_import("puts");
            code.put(&[0x83, 0xc4, 16, 0x83, 0xee, 1, 0x75, 0xef]);
            code.put(&[0x83, 0xc4, 4, 0x5b, 0x5e, 0xc3]);
        }),
    ]
}

/// An address as the CLI writes it, a number or `0x` and digits.
fn number(value: &Value) -> u64 {
    let digits = |text: &str| u64::from_str_radix(text.trim_start_matches("0x"), 16).ok();
    let number = value.as_u64().or_else(|| value.as_str().and_then(digits));
    number.unwrap_or_else(|| panic!("no address: {value}"))
}

struct Cli {
    scratch: fixtures::Scratch,
}

impl Cli {
    fn new(name: &str) -> Self {
        Self {
            scratch: fixtures::Scratch::new(&format!("i386-plt-{name}")),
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

    fn decompile(&self, input: &str, function: &str) -> Value {
        self.json(&["decompile", input, function])
    }

    fn text(&self, input: &str, function: &str) -> String {
        let reply = self.decompile(input, function);
        reply["pseudocode"]
            .as_str()
            .unwrap_or_else(|| panic!("no pseudocode: {reply}"))
            .to_owned()
    }

    /// The first page of the graph of a function.
    fn graph(&self, input: &str, address: u64) -> Value {
        let address = format!("0x{address:x}");
        let saved = self.json(&["analyze", input, "--address", &address]);
        let [binary, artifact] = ["binary_id", "artifact_id"].map(|key| saved[key].as_str());
        let (binary, artifact) = (binary.unwrap(), artifact.unwrap());
        self.json(&["read", binary, &address, "--artifact-id", artifact])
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
                let mut cells = row.split('\t');
                let address = number(&cells.next()?.into());
                let text = STANDARD.decode(cells.nth(1)?).ok()?;
                Some((address, String::from_utf8(text).unwrap().trim().to_owned()))
            })
            .collect()
    }
}

/// Every form of stub names its import at the call, in an image linked for
/// one address and in a position-independent one, with `endbr32` and
/// without, and shows whose it is itself.
#[test]
fn calls_of_import_stubs_have_the_names_of_the_imports() {
    let cli = Cli::new("names");
    for linkage in LINKAGES {
        for tracked in [false, true] {
            let what = format!("{linkage:?} {tracked}");
            let image = i386_elf::image(linkage, tracked, Starts::Both, &functions());
            let input = cli.write(&format!("{linkage:?}-{tracked}"), &image);
            let stops = cli.text(&input, "stops");
            let reads_itself = cli.text(&input, "reads_itself");
            for text in [&stops, &reads_itself] {
                for call in ["puts(", "abort("] {
                    assert_eq!(text.matches(call).count(), 1, "{what}: {text}");
                }
            }
            let unknown = cli.text(&input, "unknown");
            assert_eq!(unknown.matches("private_import(").count(), 1, "{unknown}");
            // What the call passes on the stack is not modeled, and `puts`
            // is not shown as if it were.
            assert!(!stops.contains("puts()"), "{what}: {stops}");
            for text in [&stops, &unknown] {
                assert!(!text.contains("sub_"), "{what}: {text}");
            }
            let stub = i386_elf::stub_address(linkage, "abort");
            let stub = cli.text(&input, &format!("0x{stub:x}"));
            // The stub of an image for any address reads EBX, which its text
            // says first.
            let mut notes = stub.lines().take_while(|line| line.starts_with("//"));
            assert!(notes.any(|line| line == "// name: abort"), "{what}: {stub}");
        }
    }
}

/// A path ends at a call of an import that does not return, at a call of a
/// function of the image that ends in one, and at a jump to another function,
/// with symbols, with an unwind table and with both. Without the table the
/// call of `local` needs its site to agree, across the space behind it.
/// Before, every one of these ran on into the next function.
#[test]
fn a_function_ends_at_a_call_that_does_not_return() {
    let cli = Cli::new("ends");
    for linkage in LINKAGES {
        for says in [Starts::Symbols, Starts::Unwind, Starts::Both] {
            let image = i386_elf::image(linkage, false, says, &functions());
            let input = cli.write(&format!("{linkage:?}-{says:?}"), &image);
            let addresses = i386_elf::addresses(linkage, &functions());
            for ((name, _), address) in functions().into_iter().zip(addresses) {
                let text = cli.text(&input, &format!("0x{address:x}"));
                let what = format!("{linkage:?} {says:?} {name}: {text}");
                // Only the functions that add it themselves show it.
                let own = name.starts_with("after") || name == "target";
                assert_eq!(shows(&text, MARK), own, "{what}");
                // `abort` does not come back to `dead`.
                assert_eq!(shows(&text, KEPT), name == "unknown", "{what}");
                if name == "guarded" {
                    // The call is proven, it does not just stand at the end:
                    // that would leave the graph partial. Between it and the
                    // next function are `lea esi, [esi]` and a NOP.
                    let graph = cli.graph(&input, u64::from(address));
                    assert_eq!(graph["status"], "complete", "{graph}");
                    let warnings = graph["warnings"].as_array().unwrap();
                    let mut warnings = warnings.iter().map(|warning| warning.as_str().unwrap());
                    assert!(
                        warnings.any(|warning| warning.starts_with("noreturn: ")),
                        "{graph}"
                    );
                }
            }
        }
    }
}

/// Only the relocation of the slot says whose a stub is. Where it does not,
/// the call has no name of an import and ends no path.
#[test]
fn an_unproven_stub_has_no_name_and_ends_no_path() {
    let cli = Cli::new("unproven");
    // Rows of 8 bytes, `puts` and then `abort`: slot, type, symbol.
    const ABORT: usize = REL_PLT + 8;
    type Edit = fn(&mut [u8]);
    let edits: [(Edit, [bool; 2]); 6] = [
        (|_| (), [true, true]),
        // The row of `puts` writes the slot of `abort` too.
        (|image| image[REL_PLT] += 4, [false, false]),
        // A type that binds no symbol, and a symbol row past the end.
        (|image| image[ABORT + 4] = RELATIVE, [true, false]),
        (|image| image[ABORT + 6] = 0x7f, [true, false]),
        // The slot outside the image.
        (|image| image[ABORT + 2] += 0x70, [true, false]),
        // The row says that the stub is `puts`: it is what the loader binds.
        (|image| image[ABORT + 5] = 1, [true, false]),
    ];
    for linkage in LINKAGES {
        for (which, (edit, [puts, abort])) in edits.into_iter().enumerate() {
            let mut image = i386_elf::image(linkage, false, Starts::Both, &functions());
            edit(&mut image);
            let input = cli.write(&format!("{linkage:?}-{which}"), &image);
            let what = format!("{linkage:?}, edit {which}");
            let stops = cli.text(&input, "stops");
            assert_eq!(stops.contains("puts("), puts, "{what}: {stops}");
            assert_eq!(stops.contains("abort("), abort, "{what}: {stops}");
            let dead = cli.text(&input, "dead");
            assert_eq!(dead.contains("abort("), abort, "{what}: {dead}");
            assert_eq!(shows(&dead, KEPT), !abort, "{what}: {dead}");
        }
    }
}

/// `callers` of an import finds the functions that call its stub, and
/// `find-function` the stub.
#[test]
fn the_index_has_the_names_of_the_stubs() {
    let cli = Cli::new("index");
    for linkage in LINKAGES {
        let image = i386_elf::image(linkage, false, Starts::Both, &functions());
        let input = cli.write(&format!("{linkage:?}"), &image);
        let callers = cli.json(&["callers", &input, "private_import"]);
        assert!(callers.to_string().contains("\"unknown\""), "{callers}");
        assert!(!callers.to_string().contains("\"stops\""), "{callers}");
        let found = cli.json(&["find-function", &input, "abort"]).to_string();
        let stub = format!("0x{:x}\"", i386_elf::stub_address(linkage, "abort"));
        assert!(found.contains(&stub), "{stub}: {found}");
    }
}

/// A sweep stores what the one-function command prints, also where a
/// function has an `if` or a loop.
#[test]
fn a_sweep_and_one_function_alone_show_the_same() {
    let cli = Cli::new("sweep");
    for linkage in LINKAGES {
        let image = i386_elf::image(linkage, false, Starts::Both, &functions());
        let input = cli.write(&format!("{linkage:?}"), &image);
        let swept = cli.exported(&input);
        for (name, _) in functions() {
            let text = cli.text(&input, name);
            let shown = |words: &[&str]| words.iter().any(|word| text.contains(word));
            match name {
                "guarded" => assert!(shown(&["if ("]), "{text}"),
                "counts" | "repeats" => assert!(shown(&["while (", "for ("]), "{text}"),
                _ => {}
            }
            assert!(
                swept.iter().any(|(_, swept)| swept == text.trim()),
                "{linkage:?} {name}: {text}"
            );
        }
    }
}

/// `call $+5` reads the address of the code behind it. No function starts
/// there: not in the graph, in the index or in a sweep, though nothing
/// behind it returns.
#[test]
fn a_call_of_the_next_instruction_starts_no_function() {
    let cli = Cli::new("own-address");
    for linkage in LINKAGES {
        let image = i386_elf::image(linkage, false, Starts::Both, &functions());
        let input = cli.write(&format!("{linkage:?}"), &image);
        let start = u64::from(i386_elf::addresses(linkage, &functions())[READS_ITSELF]);
        // push ebx; sub esp, 20; call +0
        let behind = start + 9;

        let graph = cli.graph(&input, start);
        let targets = graph["call_targets"].as_array().unwrap();
        let called: Vec<u64> = targets.iter().map(number).collect();
        let stubs = ["puts", "abort"].map(|name| u64::from(i386_elf::stub_address(linkage, name)));
        assert_eq!(called, stubs, "{linkage:?}: {graph}");

        let callees = cli.json(&["callees", &input, "reads_itself"]);
        let rows = callees["callees"].as_array().unwrap();
        assert_eq!(rows.len(), stubs.len(), "{linkage:?}: {callees}");

        let swept = cli.exported(&input);
        let listed = |address: u64| swept.iter().any(|row| row.0 == address);
        assert!(listed(start) && !listed(behind), "{linkage:?}");
    }
}

/// The common form: `call next; pop ebx; add ebx, imm32` gives `ebx` the
/// address of the global offset table. Graph and text go on behind it, and a
/// value made of that address is either the right one or not stated.
#[test]
fn code_goes_on_behind_a_call_that_reads_its_own_address() {
    const PAST: usize = 0x100;
    const CODE: [Function<'static>; 2] = [
        // push ebx; sub esp, 8; call +0; pop ebx; add ebx, imm32; call puts;
        // lea eax, [ebx+PAST]; add esp, 8; pop ebx; ret
        ("own_table", &|code| {
            code.put(&[0x53, 0x83, 0xec, 8]).own_table();
            code.call_import("puts").put(&[0x8d, 0x83]);
            code.put(&(PAST as u32).to_le_bytes());
            code.put(&[0x83, 0xc4, 8, 0x5b, 0xc3]);
        }),
        ("after_own_table", &marker),
    ];
    let cli = Cli::new("own-table");
    for linkage in LINKAGES {
        let image = i386_elf::image(linkage, false, Starts::Both, &CODE);
        let input = cli.write(&format!("{linkage:?}"), &image);
        let address = format!("0x{:x}", i386_elf::addresses(linkage, &CODE)[0]);
        let saved = cli.json(&["analyze", &input, "--address", &address]);
        assert_eq!(saved["instruction_count"], 10, "{linkage:?}: {saved}");

        let reply = cli.decompile(&input, "own_table");
        let text = reply["pseudocode"].as_str().unwrap();
        assert_eq!(text.matches("puts(").count(), 1, "{linkage:?}: {text}");
        assert!(!shows(text, MARK), "{linkage:?}: {text}");
        let value = i386_elf::address(linkage, i386_elf::GOT + PAST);
        if !shows(text, value) {
            assert!(text.contains("unknown"), "{linkage:?}: {text}");
            assert_eq!(reply["status"], "partial", "{linkage:?}: {reply}");
        }
    }
}

/// A function whose last instruction calls the one laid out right behind it
/// has the bytes of `call $+5` too. Where a symbol or an unwind row says that
/// a function starts there, the call is one.
#[test]
fn a_call_of_the_function_right_behind_stays_a_call() {
    const PAIR: [Function<'static>; 3] = [
        // push ebx; sub esp, 8; mov dword ptr [esp], 1; call dies
        ("last_call", &|code| {
            code.put(&[0x53, 0x83, 0xec, 8, 0xc7, 0x04, 0x24, 1, 0, 0, 0]);
            code.call(1);
        }),
        // push ebx; sub esp, 8; call abort
        ("dies", &|code| {
            code.put(&[0x53, 0x83, 0xec, 8]).table(2);
            code.call_import("abort");
        }),
        // mov ebx, [esp]; ret
        ("thunk", &|code| {
            code.put(&[0x8b, 0x1c, 0x24, 0xc3]);
        }),
    ];
    let cli = Cli::new("right-behind");
    for linkage in LINKAGES {
        for says in [Starts::Symbols, Starts::Unwind] {
            let what = format!("{linkage:?} {says:?}");
            let image = i386_elf::image(linkage, false, says, &PAIR);
            let call = i386_elf::TEXT + 11;
            assert_eq!(image[call..call + 5], [0xe8, 0, 0, 0, 0], "{what}");
            let input = cli.write(&format!("{linkage:?}-{says:?}"), &image);
            let addresses = i386_elf::addresses(linkage, &PAIR);
            let [caller, callee] = [0, 1].map(|number| format!("0x{:x}", addresses[number]));

            let text = cli.text(&input, &caller);
            let name = match says {
                Starts::Unwind => format!("sub_{:x}(", addresses[1]),
                _ => "dies(".to_owned(),
            };
            assert_eq!(text.matches(&name).count(), 1, "{what}: {text}");
            assert!(!text.contains("abort("), "{what}: {text}");
            let text = cli.text(&input, &callee);
            assert_eq!(text.matches("abort(").count(), 1, "{what}: {text}");

            // The code index has the call, and discovery the function.
            for (command, function, other) in
                [("callees", &caller, &callee), ("callers", &callee, &caller)]
            {
                let reply = cli.json(&[command, &input, function]);
                let rows = reply[command].as_array().unwrap();
                assert_eq!(rows.len(), 1, "{what}: {reply}");
                assert!(
                    rows[0].to_string().contains(other.as_str()),
                    "{what}: {reply}"
                );
            }
            let swept = cli.exported(&input);
            let start = u64::from(addresses[1]);
            assert!(swept.iter().any(|row| row.0 == start), "{what}");
        }
    }
}
