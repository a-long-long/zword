//! Intel HEX, S-record and UF2 files through the CLI. The files under
//! `tests/fixtures/firmware_records` were written by objcopy from ELF files of
//! the test folder; those are what the answers are compared with.

use std::{fs, path::PathBuf, process::Command};

use serde_json::{Value, json};

#[path = "common/ask_again.rs"]
mod ask_again;
#[path = "common/firmware_files.rs"]
mod firmware_files;
use ask_again::Answer as _;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("zword-records-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    /// The reply of a command on this folder's store, and whether it succeeded.
    fn ask(&self, args: &[&str]) -> (bool, Value) {
        let output = Command::new(env!("CARGO_BIN_EXE_zword"))
            .args(args)
            .arg("--store")
            .arg(self.0.join("store"))
            .env("ZWORD_STATE_DIR", self.0.join("state"))
            .answer()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        let reply = serde_json::from_str(text.trim()).unwrap_or_else(
            |_| json!({"message": format!("{text}{}", String::from_utf8_lossy(&output.stderr))}),
        );
        (output.status.success(), reply)
    }

    fn run(&self, args: &[&str]) -> Value {
        let (success, reply) = self.ask(args);
        assert!(success, "{args:?}: {reply}");
        reply
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) -> String {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The file-backed parts of the loadable segments of an ELF32 file.
fn loaded(elf: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let half = |at: usize| usize::from(u16::from_le_bytes(elf[at..at + 2].try_into().unwrap()));
    let word = |at: usize| u32::from_le_bytes(elf[at..at + 4].try_into().unwrap()) as usize;
    (0..half(44))
        .map(|index| word(28) + index * half(42))
        .filter(|&header| word(header) == 1 && word(header + 16) != 0)
        .map(|header| {
            let (offset, size) = (word(header + 4), word(header + 16));
            // objcopy goes by the load address.
            (
                word(header + 12) as u64,
                elf[offset..offset + size].to_vec(),
            )
        })
        .collect()
}

fn functions(scratch: &Scratch, target: &str) -> Vec<(String, String)> {
    let plan = scratch.run(&["sweep-prepare", target]);
    let sweep = plan["sweep_id"].as_str().unwrap();
    scratch.run(&["sweep-run", target, sweep, "--all", "--workers", "1"]);
    let listed = scratch.run(&["functions", target, "--limit", "100"]);
    let rows = listed["functions"]
        .as_array()
        .unwrap_or_else(|| panic!("{listed}"));
    let address = |row: &Value| match &row["address"] {
        Value::Number(number) => format!("0x{:x}", number.as_u64().unwrap()),
        text => text.as_str().unwrap().to_owned(),
    };
    rows.iter()
        .map(|row| (address(row), row["status"].as_str().unwrap().to_owned()))
        .collect()
}

#[test]
fn objcopy_files_hold_what_their_elf_file_loads() {
    let scratch = Scratch::new("objcopy");
    for (elf, files) in [
        (
            "cortex-m",
            &["cortex-m.hex", "cortex-m.srec", "cortex-m.s37"][..],
        ),
        (
            "cortex-a-vectors",
            &["cortex-a-vectors.hex", "cortex-a-vectors.srec"],
        ),
    ] {
        let elf = fs::read(format!("{FIXTURES}/arm32_modes/{elf}.elf")).unwrap();
        let entry = u32::from_le_bytes(elf[24..28].try_into().unwrap());
        let segments = loaded(&elf);
        for file in files {
            let path = format!("{FIXTURES}/firmware_records/{file}");
            // The sections alone are written, not the headers before them.
            let selected = scratch.run(&["firmware", "select", &path, "--arch", "arm"]);
            let recorded = &selected["firmware_file"]["entry_record"]["address"];
            assert_eq!(recorded, &json!(entry), "{file}");
            let id = selected["view"]["parent_binary_id"].as_str().unwrap();
            let held = scratch.0.join("store/objects").join(&id[..2]).join(id);
            let held = fs::read(held.join("input.bin")).unwrap();
            let ranges = selected["firmware_file"]["images"][0]["ranges"]
                .as_array()
                .unwrap();
            let (mut at, mut count) = (0, 0);
            for range in ranges {
                let size = range["size"].as_u64().unwrap() as usize;
                let start = range["address"].as_u64().unwrap();
                let (address, bytes) = segments
                    .iter()
                    .find(|(address, bytes)| {
                        (*address..address + bytes.len() as u64).contains(&start)
                    })
                    .unwrap_or_else(|| panic!("{file}: {start:#x} is not loaded"));
                let from = (start - address) as usize;
                assert_eq!(
                    held[at..at + size],
                    bytes[from..from + size],
                    "{file} {start:#x}"
                );
                at += size;
                count += 1;
            }
            assert!(count > 1 && at == held.len(), "{file}");
        }
    }
}

/// The file alone is enough where it begins with a Cortex-M vector table: each
/// command takes its path, and finds the functions of the ELF file.
#[test]
fn a_cortex_m_file_is_analyzed_by_its_path() {
    let scratch = Scratch::new("path");
    let elf = format!("{FIXTURES}/arm32_modes/cortex-m.elf");
    let expected = functions(&scratch, &elf);
    assert!(expected.len() >= 3, "{expected:?}");
    let text = |target: &str, address: &str| {
        let reply = scratch.run(&["decompile", target, address, "--assume-entry"]);
        reply["pseudocode"]
            .as_str()
            .unwrap_or_else(|| panic!("{reply}"))
            .to_owned()
    };
    for file in ["cortex-m.hex", "cortex-m.srec", "cortex-m.s37"] {
        let path = format!("{FIXTURES}/firmware_records/{file}");
        assert_eq!(functions(&scratch, &path), expected, "{file}");
        for (address, _) in &expected {
            assert_eq!(
                text(&path, address),
                text(&elf, address),
                "{file} {address}"
            );
        }
        let callers = scratch.run(&["callers", &path, "0x8000010", "--detail", "full"]);
        assert!(callers["input"]["firmware_file"].is_string(), "{callers}");

        let inspected = scratch.run(&["firmware", "inspect", &path]);
        assert_eq!(inspected["payload_kind"], "cortex_m");
        assert_eq!(inspected["processor"]["basis"], "inferred");
        assert_eq!(inspected["cortex_m"]["entry"], 0x0800_0010);
    }
    let path = format!("{FIXTURES}/firmware_records/cortex-m.hex");
    // The file's own ID is not the view's: the answer says what to pass.
    let imported = scratch.run(&["import", &path]);
    let id = imported["binary_id"].as_str().unwrap();
    let (_, reply) = scratch.ask(&["decompile", id, "0x8000010"]);
    let reply = reply.to_string();
    assert!(
        reply.contains("this is an Intel HEX file: pass its path instead"),
        "{reply}"
    );
}

#[test]
fn strings_and_references_are_found_in_every_range() {
    const BASE: u32 = 0x0800_0000;
    // ldr r0, [pc, #4]; bx lr; b .; b .; then the address of the text.
    let mut code: Vec<u8> = [0x2000_4000, BASE + 0x11, BASE + 0x15, BASE + 0x15]
        .iter()
        .flat_map(|word: &u32| word.to_le_bytes())
        .collect();
    code.extend([0x01, 0x48, 0x70, 0x47, 0xfe, 0xe7, 0xfe, 0xe7]);
    code.extend((BASE + 0x1_0000).to_le_bytes());
    let memory = [
        (BASE, &code[..]),
        (BASE + 0x1_0000, &b"firmware version 7\0"[..]),
    ];
    let scratch = Scratch::new("strings");
    let files = [
        (
            "a.txt",
            firmware_files::intel_hex(&memory, None).into_bytes(),
        ),
        ("b", firmware_files::s_records(3, &memory, 0).into_bytes()),
        ("c.bin", firmware_files::uf2(&memory, Some(0x5775_5a57))),
    ];
    for (name, bytes) in files {
        // The name says nothing.
        let path = scratch.write(name, bytes);
        let found = scratch.run(&["find-string", &path, "version 7"]);
        let found = found.to_string();
        assert!(
            found.contains("0x8010000") && found.contains("0x8000010"),
            "{found}"
        );
        let to = scratch.run(&["xrefs", &path, "0x8010000"]).to_string();
        assert!(to.contains("0x8000010"), "{to}");
    }
}

#[test]
fn what_is_wrong_or_missing_is_said() {
    let scratch = Scratch::new("said");
    let good = fs::read_to_string(format!("{FIXTURES}/firmware_records/cortex-m.hex")).unwrap();
    let damaged = scratch.write("damaged.hex", good.replacen(":10001000", ":10001100", 1));
    let (_, reply) = scratch.ask(&["decompile", &damaged, "0x8000010"]);
    assert!(
        reply.to_string().contains("line 3: the checksum is"),
        "{reply}"
    );
    let (success, reply) = scratch.ask(&["firmware", "inspect", &damaged]);
    assert!(
        !success && reply.to_string().contains("line 3: the checksum is"),
        "{reply}"
    );

    let avr = [0x0c, 0x94, 0x5c, 0x00].repeat(16);
    let avr = scratch.write("avr.hex", firmware_files::intel_hex(&[(0, &avr)], None));
    let (_, reply) = scratch.ask(&["decompile", &avr, "0x0"]);
    let reply = reply.to_string();
    assert!(reply.contains("it does not name its processor"), "{reply}");
    assert!(
        reply.contains("firmware select <file> --arch cortex-m, arm"),
        "{reply}"
    );
    let inspected = scratch.run(&["firmware", "inspect", &avr]);
    assert_eq!(inspected["status"], "unsupported");

    let esp = scratch.write(
        "esp.uf2",
        firmware_files::uf2(&[(0, &[7; 300])], Some(0x1c5f_21b0)),
    );
    let (_, reply) = scratch.ask(&["decompile", &esp, "0x0"]);
    assert!(
        reply.to_string().contains("it is for the chip ESP32"),
        "{reply}"
    );
}
