//! Library signatures through the `zword` CLI and the `zword-mcp` server:
//! a set is applied to a binary without symbols, its names show at read
//! time in other answers and resolve as names, and clearing removes them.
//!
//! The binary is `elf64_code`: `main` at 0x1000 calls a 24-byte function
//! at 0x1010 that no table names; the set describes that function as
//! `lib_mix` with its call field masked.

use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use serde_json::{Value, json};
use zword::libsig::format::{
    Arch, Mask, SetHeader, SigSet, Signature, apply_masks, masked_hash, write,
};

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "pe_import_fixture.rs"]
mod pe_imports;

#[path = "common/native_fixtures.rs"]
mod fixtures;

/// main: call 0x1010; ret; padding. lib_mix at 0x1010.
fn code() -> Vec<u8> {
    let mut code = vec![0xe8, 0x0b, 0, 0, 0, 0xc3];
    code.resize(0x10, 0xcc);
    code.extend_from_slice(&lib_mix());
    code
}

/// push rbx; mov eax, 0x12345678; imul eax, eax, 0x3b; xor eax, 0x55aa55aa;
/// mov ebx, eax; shr ebx, 7; add eax, ebx; pop rbx; ret
fn lib_mix() -> Vec<u8> {
    vec![
        0x53, 0xb8, 0x78, 0x56, 0x34, 0x12, 0x6b, 0xc0, 0x3b, 0x35, 0xaa, 0x55, 0xaa, 0x55, 0x89,
        0xc3, 0xc1, 0xeb, 0x07, 0x01, 0xd8, 0x5b, 0xc3,
    ]
}

fn set() -> SigSet {
    let body = lib_mix();
    // The immediate of the mov is "relocated": masked.
    let masks = vec![Mask {
        offset: 2,
        bits: vec![0; 4],
    }];
    SigSet {
        header: SetHeader {
            name: "libdemo".into(),
            version: "1.0".into(),
            arch: Some(Arch::X86_64),
            object_format: "elf".into(),
            source: "test".into(),
            source_sha256: "0".repeat(64),
            generator: "test".into(),
            ..SetHeader::default()
        },
        signatures: vec![Signature {
            name: "lib_mix".into(),
            aliases: vec!["__lib_mix".into()],
            len: body.len() as u32,
            hash: masked_hash(&body, &masks),
            prefix: apply_masks(&body, &masks),
            masks,
            refs: Vec::new(),
            member: "mix.o".into(),
        }],
    }
}

fn zword(store: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .arg("--store")
        .arg(store)
        .answer()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{args:?} failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("{args:?} printed invalid JSON ({error}): {stdout}"))
}

fn inputs(directory: &Path) -> (PathBuf, PathBuf) {
    std::fs::create_dir_all(directory).unwrap();
    let binary = directory.join("stripped.elf");
    std::fs::write(&binary, fixtures::elf64_code(&code())).unwrap();
    let set_file = directory.join("demo.zls");
    std::fs::write(&set_file, write(&set())).unwrap();
    (binary, set_file)
}

#[test]
fn applied_signatures_name_functions_in_later_answers() {
    let scratch = fixtures::Scratch::new("libsig-cli");
    let store = scratch.0.join("store");
    let (binary, set_file) = inputs(&scratch.0.join("inputs"));
    let binary = binary.to_str().unwrap();

    let before = zword(&store, &["decompile", binary, "0x1000"]);
    let id = before["binary_id"].as_str().unwrap().to_owned();
    let before_text = before["pseudocode"].as_str().unwrap().to_owned();
    assert!(before_text.contains("sub_1010"), "{before}");
    assert!(before.get("library_signatures").is_none(), "{before}");
    let matches = zword(&store, &["libsig-matches", &id]);
    assert_eq!(matches["status"], "not_applied", "{matches}");

    let applied = zword(
        &store,
        &[
            "libsig-apply",
            &id,
            "--set-file",
            set_file.to_str().unwrap(),
            "--no-build-system",
        ],
    );
    assert_eq!(applied["revision"], 1, "{applied}");
    assert_eq!(applied["counts"]["shown"], 1, "{applied}");
    assert_eq!(applied["shown"][0]["name"], "lib_mix", "{applied}");
    assert_eq!(
        applied["shown"][0]["name_inferred_from"],
        "library_signature"
    );

    // decompile prints the library name for the placeholder.
    let after = zword(&store, &["decompile", &id, "0x1000"]);
    let text = after["pseudocode"].as_str().unwrap();
    assert!(text.contains("lib_mix"), "{after}");
    assert!(!text.contains("sub_1010"), "{after}");
    assert_eq!(
        after["library_signatures"]["substitutions"][0]["was"],
        "sub_1010"
    );
    // Lines are not added or removed.
    assert_eq!(text.lines().count(), before_text.lines().count());

    // The name resolves, and find_function lists it.
    let by_name = zword(&store, &["decompile", &id, "lib_mix"]);
    assert_eq!(by_name["library_match"]["address"], "0x1010", "{by_name}");
    assert!(
        by_name["library_match"].get("library_match").is_none(),
        "{by_name}"
    );
    let alias = zword(&store, &["callers", &id, "__lib_mix"]);
    assert_eq!(alias["library_match"]["address"], "0x1010", "{alias}");
    let found = zword(&store, &["find-function", &id, "lib_mix"]);
    assert_eq!(
        found["signature_matches"]["rows"][0]["address"], "0x1010",
        "{found}"
    );
    // The brief answer points at the library-signature match.
    assert!(
        found["note"]
            .as_str()
            .is_some_and(|note| note.contains("signature_matches")),
        "{found}"
    );
    assert!(
        found["signature_matches"]["rows"][0]
            .get("library_match")
            .is_none(),
        "{found}"
    );
    let at = zword(&store, &["function-at", &id, "0x1012"]);
    assert!(at.to_string().contains("\"library_match\""), "{at}");

    // Without annotations the answer is zword's own.
    let raw = zword(&store, &["decompile", &id, "0x1000", "--no-annotations"]);
    assert_eq!(raw["pseudocode"].as_str().unwrap(), before_text);

    let listed = zword(
        &store,
        &["libsig-matches", &id, "--min-confidence", "medium"],
    );
    assert_eq!(listed["total"], 1, "{listed}");
    assert_eq!(listed["rows"][0]["aliases"][0], "__lib_mix");
    assert_eq!(listed["rows"][0]["set"], "libdemo");

    // Clearing removes the names; the revision moves on.
    let cleared = zword(&store, &["libsig-apply", &id, "--clear"]);
    assert_eq!(cleared["revision"], 2, "{cleared}");
    let after_clear = zword(&store, &["decompile", &id, "0x1000"]);
    assert_eq!(after_clear["pseudocode"].as_str().unwrap(), before_text);
    assert!(after_clear.get("library_signatures").is_none());
}

/// Library functions that differ only in the import they call, as objects of
/// a COFF library name it, against an image whose tables name the slots.
#[test]
fn a_call_through_an_import_slot_confirms_the_function() {
    use pe_imports::{Body, Import, Library, image, kernel32};
    use zword::libsig::format::{RefKind, Reference};

    let scratch = fixtures::Scratch::new("libsig-pe-slots");
    let store = scratch.0.join("store");
    let library = |name: &str, delay, import| Library {
        name: name.to_owned(),
        delay,
        imports: vec![import],
    };
    let libraries = [
        kernel32(),
        library("other.dll", false, Import::Name("Beep".to_owned())),
        library("ordinal.dll", false, Import::Ordinal(7)),
        library("late.dll", true, Import::Name("Late".to_owned())),
    ];
    // One function for each import: Sleep, ExitProcess, Beep, number 7, Late.
    let functions: Vec<_> = (0..5).map(|import| (Body::Call, import)).collect();
    let made = image(true, &libraries, &functions);
    let binary = scratch.0.join("imports.exe");
    std::fs::write(&binary, &made.bytes).unwrap();

    // sub rsp, 0x28; mov ecx, 1; call [slot]; add rsp, 0x28; ret
    let mut body = vec![0x48, 0x83, 0xec, 0x28, 0xb9, 1, 0, 0, 0, 0xff, 0x15];
    body.extend_from_slice(&[0, 0, 0, 0, 0x48, 0x83, 0xc4, 0x28, 0xc3]);
    let masks = vec![Mask {
        offset: 11,
        bits: vec![0; 4],
    }];
    let calls = |name: &str, import: &str| Signature {
        name: name.into(),
        aliases: Vec::new(),
        len: body.len() as u32,
        hash: masked_hash(&body, &masks),
        prefix: apply_masks(&body, &masks),
        masks: masks.clone(),
        refs: vec![Reference {
            offset: 11,
            kind: RefKind::Data,
            adjust: 4,
            target: format!("__imp_{import}").into_bytes(),
        }],
        member: "calls.obj".into(),
    };
    let mut set = set();
    set.header.object_format = "coff".into();
    set.signatures = vec![
        calls("waits", "Sleep"),
        calls("ends", "ExitProcess"),
        calls("comes_late", "Late"),
    ];
    let set_file = scratch.0.join("calls.zls");
    std::fs::write(&set_file, write(&set)).unwrap();

    let applied = zword(
        &store,
        &[
            "libsig-apply",
            binary.to_str().unwrap(),
            "--set-file",
            set_file.to_str().unwrap(),
            "--no-build-system",
        ],
    );
    // The functions are too small for a match to be shown as their name.
    assert_eq!(applied["counts"]["matched_low"], 3, "{applied}");
    let id = applied["binary_id"].as_str().unwrap();
    let rows = zword(&store, &["libsig-matches", id, "--limit", "20"]);
    let row = |function: usize| {
        let address = format!("0x{:x}", made.functions[function]);
        rows["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["address"] == address.as_str())
            .unwrap_or_else(|| panic!("no row of {address}: {rows}"))
            .clone()
    };
    for (function, name) in [(0, "waits"), (1, "ends"), (4, "comes_late")] {
        let row = row(function);
        assert_eq!(row["name"], name, "{row}");
        assert_eq!(row["references"]["confirmed"], 1, "{row}");
    }
    // Another import contradicts all three; a number decides nothing.
    assert_eq!(row(2)["status"], "rejected", "{rows}");
    assert_eq!(row(3)["status"], "ambiguous", "{rows}");
}

#[test]
fn a_damaged_applied_revision_is_reported_not_shown() {
    let scratch = fixtures::Scratch::new("libsig-damaged");
    let store = scratch.0.join("store");
    let (binary, set_file) = inputs(&scratch.0.join("inputs"));
    let before = zword(&store, &["decompile", binary.to_str().unwrap(), "0x1000"]);
    let id = before["binary_id"].as_str().unwrap().to_owned();
    zword(
        &store,
        &[
            "libsig-apply",
            &id,
            "--set-file",
            set_file.to_str().unwrap(),
            "--no-build-system",
        ],
    );
    let revision = store
        .join("objects")
        .join(&id[..2])
        .join(&id)
        .join("libsig")
        .join("v1")
        .join("rev-1.json");
    let mut bytes = std::fs::read(&revision).unwrap();
    bytes[5] ^= 1;
    std::fs::write(&revision, bytes).unwrap();
    let after = zword(&store, &["decompile", &id, "0x1000"]);
    assert_eq!(after["library_signatures"]["status"], "failed", "{after}");
    assert_eq!(
        after["pseudocode"].as_str().unwrap(),
        before["pseudocode"].as_str().unwrap()
    );
}

#[test]
fn the_generator_reads_objects_and_refuses_damaged_input() {
    let scratch = fixtures::Scratch::new("libsig-build");
    let store = scratch.0.join("store");
    std::fs::create_dir_all(&scratch.0).unwrap();
    let object = scratch.0.join("object.o");
    std::fs::write(&object, fixtures::elf64_relocatable()).unwrap();
    let built = zword(&store, &["libsig-build", object.to_str().unwrap()]);
    assert_eq!(built["status"], "complete", "{built}");
    let junk = scratch.0.join("junk.a");
    std::fs::write(&junk, b"!<arch>\nthis is not a member header").unwrap();
    let built = zword(&store, &["libsig-build", junk.to_str().unwrap()]);
    let row = &built["sets"][0];
    assert!(
        row["status"] == "failed" || row["status"] == "unsupported",
        "{built}"
    );
    let listed = zword(&store, &["libsig-build", "--list"]);
    assert!(listed["sets"].is_array(), "{listed}");
}

/// A newline-delimited JSON-RPC session with a `zword-mcp` child.
struct Server {
    child: std::process::Child,
    reader: BufReader<std::process::ChildStdout>,
    next: u64,
}

impl Server {
    fn start(store: &Path, import_root: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_zword-mcp"))
            .args(
                std::env::var("ZWORD_TEST_MCP_ARGS")
                    .unwrap_or_default()
                    .split_whitespace(),
            )
            .arg("--store")
            .arg(store)
            .arg("--import-root")
            .arg(import_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("starting zword-mcp");
        let reader = BufReader::new(child.stdout.take().unwrap());
        let mut server = Self {
            child,
            reader,
            next: 0,
        };
        server.request(
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "libsig-test", "version": "1"},
            }),
        );
        server.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        server
    }

    fn send(&mut self, message: &Value) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{message}").unwrap();
        stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let id = self.next;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let mut line = String::new();
            assert!(
                self.reader.read_line(&mut line).unwrap() > 0,
                "server closed stdout"
            );
            let Ok(message) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if message["id"] == id {
                assert!(message.get("error").is_none(), "{message}");
                return message["result"].clone();
            }
        }
    }

    /// The JSON answer of a tool call, which is repeated as it is while the
    /// reply says that its budget ended.
    fn call(&mut self, tool: &str, arguments: Value) -> Value {
        let asking = ask_again::Asking::new();
        loop {
            let result = self.request("tools/call", json!({"name": tool, "arguments": arguments}));
            assert_eq!(result["isError"], false, "{tool}: {result}");
            let text = result["content"][0]["text"].as_str().unwrap();
            let reply = serde_json::from_str(text).unwrap();
            if asking.again(&reply).is_none() {
                return reply;
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn the_mcp_tools_apply_list_and_show_signatures() {
    let scratch = fixtures::Scratch::new("libsig-mcp");
    let store = scratch.0.join("store");
    let inputs_dir = scratch.0.join("inputs");
    inputs(&inputs_dir);
    zword::libsig::stored::save_set(&store, &set()).unwrap();
    let mut server = Server::start(&store, &inputs_dir);
    let before = server.call(
        "decompile",
        json!({"path": "stripped.elf", "address": "0x1000"}),
    );
    let id = before["binary_id"].as_str().unwrap().to_owned();
    // A cached answer by ID before the apply.
    let cached = server.call("decompile", json!({"binary_id": id, "address": "0x1000"}));
    assert!(cached["pseudocode"].as_str().unwrap().contains("sub_1010"));

    let none = server.call("signature_matches", json!({"binary_id": id}));
    assert_eq!(none["status"], "not_applied");
    let applied = server.call(
        "apply_signatures",
        json!({"binary_id": id, "build_system_sets": false}),
    );
    assert_eq!(applied["counts"]["shown"], 1, "{applied}");
    assert_eq!(applied["sets"][0]["name"], "libdemo");

    // The new revision is a new answer, not the cached one.
    let after = server.call("decompile", json!({"binary_id": id, "address": "0x1000"}));
    assert!(
        after["pseudocode"].as_str().unwrap().contains("lib_mix"),
        "{after}"
    );
    let listed = server.call(
        "signature_matches",
        json!({"binary_id": id, "status": "matched", "limit": 1}),
    );
    assert_eq!(listed["rows"][0]["name"], "lib_mix", "{listed}");
    assert_eq!(listed["next_offset"], Value::Null);
    let callers = server.call("callers", json!({"binary_id": id, "name": "lib_mix"}));
    assert_eq!(callers["library_match"]["address"], "0x1010", "{callers}");

    // A bad filter is refused with a message.
    let result = server.request(
        "tools/call",
        json!({"name": "signature_matches", "arguments": {"binary_id": id, "status": "maybe"}}),
    );
    assert_eq!(result["isError"], true, "{result}");
}
