//! Saved annotations through the `zword` CLI and the `zword-mcp` server:
//! set, show at read time, list, export and import, and concurrent writers
//! in separate processes on one store.
//!
//! Addresses are the literals documented in `common/onecall_fixtures.rs`:
//! `main` at 0x400100 calls `helper` at 0x400110 from 0x400107 and
//! addresses the string at 0x600200.

use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;
#[path = "common/onecall_fixtures.rs"]
mod onecall_fixtures;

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

fn fixture(directory: &Path) -> std::path::PathBuf {
    std::fs::create_dir_all(directory).unwrap();
    let path = directory.join("fixture.elf");
    std::fs::write(&path, onecall_fixtures::elf(fixtures::elf64())).unwrap();
    path
}

#[test]
fn annotations_are_saved_shown_listed_exported_and_imported() {
    let scratch = fixtures::Scratch::new("annotations-cli");
    let store = scratch.0.join("store");
    let path = fixture(&scratch.0.join("inputs"));
    let path = path.to_str().unwrap();

    let before = zword(&store, &["decompile", path, "main"]);
    let id = before["binary_id"].as_str().unwrap().to_owned();
    let before = zword(&store, &["decompile", &id, "main"]);
    assert!(before.get("annotations").is_none(), "{before}");
    let callees_before = zword(&store, &["callees", &id, "main"]);

    let edits = json!([
        {"kind": "function_name", "address": "0x400110", "value": "do_work"},
        {"kind": "function_comment", "address": "0x400100", "value": "entry of the program"},
        {"kind": "address_comment", "address": "0x400107", "value": "calls the worker"},
        {"kind": "global_name", "address": "0x600200", "value": "g_greeting"},
        {"kind": "note", "key": "conclusions", "value": "a greeting printer"},
        {"kind": "tag", "key": "reviewed"},
    ]);
    let applied = zword(
        &store,
        &[
            "annotate",
            &id,
            "--edits",
            &edits.to_string(),
            "--author",
            "tester",
        ],
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    assert_eq!(applied["revision"], 1);
    assert_eq!(applied["outcomes"]["created"], 6);

    // A bad batch applies nothing and names the bad edit.
    let bad = json!([
        {"kind": "function_name", "address": "0x400100", "value": "fine_name"},
        {"kind": "function_name", "address": "0x400130", "value": "sub_400130"},
    ]);
    let rejected = zword(&store, &["annotate", &id, "--edits", &bad.to_string()]);
    assert_eq!(rejected["status"], "rejected", "{rejected}");
    assert_eq!(rejected["errors"][0]["index"], 1);
    assert_eq!(rejected["revision"], 1);

    // Variable names are checked against the pseudocode.
    let variable = zword(
        &store,
        &[
            "annotate",
            &id,
            "--kind",
            "variable_name",
            "--address",
            "0x400100",
            "--variable",
            "no_such_variable",
            "--value",
            "count",
        ],
    );
    assert_eq!(variable["status"], "rejected", "{variable}");
    assert!(
        variable["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("not a parameter or local"),
        "{variable}"
    );

    let after = zword(&store, &["decompile", &id, "main"]);
    let text = after["pseudocode"].as_str().unwrap();
    assert!(text.contains("do_work"), "{text}");
    assert!(text.contains("// calls the worker"), "{text}");
    assert_eq!(after["annotations"]["applied"], true, "{after}");
    assert_eq!(after["annotations"]["revision"], 1);
    assert_eq!(
        after["annotations"]["function"]["comment"],
        "entry of the program"
    );
    // The stored text is unchanged and available on request.
    let plain = zword(&store, &["decompile", &id, "main", "--no-annotations"]);
    assert_eq!(plain, before);
    let callees_plain = zword(&store, &["callees", &id, "main", "--no-annotations"]);
    assert_eq!(callees_plain, callees_before);

    // Rows name the annotated function beside its observed name.
    let callees = zword(&store, &["callees", &id, "main"]);
    let rows = callees["callees"].as_array().unwrap();
    let worker = rows
        .iter()
        .find(|row| row["address"] == "0x400110")
        .unwrap_or_else(|| panic!("{callees}"));
    assert_eq!(worker["annotation"]["name"], "do_work", "{worker}");
    assert_eq!(worker["name"], "helper", "{worker}");

    // find-function finds the annotated name; decompile accepts it.
    let found = zword(&store, &["find-function", &id, "do_work"]);
    assert_eq!(
        found["annotated_matches"]["rows"][0]["address"], "0x400110",
        "{found}"
    );
    // The index names nothing, and the brief answer says where the hit is
    // instead of reading as "nothing found".
    assert_eq!(found["total"], 0, "{found}");
    assert!(
        found["note"]
            .as_str()
            .is_some_and(|note| note.contains("annotated_matches")),
        "{found}"
    );
    assert_eq!(found["annotated_matches"]["total"], 1, "{found}");
    let by_name = zword(&store, &["decompile", &id, "do_work"]);
    assert_eq!(by_name["address"], "0x400110", "{by_name}");
    assert_eq!(by_name["annotation_match"]["name"], "do_work", "{by_name}");

    // Listing, filters and history.
    let listed = zword(&store, &["annotations", &id]);
    assert_eq!(listed["total"], 6, "{listed}");
    assert_eq!(listed["entries"][0]["by"], "user");
    assert_eq!(listed["entries"][0]["author"], "tester");
    let names = zword(&store, &["annotations", &id, "--kind", "function_name"]);
    assert_eq!(names["total"], 1);
    let renamed = zword(
        &store,
        &[
            "annotate",
            &id,
            "--kind",
            "function_name",
            "--address",
            "0x400110",
            "--value",
            "worker",
            "--by",
            "agent",
        ],
    );
    assert_eq!(
        renamed["edits"][0]["previous"]["value"], "do_work",
        "{renamed}"
    );
    let history = zword(
        &store,
        &[
            "annotations",
            &id,
            "--history",
            "--kind",
            "function_name",
            "--address",
            "0x400110",
        ],
    );
    assert_eq!(history["status"], "complete", "{history}");
    let values: Vec<&Value> = history["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| &row["value"])
        .collect();
    assert_eq!(values, [&json!("worker"), &json!("do_work")]);

    // Export, then import into another store that holds the same binary.
    let document = scratch.0.join("annotations.json");
    let exported = zword(
        &store,
        &[
            "annotations-export",
            &id,
            "--out",
            document.to_str().unwrap(),
        ],
    );
    assert_eq!(exported["entry_count"], 6, "{exported}");
    let other = scratch.0.join("other");
    zword(&other, &["import", path]);
    let imported = zword(
        &other,
        &["annotations-import", &id, document.to_str().unwrap()],
    );
    assert_eq!(imported["status"], "applied", "{imported}");
    let copy = zword(&other, &["annotations-export", &id]);
    let original = zword(&store, &["annotations-export", &id]);
    assert_eq!(statements(&copy), statements(&original));
    // A replace with a smaller document removes the rest.
    let mut smaller: Value = serde_json::from_slice(&std::fs::read(&document).unwrap()).unwrap();
    smaller["entries"].as_array_mut().unwrap().truncate(2);
    std::fs::write(&document, smaller.to_string()).unwrap();
    let replaced = zword(
        &other,
        &[
            "annotations-import",
            &id,
            document.to_str().unwrap(),
            "--replace",
        ],
    );
    assert_eq!(replaced["outcomes"]["removed"], 4, "{replaced}");
    assert_eq!(zword(&other, &["annotations", &id])["total"], 2);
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
                "clientInfo": {"name": "annotations-test", "version": "1"},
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
    /// reply says that its budget ended, or one of the decompilations
    /// attached to it does: each has a budget of its own to run out of.
    fn call(&mut self, tool: &str, arguments: Value) -> Value {
        let asking = ask_again::Asking::new();
        loop {
            let result = self.request("tools/call", json!({"name": tool, "arguments": arguments}));
            assert_eq!(result["isError"], false, "{tool}: {result}");
            let text = result["content"][0]["text"].as_str().unwrap();
            let reply: Value = serde_json::from_str(text).unwrap();
            let attached = reply["decompiled"].as_array().into_iter().flatten();
            let mut answers = std::iter::once(&reply).chain(attached);
            if !answers.any(|answer| asking.again(answer).is_some()) {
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
fn concurrent_servers_share_one_annotation_set() {
    let scratch = fixtures::Scratch::new("annotations-mcp");
    let store = scratch.0.join("store");
    let inputs = scratch.0.join("inputs");
    fixture(&inputs);
    let mut first = Server::start(&store, &inputs);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = std::fs::metadata(&store).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "MCP store root is not owner-only");
    }
    let before = first.call("decompile", json!({"path": "fixture.elf", "name": "main"}));
    let id = before["binary_id"].as_str().unwrap().to_owned();
    let before = first.call("decompile", json!({"binary_id": id, "name": "main"}));

    // Two server processes write at once; no batch is lost.
    let writers: Vec<_> = (0..2)
        .map(|writer| {
            let (store, inputs, id) = (store.clone(), inputs.clone(), id.clone());
            std::thread::spawn(move || {
                let mut server = Server::start(&store, &inputs);
                for step in 0..15 {
                    let answer = server.call(
                        "annotate",
                        json!({
                            "binary_id": id,
                            "edits": [{"kind": "note", "key": format!("w{writer}-{step}"), "value": "x"}],
                        }),
                    );
                    assert_eq!(answer["status"], "applied", "{answer}");
                }
            })
        })
        .collect();
    let applied = first.call(
        "annotate",
        json!({
            "binary_id": id,
            "edits": [{"kind": "function_name", "address": "0x400110", "value": "do_work"}],
            "author": "first",
        }),
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    for writer in writers {
        writer.join().unwrap();
    }
    let listed = first.call("annotations", json!({"binary_id": id, "kind": "note"}));
    assert_eq!(listed["total"], 30, "{listed}");
    assert_eq!(listed["revision"], 31);
    assert_eq!(listed["entries"][0]["by"], "agent");

    // The server that answered before shows the new name now (its cached
    // answer is keyed by the annotation revision), and not on request.
    let after = first.call("decompile", json!({"binary_id": id, "name": "main"}));
    assert!(
        after["pseudocode"].as_str().unwrap().contains("do_work"),
        "{after}"
    );
    let plain = first.call(
        "decompile",
        json!({"binary_id": id, "name": "main", "annotations": false}),
    );
    assert_eq!(plain["pseudocode"], before["pseudocode"]);
    assert!(plain.get("annotations").is_none());
    let found = first.call("find_function", json!({"binary_id": id, "name": "do_work"}));
    assert_eq!(found["annotated_matches"]["total"], 1, "{found}");
    let listed = first.call("list_functions", json!({"binary_id": id}));
    assert!(
        listed["functions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["annotation"]["name"] == "do_work"),
        "{listed}"
    );

    // Export from one server, import into a new store through another.
    let document = first.call("export_annotations", json!({"binary_id": id}));
    assert_eq!(document["entry_count"], 31, "{document}");
    let other = scratch.0.join("other");
    let mut second = Server::start(&other, &inputs);
    second.call("decompile", json!({"path": "fixture.elf", "name": "main"}));
    let imported = second.call(
        "import_annotations",
        json!({"binary_id": id, "document": document}),
    );
    assert_eq!(imported["status"], "applied", "{imported}");
    let again = second.call("export_annotations", json!({"binary_id": id}));
    assert_eq!(statements(&again), statements(&document));
}

/// The entries of an exported document without `revision`, which counts
/// the revisions of the store that exported it.
fn statements(document: &Value) -> Vec<Value> {
    document["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let mut entry = entry.clone();
            entry.as_object_mut().unwrap().remove("revision");
            entry
        })
        .collect()
}

/// A rename shows in the printed signature at read time, beside the stored
/// line, without decompiling again: `lines[].text` stays the stored text,
/// `annotated_text` carries the current names, and the stored and pinned
/// rows are unchanged.
#[test]
fn a_rename_shows_in_the_signature_of_compact_evidence_rows() {
    let scratch = fixtures::Scratch::new("annotations-signature");
    let store = scratch.0.join("store");
    let inputs = scratch.0.join("inputs");
    fixture(&inputs);
    let mut server = Server::start(&store, &inputs);
    let imported = server.call(
        "decompile",
        json!({"path": "fixture.elf", "name": "helper"}),
    );
    let id = imported["binary_id"].as_str().unwrap().to_owned();
    // The arguments the desktop GUI sends.
    let gui = |address: &str| {
        json!({
            "binary_id": id, "address": address, "compact_evidence": true, "detail": "full",
            "max_bytes": 262144, "max_reply_bytes": 1572864,
        })
    };
    let before = server.call("decompile", gui("0x400110"));
    let caller_before = server.call("decompile", gui("0x400100"));
    let artifact = before["decompilation"]["artifact_id"].clone();
    let pinned = json!({"binary_id": id, "address": "0x400110", "artifact_id": artifact});
    let pinned_before = server.call("read_decompilation", pinned.clone());
    let header = |answer: &Value| -> (usize, Value) {
        let rows = answer["lines"].as_array().unwrap();
        let index = rows
            .iter()
            .position(|row| row["text"].as_str().unwrap().ends_with(") {"))
            .unwrap_or_else(|| panic!("no signature line: {answer}"));
        (index, rows[index].clone())
    };
    let (at, signature) = header(&before);
    let stored = signature["text"].as_str().unwrap().to_owned();
    // The name the stored signature prints (a symbol of the fixture).
    let name = stored[..stored.find('(').unwrap()]
        .rsplit(' ')
        .next()
        .unwrap()
        .to_owned();
    assert!(!name.is_empty(), "{signature}");
    assert!(signature.get("annotated_text").is_none(), "{signature}");

    let renamed = server.call(
        "annotate",
        json!({
            "binary_id": id,
            "edits": [{"kind": "function_name", "address": "0x400110", "value": "parse_header"}],
        }),
    );
    assert_eq!(renamed["status"], "applied", "{renamed}");
    let after = server.call("decompile", gui("0x400110"));
    // Same stored decompilation: nothing was decompiled again.
    assert_eq!(after["decompilation"]["artifact_id"], artifact);
    let (same_at, row) = header(&after);
    assert_eq!(same_at, at);
    assert_eq!(row["text"], signature["text"], "the stored line is kept");
    assert_eq!(
        row["annotated_text"],
        stored.replacen(&format!(" {name}("), " parse_header(", 1)
    );
    assert_eq!(after["annotations"]["function"]["name"], "parse_header");
    // Every row keeps its stored text; only the signature's shown text
    // changed. (A cited instruction at the renamed address gets an
    // `annotation` object beside its observed bytes.)
    let rows = after["lines"].as_array().unwrap();
    assert_eq!(rows.len(), before["lines"].as_array().unwrap().len());
    for (index, (old, new)) in before["lines"]
        .as_array()
        .unwrap()
        .iter()
        .zip(rows)
        .enumerate()
    {
        assert_eq!(old["text"], new["text"], "line {index}");
        if index != at {
            assert!(new.get("annotated_text").is_none(), "line {index}: {new}");
        }
    }
    // A caller's call line shows the new name the same way.
    let caller = server.call("decompile", gui("0x400100"));
    let shown: Vec<&Value> = caller["lines"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row.get("annotated_text"))
        .collect();
    assert!(
        shown
            .iter()
            .any(|text| text.as_str().unwrap().contains("parse_header(")),
        "{caller}"
    );
    // Without annotations, and through the pin, the answers are the ones
    // from before the rename.
    let mut plain_args = gui("0x400110");
    plain_args["annotations"] = json!(false);
    let plain = server.call("decompile", plain_args);
    assert_eq!(plain["lines"], before["lines"]);
    let mut caller_args = gui("0x400100");
    caller_args["annotations"] = json!(false);
    assert_eq!(
        server.call("decompile", caller_args)["lines"],
        caller_before["lines"]
    );
    // The pinned rows are the stored rows. (Once the binary has annotations
    // the answer also carries the untrusted_text notice.)
    let pinned_after = server.call("read_decompilation", pinned);
    assert_eq!(pinned_after["lines"], pinned_before["lines"]);
    assert_eq!(pinned_after["artifact_id"], pinned_before["artifact_id"]);
}

/// The GUI's bookmarks are `note` entries keyed `bookmark.0x<address>`;
/// `key_prefix` lists only them, in key order and paged like any listing.
#[test]
fn bookmark_notes_list_by_key_prefix() {
    let scratch = fixtures::Scratch::new("annotations-prefix");
    let store = scratch.0.join("store");
    let inputs = scratch.0.join("inputs");
    fixture(&inputs);
    let mut server = Server::start(&store, &inputs);
    let imported = server.call("decompile", json!({"path": "fixture.elf", "name": "main"}));
    let id = imported["binary_id"].as_str().unwrap().to_owned();
    let applied = server.call(
        "annotate",
        json!({
            "binary_id": id,
            "edits": [
                {"kind": "note", "key": "bookmark.0x400110", "value": "helper"},
                {"kind": "note", "key": "bookmark.0x400100", "value": "entry"},
                {"kind": "note", "key": "bookmarks", "value": "not a bookmark"},
                {"kind": "note", "key": "conclusions", "value": "bookmark.0x1 in a value"},
                {"kind": "address_comment", "address": "0x400107", "value": "bookmark."},
            ],
        }),
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    let first = server.call(
        "annotations",
        json!({"binary_id": id, "kind": "note", "key_prefix": "bookmark.", "limit": 1}),
    );
    assert_eq!(first["key_prefix"], "bookmark.");
    assert_eq!(first["total"], 2, "{first}");
    assert_eq!(first["next_offset"], 1);
    assert_eq!(first["entries"][0]["key"], "bookmark.0x400100");
    let second = server.call(
        "annotations",
        json!({"binary_id": id, "kind": "note", "key_prefix": "bookmark.", "offset": 1}),
    );
    assert_eq!(second["entries"][0]["key"], "bookmark.0x400110");
    assert!(second["next_offset"].is_null(), "{second}");
    // Answers without the filter keep their shape.
    let all = server.call("annotations", json!({"binary_id": id}));
    assert_eq!(all["total"], 5, "{all}");
    assert!(all.get("key_prefix").is_none());
    // An empty prefix is refused, not read as "every key".
    let refused = server.request(
        "tools/call",
        json!({"name": "annotations", "arguments": {"binary_id": id, "key_prefix": ""}}),
    );
    assert_eq!(refused["isError"], true, "{refused}");
    drop(server);

    let cli = zword(
        &store,
        &[
            "annotations",
            &id,
            "--key-prefix",
            "bookmark.",
            "--kind",
            "note",
        ],
    );
    assert_eq!(cli["total"], 2, "{cli}");
}

/// `list_functions` with `name_sources` gives each row the name a reader
/// sees and where it comes from; without it the rows keep their bytes.
#[test]
fn listed_functions_name_their_name_source() {
    let scratch = fixtures::Scratch::new("annotations-name-sources");
    let store = scratch.0.join("store");
    let inputs = scratch.0.join("inputs");
    fixture(&inputs);
    let mut server = Server::start(&store, &inputs);
    let before = server.call("list_functions", json!({"path": "fixture.elf"}));
    let id = before["binary_id"].as_str().unwrap().to_owned();
    let applied = server.call(
        "annotate",
        json!({"binary_id": id, "edits": [
            {"kind": "function_name", "address": "0x400110", "value": "do_work"},
        ]}),
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    let typed = server.call(
        "apply_type",
        json!({"binary_id": id, "address": "0x400100", "signature": "int start_here(void)"}),
    );
    assert_eq!(typed["status"], "applied", "{typed}");
    let listed = server.call(
        "list_functions",
        json!({"binary_id": id, "name_sources": true}),
    );
    let row = |address: &str| {
        listed["functions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["address"] == address)
            .cloned()
            .unwrap_or_else(|| panic!("{listed}"))
    };
    let main = row("0x400100");
    assert_eq!(main["shown_name"], "start_here", "{main}");
    assert_eq!(main["name_source"], "signature");
    assert_eq!(main["signature_source"], "declared");
    assert_eq!(main["name_basis"], "stated");
    assert_eq!(main["name"], "main");
    let helper = row("0x400110");
    assert_eq!(helper["shown_name"], "do_work", "{helper}");
    assert_eq!(helper["name_source"], "annotation");
    for row in listed["functions"].as_array().unwrap() {
        assert!(row["name_basis"].is_string(), "{row}");
    }
    // Without name_sources and annotations, the reply from before.
    let plain = server.call(
        "list_functions",
        json!({"binary_id": id, "annotations": false}),
    );
    assert_eq!(plain["functions"], before["functions"]);
    let default = server.call("list_functions", json!({"binary_id": id}));
    assert!(default["functions"][0].get("name_source").is_none());
}

/// Machine code at 0x1000 that reads the 32-bit value at byte 24 of its
/// first argument twice: for a call of 0x2000 after `calls` other calls, and
/// as its result. Its pseudocode reads `rdi[6]`, `rdi` a `uint32_t *`.
fn reader_of_a_parcel(calls: usize) -> Vec<u8> {
    let mut code = vec![0x53, 0x48, 0x89, 0xfb]; // push rbx; mov rbx, rdi
    let call = |code: &mut Vec<u8>, target: usize| {
        let after = 0x1000 + code.len() + 5;
        code.push(0xe8);
        code.extend(((target as i64 - after as i64) as i32).to_le_bytes());
    };
    for _ in 0..calls {
        call(&mut code, 0x2010);
    }
    code.extend([0x8b, 0x7b, 0x18]); // mov edi, [rbx + 0x18]
    call(&mut code, 0x2000);
    code.extend([0x8b, 0x43, 0x18, 0x5b, 0xc3]); // mov eax, [rbx + 0x18]; pop rbx; ret
    assert!(code.len() <= 0x1000);
    code.resize(0x1000, 0xcc);
    code.extend([0x8d, 0x47, 0x01, 0xc3]); // lea eax, [rdi + 1]; ret
    code.resize(0x1010, 0xcc);
    code.push(0xc3);
    code
}

/// A function read in pages has the text of the whole answer, whichever
/// page is asked first: in a server, which keeps what it decided, through
/// the CLI, which decides again for every page, and in the lines the
/// `callers` tool shows around a call. A type declared in between is seen by
/// the next page, and each of them has the cast that keeps a value.
#[test]
fn every_page_and_excerpt_shows_the_lines_of_the_whole_answer() {
    let scratch = fixtures::Scratch::new("annotations-pages");
    let store = scratch.0.join("store");
    let inputs = scratch.0.join("inputs");
    std::fs::create_dir_all(&inputs).unwrap();
    let image = fixtures::write(&inputs, &fixtures::elf64_code(&reader_of_a_parcel(60)));
    let plain = zword(&store, &["decompile", image.to_str().unwrap(), "0x1000"]);
    let id = plain["binary_id"].as_str().unwrap().to_owned();
    assert_eq!(plain["complete_text"], true, "{plain}");
    let text = plain["pseudocode"].as_str().unwrap();
    assert_eq!(text.matches("rdi[6]").count(), 2, "{text}");
    let count = text.lines().count() as u64;

    let mut server = Server::start(&store, &inputs);
    let define = |server: &mut Server, c: &str| {
        let defined = server.call(
            "define_types",
            json!({"binary_id": id, "c": c, "replace": true}),
        );
        assert_eq!(defined["status"], "applied", "{defined}");
    };
    let declared = [
        (
            "struct Parcel { unsigned char pad[24]; unsigned score; };",
            "unsigned int total(struct Parcel *item)",
            "item->score",
        ),
        // The same layout under another name, and a number with a sign,
        // which the code hands on without: the text changes at once.
        (
            "struct Parcel { unsigned char pad[24]; int weight; };",
            "unsigned int total(struct Parcel *box)",
            "(uint32_t)box->weight",
        ),
    ];
    for (layout, prototype, member) in declared {
        define(&mut server, layout);
        let applied = server.call(
            "apply_type",
            json!({"binary_id": id, "address": "0x1000", "signature": prototype}),
        );
        assert_eq!(applied["status"], "applied", "{applied}");
        // The last line first: that page alone has no header.
        let mut pages = Vec::new();
        for offset in (0..count).rev() {
            let page = server.call(
                "decompile",
                json!({"binary_id": id, "address": "0x1000", "offset": offset, "max_bytes": 1}),
            );
            let line = page["pseudocode"].as_str().unwrap();
            assert_eq!(line.lines().count(), 1, "{page}");
            pages.push(line.to_owned());
        }
        pages.reverse();
        let whole = server.call(
            "decompile",
            json!({"binary_id": id, "address": "0x1000", "max_bytes": 65536, "max_reply_bytes": 262144}),
        );
        assert_eq!(whole["complete_text"], true, "{whole}");
        let text = whole["pseudocode"].as_str().unwrap();
        assert_eq!(pages.concat(), text);
        assert_eq!(text.matches(member).count(), 2, "{text}");
        assert!(text.contains(&format!("{prototype} {{")), "{text}");

        for offset in [count - 2, 0] {
            let page = zword(
                &store,
                &[
                    "decompile",
                    &id,
                    "0x1000",
                    "--offset",
                    &offset.to_string(),
                    "--max-bytes",
                    "1",
                ],
            );
            assert_eq!(page["pseudocode"], pages[offset as usize], "{page}");
        }

        // The excerpt at the call is left out once the budget of a call is spent, and the reply does
        // not say so. The texts are compared here, not the time they take.
        let callers = server.call(
            "callers",
            json!({"binary_id": id, "address": "0x2000", "decompile_rows": 1, "decompile_bytes": 512, "budget_ms": 60000}),
        );
        let excerpt = &callers["decompiled"][0]["at_uses"]["pseudocode"];
        let excerpt = excerpt
            .as_str()
            .unwrap_or_else(|| panic!("no at_uses in {callers}"));
        assert!(excerpt.contains(&format!("({member})")), "{excerpt}");
        for line in excerpt.lines() {
            assert!(
                text.lines().any(|whole| whole == line),
                "{line:?} in {text}"
            );
        }
    }
}

/// An AArch64 image with three functions: `main` at 0x400100, whose text
/// prints the registers `v1` and `v2` it receives, `helper` at 0x400130,
/// whose text prints no register `v<n>`, and one with a loop at 0x400150.
fn aarch64_fixture(directory: &Path) -> std::path::PathBuf {
    // main: double f(double x, double a, double b): if (x < a) return 0; if
    // (x > b) return 1; return (x - a) / (b - a);
    let main: [u32; 11] = [
        0x1e60_4003, // fmov d3, d0
        0x2f00_e400, // movi d0, #0
        0x1e61_2070, // fcmpe d3, d1
        0x5400_00e4, // b.mi 0x400128
        0x1e62_2070, // fcmpe d3, d2
        0x1e6e_1000, // fmov d0, #1.0
        0x5400_008c, // b.gt 0x400128
        0x1e61_3863, // fsub d3, d3, d1
        0x1e61_3842, // fsub d2, d2, d1
        0x1e62_1860, // fdiv d0, d3, d2
        0xd65f_03c0, // ret
    ];
    // helper: uint64_t g(uint64_t *p) { uint64_t n = *p; *p = n + 1; return n * (n + 1); }
    let helper: [u32; 5] = [
        0xf940_0001, // ldr x1, [x0]
        0x9100_0422, // add x2, x1, #1
        0xf900_0002, // str x2, [x0]
        0x9b02_7c20, // mul x0, x1, x2
        0xd65f_03c0, // ret
    ];
    // sum: uint64_t s(uint64_t *p, uint64_t n) { for (i = 0; i < n; i++) t += p[i]; return t; }
    let sum: [u32; 10] = [
        0xd280_0002, // mov x2, #0
        0xd280_0003, // mov x3, #0
        0xb400_00c1, // cbz x1, 0x400170
        0xf863_7804, // ldr x4, [x0, x3, lsl #3]
        0x8b04_0042, // add x2, x2, x4
        0x9100_0463, // add x3, x3, #1
        0xeb01_007f, // cmp x3, x1
        0x54ff_ff81, // b.ne 0x40015c
        0xaa02_03e0, // mov x0, x2
        0xd65f_03c0, // ret
    ];
    let mut bytes = fixtures::elf64();
    bytes[18] = 183; // EM_AARCH64
    let functions = [(0x100, &main[..]), (0x130, &helper[..]), (0x150, &sum[..])];
    for (at, words) in functions {
        for (index, word) in words.iter().enumerate() {
            bytes[at + index * 4..][..4].copy_from_slice(&word.to_le_bytes());
        }
    }
    // Both symbol tables, and the size of .text.
    for (entry, value, size) in [
        (0x300 + 24, 0x40_0130_u64, 20_u64),
        (0x300 + 48, 0x40_0100, 44),
        (0x300 + 72, 0x40_0150, 40),
        (0x3c0 + 48, 0x40_0130, 20),
    ] {
        bytes[entry + 8..][..8].copy_from_slice(&value.to_le_bytes());
        bytes[entry + 16..][..8].copy_from_slice(&size.to_le_bytes());
    }
    bytes[0x500 + 64 + 32..][..8].copy_from_slice(&0x80_u64.to_le_bytes());
    std::fs::create_dir_all(directory).unwrap();
    let path = directory.join("aarch64.elf");
    std::fs::write(&path, bytes).unwrap();
    path
}

/// An x86-64 image with a function at 0x400140 that counts through a loop:
/// uint64_t s(uint64_t *p, uint64_t n) { for (i = 0; i < n; i++) t += p[i]; return t; }
fn loop_fixture(directory: &Path) -> std::path::PathBuf {
    let code = [
        0x31, 0xc0, // xor eax, eax
        0x31, 0xd2, // xor edx, edx
        0x48, 0x85, 0xf6, // test rsi, rsi
        0x74, 0x0c, // jz 0x400155
        0x48, 0x03, 0x04, 0xd7, // add rax, [rdi + rdx * 8]
        0x48, 0xff, 0xc2, // inc rdx
        0x48, 0x39, 0xf2, // cmp rdx, rsi
        0x75, 0xf4, // jnz 0x400149
        0xc3, // ret
    ];
    let mut bytes = fixtures::elf64();
    bytes[0x140..][..code.len()].copy_from_slice(&code);
    bytes[0x300 + 72 + 8..][..8].copy_from_slice(&0x40_0140_u64.to_le_bytes());
    bytes[0x300 + 72 + 16..][..8].copy_from_slice(&22_u64.to_le_bytes());
    bytes[0x500 + 64 + 32..][..8].copy_from_slice(&0x80_u64.to_le_bytes());
    std::fs::create_dir_all(directory).unwrap();
    let path = directory.join("loop.elf");
    std::fs::write(&path, bytes).unwrap();
    path
}

/// `text` with every whole word of `pairs` replaced, all at once.
fn with_words(text: &str, pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    let mut word = String::new();
    for c in text.chars().chain(['\0']) {
        if c.is_ascii_alphanumeric() || c == '_' {
            word.push(c);
            continue;
        }
        let other = pairs.iter().find(|(from, _)| *from == word);
        out.push_str(other.map_or(word.as_str(), |(_, to)| to));
        word.clear();
        out.push(c);
    }
    out.pop();
    out
}

/// A name is compared with the text as the whole batch leaves it.
#[test]
fn two_variables_of_a_text_swap_their_names_in_one_batch() {
    let scratch = fixtures::Scratch::new("annotations-swap");
    let store = scratch.0.join("store");
    let path = aarch64_fixture(&scratch.0.join("inputs"));
    let plain = zword(&store, &["decompile", path.to_str().unwrap(), "0x400150"]);
    let id = plain["binary_id"].as_str().unwrap().to_owned();
    let plain = plain["pseudocode"].as_str().unwrap().to_owned();
    let shown = || {
        let answer = zword(&store, &["decompile", &id, "0x400150"]);
        answer["pseudocode"].as_str().unwrap().to_owned()
    };
    let batch = |edits: &[(&str, Option<&str>)]| {
        let edits: Vec<Value> = edits
            .iter()
            .map(|(variable, name)| {
                let op = if name.is_some() { "set" } else { "remove" };
                json!({"op": op, "kind": "variable_name", "address": "0x400150", "variable": variable, "value": name})
            })
            .collect();
        let edits = Value::from(edits).to_string();
        zword(&store, &["annotate", &id, "--edits", &edits])
    };
    let refused = |edits: &[(&str, Option<&str>)], index: u64, message: &str| {
        let before = shown();
        let answer = batch(edits);
        assert_eq!(answer["status"], "rejected", "{answer}");
        assert_eq!(answer["errors"][0]["index"], index, "{answer}");
        let given = answer["errors"][0]["message"].as_str().unwrap();
        assert!(given.contains(message), "{answer}");
        assert_eq!(shown(), before);
    };
    let applied = |edits: &[(&str, Option<&str>)], pairs: &[(&str, &str)]| {
        let answer = batch(edits);
        assert_eq!(answer["status"], "applied", "{answer}");
        assert_eq!(shown(), with_words(&plain, pairs), "{plain}");
    };

    // The text calls the parameters by their registers.
    assert!(plain.contains("x0") && plain.contains("x1)"), "{plain}");
    refused(
        &[("x0", Some("x1"))],
        0,
        "x1 is already the name of another",
    );
    // They swap their names.
    applied(
        &[("x0", Some("x1")), ("x1", Some("x0"))],
        &[("x0", "x1"), ("x1", "x0")],
    );
    // One of them alone cannot get its old name back: the other one has it.
    refused(&[("x0", None)], 0, "x0 is the name of x1 now");
    applied(&[("x0", None), ("x1", None)], &[]);
    // One takes the name of another that gets a new one in the batch, in
    // either order, or that has one already.
    applied(
        &[("x0", Some("x1")), ("x1", Some("count"))],
        &[("x0", "x1"), ("x1", "count")],
    );
    refused(&[("x1", None)], 0, "x1 is the name of x0 now");
    applied(&[("x0", None)], &[("x1", "count")]);
    applied(&[("x0", Some("x1"))], &[("x0", "x1"), ("x1", "count")]);
    applied(&[("x1", None), ("x0", Some("items"))], &[("x0", "items")]);
}

/// A loop counter can be named, and gives its name to a variable that is
/// named like it.
#[test]
fn a_loop_counter_is_named_and_gives_its_name_away() {
    let scratch = fixtures::Scratch::new("annotations-counter");
    let store = scratch.0.join("store");
    let path = loop_fixture(&scratch.0.join("inputs"));
    let plain = zword(&store, &["decompile", path.to_str().unwrap(), "0x400140"]);
    let id = plain["binary_id"].as_str().unwrap().to_owned();
    let plain = plain["pseudocode"].as_str().unwrap().to_owned();
    let annotate = |variable: &str, name: &str| {
        let edits = json!([{"kind": "variable_name", "address": "0x400140", "variable": variable, "value": name}]);
        let answer = zword(&store, &["annotate", &id, "--edits", &edits.to_string()]);
        assert_eq!(answer["status"], "applied", "{answer}");
        let answer = zword(&store, &["decompile", &id, "0x400140"]);
        answer["pseudocode"].as_str().unwrap().to_owned()
    };
    assert!(plain.contains("i + 1") || plain.contains("i++"), "{plain}");
    let named = annotate("i", "row");
    assert_eq!(named, with_words(&plain, &[("i", "row")]));
    // Its name is free then, as is the name of a counter without one: the
    // counter is the variable `v<n>` again.
    let named = annotate("rsi", "i");
    assert_eq!(named, with_words(&plain, &[("i", "row"), ("rsi", "i")]));
    let named = annotate("i", "j");
    assert_eq!(named, with_words(&plain, &[("i", "j"), ("rsi", "i")]));
    let other = scratch.0.join("other");
    zword(&other, &["import", path.to_str().unwrap()]);
    let edits =
        json!([{"kind": "variable_name", "address": "0x400140", "variable": "rsi", "value": "i"}]);
    let answer = zword(&other, &["annotate", &id, "--edits", &edits.to_string()]);
    assert_eq!(answer["status"], "applied", "{answer}");
    let answer = zword(&other, &["decompile", &id, "0x400140"]);
    let named = answer["pseudocode"].as_str().unwrap();
    let number = (1..10).find(|n| {
        let counter = format!("v{n}");
        !plain.contains(&counter)
            && named == with_words(&plain, &[("i", counter.as_str()), ("rsi", "i")])
    });
    assert!(number.is_some(), "{plain}\n{named}");
}

#[test]
fn a_name_of_a_local_means_one_variable() {
    let scratch = fixtures::Scratch::new("annotations-locals");
    let store = scratch.0.join("store");
    let path = aarch64_fixture(&scratch.0.join("inputs"));
    let path = path.to_str().unwrap();
    let text = |answer: &Value| answer["pseudocode"].as_str().unwrap().to_owned();
    let plain = zword(&store, &["decompile", path, "0x400100"]);
    let id = plain["binary_id"].as_str().unwrap().to_owned();
    // The registers of the arguments keep their names, and no variable has
    // one of them: `x - a` is `v3 - v1`.
    assert!(
        text(&plain).contains("(uint128_t v0, uint128_t v1, uint128_t v2)"),
        "{plain}"
    );
    assert!(text(&plain).contains("(src1=v3, src2=v1, "), "{plain}");
    assert!(!text(&plain).contains(" v1 = "), "{plain}");

    // The name of another variable of the function is refused, a new one is
    // not.
    let annotate = |variable: &str, name: &str| {
        let edits = json!([{"kind": "variable_name", "address": "0x400100", "variable": variable, "value": name}]);
        zword(&store, &["annotate", &id, "--edits", &edits.to_string()])
    };
    let refused = annotate("v3", "v5");
    assert_eq!(refused["status"], "rejected", "{refused}");
    assert_eq!(annotate("v3", "shifted")["status"], "applied");
    let named = text(&zword(&store, &["decompile", &id, "0x400100"]));
    assert!(named.contains("(src1=shifted, src2=v1, "), "{named}");

    // So is, as before, a name saved for another variable or given to two
    // in one batch. Giving a variable its own name again changes nothing.
    let refused = annotate("v5", "shifted");
    assert_eq!(refused["status"], "rejected", "{refused}");
    let message = refused["errors"][0]["message"].as_str().unwrap();
    assert!(message.contains("already given to v3"), "{refused}");
    assert_eq!(annotate("v3", "shifted")["status"], "unchanged");
    let batch = |edits: &[(&str, Option<&str>)]| {
        let edits: Vec<Value> = edits
            .iter()
            .map(|(variable, name)| match name {
                Some(name) => json!({"kind": "variable_name", "address": "0x400100", "variable": variable, "value": name}),
                None => json!({"op": "remove", "kind": "variable_name", "address": "0x400100", "variable": variable}),
            })
            .collect();
        zword(
            &store,
            &["annotate", &id, "--edits", &Value::from(edits).to_string()],
        )
    };
    let refused = batch(&[("v4", Some("width")), ("v5", Some("width"))]);
    assert_eq!(refused["status"], "rejected", "{refused}");
    assert_eq!(refused["errors"].as_array().unwrap().len(), 2, "{refused}");
    assert_eq!(text(&zword(&store, &["decompile", &id, "0x400100"])), named);
    // A name that moves within the batch is free: two variables swap
    // theirs, and one takes the name that another one loses.
    assert_eq!(annotate("v5", "width")["status"], "applied");
    let swapped = batch(&[("v3", Some("width")), ("v5", Some("shifted"))]);
    assert_eq!(swapped["status"], "applied", "{swapped}");
    let after = text(&zword(&store, &["decompile", &id, "0x400100"]));
    assert!(after.contains("(src1=width, src2=v1, "), "{after}");
    let moved = batch(&[("v5", Some("width")), ("v3", None)]);
    assert_eq!(moved["status"], "applied", "{moved}");
    let after = text(&zword(&store, &["decompile", &id, "0x400100"]));
    assert!(after.contains("(src1=v3, src2=v1, "), "{after}");
    assert!(after.contains("width"), "{after}");

    // Names a document gives without the text they belong to: in `helper`
    // `v1` is the variable it always was, in `main` it is not.
    let other = scratch.0.join("other");
    zword(&other, &["import", path]);
    let document = scratch.0.join("names.json");
    let entry = |function: &str, variable: &str, name: &str| {
        json!({
            "kind": "variable_name",
            "key": format!("{function}/{variable}"),
            "value": {"name": name, "pin": null},
        })
    };
    let names = json!({
        "format": "zword-annotations",
        "version": 1,
        "binary_id": id,
        "entries": [
            entry("0x400100", "v3", "width"),
            entry("0x400130", "v1", "old"),
        ],
    });
    std::fs::write(&document, names.to_string()).unwrap();
    let imported = zword(
        &other,
        &["annotations-import", &id, document.to_str().unwrap()],
    );
    assert_eq!(imported["status"], "applied", "{imported}");
    let helper = zword(&other, &["decompile", &id, "0x400130"]);
    assert!(
        text(&helper).contains("return old * (old + 1);"),
        "{helper}"
    );
    assert!(helper["annotations"].get("unpinned_variables").is_none());
    let main = zword(&other, &["decompile", &id, "0x400100"]);
    assert_eq!(text(&main), text(&plain));
    assert_eq!(
        main["annotations"]["unpinned_variables"]["identifiers"],
        json!(["v3"]),
        "{main}"
    );
}
