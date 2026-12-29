//! The one-call agent tools through the `zword` binary, each from an empty
//! store and given only a file path, and the run-to-completion sweep.
//!
//! Expected addresses, sizes, and call sites are the literals documented in
//! `common/onecall_fixtures.rs` and `common/native_fixtures.rs`. They are
//! derived from the hand-assembled bytes, not from the tool's output.
//!
//! Load. A call made with the default budget (2,000 ms) is expected to
//! answer within it. When a reply says the budget ended instead (`status:
//! "preparing"`, or `refinement` on a decompile answer), the test FAILS
//! and the message gives `budget_ms` and `elapsed_ms`: the machine was
//! loaded, and the fix is to run the test again, not to accept less.
//! `ZWORD_TEST_TOLERATE_LOAD=1` is for a machine that is known to be busy
//! (a developer running other builds): the tests then check that such a
//! reply is the explicit budget signal and repeat the call a bounded
//! number of times, and every other assertion stays as it is. It must not
//! be set in CI or in the release checks. Calls that set a 1 ms budget on
//! purpose assert the signal either way.

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[path = "common/native_fixtures.rs"]
mod fixtures;
#[path = "common/onecall_fixtures.rs"]
mod onecall_fixtures;

/// The commands whose answers have a brief and a full form.
const SHAPED: [&str; 7] = [
    "find-function",
    "function-at",
    "decompile",
    "xrefs",
    "callers",
    "callees",
    "find-string",
];

/// Run one command against `store`. Returns success and the JSON it printed.
/// A one-call command prints its full answer unless `args` name a detail:
/// these tests check provenance the brief default leaves out.
fn zword(store: &Path, args: &[&str]) -> (bool, Value) {
    let full = SHAPED.contains(&args[0]) && !args.contains(&"--detail");
    zword_as(store, args, full)
}

/// As `zword`, adding `--detail full` only when `full` is set.
fn zword_as(store: &Path, args: &[&str], full: bool) -> (bool, Value) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_zword"));
    command.args(args);
    if full {
        command.args(["--detail", "full"]);
    }
    let output = command
        .arg("--store")
        .arg(store)
        .output()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.trim().is_empty() {
        return (output.status.success(), Value::Null);
    }
    let value = serde_json::from_str(stdout.trim()).unwrap_or_else(|error| {
        panic!(
            "{args:?} printed invalid JSON ({error}): {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.success(), value)
}

fn ok(store: &Path, args: &[&str]) -> Value {
    let (success, value) = zword(store, args);
    assert!(success, "{args:?} failed: {value}");
    value
}

/// A fixture file and an empty store beside it.
struct Cold {
    scratch: fixtures::Scratch,
    path: String,
    binary_id: String,
}

impl Cold {
    fn new(name: &str, bytes: &[u8]) -> Self {
        let scratch = fixtures::Scratch::new(name);
        let path = fixtures::write(&scratch.0, bytes);
        Self {
            path: path.to_str().unwrap().to_owned(),
            binary_id: format!("{:x}", Sha256::digest(bytes)),
            scratch,
        }
    }

    fn store(&self, name: &str) -> std::path::PathBuf {
        self.scratch.0.join(name)
    }

    /// Run a one-call command with the file path on a store of its own, so
    /// every task is answered from a cold store.
    fn cold(&self, command: &str, args: &[&str]) -> Value {
        let store = self.store(&format!(
            "store-{command}-{}",
            args.join("-").replace(['/', '\\', ':', ' '], "_")
        ));
        assert!(!store.exists(), "the store must be cold");
        let mut all = vec![command, self.path.as_str()];
        all.extend_from_slice(args);
        let mut result = ok(&store, &all);
        assert_eq!(result["binary_id"], self.binary_id.as_str(), "{result}");
        assert_eq!(result["input"]["imported"], true, "{result}");
        assert_eq!(result["input"]["path_check"], "full_digest");
        if result["status"] == "preparing" {
            result = past_the_budget(&store, &all, result);
            assert_eq!(result["binary_id"], self.binary_id.as_str(), "{result}");
            assert_eq!(result["input"]["imported"], false, "{result}");
        }
        result
    }
}

/// The answer to `args` on `store`, whose first reply was `result`. A
/// `preparing` reply fails the test ([`default_budget_ended`]). With
/// `ZWORD_TEST_TOLERATE_LOAD=1` it must be the explicit budget signal
/// (never an answer with less in it), and the repeat it names continues
/// from the saved work on the same store. Only such a reply is repeated:
/// anything else goes to the caller's assertions as it is.
fn past_the_budget(store: &Path, args: &[&str], mut result: Value) -> Value {
    let mut repeats = 0;
    while result["status"] == "preparing" {
        default_budget_ended(&result["preparing"], &result);
        assert_eq!(result["retryable"], true, "{result}");
        assert!(result["retry"]["command"].is_array(), "{result}");
        repeats += 1;
        assert!(
            repeats <= MAX_BUDGET_REPEATS,
            "{args:?} is still preparing after {MAX_BUDGET_REPEATS} repeats: {result}"
        );
        result = ok(store, args);
    }
    result
}

/// Repeats of one call that a test allows while each reply says the call's
/// budget ended. The work is saved between calls, so it finishes in few.
const MAX_BUDGET_REPEATS: usize = 16;

/// Whether a call that ran out of its default budget is repeated instead
/// of failing its test (see the file header).
fn tolerate_load() -> bool {
    std::env::var_os("ZWORD_TEST_TOLERATE_LOAD").is_some_and(|value| value == "1")
}

/// A call made with the default budget answered with `signal`, a reply's
/// statement that the budget ended before the work did: the `preparing`
/// block of a `preparing` reply, or the `refinement` block of a decompile
/// answer whose second pass did not run. That fails the test, with the
/// budget and the time taken. With `ZWORD_TEST_TOLERATE_LOAD=1` it passes
/// when the signal is truthful: it names the bound, a budget of at most the
/// default (the MCP server takes a wait for another call's index build off
/// it), and a time that is not under that budget.
fn default_budget_ended(signal: &Value, reply: &Value) {
    assert_eq!(signal["bounded_by"], "budget_ms", "{reply}");
    let budget = signal["budget_ms"].as_u64().expect("budget_ms");
    let elapsed = signal["elapsed_ms"].as_u64().expect("elapsed_ms");
    assert!(
        budget <= 2_000 && elapsed >= budget,
        "the budget had not ended: {reply}"
    );
    assert!(
        tolerate_load(),
        "a call with the default budget did not finish within it (budget_ms {budget}, \
         elapsed_ms {elapsed}): the machine was likely loaded while this test ran. Run the \
         test again. ZWORD_TEST_TOLERATE_LOAD=1 repeats such a call instead of failing.\n\
         reply: {reply}"
    );
}

/// The result of `call`, a call with the default budget whose reply `reply`
/// reads from it. A reply that says the budget ended, before the answer or
/// before a decompile's second pass, fails the test
/// ([`default_budget_ended`]). With `ZWORD_TEST_TOLERATE_LOAD=1` the call is
/// made again, as in [`past_the_budget`].
fn held<T>(mut call: impl FnMut() -> T, reply: impl Fn(&T) -> Value) -> T {
    let mut repeats = 0;
    loop {
        let result = call();
        let reply = reply(&result);
        let signal = if reply["status"] == "preparing" {
            &reply["preparing"]
        } else if let Some(refinement) = reply.get("refinement") {
            refinement
        } else {
            return result;
        };
        default_budget_ended(signal, &reply);
        repeats += 1;
        assert!(
            repeats <= MAX_BUDGET_REPEATS,
            "still preparing after {MAX_BUDGET_REPEATS} repeats: {reply}"
        );
    }
}

/// `zword`, held to the default budget.
fn held_zword(store: &Path, args: &[&str]) -> (bool, Value) {
    held(|| zword(store, args), |(_, value)| value.clone())
}

/// `zword` without a detail that `args` do not name, held to the default
/// budget.
fn held_as_is(store: &Path, args: &[&str]) -> (bool, Value) {
    held(|| zword_as(store, args, false), |(_, value)| value.clone())
}

/// `ok`, held to the default budget.
fn held_ok(store: &Path, args: &[&str]) -> Value {
    let (success, value) = held_zword(store, args);
    assert!(success, "{args:?} failed: {value}");
    value
}

#[test]
fn explicit_import_reuses_a_verified_snapshot_without_another_staging_copy() {
    let cold = Cold::new("cli-repeat-import", &fixtures::elf64_code(&[0xc3]));
    let store = cold.store("store");
    let first = ok(&store, &["import", &cold.path]);
    assert_eq!(first["binary_id"], cold.binary_id);
    let stored = first["path"].as_str().unwrap();
    assert_eq!(fs::read(stored).unwrap(), fs::read(&cold.path).unwrap());

    // A repeat request must verify and reuse the existing object. If it
    // tries to stage a second copy, the non-directory staging path fails.
    fs::remove_dir(store.join("staging")).unwrap();
    fs::write(store.join("staging"), b"unavailable").unwrap();
    let repeated = ok(&store, &["import", &cold.path]);
    assert_eq!(repeated["binary_id"], first["binary_id"]);
    assert_eq!(repeated["path"], first["path"]);
    assert_eq!(repeated["size"], first["size"]);
    assert_eq!(fs::read(stored).unwrap(), fs::read(&cold.path).unwrap());
}

fn settled(result: &Value) {
    let status = result["status"].as_str().unwrap();
    assert!(
        matches!(status, "complete" | "partial"),
        "expected an answer, not {status}: {result}"
    );
}

#[test]
fn six_tasks_answer_in_one_call_from_a_cold_store_on_elf() {
    let cold = Cold::new("onecall-elf", &onecall_fixtures::elf(fixtures::elf64()));

    // 1. Function by name: exact, an import with its thunk, and demangled.
    let found = cold.cold("find-function", &["main"]);
    settled(&found);
    assert_eq!(found["total"], 1);
    assert_eq!(found["match"], "exact");
    let main = &found["matches"][0];
    assert_eq!(main["name"], "main");
    assert_eq!(main["kind"], "function");
    assert_eq!(main["address"], "0x400100");
    assert_eq!(main["end"], "0x40010d");
    assert_eq!(main["size"], 13);
    assert_eq!(main["extent"], "declared");
    // The symbol table names it: an observed name, and the row says so.
    assert_eq!(main["named_by"], json!(["symbol"]), "{found}");
    assert_eq!(
        main["evidence"],
        json!(["image_entry", "symbol"]),
        "{found}"
    );
    assert!(main.get("name_inferred_from").is_none());
    let puts = cold.cold("find-function", &["puts"]);
    assert_eq!(puts["total"], 2, "{puts}");
    for row in puts["matches"].as_array().unwrap() {
        if row["kind"] == "import" {
            // The slot is named by the import table.
            assert_eq!(row["named_by"], json!(["import_table"]), "{puts}");
        } else {
            // The thunk takes the import's name; no table names the thunk.
            assert!(row.get("named_by").is_none(), "{puts}");
        }
    }
    let kinds: Vec<(&str, &str)> = puts["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["kind"].as_str().unwrap(),
                row["address"].as_str().unwrap(),
            )
        })
        .collect();
    assert!(kinds.contains(&("import", "0x700290")), "{kinds:?}");
    assert!(kinds.contains(&("import_thunk", "0x400130")), "{kinds:?}");
    let demangled = cold.cold("find-function", &["core::fmt::write"]);
    assert_eq!(demangled["total"], 1);
    assert_eq!(demangled["matches"][0]["address"], "0x400110");
    assert_eq!(
        demangled["matches"][0]["name"],
        fixtures::RUST_LEGACY_SYMBOL
    );
    // A near miss lists the names that contain the query and says so.
    let near = cold.cold("find-function", &["HELP"]);
    assert_eq!(near["match"], "substring_fallback");
    assert_eq!(near["matches"][0]["name"], "helper");
    assert!(near["note"].as_str().unwrap().contains("contain"));
    let none = cold.cold("find-function", &["no_such_function_name"]);
    assert_eq!(none["total"], 0);
    assert!(none["note"].is_string());

    // 2. Function containing an address: body, entry, and a declared gap.
    let inside = cold.cold("function-at", &["0x400109"]);
    settled(&inside);
    assert_eq!(inside["match"], "body");
    assert_eq!(inside["offset_in_function"], 9);
    assert_eq!(inside["function"]["address"], "0x400100");
    assert_eq!(inside["function"]["name"], "main");
    let helper = cold.cold("function-at", &["0x400110"]);
    assert_eq!(helper["match"], "entry");
    assert_eq!(helper["function"]["name"], "helper");
    let names: Vec<&str> = helper["function"]["names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"exported_fn") && names.contains(&"helper"),
        "{names:?}"
    );
    // 0x400118 is the first byte after helper's declared 8 bytes.
    let gap = cold.cold("function-at", &["0x400118"]);
    assert_eq!(gap["match"], "gap");
    assert!(gap["function"].is_null());
    assert_eq!(gap["preceding_function"]["address"], "0x400110");
    let below = cold.cold("function-at", &["0x1000"]);
    assert_eq!(below["match"], "none");

    // 3. Whole-function decompilation by name and by an interior address.
    let by_name = cold.cold("decompile", &["main"]);
    assert_eq!(by_name["address"], "0x400100");
    assert_eq!(by_name["function"]["name"], "main");
    // lea, call, ret.
    assert_eq!(by_name["graph"]["instruction_count"], 3);
    assert_eq!(by_name["next_offset"], Value::Null);
    assert_eq!(by_name["complete_text"], true);
    let text = by_name["pseudocode"].as_str().unwrap();
    let line_count = by_name["decompilation"]["line_count"].as_u64().unwrap();
    assert!(line_count > 0);
    assert_eq!(text.lines().count() as u64, line_count);
    assert_eq!(by_name["lines_returned"], line_count);
    let interior = cold.cold("decompile", &["0x400116"]);
    assert_eq!(interior["address"], "0x400110");
    assert_eq!(interior["address_match"], "body");
    // call, xor, ret.
    assert_eq!(interior["graph"]["instruction_count"], 3);
    let store = cold.store("store-decompile-paging");
    // Paging: one byte of budget returns one line at a time, and the pages
    // concatenate to the whole text.
    let mut paged = String::new();
    let mut offset = 0;
    loop {
        let offset_text = offset.to_string();
        let args = [
            "decompile",
            &cold.path,
            "main",
            "--max-bytes",
            "1",
            "--offset",
            &offset_text,
        ];
        let page = past_the_budget(&store, &args, ok(&store, &args));
        assert_eq!(page["lines_returned"], 1);
        assert_eq!(page["complete_text"], false);
        paged.push_str(page["pseudocode"].as_str().unwrap());
        match page["next_offset"].as_u64() {
            Some(next) => {
                assert_eq!(next, offset + 1);
                offset = next;
            }
            None => break,
        }
    }
    assert_eq!(paged, text);
    assert_eq!(offset + 1, line_count);

    // 4. References to a function, a string address, and an import.
    let to_helper = cold.cold("xrefs", &["helper"]);
    settled(&to_helper);
    assert_eq!(to_helper["total"], 1, "{to_helper}");
    assert_eq!(to_helper["by_kind"], json!({"call": 1}));
    let row = &to_helper["references"][0];
    assert_eq!(row["kind"], "call");
    assert_eq!(row["source"], "0x400107");
    assert_eq!(row["target"], "0x400110");
    assert_eq!(row["size"], 5);
    assert_eq!(
        row["function"],
        json!({"address": "0x400100", "name": "main"})
    );
    let to_string = cold.cold("xrefs", &["0x600200"]);
    assert_eq!(to_string["total"], 1, "{to_string}");
    assert_eq!(to_string["references"][0]["kind"], "data_address");
    assert_eq!(to_string["references"][0]["source"], "0x400100");
    let to_puts = cold.cold("xrefs", &["puts"]);
    assert_eq!(
        to_puts["by_kind"],
        json!({"call": 1, "indirect_jump_slot": 1}),
        "{to_puts}"
    );
    // The jump through the slot is in the thunk, which a row names `puts`
    // after the import it jumps through, and marks as such.
    let in_thunk = to_puts["references"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["kind"] == "indirect_jump_slot")
        .unwrap();
    assert_eq!(
        in_thunk["function"],
        json!({"address": "0x400130", "name": "puts", "import_thunk": true})
    );

    // 5. Callers and callees.
    let callers = cold.cold("callers", &["helper"]);
    settled(&callers);
    assert_eq!(callers["total"], 1);
    let caller = &callers["callers"][0];
    assert_eq!(caller["address"], "0x400100");
    assert_eq!(caller["name"], "main");
    assert_eq!(caller["via"], "call");
    assert_eq!(caller["call_sites"], json!(["0x400107"]));
    assert_eq!(caller["call_site_count"], 1);
    // The callers of an import are the callers of its thunk, not the thunk.
    let puts_callers = cold.cold("callers", &["puts"]);
    assert_eq!(puts_callers["total"], 1, "{puts_callers}");
    assert_eq!(puts_callers["callers"][0]["name"], "helper");
    assert_eq!(
        puts_callers["callers"][0]["call_sites"],
        json!(["0x400110"])
    );
    let callees = cold.cold("callees", &["main"]);
    assert_eq!(callees["total"], 1);
    assert_eq!(callees["callees"][0]["address"], "0x400110");
    assert_eq!(callees["callees"][0]["name"], "helper");
    assert_eq!(callees["callees"][0]["call_sites"], json!(["0x400107"]));
    let helper_callees = cold.cold("callees", &["0x400112"]);
    assert_eq!(helper_callees["total"], 1, "{helper_callees}");
    assert_eq!(helper_callees["callees"][0]["address"], "0x400130");
    assert_eq!(helper_callees["callees"][0]["name"], "puts");
    assert_eq!(helper_callees["callees"][0]["import_thunk"], true);
    let thunk_callees = cold.cold("callees", &["0x400130"]);
    assert_eq!(thunk_callees["total"], 1, "{thunk_callees}");
    assert_eq!(thunk_callees["callees"][0]["slot_address"], "0x700290");
    assert_eq!(thunk_callees["callees"][0]["name"], "puts");
    assert_eq!(thunk_callees["callees"][0]["via"], "jump_through_slot");
    let none = cold.cold("callers", &["main"]);
    assert_eq!(none["total"], 0);
    assert!(none["note"].as_str().unwrap().contains("not evidence"));

    // 6. String to the functions that reference it.
    let hello = cold.cold("find-string", &["Hello, zword!"]);
    settled(&hello);
    assert_eq!(hello["total"], 1);
    let string = &hello["strings"][0];
    assert_eq!(string["text"], "Hello, zword!");
    assert_eq!(string["address"], "0x600200");
    assert_eq!(string["file_offset"], 0x200);
    assert_eq!(string["byte_length"], 13);
    assert_eq!(string["references_state"], "found");
    assert_eq!(string["references_total"], 1);
    assert_eq!(
        string["functions"],
        json!([{
            "address": "0x400100", "name": "main", "end": "0x40010d",
            "extent": "declared", "confidence": "image_entry",
            "evidence": ["image_entry", "symbol"], "sites": ["0x400100"],
        }])
    );
    // "zword" is in "Hello, zword!" only. Ignoring case adds "Wide Zword".
    assert_eq!(cold.cold("find-string", &["zword"])["total"], 1);
    let folded = cold.cold("find-string", &["zword", "--ignore-case"]);
    assert_eq!(folded["total"], 2, "{folded}");
    let wide = folded["strings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["text"] == "Wide Zword")
        .unwrap();
    assert_eq!(wide["encoding"], "utf16le");
    // The code segment has bytes no function covers, the file header first.
    assert_eq!(wide["references_state"], "partial");
    assert_eq!(
        cold.cold("find-string", &["Hello, zword", "--exact"])["total"],
        0
    );
    assert_eq!(
        cold.cold("find-string", &["Hello, zword!", "--exact"])["total"],
        1
    );
    let absent = cold.cold("find-string", &["no such text here"]);
    assert_eq!(absent["total"], 0);
    assert!(absent["note"].is_string());
}

/// Every key of `brief` is in `full` with the same value, apart from the
/// keys only a brief answer has at its top level. Objects are compared key
/// by key and arrays row by row.
fn assert_brief_of(brief: &Value, full: &Value, path: &str) {
    match (brief, full) {
        (Value::Object(brief), Value::Object(full)) => {
            for (key, value) in brief {
                if path.is_empty()
                    && matches!(
                        key.as_str(),
                        "detail" | "partial" | "partial_reasons" | "inferred"
                    )
                {
                    continue;
                }
                let Some(other) = full.get(key) else {
                    panic!("{path}.{key} is in the brief answer only");
                };
                assert_brief_of(value, other, &format!("{path}.{key}"));
            }
        }
        (Value::Array(brief), Value::Array(full)) => {
            assert_eq!(brief.len(), full.len(), "{path}: rows differ");
            for (index, (brief, full)) in brief.iter().zip(full).enumerate() {
                assert_brief_of(brief, full, &format!("{path}[{index}]"));
            }
        }
        _ => assert_eq!(brief, full, "{path}"),
    }
}

/// The default reply is brief: the full answer with keys left out, plus
/// `detail`, the partial sources and what is inferred. It is smaller, it
/// keeps the binary_id only when the call named a path, and `--detail full`
/// returns the full answer. A decompilation at a declared start on a cold
/// store does not build the function index, and its text is the same.
#[test]
fn brief_answers_are_full_answers_with_keys_left_out() {
    let bytes = onecall_fixtures::elf(fixtures::elf64());
    let cold = Cold::new("onecall-brief", &bytes);
    let cases: &[&[&str]] = &[
        &["find-function", "main"],
        &["find-function", "puts"],
        &["find-function", "HELP"],
        &["find-function", "no_such_function_name"],
        &["function-at", "0x400109"],
        &["function-at", "0x400118"],
        &["function-at", "0x1000"],
        &["decompile", "main"],
        &["decompile", "0x400116"],
        &["decompile", "0x400100"],
        &["decompile", "missing_name"],
        &["xrefs", "helper"],
        &["xrefs", "puts"],
        &["xrefs", "0x600200"],
        &["callers", "helper"],
        &["callers", "main"],
        &["callees", "0x400130"],
        &["callees", "main"],
        &["find-string", "Hello, zword!"],
        &["find-string", "zword", "--ignore-case"],
        &["find-string", "no such text here"],
    ];
    for (index, case) in cases.iter().enumerate() {
        let mut args = vec![case[0], cold.path.as_str()];
        args.extend_from_slice(&case[1..]);
        let full_store = cold.store(&format!("brief-full-{index}"));
        let brief_store = cold.store(&format!("brief-brief-{index}"));
        let full = held_ok(&full_store, &[&args[..], &["--detail", "full"]].concat());
        let (_, brief) = held_zword(&brief_store, &[&args[..], &["--detail", "brief"]].concat());
        let (_, default) = held_as_is(&brief_store, &args);
        assert_eq!(brief, default, "{case:?}: brief is the default");
        assert_eq!(brief["status"], full["status"], "{case:?}: {brief}");
        assert_eq!(brief["detail"], "brief", "{case:?}: {brief}");
        assert!(brief.get("input").is_none() && brief.get("index").is_none());
        assert_eq!(brief["binary_id"], cold.binary_id.as_str(), "{case:?}");
        assert_brief_of(&brief, &full, "");
        assert!(
            brief.to_string().len() < full.to_string().len(),
            "{case:?}: {brief}"
        );
        if brief["status"] == "partial" {
            assert!(!brief["partial"].as_array().unwrap().is_empty(), "{brief}");
        }
        if matches!(
            case[0],
            "decompile" | "xrefs" | "callers" | "callees" | "find-string"
        ) && matches!(brief["status"].as_str(), Some("complete" | "partial"))
        {
            assert!(brief["inferred"].is_array(), "{case:?}: {brief}");
        }
        // A decompilation keeps its ID alongside the pins for later reads.
        // The other replies need only return it when called by path.
        let mut by_id = vec![case[0], cold.binary_id.as_str()];
        by_id.extend_from_slice(&case[1..]);
        let (_, again) = held_as_is(&brief_store, &by_id);
        assert_eq!(again["status"], brief["status"], "{case:?}: {again}");
        if matches!(again["status"].as_str(), Some("complete" | "partial")) {
            if case[0] == "decompile" {
                assert_eq!(again["binary_id"], cold.binary_id.as_str(), "{case:?}");
                assert_eq!(
                    again["decompilation"]["artifact_id"], full["decompilation"]["artifact_id"],
                    "{case:?}"
                );
                assert_eq!(
                    again["decompilation"]["graph_artifact_id"], full["graph"]["artifact_id"],
                    "{case:?}"
                );
            } else {
                assert!(again.get("binary_id").is_none(), "{case:?}: {again}");
            }
        }
    }

    // A declared start decompiles on a cold store without the function
    // index; the full answer on the same store builds it, same text.
    let store = cold.store("brief-lazy");
    let brief = held_ok(
        &store,
        &["decompile", &cold.path, "0x400100", "--detail", "brief"],
    );
    assert_eq!(brief["address"], "0x400100");
    assert_eq!(brief["complete_text"], true);
    let index_file = |store: &Path| {
        store
            .join("objects")
            .join(&cold.binary_id[..2])
            .join(&cold.binary_id)
            .join("function-index-v6.zwi")
    };
    assert!(
        !index_file(&store).exists(),
        "a brief decompile built the index"
    );
    let full = held_ok(
        &store,
        &["decompile", &cold.path, "0x400100", "--detail", "full"],
    );
    assert!(index_file(&store).exists());
    assert_eq!(full["function"]["name"], "main");
    assert_eq!(brief["pseudocode"], full["pseudocode"]);
    assert_eq!(
        brief["decompilation"]["line_count"],
        full["decompilation"]["line_count"]
    );
    // --text prints the same text.
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args([
            "decompile",
            &cold.binary_id,
            "0x400100",
            "--text",
            "--store",
        ])
        .arg(&store)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        full["pseudocode"].as_str().unwrap(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn six_tasks_answer_in_one_call_from_a_cold_store_on_pe() {
    let cold = Cold::new("onecall-pe", &onecall_fixtures::pe(fixtures::pe64()));

    let found = cold.cold("find-function", &["pe_helper"]);
    settled(&found);
    assert_eq!(found["total"], 1, "{found}");
    assert_eq!(found["matches"][0]["address"], "0x140001010");
    assert_eq!(found["matches"][0]["kind"], "function");
    // "Is it exported?" is answered by the row, brief or full.
    assert_eq!(
        found["matches"][0]["named_by"],
        json!(["pe_export"]),
        "{found}"
    );
    assert!(
        found["matches"][0]["evidence"]
            .as_array()
            .unwrap()
            .contains(&json!("pe_export")),
        "{found}"
    );
    let (_, brief) = zword_as(
        &cold.store("store-find-function-pe_helper"),
        &["find-function", &cold.path, "pe_helper"],
        false,
    );
    assert_eq!(
        brief["matches"][0],
        json!({"address": "0x140001010", "confidence": "symbol_table", "name": "pe_helper",
               "named_by": ["pe_export"], "kind": "function", "section": ".text",
               "decompilable": true}),
        "{brief}"
    );
    assert_eq!(
        cold.cold("find-function", &["pe_entry"])["matches"][0]["address"],
        "0x140001000"
    );

    // No unwind data: pe_entry ends where pe_helper starts.
    let inside = cold.cold("function-at", &["0x140001009"]);
    assert_eq!(inside["match"], "body");
    assert_eq!(inside["function"]["name"], "pe_entry");
    assert_eq!(inside["function"]["address"], "0x140001000");
    assert_eq!(inside["function"]["end"], "0x140001010");
    assert_eq!(inside["function"]["extent"], "next_start");
    assert_eq!(inside["offset_in_function"], 9);

    let decompiled = cold.cold("decompile", &["pe_entry"]);
    assert_eq!(decompiled["address"], "0x140001000");
    // lea, call, ret.
    assert_eq!(decompiled["graph"]["instruction_count"], 3);
    assert_eq!(decompiled["next_offset"], Value::Null);
    assert!(!decompiled["pseudocode"].as_str().unwrap().is_empty());
    let by_address = cold.cold("decompile", &["0x140001011"]);
    assert_eq!(by_address["address"], "0x140001010");
    // xor, ret.
    assert_eq!(by_address["graph"]["instruction_count"], 2);

    let xrefs = cold.cold("xrefs", &["pe_helper"]);
    settled(&xrefs);
    assert_eq!(xrefs["by_kind"], json!({"call": 1}), "{xrefs}");
    assert_eq!(xrefs["references"][0]["source"], "0x140001007");
    assert_eq!(
        xrefs["references"][0]["function"],
        json!({"address": "0x140001000", "name": "pe_entry"})
    );

    let callers = cold.cold("callers", &["0x140001010"]);
    assert_eq!(callers["total"], 1);
    assert_eq!(callers["callers"][0]["name"], "pe_entry");
    assert_eq!(callers["callers"][0]["call_sites"], json!(["0x140001007"]));
    let callees = cold.cold("callees", &["pe_entry"]);
    assert_eq!(callees["total"], 1);
    assert_eq!(callees["callees"][0]["name"], "pe_helper");

    let string = cold.cold("find-string", &["Hello from PE"]);
    settled(&string);
    assert_eq!(string["total"], 1);
    assert_eq!(string["strings"][0]["address"], "0x140002000");
    assert_eq!(
        string["strings"][0]["functions"],
        json!([{
            "address": "0x140001000", "name": "pe_entry", "end": "0x140001010",
            "extent": "next_start", "confidence": "image_entry",
            "evidence": ["image_entry", "pe_export"], "sites": ["0x140001000"],
        }])
    );
}

/// `fixtures::pe64()` with split-out blocks described by chained unwind
/// records (x64 exception handling: an `UNWIND_INFO` with
/// `UNW_FLAG_CHAININFO`, 4, in bits 3..8 of its first byte, is followed by
/// the `RUNTIME_FUNCTION` of the function it continues).
///
/// | address     | bytes          | instruction                  | .pdata unwind |
/// |-------------|----------------|------------------------------|---------------|
/// | 0x140001000 | c3             | parent: ret                  | 0x2100        |
/// | 0x140001020 | e8 1b 00 00 00 | fragment: call 0x140001040   | 0x2110 chained to 0x1000 |
/// | 0x140001025 | c3             | ret                          |               |
/// | 0x140001030 | e8 0b 00 00 00 | fragment: call 0x140001040   | 0x2130 chained to 0x1020 |
/// | 0x140001035 | c3             | ret                          |               |
/// | 0x140001040 | c3             | target: ret                  | 0x2100        |
///
/// 0x1025 + 0x1b = 0x1040 and 0x1035 + 0x0b = 0x1040. Nothing jumps to
/// either fragment, so only the unwind records tie them to the parent; the
/// second reaches it through the first.
fn pe_with_chained_fragments() -> Vec<u8> {
    let mut b = fixtures::pe64();
    let put =
        |b: &mut Vec<u8>, at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
    let le32 = |b: &mut Vec<u8>, at: usize, value: u32| put(b, at, &value.to_le_bytes());
    // .text VirtualSize 0x50, .rdata VirtualSize 0x200.
    le32(&mut b, 0x188 + 8, 0x50);
    le32(&mut b, 0x188 + 40 + 8, 0x200);
    put(&mut b, 0x200, &[0xc3]);
    put(&mut b, 0x220, &[0xe8, 0x1b, 0, 0, 0, 0xc3]);
    put(&mut b, 0x230, &[0xe8, 0x0b, 0, 0, 0, 0xc3]);
    put(&mut b, 0x240, &[0xc3]);
    // Unwind records in .rdata (RVA 0x2000 is file 0x400).
    put(&mut b, 0x500, &[0x01, 0, 0, 0]);
    put(&mut b, 0x510, &[0x01 | (4 << 3), 0, 0, 0]);
    for (at, value) in [(0x514, 0x1000), (0x518, 0x1001), (0x51c, 0x2100)] {
        le32(&mut b, at, value);
    }
    put(&mut b, 0x530, &[0x01 | (4 << 3), 0, 0, 0]);
    for (at, value) in [(0x534, 0x1020), (0x538, 0x1026), (0x53c, 0x2110)] {
        le32(&mut b, at, value);
    }
    // Exception directory at RVA 0x2180: four RUNTIME_FUNCTION rows.
    for (row, (begin, end, unwind)) in [
        (0x1000, 0x1001, 0x2100),
        (0x1020, 0x1026, 0x2110),
        (0x1030, 0x1036, 0x2130),
        (0x1040, 0x1041, 0x2100),
    ]
    .into_iter()
    .enumerate()
    {
        le32(&mut b, 0x580 + row * 12, begin);
        le32(&mut b, 0x584 + row * 12, end);
        le32(&mut b, 0x588 + row * 12, unwind);
    }
    // Data directory 3 (exception) of the optional header at 0x98.
    le32(&mut b, 0x98 + 112 + 24, 0x2180);
    le32(&mut b, 0x98 + 112 + 28, 48);
    b
}

#[test]
fn callers_in_split_blocks_name_the_function_their_unwind_chain_names() {
    let cold = Cold::new("onecall-pe-chain", &pe_with_chained_fragments());
    let callers = cold.cold("callers", &["0x140001040"]);
    settled(&callers);
    assert_eq!(callers["total"], 2, "{callers}");
    for (row, fragment, site) in [
        (0, "0x140001020", "0x140001020"),
        (1, "0x140001030", "0x140001030"),
    ] {
        let caller = &callers["callers"][row];
        assert_eq!(caller["address"], fragment, "{callers}");
        assert_eq!(caller["call_sites"], json!([site]));
        assert_eq!(
            caller["fragment_of"],
            json!({"address": "0x140001000", "basis": "pe_chained_unwind"}),
            "{callers}"
        );
    }
    // The parent itself is a function with no fragment_of.
    let at = cold.cold("function-at", &["0x140001000"]);
    assert_eq!(at["function"]["address"], "0x140001000", "{at}");
}

#[test]
fn six_tasks_answer_in_one_call_from_a_cold_store_on_macho() {
    let cold = Cold::new(
        "onecall-macho",
        &onecall_fixtures::macho(fixtures::macho64()),
    );

    let found = cold.cold("find-function", &["_local_helper"]);
    settled(&found);
    assert_eq!(found["total"], 1, "{found}");
    assert_eq!(found["matches"][0]["address"], "0x100000308");
    assert_eq!(
        cold.cold("find-function", &["_main"])["matches"][0]["address"],
        "0x100000300"
    );
    // Mach-O import slots are not read, and the result says so.
    assert!(
        found["index"]["not_read"]
            .as_array()
            .unwrap()
            .iter()
            .any(|note| note.as_str().unwrap().contains("Mach-O import slots"))
    );

    // `__text` ends at 0x100000310, which bounds the last function.
    let inside = cold.cold("function-at", &["0x10000030a"]);
    assert_eq!(inside["match"], "body");
    assert_eq!(inside["function"]["name"], "_local_helper");
    assert_eq!(inside["function"]["end"], "0x100000310");
    assert_eq!(inside["function"]["extent"], "next_start");
    let main = cold.cold("function-at", &["0x100000305"]);
    assert_eq!(main["function"]["name"], "_main");
    assert_eq!(main["function"]["end"], "0x100000308");

    let decompiled = cold.cold("decompile", &["_main"]);
    assert_eq!(decompiled["address"], "0x100000300");
    // call, ret.
    assert_eq!(decompiled["graph"]["instruction_count"], 2);
    assert!(!decompiled["pseudocode"].as_str().unwrap().is_empty());

    let xrefs = cold.cold("xrefs", &["_local_helper"]);
    settled(&xrefs);
    assert_eq!(xrefs["by_kind"], json!({"call": 1}), "{xrefs}");
    assert_eq!(xrefs["references"][0]["source"], "0x100000300");

    let callers = cold.cold("callers", &["_local_helper"]);
    assert_eq!(callers["total"], 1);
    assert_eq!(callers["callers"][0]["name"], "_main");
    assert_eq!(callers["callers"][0]["call_sites"], json!(["0x100000300"]));
    let callees = cold.cold("callees", &["_main"]);
    assert_eq!(callees["total"], 1);
    assert_eq!(callees["callees"][0]["name"], "_local_helper");

    let string = cold.cold("find-string", &["Hello Mach-O"]);
    settled(&string);
    assert_eq!(string["total"], 1);
    assert_eq!(string["strings"][0]["address"], "0x100000320");
    assert_eq!(
        string["strings"][0]["functions"],
        json!([{
            "address": "0x100000308", "name": "_local_helper", "end": "0x100000310",
            "extent": "next_start", "confidence": "inferred",
            "evidence": ["symbol", "direct_call"], "sites": ["0x100000308"],
        }])
    );

    // A universal file is analyzed through its default slice (issue #11),
    // and every task says which slice that was and how to name another.
    let fat = Cold::new("onecall-fat", &fixtures::fat_macho());
    let store = fat.store("store");
    for args in [
        vec!["find-function", fat.path.as_str(), "_main"],
        vec!["xrefs", fat.path.as_str(), "0x100000300"],
        vec!["find-string", fat.path.as_str(), "Hello"],
        vec!["decompile", fat.path.as_str(), "0x100000300"],
    ] {
        let result = ok(&store, &args);
        assert_ne!(result["status"], "unsupported", "{result}");
        let selection = &result["image_selection"];
        assert_eq!(selection["container"], "universal_macho", "{result}");
        assert_eq!(selection["selected_by"], "default");
        assert_eq!(selection["slice_index"], 0);
        assert_eq!(selection["architecture"], "x86_64");
        assert_eq!(selection["container_binary_id"], fat.binary_id.as_str());
        assert_eq!(result["binary_id"], selection["binary_id"], "{result}");
        assert!(
            selection["choose_another"]
                .as_str()
                .unwrap()
                .contains("macho-slice-select")
        );
    }
    let found = ok(&store, &["find-function", fat.path.as_str(), "_main"]);
    assert_eq!(found["matches"][0]["address"], "0x100000300", "{found}");
}

#[test]
fn a_later_call_reuses_the_import_and_accepts_the_binary_id() {
    let cold = Cold::new("onecall-reuse", &onecall_fixtures::elf(fixtures::elf64()));
    let store = cold.store("store");
    let find = ["find-function", cold.path.as_str(), "main"];
    let first = ok(&store, &find);
    assert_eq!(first["input"]["imported"], true, "{first}");
    past_the_budget(&store, &find, first);
    let second = held_ok(&store, &["xrefs", &cold.path, "helper"]);
    assert_eq!(second["input"]["imported"], false);
    #[cfg(not(windows))]
    assert_eq!(second["input"]["path_check"], "sampled");
    #[cfg(windows)]
    assert_eq!(second["input"]["path_check"], "full_digest");
    assert_eq!(second["binary_id"], cold.binary_id.as_str());
    assert_eq!(second["total"], 1, "{second}");
    // The ID alone answers too, and carries no input record.
    let by_id = held_ok(&store, &["callers", &cold.binary_id, "helper"]);
    assert_eq!(by_id["total"], 1, "{by_id}");
    assert!(by_id.get("input").is_none());
    // The older navigation commands accept the path as well.
    let listed = ok(&store, &["strings", &cold.path, "--query", "Hello, zword!"]);
    assert_eq!(listed["strings"][0]["address"], 0x600200);
    let symbols = ok(&store, &["symbols", &cold.path, "--query", "main"]);
    assert_eq!(symbols["symbols"][0]["name"], "main");

    // Rewriting the file with other bytes of the same size is a new binary.
    let mut changed = onecall_fixtures::elf(fixtures::elf64());
    changed[0x200] = b'J';
    std::fs::write(&cold.path, &changed).unwrap();
    let third = held_ok(&store, &["find-string", &cold.path, "Jello, zword!"]);
    assert_eq!(
        third["binary_id"],
        format!("{:x}", Sha256::digest(&changed))
    );
    assert_eq!(third["total"], 1, "{third}");
    assert_eq!(third["strings"][0]["functions"][0]["name"], "main");
}

#[test]
fn a_spent_budget_returns_preparing_and_repeating_the_call_completes() {
    // 600 calls to 600 one-byte functions. The reference scan decodes 256
    // functions per batch and a call with no budget stops after one batch.
    let count = 600;
    let cold = Cold::new(
        "onecall-budget",
        &fixtures::elf64_code(&onecall_fixtures::many_calls(count)),
    );
    let store = cold.store("store");
    // Call `i` targets 0x1000 + 5 * count + 1 + i. Take the last one.
    let target = format!("0x{:x}", 0x1000 + 5 * count + 1 + (count - 1));
    let args = [
        "callers",
        cold.path.as_str(),
        target.as_str(),
        "--budget-ms",
        "0",
    ];
    let mut stages = Vec::new();
    let mut progress = Vec::new();
    let finished = loop {
        let result = ok(&store, &args);
        if result["status"] != "preparing" {
            break result;
        }
        assert!(stages.len() < 12, "preparation must finish: {stages:?}");
        assert_eq!(result["retryable"], true);
        assert_eq!(result["binary_id"], cold.binary_id.as_str());
        // The call to repeat is this command line.
        let command = result["retry"]["command"].as_array().unwrap();
        assert!(command.iter().any(|argument| argument == "callers"));
        assert!(command.iter().any(|argument| argument == target.as_str()));
        assert!(
            result["message"]
                .as_str()
                .unwrap()
                .contains("not an empty result")
        );
        assert_eq!(result["preparing"]["budget_ms"], 0);
        // What is known so far is returned, not an empty list.
        assert_eq!(
            result["known"]["subject"]["function"]["address"],
            target.as_str()
        );
        assert!(result.get("callers").is_none());
        stages.push(result["preparing"]["stage"].as_str().unwrap().to_owned());
        progress.push(result["preparing"]["progress"].as_f64().unwrap());
    };
    // One call builds the function index, then 601 functions take three
    // batches, of which the last finishes the scan.
    assert_eq!(
        stages,
        ["reference_scan", "reference_scan", "reference_scan"],
        "{progress:?}"
    );
    assert!(
        progress.windows(2).all(|pair| pair[0] < pair[1]),
        "{progress:?}"
    );
    assert!(
        progress
            .iter()
            .all(|fraction| (0.0..1.0).contains(fraction))
    );
    settled(&finished);
    assert_eq!(finished["total"], 1, "{finished}");
    // The caller is the entry function. Its last call is at 0x1000 + 5 * 599.
    assert_eq!(finished["callers"][0]["address"], "0x1000");
    assert_eq!(
        finished["callers"][0]["call_sites"],
        json!([format!("0x{:x}", 0x1000 + 5 * (count - 1))])
    );
    // The entry calls all 600 functions.
    let callees = ok(&store, &["callees", &cold.path, "0x1000", "--limit", "1"]);
    assert_eq!(callees["total"], count);
    assert_eq!(callees["next_offset"], 1);

    // `prepare --wait` ignores the budget and reports the same indexes.
    let other = cold.store("store-prepare");
    let ready = ok(
        &other,
        &["prepare", &cold.path, "--budget-ms", "0", "--wait"],
    );
    assert_eq!(ready["status"], "ready");
    assert_eq!(
        ready["reference_index"]["index_id"],
        finished["reference_index"]["index_id"]
    );
    assert_eq!(ready["function_index"]["functions"], count + 1);
}

#[test]
fn sweep_run_all_stops_at_a_time_budget_and_resumes_to_completion() {
    let count = 200;
    let cold = Cold::new(
        "onecall-sweep",
        &fixtures::elf64_code(&onecall_fixtures::many_calls(count)),
    );
    let store = cold.store("store");
    let id = ok(&store, &["import", &cold.path])["binary_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let prepared = ok(&store, &["sweep-prepare", &id, "--max-scan-bytes", "0"]);
    let sweep_id = prepared["sweep_id"].as_str().unwrap().to_owned();
    // The entry and its 200 call targets.
    assert_eq!(prepared["candidate_count"], count + 1);

    // A zero budget claims nothing more once it has passed.
    let stopped = ok(
        &store,
        &[
            "sweep-run",
            &id,
            &sweep_id,
            "--all",
            "--workers",
            "1",
            "--time-budget",
            "0",
        ],
    );
    assert_eq!(stopped["stop_reason"], "time_budget", "{stopped}");
    assert_eq!(stopped["workers"], 1);
    let pending = stopped["progress"]["pending"].as_u64().unwrap();
    assert!(pending > 0, "{stopped}");
    assert_eq!(
        stopped["published"].as_u64().unwrap() + pending,
        (count + 1) as u64
    );

    // Running again resumes and finishes every candidate.
    let finished = ok(
        &store,
        &["sweep-run", &id, &sweep_id, "--all", "--workers", "2"],
    );
    assert_eq!(finished["stop_reason"], "finished", "{finished}");
    assert_eq!(finished["workers"], 2);
    assert_eq!(finished["published"], pending);
    let progress = &finished["progress"];
    assert_eq!(progress["pending"], 0);
    let done: u64 = ["complete", "partial", "unsupported", "failed"]
        .iter()
        .map(|key| progress[key].as_u64().unwrap())
        .sum();
    assert_eq!(done, (count + 1) as u64);
    // A third run has nothing left to do.
    let again = ok(&store, &["sweep-run", &id, &sweep_id, "--all"]);
    assert_eq!(again["stop_reason"], "finished");
    assert_eq!(again["published"], 0);
    // The slice form still works on the same sweep.
    let slice = ok(&store, &["sweep-run", &id, &sweep_id]);
    assert_eq!(slice["pending"], 0);

    // Bounds and flag combinations are rejected before any work.
    let (success, value) = zword(
        &store,
        &["sweep-run", &id, &sweep_id, "--all", "--workers", "0"],
    );
    assert!(!success, "{value}");
    assert!(value["message"].as_str().unwrap().contains("workers"));
    let (success, _) = zword(
        &store,
        &["sweep-run", &id, &sweep_id, "--all", "--workers", "65"],
    );
    assert!(!success);
    let (success, _) = zword(
        &store,
        &[
            "sweep-run",
            &id,
            &sweep_id,
            "--all",
            "--candidate-deadline-ms",
            "0",
        ],
    );
    assert!(!success);
    let (success, _) = zword(
        &store,
        &["sweep-run", &id, &sweep_id, "--all", "--time-budget", "-1"],
    );
    assert!(!success);
    // The run options need --all.
    let (success, _) = zword(&store, &["sweep-run", &id, &sweep_id, "--workers", "2"]);
    assert!(!success);
}

#[test]
fn hostile_paths_queries_and_inputs_fail_explicitly_and_stay_bounded() {
    let cold = Cold::new("onecall-hostile", &onecall_fixtures::elf(fixtures::elf64()));
    let store = cold.store("store");
    let failed = |args: &[&str]| {
        let (success, value) = held_zword(&store, args);
        assert!(!success, "{args:?} must fail: {value}");
        assert_eq!(value["status"], "error", "{value}");
        value["message"].as_str().unwrap().to_owned()
    };

    // Paths: missing, a directory, far too long, and an ID-like miss.
    let missing = failed(&["find-function", "no-such-file.bin", "main"]);
    assert!(
        missing.contains("neither a 64-digit binary ID nor a readable file"),
        "{missing}"
    );
    let directory = cold.scratch.0.to_str().unwrap().to_owned();
    assert!(failed(&["find-function", &directory, "main"]).contains("regular file"));
    let long = "a".repeat(5000);
    assert!(failed(&["find-function", &long, "main"]).contains("4096"));
    let unknown_id = "0".repeat(64);
    failed(&["find-function", &unknown_id, "main"]);
    // Nothing was created for inputs that were refused.
    assert!(!store.join("objects").exists());

    // An input above the configured bound is refused before it is copied.
    let oversize = failed(&[
        "find-function",
        &cold.path,
        "main",
        "--max-input-bytes",
        "64",
    ]);
    assert!(oversize.contains("above configured limit"), "{oversize}");
    assert!(!store.join("objects").exists());

    // Queries and page bounds.
    let long_name = "n".repeat(513);
    assert!(failed(&["find-function", &cold.path, &long_name]).contains("512"));
    assert!(failed(&["find-string", &cold.path, &long_name]).contains("512"));
    assert!(failed(&["xrefs", &cold.path, &long_name]).contains("512"));
    assert!(failed(&["find-function", &cold.path, "main", "--limit", "0"]).contains("limit"));
    assert!(failed(&["find-function", &cold.path, "main", "--limit", "257"]).contains("limit"));
    assert!(failed(&["xrefs", &cold.path, "helper", "--offset", "9"]).contains("offset"));
    assert!(failed(&["find-string", &cold.path, "Hello", "--limit", "33"]).contains("limit"));
    assert!(
        failed(&[
            "find-string",
            &cold.path,
            "Hello",
            "--max-references",
            "129"
        ])
        .contains("max_references")
    );
    assert!(failed(&["decompile", &cold.path, "main", "--max-bytes", "0"]).contains("max_bytes"));
    assert!(
        failed(&["decompile", &cold.path, "main", "--max-bytes", "1048577"]).contains("max_bytes")
    );
    assert!(failed(&["decompile", &cold.path, "main", "--offset", "100000"]).contains("offset"));
    assert!(failed(&["decompile", &cold.path, "0x"]).contains("hexadecimal"));
    assert!(
        failed(&["decompile", &cold.path, "main", "--text", "--evidence"])
            .contains("cannot be combined")
    );

    // Names that do not resolve are explicit states, not errors or empty lists.
    let unknown = held_ok(&store, &["decompile", &cold.path, "no_such_function"]);
    assert_eq!(unknown["status"], "not_found", "{unknown}");
    assert!(unknown["message"].is_string());
    // `_ZN3foo3barE` is a weak data object at 0x600200, not code.
    let data = held_ok(&store, &["decompile", &cold.path, "_ZN3foo3barE"]);
    assert_eq!(data["status"], "not_found", "{data}");
    assert_eq!(
        data["target"],
        json!({"address": "0x600200", "kind": "data"})
    );
    assert!(data["message"].as_str().unwrap().contains("xrefs"));
    // An address outside every executable mapping cannot be decompiled.
    assert!(failed(&["decompile", &cold.path, "0x10"]).contains("0x10"));

    // Bytes that are not a native image: an explicit unsupported state.
    let junk = fixtures::write(&cold.scratch.0, &[0x5a; 4096]);
    for command in [
        "find-function",
        "xrefs",
        "callers",
        "find-string",
        "decompile",
    ] {
        // Nothing was produced, so the command exits non-zero (issue #11).
        let (success, result) = held_zword(&store, &[command, junk.to_str().unwrap(), "0x1000"]);
        assert!(!success, "{command} must exit non-zero: {result}");
        assert_eq!(result["status"], "unsupported", "{command}: {result}");
    }

    // Damaged images: every outcome is one JSON document with a status, and
    // no call hangs or crashes.
    let base = onecall_fixtures::elf(fixtures::elf64());
    let mutations = fixtures::mutations(&base, 64);
    for (index, bytes) in mutations
        .iter()
        .enumerate()
        .step_by(mutations.len() / 24 + 1)
    {
        let path = fixtures::write(&cold.scratch.0, bytes);
        let path = path.to_str().unwrap();
        for args in [
            vec!["find-function", path, "main"],
            vec!["callers", path, "0x400110"],
            vec!["find-string", path, "Hello"],
            vec!["decompile", path, "0x400100"],
        ] {
            let (_, value) = zword(&store, &args);
            assert!(
                value["status"].is_string(),
                "mutation {index} {args:?} printed no status: {value}"
            );
        }
    }
}

/// SHA-256 of every file under `root`, keyed by its path relative to `root`.
fn tree_digests(root: &Path) -> std::collections::BTreeMap<String, String> {
    fn walk(root: &Path, directory: &Path, out: &mut std::collections::BTreeMap<String, String>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let relative = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(
                    relative,
                    format!("{:x}", Sha256::digest(std::fs::read(&path).unwrap())),
                );
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn one_call_tools_leave_saved_artifacts_and_their_ids_byte_identical() {
    let cold = Cold::new("onecall-compat", &onecall_fixtures::elf(fixtures::elf64()));
    let store = cold.store("store");
    let id = ok(&store, &["import", &cold.path])["binary_id"]
        .as_str()
        .unwrap()
        .to_owned();
    // A finished sweep under the build's sweep, graph, IR, and semantic
    // profiles, and one targeted decompilation, exist before any one-call
    // tool runs.
    let prepared = ok(&store, &["sweep-prepare", &id, "--max-scan-bytes", "0"]);
    let sweep_id = prepared["sweep_id"].as_str().unwrap().to_owned();
    let swept = ok(
        &store,
        &["sweep-run", &id, &sweep_id, "--all", "--workers", "1"],
    );
    assert_eq!(swept["stop_reason"], "finished");
    let rows_before = ok(&store, &["sweep-page", &id, &sweep_id, "--limit", "128"]);
    let targeted = ok(&store, &["decompile-at", &id, "0x400100"]);
    let before = tree_digests(&store);
    assert!(before.len() > 4, "the sweep saved artifacts: {before:?}");

    // Every one-call tool, by path and by ID.
    for args in [
        vec!["prepare", cold.path.as_str(), "--wait"],
        vec!["find-function", cold.path.as_str(), "main"],
        vec!["function-at", &id, "0x400109"],
        vec!["xrefs", &id, "helper"],
        vec!["callers", &id, "helper"],
        vec!["callees", &id, "main"],
        vec!["find-string", &id, "Hello, zword!"],
    ] {
        let result = held_ok(&store, &args);
        assert!(result["status"].is_string(), "{result}");
    }
    let whole = held_ok(&store, &["decompile", &id, "main"]);
    // The one-call decompilation is the artifact the older command made:
    // the same graph and decompilation IDs, reused and not rebuilt.
    assert_eq!(
        whole["decompilation"]["artifact_id"], targeted["decompilation"]["artifact_id"],
        "{whole}"
    );
    assert_eq!(
        whole["graph"]["artifact_id"],
        targeted["graph"]["artifact_id"]
    );
    assert_eq!(whole["decompilation"]["cached"], true);
    assert_eq!(whole["graph"]["cached"], true);

    // Nothing that existed was changed or removed.
    let after = tree_digests(&store);
    for (path, digest) in &before {
        assert_eq!(
            after.get(path),
            Some(digest),
            "{path} changed or disappeared"
        );
    }
    // What was added is only the navigation indexes, the path record and
    // the class model kept with them (`classes/v1/`, a cache of the image
    // and these indexes).
    let added: Vec<&String> = after
        .keys()
        .filter(|path| !before.contains_key(*path))
        .collect();
    assert!(!added.is_empty());
    for path in &added {
        let name = path.rsplit('/').next().unwrap();
        assert!(
            name == "function-index-v6.zwi"
                || name == "quick-references-v5.zwi"
                || (name.starts_with("strings-") && name.ends_with(".bin"))
                || path.starts_with("path-cache/")
                || (path.contains("/classes/v1/") && !path.contains("/classes/v1/tmp/")),
            "unexpected new file {path}"
        );
    }
    // The catalog lists the new indexes under the IDs the tools reported.
    let ready = held_ok(&store, &["prepare", &id]);
    assert_eq!(ready["status"], "ready", "{ready}");
    let catalog = ok(&store, &["catalog", "--binary-id", &id]);
    let listed = catalog["binaries"][0]["indexes"].as_array().unwrap();
    let index_of = |kind: &str| {
        listed
            .iter()
            .find(|index| index["kind"] == kind)
            .unwrap_or_else(|| panic!("{kind} is not listed in {catalog}"))
    };
    assert_eq!(
        index_of("functions")["index_id"],
        ready["function_index"]["index_id"]
    );
    assert_eq!(
        index_of("quick_references")["index_id"],
        ready["reference_index"]["index_id"]
    );
    assert_eq!(index_of("strings")["index_id"], ready["string_index_id"]);
    // The sweep resumes under the same ID with the same rows and pins.
    let again = ok(&store, &["sweep-prepare", &id, "--max-scan-bytes", "0"]);
    assert_eq!(again["sweep_id"], sweep_id.as_str());
    assert_eq!(again["pending"], 0);
    assert_eq!(
        ok(&store, &["sweep-page", &id, &sweep_id, "--limit", "128"]),
        rows_before
    );
    // A second store gives the same content-addressed index files.
    let other = cold.store("store-again");
    ok(&other, &["prepare", &cold.path, "--wait"]);
    let repeated = tree_digests(&other);
    for name in ["function-index-v6.zwi", "quick-references-v5.zwi"] {
        let find = |tree: &std::collections::BTreeMap<String, String>| {
            tree.iter()
                .find(|(path, _)| path.ends_with(name))
                .map(|(_, digest)| digest.clone())
                .unwrap_or_else(|| panic!("{name} is missing"))
        };
        assert_eq!(find(&after), find(&repeated), "{name} is not deterministic");
    }
}

/// A newline-delimited JSON-RPC session with a `zword-mcp` child over stdio.
struct Server {
    child: std::process::Child,
    reader: BufReader<std::process::ChildStdout>,
    next: u64,
}

impl Server {
    fn start(store: &Path, import_root: &Path, extra: &[&str]) -> Self {
        Self::start_with_state(store, import_root, extra, None)
    }

    /// As `start`, with the per-user state folder (and so the installation
    /// key) at `state` when given.
    fn start_with_state(
        store: &Path,
        import_root: &Path,
        extra: &[&str],
        state: Option<&Path>,
    ) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_zword-mcp"));
        if let Some(state) = state {
            command.env("ZWORD_STATE_DIR", state);
        }
        let mut child = command
            .args(
                std::env::var("ZWORD_TEST_MCP_ARGS")
                    .unwrap_or_default()
                    .split_whitespace(),
            )
            .arg("--store")
            .arg(store)
            .arg("--import-root")
            .arg(import_root)
            .args(extra)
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
                "clientInfo": {"name": "onecall-test", "version": "1"},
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

    fn call(&mut self, tool: &str, arguments: Value) -> Value {
        self.request("tools/call", json!({"name": tool, "arguments": arguments}))
    }

    /// `call`, held to the default budget.
    fn held(&mut self, tool: &str, arguments: Value) -> Value {
        held(|| self.call(tool, arguments.clone()), reply_in)
    }
}

/// The reply in the result of a tool call, or null when its text is none.
fn reply_in(result: &Value) -> Value {
    let text = result["content"][0]["text"].as_str().unwrap_or_default();
    serde_json::from_str(text).unwrap_or(Value::Null)
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A linked ARM ELF with a Thumb entry and a separate Thumb function
/// that the entry never reaches. Its ELF symbol value has bit 0 set.
fn thumb_symbol() -> Vec<u8> {
    let mut bytes = fixtures::elf32();
    bytes[18..20].copy_from_slice(&40_u16.to_le_bytes()); // EM_ARM
    bytes[24..28].copy_from_slice(&0x0804_8101_u32.to_le_bytes());
    bytes[0x23c..0x240].copy_from_slice(&16_u32.to_le_bytes()); // .text size
    bytes[0x100..0x104].copy_from_slice(&[1, 0x20, 0x70, 0x47]); // movs r0, #1; bx lr
    bytes[0x108..0x10c].copy_from_slice(&[42, 0x20, 0x70, 0x47]); // movs r0, #42; bx lr
    bytes[0x154..0x158].copy_from_slice(&0x0804_8109_u32.to_le_bytes());
    bytes[0x158..0x15c].copy_from_slice(&4_u32.to_le_bytes());
    bytes
}

#[test]
fn decompile_recognizes_an_exact_thumb_symbol_value_on_cli_and_mcp() {
    let cold = Cold::new("onecall-thumb-symbol", &thumb_symbol());
    let store = cold.store("cli");
    let tagged = ["decompile", &cold.path, "0x8048109"];
    let check = |answer: &Value| {
        assert_eq!(answer["address"], "0x8048108", "{answer}");
        assert_eq!(answer["address_match"], "elf_symbol", "{answer}");
        assert_eq!(answer["function"]["name"], "start", "{answer}");
        assert!(
            answer["pseudocode"]
                .as_str()
                .is_some_and(|s| s.contains("0x2a")),
            "{answer}"
        );
    };
    let brief = held_ok(
        &store,
        &["decompile", &cold.path, "0x8048109", "--detail", "brief"],
    );
    check(&brief);
    let first = held_ok(&store, &tagged);
    check(&first);
    assert_brief_of(&brief, &first, "");
    let page = held_ok(
        &store,
        &["decompile", &cold.path, "0x8048109", "--max-bytes", "1"],
    );
    assert_eq!(
        page["next_call"]["arguments"]["address"], "0x8048108",
        "{page}"
    );
    assert!(page["next_call"]["arguments"].get("assume_entry").is_none());
    let canonical = held_ok(&store, &["decompile", &cold.path, "0x8048108"]);
    assert_eq!(canonical["address_match"], "entry", "{canonical}");
    assert_eq!(canonical["function"]["evidence"], json!(["symbol"]));
    assert_eq!(
        canonical["decompilation"]["artifact_id"],
        first["decompilation"]["artifact_id"]
    );
    let interior = held_ok(&store, &["decompile", &cold.path, "0x804810b"]);
    assert_eq!(interior["address_match"], "body", "{interior}");
    assert_eq!(interior["address"], "0x8048108");

    let inputs = cold.store("inputs");
    fs::create_dir(&inputs).unwrap();
    fs::write(inputs.join("thumb.elf"), thumb_symbol()).unwrap();
    let mut server = Server::start(&cold.store("mcp"), &inputs, &[]);
    let imported = text_payload(&server.call("import_artifact", json!({"path": "thumb.elf"})));
    assert_eq!(imported["binary_id"], cold.binary_id);
    let args = json!({"binary_id": cold.binary_id, "address": "0x8048109"});
    check(&text_payload(&server.held("decompile", args.clone())));
    let full = text_payload(&server.held(
        "decompile",
        json!({
            "binary_id": cold.binary_id, "address": "0x8048109", "detail": "full",
        }),
    ));
    check(&full);
    assert_eq!(full["function"]["address"], "0x8048108");
    check(&text_payload(&server.held("decompile", args)));
}

#[test]
fn an_odd_byte_alone_does_not_declare_a_thumb_start() {
    // Remove both symbol tables, leaving only the program header and code.
    let mut stripped = thumb_symbol();
    stripped[32..36].fill(0);
    stripped[46..52].fill(0);
    let cold = Cold::new("onecall-thumb-stripped", &stripped);
    let result = cold.cold("decompile", &["0x8048109"]);
    assert_eq!(result["address_match"], "unresolved", "{result}");
    assert!(result["pseudocode"].is_null());
    assert!(result["next"].as_str().unwrap().contains("--assume-entry"));
    let inputs = cold.store("inputs");
    fs::create_dir(&inputs).unwrap();
    fs::write(inputs.join("stripped.elf"), stripped).unwrap();
    let mut server = Server::start(&cold.store("mcp"), &inputs, &[]);
    let brief = text_payload(&server.call(
        "decompile",
        json!({"path": "stripped.elf", "address": "0x8048108"}),
    ));
    assert_eq!(brief["address_match"], "unresolved", "{brief}");
    assert!(brief["pseudocode"].is_null());
    assert!(
        brief["next"]
            .as_str()
            .unwrap()
            .contains("assume_entry: true")
    );
    drop(server);

    // The dynamic and regular function symbols disagree on the mode.
    let mut conflict = thumb_symbol();
    conflict[0x184..0x188].copy_from_slice(&0x0804_8108_u32.to_le_bytes());
    conflict[0x188..0x18c].copy_from_slice(&4_u32.to_le_bytes());
    conflict[0x18e..0x190].copy_from_slice(&1_u16.to_le_bytes());
    let cold = Cold::new("onecall-thumb-mode-conflict", &conflict);
    let result = cold.cold("decompile", &["0x8048109"]);
    assert_eq!(result["address_match"], "body", "{result}");
}

/// The first MCP decompile by address in a fresh store answers from the
/// symbol table's start without the function index, and its virtual calls
/// build the index. Every later call resolves the address in that index and
/// has the function's row, from which the declaration takes the types of
/// the function's own symbol. The first answer is the later ones.
#[test]
fn the_first_mcp_decompile_of_a_fresh_store_answers_as_later_ones() {
    let scratch = fixtures::Scratch::new("onecall-mcp-first-answer");
    let import_root = scratch.0.join("inputs");
    std::fs::create_dir_all(&import_root).unwrap();
    let file = import_root.join("hier.dylib");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/classes/hier-macho-O2.dylib"),
        &file,
    )
    .unwrap();
    // The address, found in another store.
    let (found, answer) = zword(
        &scratch.0.join("lookup"),
        &["find-function", file.to_str().unwrap(), "use_shape"],
    );
    assert!(found, "{answer}");
    let address = answer["matches"][0]["address"].as_str().unwrap().to_owned();

    let store = scratch.0.join("store");
    // A private state folder of its own: with a usable installation key the
    // restarted server knows the store as this installation's, so its
    // replies carry no store_provenance label whatever the machine's own
    // state folder allows.
    let state = scratch.0.join("state");
    let mut server = Server::start_with_state(&store, &import_root, &[], Some(&state));
    let arguments = json!({"path": "hier.dylib", "address": address});
    let mut first = text_payload(&server.call("decompile", arguments.clone()));
    // The first answer is the later ones: one that says its budget ended
    // before the second pass (`refinement`) fails the test here. With
    // ZWORD_TEST_TOLERATE_LOAD=1 such an answer must say so truthfully and
    // have none of the pending detail, and the repeat it asks for is held
    // to every assertion below, as an answer without `refinement` is.
    let mut repeats = 0;
    while let Some(refinement) = first.get("refinement") {
        assert_eq!(first["status"], "complete", "{first}");
        assert_eq!(refinement["state"], "pending", "{first}");
        default_budget_ended(refinement, &first);
        assert_eq!(
            refinement["pending"],
            json!(["function", "index", "declaration_types"]),
            "{first}"
        );
        assert_eq!(refinement["retryable"], true, "{first}");
        assert_eq!(refinement["retry"]["tool"], "decompile", "{first}");
        assert!(first.get("function").is_none(), "{first}");
        assert!(first["classes"]["signature"].is_null(), "{first}");
        assert!(
            first["pseudocode"]
                .as_str()
                .unwrap()
                .contains("\nuint64_t use_shape(uint64_t *x0) {\n"),
            "{first}"
        );
        repeats += 1;
        assert!(
            repeats <= MAX_BUDGET_REPEATS,
            "still pending after {MAX_BUDGET_REPEATS} repeats: {first}"
        );
        first = text_payload(&server.call("decompile", arguments.clone()));
    }
    assert_eq!(first["status"], "complete", "{first}");
    assert_eq!(first["function"]["named_by"], json!(["symbol"]), "{first}");
    assert_eq!(
        first["classes"]["signature"]["basis"], "mangled_symbol",
        "{first}"
    );
    assert!(
        first["pseudocode"]
            .as_str()
            .unwrap()
            .contains("\nuint64_t use_shape(Shape const* x0) {\n"),
        "{first}"
    );
    let later = text_payload(&server.call("decompile", arguments.clone()));
    assert_eq!(later, first);
    // A new process finds the stored index.
    drop(server);
    let mut server = Server::start_with_state(&store, &import_root, &[], Some(&state));
    let later = text_payload(&server.call("decompile", arguments));
    assert_eq!(later, first);
}

/// A first MCP decompile whose budget ends before the second pass returns
/// the first answer and says so in the answer: `refinement` names what is
/// pending, the budget and the time taken, and the call to repeat. The
/// repeat has the detail and no `refinement`.
#[test]
fn a_spent_budget_marks_the_first_mcp_decompile_answer() {
    let scratch = fixtures::Scratch::new("onecall-mcp-first-answer-budget");
    let import_root = scratch.0.join("inputs");
    std::fs::create_dir_all(&import_root).unwrap();
    let file = import_root.join("hier.dylib");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/classes/hier-macho-O2.dylib"),
        &file,
    )
    .unwrap();
    let (found, answer) = zword(
        &scratch.0.join("lookup"),
        &["find-function", file.to_str().unwrap(), "use_shape"],
    );
    assert!(found, "{answer}");
    let address = answer["matches"][0]["address"].as_str().unwrap().to_owned();

    let mut server = Server::start_with_state(
        &scratch.0.join("store"),
        &import_root,
        &[],
        Some(&scratch.0.join("state")),
    );
    let first = text_payload(&server.call(
        "decompile",
        json!({"path": "hier.dylib", "address": address, "budget_ms": 1}),
    ));
    assert_eq!(first["status"], "complete", "{first}");
    assert!(first.get("function").is_none(), "{first}");
    assert!(
        first["pseudocode"]
            .as_str()
            .unwrap()
            .contains("\nuint64_t use_shape(uint64_t *x0) {\n"),
        "{first}"
    );
    let refinement = &first["refinement"];
    assert_eq!(refinement["state"], "pending", "{first}");
    assert_eq!(refinement["bounded_by"], "budget_ms", "{first}");
    assert_eq!(refinement["budget_ms"], 1, "{first}");
    assert!(refinement["elapsed_ms"].as_u64().unwrap() >= 1, "{first}");
    assert_eq!(
        refinement["pending"],
        json!(["function", "index", "declaration_types"]),
        "{first}"
    );
    assert_eq!(refinement["retryable"], true, "{first}");
    assert!(
        refinement["message"]
            .as_str()
            .unwrap()
            .contains("Repeat the same call"),
        "{first}"
    );
    // The call to repeat is this one, by the binary's ID.
    let retry = &refinement["retry"];
    assert_eq!(retry["tool"], "decompile", "{first}");
    assert_eq!(retry["arguments"]["address"], address.as_str(), "{first}");
    assert_eq!(
        retry["arguments"]["binary_id"], first["binary_id"],
        "{first}"
    );

    assert_eq!(refinement["index_stored"], true, "{first}");

    // Repeated with the default budget, it answers with the detail. The
    // function index is stored by now, so the repeat has no second pass to
    // lose: a `refinement` here is the default budget ending.
    // The retry leaves out the 1 ms budget that just ended.
    let arguments = retry["arguments"].clone();
    assert!(arguments.get("budget_ms").is_none(), "{first}");
    let mut later = text_payload(&server.call("decompile", arguments.clone()));
    let mut repeats = 0;
    while let Some(refinement) = later.get("refinement") {
        assert_eq!(refinement["state"], "pending", "{later}");
        default_budget_ended(refinement, &later);
        repeats += 1;
        assert!(repeats <= MAX_BUDGET_REPEATS, "still pending: {later}");
        later = text_payload(&server.call("decompile", arguments.clone()));
    }
    assert_eq!(later["status"], "complete", "{later}");
    assert_eq!(later["function"]["named_by"], json!(["symbol"]), "{later}");
    assert!(
        later["pseudocode"]
            .as_str()
            .unwrap()
            .contains("\nuint64_t use_shape(Shape const* x0) {\n"),
        "{later}"
    );
}

/// A first answer that carries `refinement` is not kept in the server's
/// result cache. A decompile by binary ID is answered from that cache when
/// the same call finished before, so a kept pending answer would be served
/// to every repeat of the call and the detail would never arrive. The
/// retry the answer names runs with the default budget and has the detail
/// at once.
#[test]
fn the_retry_of_a_pending_mcp_decompile_answer_is_answered_anew() {
    let scratch = fixtures::Scratch::new("onecall-mcp-pending-retry");
    let import_root = scratch.0.join("inputs");
    std::fs::create_dir_all(&import_root).unwrap();
    let file = import_root.join("hier.dylib");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/classes/hier-macho-O2.dylib"),
        &file,
    )
    .unwrap();
    let (found, answer) = zword(
        &scratch.0.join("lookup"),
        &["find-function", file.to_str().unwrap(), "use_shape"],
    );
    assert!(found, "{answer}");
    let address = answer["matches"][0]["address"].as_str().unwrap().to_owned();

    // Imported and nothing else: the store has no function index.
    let store = scratch.0.join("store");
    let id = ok(&store, &["import", file.to_str().unwrap()])["binary_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut server =
        Server::start_with_state(&store, &import_root, &[], Some(&scratch.0.join("state")));
    let first = text_payload(&server.call(
        "decompile",
        json!({"binary_id": id, "address": address, "budget_ms": 1}),
    ));
    assert_eq!(first["status"], "complete", "{first}");
    assert_eq!(first["refinement"]["state"], "pending", "{first}");
    assert!(first.get("function").is_none(), "{first}");
    let retry = first["refinement"]["retry"].clone();
    assert_eq!(retry["tool"], "decompile", "{first}");
    assert_eq!(retry["arguments"]["binary_id"], id.as_str(), "{first}");
    assert_eq!(retry["arguments"]["address"], address.as_str(), "{first}");
    // The budget that just ended is not repeated: the retry runs with the
    // default.
    assert!(retry["arguments"].get("budget_ms").is_none(), "{first}");

    // The retry, verbatim, delivers the detail on the first repeat. It runs
    // with the default budget, so a reply that says the budget ended fails
    // the test as in every other default-budget call (and is repeated only
    // with ZWORD_TEST_TOLERATE_LOAD=1).
    let mut later = text_payload(&server.call("decompile", retry["arguments"].clone()));
    let mut repeats = 0;
    while later["status"] == "preparing" || later.get("refinement").is_some() {
        let signal = if later["status"] == "preparing" {
            &later["preparing"]
        } else {
            assert_eq!(later["refinement"]["state"], "pending", "{later}");
            &later["refinement"]
        };
        default_budget_ended(signal, &later);
        repeats += 1;
        assert!(
            repeats <= MAX_BUDGET_REPEATS,
            "the retry of a pending answer never answers with the detail: {later}"
        );
        later = text_payload(&server.call("decompile", retry["arguments"].clone()));
    }
    // The first call itself, repeated with its 1 ms budget, is the call the
    // result cache would have kept the pending answer for: it is answered
    // anew too (from the index now stored, or `preparing` when 1 ms ends
    // before that), never with the pending answer again.
    let same = text_payload(&server.call(
        "decompile",
        json!({"binary_id": id, "address": address, "budget_ms": 1}),
    ));
    assert!(same.get("refinement").is_none(), "{same}");
    assert_ne!(same, first);
    assert_eq!(later["status"], "complete", "{later}");
    assert_eq!(later["function"]["named_by"], json!(["symbol"]), "{later}");
    assert_eq!(
        later["classes"]["signature"]["basis"], "mangled_symbol",
        "{later}"
    );
    assert!(
        later["pseudocode"]
            .as_str()
            .unwrap()
            .contains("\nuint64_t use_shape(Shape const* x0) {\n"),
        "{later}"
    );
    // The answer with the detail is the one served from then on.
    assert_eq!(
        text_payload(&server.call("decompile", retry["arguments"].clone())),
        later
    );
}

#[test]
fn the_mcp_server_sends_each_result_once_and_lists_the_one_call_tools() {
    let scratch = fixtures::Scratch::new("onecall-wire");
    let import_root = scratch.0.join("inputs");
    std::fs::create_dir_all(&import_root).unwrap();
    std::fs::write(
        import_root.join("fixture.elf"),
        onecall_fixtures::elf(fixtures::elf64()),
    )
    .unwrap();

    let mut server = Server::start(&scratch.0.join("store"), &import_root, &[]);
    let tools = server.request("tools/list", json!({}));
    let names: Vec<&str> = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    for tool in [
        "find_function",
        "function_at",
        "decompile",
        "xrefs",
        "callers",
        "callees",
        "find_string",
        "prepare_binary",
        "start_sweep",
        "sweep_job_status",
        "cancel_sweep",
    ] {
        assert!(names.contains(&tool), "{tool} is not listed in {names:?}");
    }

    let result = server.held("callers", json!({"path": "fixture.elf", "name": "helper"}));
    assert_eq!(result["isError"], false, "{result}");
    assert!(
        result.get("structuredContent").is_none(),
        "the payload must be sent once: {result}"
    );
    let content = result["content"].as_array().unwrap();
    assert_eq!(content.len(), 1);
    let payload: Value = serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["total"], 1, "{payload}");
    assert_eq!(payload["callers"][0]["name"], "main");
    assert_eq!(payload["callers"][0]["call_sites"], json!(["0x400107"]));

    assert_eq!(payload["detail"], "brief");
    assert!(payload["binary_id"].is_string() && payload.get("input").is_none());

    let decompiled =
        text_payload(&server.held("decompile", json!({"path": "fixture.elf", "name": "main"})));
    assert_eq!(
        decompiled["function"],
        json!({"name": "main", "named_by": ["symbol"]}),
        "{decompiled}"
    );
    assert_eq!(decompiled["complete_text"], true);
    assert!(decompiled.get("next_call").is_none(), "{decompiled}");
    let cut = text_payload(&server.held(
        "decompile",
        json!({"path": "fixture.elf", "name": "main", "max_bytes": 1}),
    ));
    assert_eq!(cut["complete_text"], false, "{cut}");
    assert_eq!(
        cut["next_call"],
        json!({"tool": "decompile", "arguments": {
            "binary_id": payload["binary_id"], "address": "0x400100", "offset": 1,
            "max_reply_bytes": 16384, "max_bytes": 1, "detail": "brief",
            "with_evidence": false, "assume_entry": false}}),
        "{cut}"
    );
    let mut page = cut;
    let mut continued = String::new();
    loop {
        continued.push_str(page["pseudocode"].as_str().unwrap());
        let Some(next) = page["next_offset"].as_u64() else {
            assert!(page.get("next_call").is_none(), "{page}");
            break;
        };
        let arguments = &page["next_call"]["arguments"];
        assert_eq!(arguments["offset"], next, "{page}");
        assert_eq!(arguments["max_bytes"], 1, "{page}");
        assert_eq!(next as usize, continued.lines().count(), "{page}");
        page = text_payload(&server.held("decompile", arguments.clone()));
    }
    assert_eq!(continued, decompiled["pseudocode"]);
    let found = text_payload(&server.held(
        "find_function",
        json!({"path": "fixture.elf", "name": "main"}),
    ));
    assert_eq!(
        found["matches"][0]["named_by"],
        json!(["symbol"]),
        "{found}"
    );

    let refused = server.call(
        "metadata",
        json!({"path": "fixture.elf", "kind": "classes", "detail": "full"}),
    );
    assert_eq!(refused["isError"], true, "{refused}");
    assert!(
        refused["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("does not accept the argument"),
        "{refused}"
    );
    let full = text_payload(&server.held(
        "callers",
        json!({"path": "fixture.elf", "name": "helper", "detail": "full"}),
    ));
    assert!(full["input"].is_object() && full["reference_index"].is_object());
    assert_eq!(full["callers"][0]["call_site_count"], 1);
    assert_eq!(
        full["callers"][0]["call_sites"],
        payload["callers"][0]["call_sites"]
    );
    let refused = server.call(
        "callers",
        json!({"path": "fixture.elf", "name": "helper", "detail": "verbose"}),
    );
    assert_eq!(refused["isError"], true, "{refused}");

    let again = server.held(
        "callers",
        json!({"binary_id": payload["binary_id"], "name": "helper"}),
    );
    let repeated: Value =
        serde_json::from_str(again["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(repeated["callers"], payload["callers"], "{repeated}");

    let bad = server.call("callers", json!({"name": "helper"}));
    assert_eq!(bad["isError"], true);
    assert!(bad.get("structuredContent").is_none());
    assert!(
        bad["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("binary_id or path")
    );
    drop(server);

    let mut both = Server::start(
        &scratch.0.join("store"),
        &import_root,
        &["--structured-content"],
    );
    let result = both.held("callers", json!({"path": "fixture.elf", "name": "helper"}));
    let text: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(result["structuredContent"], text);
    assert_eq!(text["callers"][0]["name"], "main");
}

#[test]
fn apple_firmware_accepts_a_call_that_leaves_out_every_optional_field() {
    // The optional `limit` once reached the firmware arguments as JSON
    // null, which their usize field with a default refused, so every
    // operation failed unless the client passed a limit.
    let scratch = fixtures::Scratch::new("onecall-firmware");
    let import_root = scratch.0.join("inputs");
    std::fs::create_dir_all(&import_root).unwrap();
    std::fs::write(
        import_root.join("fixture.elf"),
        onecall_fixtures::elf(fixtures::elf64()),
    )
    .unwrap();
    let mut server = Server::start(&scratch.0.join("store"), &import_root, &[]);
    let imported =
        text_payload(&server.call("callers", json!({"path": "fixture.elf", "name": "helper"})));
    let binary_id = imported["binary_id"].clone();
    for operation in ["inspect", "select"] {
        let result = server.call(
            "apple_firmware",
            json!({"operation": operation, "binary_id": binary_id}),
        );
        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        assert!(
            !text.contains("invalid type: null"),
            "{operation}: the omitted limit reached the arguments as null: {result}"
        );
        let with_limit = server.call(
            "apple_firmware",
            json!({"operation": operation, "binary_id": binary_id, "limit": 50}),
        );
        assert_eq!(
            result["isError"], with_limit["isError"],
            "{operation}: leaving out the limit changes the outcome: {result} / {with_limit}"
        );
        assert_eq!(
            result["content"], with_limit["content"],
            "{operation}: the default limit is 50"
        );
    }
}

/// `apple_firmware` takes the code ranges of a raw image as the command line
/// does.
#[test]
fn apple_firmware_takes_the_code_ranges_of_a_raw_image() {
    let scratch = fixtures::Scratch::new("onecall-code-ranges");
    let import_root = scratch.0.join("inputs");
    std::fs::create_dir_all(&import_root).unwrap();
    let image = include_bytes!("fixtures/raw_arm32/thumb.bin");
    std::fs::write(import_root.join("thumb.bin"), image).unwrap();
    let mut server = Server::start(&scratch.0.join("store"), &import_root, &[]);
    let imported = text_payload(&server.call("import_artifact", json!({"path": "thumb.bin"})));
    let mut select = |code: &[&str]| {
        server.call(
            "apple_firmware",
            json!({
                "operation": "select",
                "binary_id": imported["binary_id"],
                "arch": "arm",
                "base": "0x20040000",
                "code": code,
            }),
        )
    };
    let stated = text_payload(&select(&["0x20040000:0x20040318"]));
    assert_eq!(stated["view"]["layout_state"], "user_supplied", "{stated}");
    let refused = select(&["0x20040000:0x20050000"]).to_string();
    assert!(refused.contains("outside the image"), "{refused}");
}

/// The text of a tool result's single JSON block.
fn text_payload(result: &Value) -> Value {
    assert_eq!(result["isError"], false, "{result}");
    serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[test]
fn read_decompilation_has_bounded_default_and_wide_opt_in() {
    let scratch = fixtures::Scratch::new("onecall-long-page");
    let import_root = scratch.0.join("inputs");
    std::fs::create_dir_all(&import_root).unwrap();

    std::fs::write(
        import_root.join("calls.elf"),
        fixtures::elf64_code(&onecall_fixtures::many_calls(300)),
    )
    .unwrap();
    let mut server = Server::start(&scratch.0.join("store"), &import_root, &[]);
    let whole = text_payload(&server.call(
        "decompile",
        json!({"path": "calls.elf", "address": "0x1000", "budget_ms": 600000, "detail": "full"}),
    ));
    let binary_id = whole["binary_id"].clone();
    let pin = whole["decompilation"]["artifact_id"].clone();
    let count = whole["decompilation"]["line_count"].as_u64().unwrap() as usize;
    assert!(count > 300, "{count} lines");

    let mut paged = Vec::new();
    let mut offset = Value::from(0);
    while !offset.is_null() {
        let page = text_payload(&server.call(
            "read_decompilation",
            json!({"binary_id": binary_id, "address": "0x1000", "artifact_id": pin,
                   "offset": offset, "limit": 128, "tokens": true}),
        ));
        let lines = page["lines"].as_array().unwrap();
        assert!(!lines.is_empty() && lines.len() <= 128);
        assert!(serde_json::to_vec(&page).unwrap().len() <= 16384);
        assert_eq!(page["offset"], paged.len());
        paged.extend(page["lines"].as_array().unwrap().iter().cloned());
        offset = page["next_offset"].clone();
        assert!(offset.is_null() || offset == paged.len());
    }
    assert_eq!(paged.len(), count);

    assert!(paged.iter().any(|line| line.get("tokens").is_some()));

    let request =
        json!({"binary_id": binary_id, "address": "0x1000", "artifact_id": pin, "limit": 1024});
    let first = text_payload(&server.call("read_decompilation", request.clone()));
    let next = first["next_offset"].as_u64().unwrap() as usize;
    assert_eq!(next, first["lines"].as_array().unwrap().len());
    assert!(next > 0 && next < count);
    assert!(serde_json::to_vec(&first).unwrap().len() <= 16384);

    let wide = 524288;
    let one = text_payload(&server.call(
        "read_decompilation",
        json!({"binary_id": binary_id, "address": "0x1000", "artifact_id": pin,
               "limit": 1024, "max_reply_bytes": wide}),
    ));
    assert_eq!(one["next_offset"], Value::Null);
    let lines = one["lines"].as_array().unwrap();
    assert_eq!(lines.len(), count);
    assert_eq!(first["lines"].as_array().unwrap(), &lines[..next]);
    for (line, reference) in lines.iter().zip(&paged) {
        assert!(line.get("tokens").is_none(), "{line}");
        assert_eq!(line["text"], reference["text"]);
        assert_eq!(line["source"], reference["source"]);
    }
    let with_tokens = text_payload(&server.call(
        "read_decompilation",
        json!({"binary_id": binary_id, "address": "0x1000", "artifact_id": pin,
               "limit": 1024, "tokens": true, "max_reply_bytes": wide}),
    ));
    assert_eq!(with_tokens["lines"].as_array().unwrap(), &paged);

    let window = text_payload(&server.call(
        "read_decompilation",
        json!({"binary_id": binary_id, "address": "0x1000", "artifact_id": pin,
               "offset": 120, "limit": 150, "tokens": true, "max_reply_bytes": wide}),
    ));
    assert_eq!(window["lines"].as_array().unwrap(), &paged[120..270]);
    assert_eq!(window["next_offset"], 270);

    let refused = server.call(
        "read_decompilation",
        json!({"binary_id": binary_id, "address": "0x1000", "artifact_id": pin, "limit": 1025}),
    );
    assert_eq!(refused["isError"], true, "{refused}");

    let tools = server.request("tools/list", json!({}));
    let schema = |name: &str| {
        tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == name)
            .unwrap_or_else(|| panic!("{name} is listed"))["inputSchema"]["properties"]
            .clone()
    };
    let lines = schema("read_decompilation");
    assert_eq!(lines["limit"]["maximum"], 1024, "{lines}");
    assert_eq!(lines["max_reply_bytes"]["minimum"], 1024, "{lines}");
    assert_eq!(lines["max_reply_bytes"]["maximum"], 1572864, "{lines}");
    assert!(lines.get("tokens").is_some(), "{lines}");
    let diagnostics = schema("read_decompilation_diagnostics");
    assert_eq!(diagnostics["limit"]["maximum"], 128, "{diagnostics}");
    assert!(diagnostics.get("tokens").is_none(), "{diagnostics}");
    let too_many = server.call(
        "read_decompilation_diagnostics",
        json!({"binary_id": binary_id, "address": "0x1000", "artifact_id": pin, "limit": 129}),
    );
    assert_eq!(too_many["isError"], true, "{too_many}");
}

/// A streamable HTTP MCP session with a `zword-mcp --listen` child. Each
/// request is one HTTP/1.1 exchange on its own connection.
struct HttpSession {
    address: std::net::SocketAddr,
    session: Option<String>,
    next: u64,
}

/// The bearer token the HTTP test server is started with.
const HTTP_TOKEN: &str = "zword-test-token-0123456789abcdef0123456789abcdef";

/// One HTTP/1.1 response: status, lower-case headers, and the body.
fn http_post(
    address: std::net::SocketAddr,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, Vec<(String, String)>, String) {
    let authorization = format!("Bearer {HTTP_TOKEN}");
    let mut with_token = vec![("Authorization", authorization.as_str())];
    with_token.extend_from_slice(headers);
    http_post_raw(address, &with_token, body)
}

/// [`http_post`] with exactly the given headers (no token).
fn http_post_raw(
    address: std::net::SocketAddr,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, Vec<(String, String)>, String) {
    use std::io::Read;
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(120)))
        .unwrap();
    let mut request = format!(
        "POST /mcp HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\nConnection: close\r\n\
         Content-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("an HTTP response head");
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .expect("an HTTP status line");
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let mut body = raw[split + 4..].to_vec();
    let chunked = headers
        .iter()
        .any(|(name, value)| name == "transfer-encoding" && value.contains("chunked"));
    if chunked {
        // RFC 9112, 7.1: hexadecimal size, CRLF, data, CRLF; size 0 ends.
        let mut decoded = Vec::new();
        let mut at = 0;
        loop {
            let line_end = at + body[at..].windows(2).position(|w| w == b"\r\n").unwrap();
            let size_text = String::from_utf8_lossy(&body[at..line_end]).into_owned();
            let size =
                usize::from_str_radix(size_text.split(';').next().unwrap().trim(), 16).unwrap();
            if size == 0 {
                break;
            }
            decoded.extend_from_slice(&body[line_end + 2..line_end + 2 + size]);
            at = line_end + 2 + size + 2;
        }
        body = decoded;
    }
    (status, headers, String::from_utf8(body).unwrap())
}

impl HttpSession {
    fn start(address: std::net::SocketAddr) -> Self {
        let mut session = Self {
            address,
            session: None,
            next: 0,
        };
        session.request(
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "concurrency-test", "version": "1"},
            }),
        );
        let (status, _, _) = session.post(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
        assert!((200..300).contains(&status), "initialized: {status}");
        session
    }

    fn post(&mut self, message: &Value) -> (u16, Vec<(String, String)>, String) {
        let mut headers = vec![("MCP-Protocol-Version", "2025-03-26")];
        if let Some(session) = &self.session {
            headers.push(("Mcp-Session-Id", session.as_str()));
        }
        http_post(self.address, &headers, &message.to_string())
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let id = self.next;
        let (status, headers, body) = self.post(&json!({
            "jsonrpc": "2.0", "id": id, "method": method, "params": params,
        }));
        assert_eq!(status, 200, "{method}: {body}");
        if let Some((_, session)) = headers.iter().find(|(name, _)| name == "mcp-session-id") {
            self.session = Some(session.clone());
        }
        // A JSON response, or one server-sent event holding it.
        let json_text = body
            .lines()
            .find_map(|line| line.strip_prefix("data:"))
            .map_or(body.as_str(), str::trim);
        let message: Value = serde_json::from_str(json_text).unwrap();
        assert_eq!(message["id"], id, "{message}");
        assert!(message.get("error").is_none(), "{message}");
        message["result"].clone()
    }

    fn call(&mut self, tool: &str, arguments: Value) -> Value {
        self.request("tools/call", json!({"name": tool, "arguments": arguments}))
    }
}

/// The JSON a tool result carries, and its length in bytes.
fn payload(result: &Value) -> (Value, usize) {
    assert_eq!(result["isError"], false, "{result}");
    let text = result["content"][0]["text"].as_str().unwrap();
    (serde_json::from_str(text).unwrap(), text.len())
}

/// Several MCP clients, over stdio and over HTTP, read through the one-call
/// tools while a background sweep job of the HTTP server analyzes a large
/// image in the same store. Every answer must be the documented one and
/// bounded in size, and the sweep must still finish with every candidate.
#[test]
fn stdio_and_http_clients_read_correctly_while_a_background_sweep_runs() {
    const CALLEES: usize = 1500;
    const ROUNDS: usize = 12;
    const MAX_ANSWER_BYTES: usize = 64 * 1024;
    let scratch = fixtures::Scratch::new("onecall-concurrent");
    let import_root = scratch.0.join("inputs");
    std::fs::create_dir_all(&import_root).unwrap();
    std::fs::write(
        import_root.join("fixture.elf"),
        onecall_fixtures::elf(fixtures::elf64()),
    )
    .unwrap();
    // Call `i` is at 0x1000 + 5i and targets 0x1000 + 5n + 1 + i.
    std::fs::write(
        import_root.join("big.elf"),
        fixtures::elf64_code(&onecall_fixtures::many_calls(CALLEES)),
    )
    .unwrap();
    let store = scratch.0.join("store");

    // The HTTP server reports its port on stderr.
    let mut http = Command::new(env!("CARGO_BIN_EXE_zword-mcp"))
        .args(
            std::env::var("ZWORD_TEST_MCP_ARGS")
                .unwrap_or_default()
                .split_whitespace(),
        )
        .args(["--listen", "127.0.0.1:0", "--jobs", "4", "--store"])
        .arg(&store)
        .arg("--import-root")
        .arg(&import_root)
        .env("ZWORD_MCP_HTTP_TOKEN", HTTP_TOKEN)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starting zword-mcp --listen");
    struct Kill(std::process::Child);
    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut stderr = BufReader::new(http.stderr.take().unwrap());
    let http = Kill(http);
    let address: std::net::SocketAddr = loop {
        let mut line = String::new();
        assert!(stderr.read_line(&mut line).unwrap() > 0, "no listen line");
        if let Some(rest) = line.trim().strip_prefix("Listening at http://") {
            break rest.trim_end_matches("/mcp").parse().unwrap();
        }
    };
    // Keep draining stderr so the server never blocks on a full pipe.
    std::thread::spawn(move || {
        let mut sink = String::new();
        while stderr.read_line(&mut sink).is_ok_and(|read| read > 0) {
            sink.clear();
        }
    });

    // The HTTP transport answers nothing without the bearer token, with a
    // wrong one, or to a request a web page sent.
    let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#;
    assert_eq!(http_post_raw(address, &[], initialize).0, 401);
    assert_eq!(
        http_post_raw(
            address,
            &[(
                "Authorization",
                "Bearer zword-test-token-wrong-0123456789abcdef0123"
            )],
            initialize
        )
        .0,
        401
    );
    assert_eq!(
        http_post(
            address,
            &[("Origin", "https://attacker.example")],
            initialize
        )
        .0,
        403
    );

    let mut control = HttpSession::start(address);
    let (started, _) = payload(&control.call(
        "start_sweep",
        json!({"path": "big.elf", "workers": 1, "max_scan_bytes": 0}),
    ));
    assert_eq!(started["status"], "running", "{started}");
    let (big_id, sweep_id) = (started["binary_id"].clone(), started["sweep_id"].clone());

    // Expected answers, from the bytes of the two fixtures.
    let check = |tool: &str, answer: &Value, round: usize| match tool {
        "callers" => {
            assert_eq!(answer["total"], 1, "{answer}");
            assert_eq!(answer["callers"][0]["name"], "main", "{answer}");
            assert_eq!(answer["callers"][0]["call_sites"], json!(["0x400107"]));
        }
        "big_callers" => {
            let index = (round * 97) % CALLEES;
            let site = format!("{:#x}", 0x1000 + 5 * index);
            assert_eq!(answer["total"], 1, "{answer}");
            assert_eq!(answer["callers"][0]["address"], "0x1000", "{answer}");
            assert_eq!(answer["callers"][0]["call_sites"], json!([site]));
        }
        "find_function" => {
            let found = answer["matches"].as_array().unwrap();
            assert!(found.iter().any(|f| f["address"] == "0x400100"), "{answer}");
        }
        _ => unreachable!(),
    };
    let calls = |round: usize| {
        let index = (round * 97) % CALLEES;
        let target = format!("{:#x}", 0x1000 + 5 * CALLEES + 1 + index);
        vec![
            (
                "callers",
                "callers",
                json!({"path": "fixture.elf", "name": "helper"}),
            ),
            (
                "find_function",
                "find_function",
                json!({"path": "fixture.elf", "name": "main"}),
            ),
            (
                "big_callers",
                "callers",
                json!({"path": "big.elf", "address": target, "budget_ms": 600000}),
            ),
        ]
    };

    let mut clients: Vec<std::thread::JoinHandle<usize>> = Vec::new();
    for _ in 0..2 {
        clients.push(std::thread::spawn(move || {
            let mut session = HttpSession::start(address);
            let mut largest = 0;
            for round in 0..ROUNDS {
                for (kind, tool, arguments) in calls(round) {
                    let (answer, size) =
                        payload(&held(|| session.call(tool, arguments.clone()), reply_in));
                    check(kind, &answer, round);
                    largest = largest.max(size);
                }
            }
            largest
        }));
    }
    for client in 0..2 {
        let (store, import_root) = (store.clone(), import_root.clone());
        clients.push(std::thread::spawn(move || {
            let mut server = Server::start(&store, &import_root, &[]);
            let mut largest = 0;
            for round in 0..ROUNDS {
                for (kind, tool, arguments) in calls(round + client) {
                    let result = server.held(tool, arguments);
                    let (answer, size) = payload(&result);
                    check(kind, &answer, round + client);
                    largest = largest.max(size);
                }
            }
            largest
        }));
    }
    for client in clients {
        let largest = client.join().expect("a client thread failed");
        assert!(largest <= MAX_ANSWER_BYTES, "an answer had {largest} bytes");
    }

    // The sweep finishes with a row for every candidate.
    let mut status = Value::Null;
    for _ in 0..20 {
        status = payload(&control.call(
            "sweep_job_status",
            json!({"binary_id": big_id, "sweep_id": sweep_id, "wait_ms": 30000}),
        ))
        .0;
        if status["status"] == "finished" {
            break;
        }
    }
    assert_eq!(status["status"], "finished", "{status}");
    assert_eq!(status["stop_reason"], "finished", "{status}");
    let report = &status["report"]["progress"];
    assert_eq!(report["pending"], 0, "{status}");
    assert_eq!(report["candidate_count"], CALLEES + 1, "{status}");
    drop(http);
}

/// A data symbol from the CLI: `find-function` puts it in `matches` with
/// kind data and decompilable false, its pointee read through the chained
/// rebase, and `function-at` inside it names it. `_msg` at 0x8008 is the
/// rebase to "hi" at 0x4b8 that tests/fixtures/macho_fixups/README.md lists.
#[test]
fn find_function_marks_a_data_symbol_as_not_code() {
    let bytes = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/macho_fixups/lld-arm64-chained.dylib"),
    )
    .unwrap();
    let cold = Cold::new("onecall-data-symbol", &bytes);
    let (_, brief) = zword_as(
        &cold.store("store-brief"),
        &["find-function", &cold.path, "_msg"],
        false,
    );
    assert!(brief.get("functions").is_none(), "{brief}");
    let row = &brief["matches"][0];
    assert_eq!(row["kind"], "data", "{brief}");
    assert_eq!(row["address"], "0x8008");
    assert_eq!(row["decompilable"], false);
    assert_eq!(row["pointee"]["to"]["text"], "hi", "{brief}");
    let next = brief["next"].as_str().unwrap();
    assert!(
        next.contains("kind data") && next.contains("not code"),
        "{next}"
    );

    // decompile refuses the address, as the row says it would.
    let (_, refused) = zword_as(
        &cold.store("store-brief"),
        &["decompile", &cold.path, "0x8008"],
        false,
    );
    assert_ne!(refused["status"], "complete", "{refused}");

    let inside = cold.cold("function-at", &["0x800c"]);
    assert_eq!(inside["data_symbol"]["name"], "_msg", "{inside}");
    assert_eq!(inside["data_symbol"]["kind"], "data");
}
