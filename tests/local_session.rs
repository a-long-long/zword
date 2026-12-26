//! The private local session of a stdio `zword-mcp` as `session_info`
//! reports it: why it could not start, and the file it was opened from.

#![cfg(unix)]

use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
};

use serde_json::{Value, json};

#[path = "common/ask_again.rs"]
mod ask_again;
#[path = "common/native_fixtures.rs"]
mod fixtures;
#[path = "common/onecall_fixtures.rs"]
mod onecall_fixtures;

struct Server {
    child: Child,
    reader: BufReader<ChildStdout>,
    next: u64,
}

impl Server {
    fn start(store: &Path, import_root: &Path, state: &Path) -> Self {
        Self::with_args(store, import_root, state, &[])
    }

    fn with_args(store: &Path, import_root: &Path, state: &Path, args: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_zword-mcp"))
            .arg("--store")
            .arg(store)
            .arg("--import-root")
            .arg(import_root)
            .args(args)
            .env("ZWORD_STATE_DIR", state)
            .env_remove("ZWORD_MCP_NO_LOCAL_SESSION")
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
                "clientInfo": {"name": "local-session-test", "version": "1"},
            }),
        );
        let stdin = server.child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        .unwrap();
        server
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let id = self.next;
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
        )
        .unwrap();
        stdin.flush().unwrap();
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
                return message["result"].clone();
            }
        }
    }

    /// The answer of a tool call, which is repeated as it is while the reply
    /// says that its budget ended.
    fn call(&mut self, tool: &str, arguments: Value) -> Value {
        let asking = ask_again::Asking::new();
        loop {
            let result = self.request("tools/call", json!({"name": tool, "arguments": arguments}));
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
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Keep the socket independent of TMPDIR, test names and decimal PID width.
fn short_state() -> fixtures::Scratch {
    use std::os::unix::fs::DirBuilderExt;
    let base = if cfg!(target_os = "macos") {
        "/private/tmp"
    } else {
        "/tmp"
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = Path::new(base).join(format!("zls-{}-{now:x}", std::process::id()));
    // Reserve the name exclusively before passing ownership to the cleanup guard.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .unwrap();
    let state = fixtures::Scratch(path);
    let socket = state
        .0
        .join("sessions")
        .join(format!("{}.sock", "a".repeat(24)));
    assert!(socket.as_os_str().len() <= 103, "{socket:?}");
    state
}

fn inputs(scratch: &Path) -> (PathBuf, PathBuf) {
    let store = scratch.join("store");
    let inputs = scratch.join("inputs");
    std::fs::create_dir_all(&inputs).unwrap();
    std::fs::write(
        inputs.join("fixture.elf"),
        onecall_fixtures::elf(fixtures::elf64()),
    )
    .unwrap();
    (store, inputs)
}

#[test]
fn privileged_stdio_never_starts_an_attach_listener() {
    let scratch = fixtures::Scratch::new("privileged-stdio");
    let (store, inputs) = inputs(&scratch.0);
    let patches = scratch.0.join("patches");
    std::fs::create_dir(&patches).unwrap();
    for args in [
        &["--enable-debugger"][..],
        &["--patch-output-dir", patches.to_str().unwrap()],
    ] {
        let state = short_state();
        let mut server = Server::with_args(&store, &inputs, &state.0, args);
        let info = server.call("session_info", json!({}));
        assert_eq!(info["status"], "unavailable", "{args:?} {info}");
        assert!(info.get("start_failure").is_none(), "{info}");
        assert!(!state.0.join("sessions").exists());
    }
}

#[test]
fn imports_exclude_state_across_roots_and_aliases() {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, symlink};
    let scratch = fixtures::Scratch::new("private-state-import");
    let (store, inputs) = inputs(&scratch.0);
    let extra = scratch.0.join("extra");
    let state = extra.join("private");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(state.join("registry"))
        .unwrap();
    let key = state.join("installation.key");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key)
        .unwrap()
        .write_all(&[42; 32])
        .unwrap();
    std::fs::write(state.join("registry/entry"), b"private").unwrap();
    std::fs::write(extra.join("outside.bin"), b"public").unwrap();
    std::fs::hard_link(&key, inputs.join("alias")).unwrap();
    symlink("private", extra.join("redirect")).unwrap();
    let mut server = Server::with_args(
        &store,
        &inputs,
        &state,
        &[
            "--import-root",
            extra.to_str().unwrap(),
            "--no-local-session",
        ],
    );
    for path in [
        "private/installation.key",
        "private/registry/entry",
        "redirect/registry/entry",
        "private/../outside.bin",
        "alias",
    ] {
        let result = server.request(
            "tools/call",
            json!({"name": "import_artifact", "arguments": {"path": path}}),
        );
        assert_eq!(result["isError"], true, "{path} was admitted");
    }
    let result = server.request(
        "tools/call",
        json!({"name": "index_source_directory", "arguments": {"path": state.join("registry")}}),
    );
    assert_eq!(result["isError"], true);
    let source = server.call("index_source_directory", json!({"path": inputs}));
    assert_eq!(source["file_count"], 1, "{source}");
    assert!(
        server.call("import_artifact", json!({"path": "fixture.elf"}))["binary_id"].is_string()
    );
}

#[test]
fn a_session_that_cannot_start_says_why() {
    let scratch = fixtures::Scratch::new("local-session-failure");
    let (store, inputs) = inputs(&scratch.0);
    // `<state>/sessions/<24 hex digits>.sock` is past every sun_path.
    let deep = scratch.0.join("s".repeat(120));
    let mut server = Server::start(&store, &inputs, &deep);
    let info = server.call("session_info", json!({}));
    assert_eq!(info["status"], "unavailable", "{info}");
    let failure = &info["start_failure"];
    assert_eq!(failure["code"], "socket_path_too_long", "{info}");
    assert_eq!(failure["stage"], "bind");
    assert!(failure["path_bytes"].as_u64() > failure["limit_bytes"].as_u64());
    // Navigation reports the same cause; stdio tools still work.
    let shown = server.call("show_in_gui", json!({"binary_id": "a".repeat(64)}));
    assert_eq!(shown["start_failure"]["code"], "socket_path_too_long");
    let listed = server.call("list_functions", json!({"path": "fixture.elf"}));
    assert!(
        listed["functions"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty()),
        "{listed}"
    );
}

#[test]
fn session_info_names_the_file_the_session_opened() {
    let scratch = fixtures::Scratch::new("local-session-source");
    let (store, inputs) = inputs(&scratch.0);
    let state = short_state();
    let mut server = Server::start(&store, &inputs, &state.0);
    let before = server.call("session_info", json!({}));
    assert_eq!(before["status"], "complete", "{before}");
    assert!(before.get("source_name").is_none(), "{before}");
    assert!(before.get("source_names").is_none());
    let imported = server.call("import_artifact", json!({"path": "fixture.elf"}));
    let id = imported["binary_id"].as_str().unwrap().to_owned();
    let info = server.call("session_info", json!({}));
    assert_eq!(info["source_name"], "fixture.elf", "{info}");
    assert_eq!(info["source_binary_id"], id);
    assert_eq!(info["source_names"][&id], "fixture.elf");
    assert_eq!(info["open_binaries"][0], id);
    drop(server);
}
