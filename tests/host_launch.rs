//! `zword-mcp` as the stdio MCP server of a host application: trusted
//! local path opens (`--allow-path-open`), the launch options a host sets
//! (`--call-budget-ms`, `--max-output-bytes`, `--idle-shutdown-secs`)
//! and the end of the server when stdin closes.

use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

use serde_json::{Value, json};

#[path = "common/native_fixtures.rs"]
mod fixtures;
#[path = "common/onecall_fixtures.rs"]
mod onecall_fixtures;

struct Server {
    child: Child,
    reader: BufReader<ChildStdout>,
    next: u64,
    initialized: Value,
}

fn command(state: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_zword-mcp"));
    command
        .args(args)
        .env("ZWORD_STATE_DIR", state)
        .env_remove("ZWORD_MCP_ALLOW_PATH_OPEN")
        .env_remove("ZWORD_MCP_CALL_BUDGET_MS")
        .env_remove("ZWORD_MCP_MAX_OUTPUT_BYTES")
        .env_remove("ZWORD_MCP_IDLE_SHUTDOWN_SECS");
    command
}

impl Server {
    fn start(state: &Path, args: &[&str]) -> Self {
        Self::spawn(command(state, args))
    }

    fn spawn(mut command: Command) -> Self {
        let mut child = command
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
            initialized: Value::Null,
        };
        server.initialized = server.request(
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "host-launch-test", "version": "1"},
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
                return message["result"].clone();
            }
        }
    }

    /// A tool call: whether it failed, and its JSON answer.
    fn call(&mut self, tool: &str, arguments: Value) -> (bool, Value) {
        let result = self.request("tools/call", json!({"name": tool, "arguments": arguments}));
        let text = result["content"][0]["text"].as_str().unwrap_or("null");
        (
            result["isError"] == true,
            serde_json::from_str(text).unwrap(),
        )
    }

    /// Wait for the server to exit by itself.
    fn exit_within(&mut self, limit: Duration) -> Option<ExitStatus> {
        let started = Instant::now();
        while started.elapsed() < limit {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }

    /// Close stdin, as a host does when it is done.
    fn close_stdin(&mut self) {
        drop(self.child.stdin.take());
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A store, a state directory and a fixture outside both, with no import
/// root.
struct Layout {
    scratch: fixtures::Scratch,
    store: PathBuf,
    state: PathBuf,
    fixture: PathBuf,
}

fn layout(name: &str, code: Option<&[u8]>) -> Layout {
    let scratch = fixtures::Scratch::new(name);
    let store = scratch.0.join("store");
    let state = scratch.0.join("state");
    let samples = scratch.0.join("samples");
    for directory in [&state, &samples] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let bytes = match code {
        Some(code) => fixtures::elf64_code(code),
        None => onecall_fixtures::elf(fixtures::elf64()),
    };
    let fixture = samples.join("fixture.elf");
    std::fs::write(&fixture, bytes).unwrap();
    let fixture = fixture.canonicalize().unwrap();
    Layout {
        scratch,
        store,
        state,
        fixture,
    }
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn files_under(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap().flatten() {
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            files_under(&path, found);
        } else if entry.file_type().unwrap().is_file() {
            found.push(path);
        }
    }
}

#[test]
fn path_open_imports_absolute_paths_without_an_import_root() {
    let layout = layout("host-path-open", None);
    let limit = std::fs::metadata(&layout.fixture).unwrap().len() + 16;
    let limit_text = limit.to_string();
    let mut server = Server::start(
        &layout.state,
        &[
            "--store",
            text(&layout.store),
            "--allow-path-open",
            "--no-local-session",
            "--max-input-bytes",
            &limit_text,
        ],
    );
    let launch = &server.initialized["_meta"]["zword/launch"];
    assert_eq!(launch["path_open"], "any_readable_file", "{launch}");
    let instructions = server.initialized["instructions"].as_str().unwrap();
    assert!(instructions.contains("--allow-path-open"), "{instructions}");
    let tools = server.request("tools/list", json!({}));
    let import = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "import_artifact")
        .expect("import_artifact is offered");
    let description = import["description"].as_str().unwrap();
    assert!(
        description.starts_with("Import a local file into the store and return its binary_id.")
            && description.contains("--allow-path-open"),
        "{description}"
    );

    let (failed, imported) = server.call("import_artifact", json!({"path": layout.fixture}));
    assert!(!failed, "{imported}");
    assert_eq!(imported["status"], "complete");
    assert_eq!(imported["binary_id"].as_str().map(str::len), Some(64));
    assert_eq!(
        imported["size"].as_u64(),
        Some(std::fs::metadata(&layout.fixture).unwrap().len())
    );
    assert_eq!(imported["observed"]["kind"], "elf", "{imported}");
    assert!(imported["next"].is_string(), "{imported}");
    // A one-call tool takes the same absolute path.
    let (failed, listed) = server.call("list_functions", json!({"path": layout.fixture}));
    assert!(!failed, "{listed}");
    assert_eq!(listed["binary_id"], imported["binary_id"], "{listed}");

    let refused = |server: &mut Server, path: &str, expected: &str| {
        let (failed, answer) = server.call("import_artifact", json!({"path": path}));
        let message = answer["message"].as_str().unwrap_or_default().to_owned();
        assert!(failed, "{path} was admitted: {answer}");
        assert!(message.contains(expected), "{path}: {message}");
    };
    refused(&mut server, "samples/fixture.elf", "absolute paths only");
    refused(&mut server, "fixture.elf", "absolute paths only");
    refused(
        &mut server,
        text(layout.fixture.parent().unwrap()),
        "not a regular file",
    );
    // Above --max-input-bytes.
    let large = layout.scratch.0.join("large.bin");
    std::fs::write(&large, vec![0x90; limit as usize + 1]).unwrap();
    let (failed, answer) = server.call("import_artifact", json!({"path": large}));
    assert!(failed, "{answer}");
    // Every file of the store and of the private state is refused.
    let mut private = Vec::new();
    files_under(&layout.store, &mut private);
    assert!(!private.is_empty());
    let key = layout.state.join("held.bin");
    std::fs::write(&key, onecall_fixtures::elf(fixtures::elf64())).unwrap();
    private.push(key);
    for path in &private {
        let (failed, answer) = server.call("import_artifact", json!({"path": path}));
        assert!(failed, "{} was admitted: {answer}", path.display());
    }
    // Through a spelling with .. too.
    let dotted = layout.store.join("..").join("store");
    let mut through = Vec::new();
    files_under(&dotted, &mut through);
    for path in through.iter().take(4) {
        let (failed, answer) = server.call("import_artifact", json!({"path": path}));
        assert!(failed, "{} was admitted: {answer}", path.display());
    }
    // A directory is still opened only within an import root.
    let (failed, answer) = server.call(
        "index_source_directory",
        json!({"path": layout.fixture.parent().unwrap()}),
    );
    assert!(failed, "{answer}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let links = layout.scratch.0.join("links");
        std::fs::create_dir(&links).unwrap();
        symlink(&layout.fixture, links.join("to-fixture")).unwrap();
        let (failed, answer) =
            server.call("import_artifact", json!({"path": links.join("to-fixture")}));
        assert!(!failed, "{answer}");
        assert_eq!(answer["binary_id"], imported["binary_id"]);
        symlink(&private[0], links.join("to-store")).unwrap();
        symlink(&layout.store, links.join("store-dir")).unwrap();
        let inside = private[0].strip_prefix(&layout.store).unwrap();
        for path in [links.join("to-store"), links.join("store-dir").join(inside)] {
            let (failed, answer) = server.call("import_artifact", json!({"path": path}));
            assert!(failed, "{} was admitted: {answer}", path.display());
        }
        let fifo = layout.scratch.0.join("fifo");
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        refused(&mut server, text(&fifo), "not a regular file");
        refused(&mut server, "/dev/null", "/dev");
        #[cfg(target_os = "linux")]
        refused(&mut server, "/proc/self/status", "pseudo file system");
    }
    #[cfg(windows)]
    {
        for path in [
            r"\\.\pipe\zword-host-launch-test",
            r"\\.\C:\Windows\win.ini",
            r"\\?\GLOBALROOT\Device\Null",
            r"\\localhost\C$\Windows\win.ini",
            r"\\?\UNC\localhost\C$\Windows\win.ini",
        ] {
            refused(&mut server, path, "local drive path");
        }
        // The plain and the verbatim spelling of a drive path both work.
        let plain = text(&layout.fixture).trim_start_matches(r"\\?\");
        assert!(plain.as_bytes().get(1) == Some(&b':'), "{plain}");
        let (failed, answer) = server.call("import_artifact", json!({"path": plain}));
        assert!(!failed, "{answer}");
        assert_eq!(answer["binary_id"], imported["binary_id"]);
    }
}

#[test]
fn path_open_is_offered_in_every_tool_selection_and_beside_an_import_root() {
    let layout = layout("host-path-open-selections", None);
    let root = layout.fixture.parent().unwrap().to_owned();
    for tools in ["compact", "core", "all"] {
        let mut server = Server::start(
            &layout.state,
            &[
                "--store",
                text(&layout.store),
                "--import-root",
                text(&root),
                "--tools",
                tools,
                "--no-local-session",
            ],
        );
        let listed = server.request("tools/list", json!({}));
        assert!(
            listed["tools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|tool| tool["name"] == "import_artifact"),
            "--tools {tools}"
        );
        // Without path opens, an absolute path outside the root is refused.
        let outside = layout.scratch.0.join("outside.elf");
        std::fs::copy(&layout.fixture, &outside).unwrap();
        let (failed, answer) = server.call("import_artifact", json!({"path": outside}));
        assert!(failed, "{answer}");
        drop(server);
        let mut server = Server::start(
            &layout.state,
            &[
                "--store",
                text(&layout.store),
                "--import-root",
                text(&root),
                "--tools",
                tools,
                "--allow-path-open",
                "--no-local-session",
            ],
        );
        // Relative paths still use the root; absolute ones reach anywhere.
        let (failed, relative) = server.call("import_artifact", json!({"path": "fixture.elf"}));
        assert!(!failed, "{relative}");
        let (failed, absolute) = server.call("import_artifact", json!({"path": outside}));
        assert!(!failed, "--tools {tools}: {absolute}");
        assert_eq!(relative["binary_id"], absolute["binary_id"]);
    }
}

/// Path opens turn local session attachment off: no same-user process
/// reaches every file of the user by attaching.
#[test]
fn path_open_turns_local_session_attachment_off() {
    let layout = layout("host-path-open-session", None);
    let mut server = Server::start(
        &layout.state,
        &["--store", text(&layout.store), "--allow-path-open"],
    );
    let (_, info) = server.call("session_info", json!({}));
    assert_eq!(info["status"], "unavailable", "{info}");
    assert!(info.get("start_failure").is_none(), "{info}");
    assert!(!layout.state.join("sessions").exists());
    // Without path opens the same launch starts a session (or says why it
    // could not: a long scratch path can exceed a Unix socket name).
    drop(server);
    let mut server = Server::start(&layout.state, &["--store", text(&layout.store)]);
    let (_, info) = server.call("session_info", json!({}));
    assert!(
        info["status"] != "unavailable" || info.get("start_failure").is_some(),
        "{info}"
    );
}

#[test]
fn without_path_open_the_refusal_names_the_operator_flags() {
    let layout = layout("host-no-path-open", None);
    let mut server = Server::start(
        &layout.state,
        &["--store", text(&layout.store), "--no-local-session"],
    );
    let launch = &server.initialized["_meta"]["zword/launch"];
    assert_eq!(launch["path_open"], "import_root_only", "{launch}");
    assert_eq!(launch["call_budget_ms"], 2000);
    assert_eq!(launch["idle_shutdown_secs"], 0);
    let (failed, answer) = server.call("import_artifact", json!({"path": layout.fixture}));
    assert!(failed);
    let message = answer["message"].as_str().unwrap();
    assert!(
        message.contains("--import-root") && message.contains("--allow-path-open"),
        "{message}"
    );
}

fn refused_at_start(state: &Path, args: &[&str], env: &[(&str, &str)]) -> String {
    let mut command = command(state, args);
    for (name, value) in env {
        command.env(name, value);
    }
    let output = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!output.status.success(), "{args:?} {env:?} started");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn path_open_and_idle_shutdown_refuse_http() {
    let layout = layout("host-listen", None);
    let store = text(&layout.store);
    let listen = ["--listen", "127.0.0.1:0", "--store", store];
    let token = [(
        "ZWORD_MCP_HTTP_TOKEN",
        "host-launch-test-token-0123456789abcdef",
    )];
    let with = |extra: &[&'static str]| [&listen[..], extra].concat();
    let error = refused_at_start(&layout.state, &with(&["--allow-path-open"]), &token);
    assert!(
        error.contains("--listen") && error.contains("stdio"),
        "{error}"
    );
    let mut by_env = token.to_vec();
    by_env.push(("ZWORD_MCP_ALLOW_PATH_OPEN", "1"));
    let error = refused_at_start(&layout.state, &listen, &by_env);
    assert!(error.contains("ZWORD_MCP_ALLOW_PATH_OPEN"), "{error}");
    let error = refused_at_start(&layout.state, &with(&["--idle-shutdown-secs", "5"]), &token);
    assert!(error.contains("--idle-shutdown-secs"), "{error}");
    // Anything but 1 is refused, naming the variable, on stdio too.
    for value in ["0", "yes", ""] {
        let error = refused_at_start(
            &layout.state,
            &["--store", store],
            &[("ZWORD_MCP_ALLOW_PATH_OPEN", value)],
        );
        assert!(
            error.contains("ZWORD_MCP_ALLOW_PATH_OPEN"),
            "{value:?}: {error}"
        );
    }
    for (args, env) in [
        (&["--call-budget-ms", "99"][..], &[][..]),
        (&["--max-output-bytes", "100"][..], &[][..]),
        (&[][..], &[("ZWORD_MCP_CALL_BUDGET_MS", "soon")][..]),
        (&[][..], &[("ZWORD_MCP_MAX_OUTPUT_BYTES", "4000000")][..]),
        (&[][..], &[("ZWORD_MCP_IDLE_SHUTDOWN_SECS", "-1")][..]),
    ] {
        let args = [&["--store", store][..], args].concat();
        refused_at_start(&layout.state, &args, env);
    }
}

#[test]
fn launch_options_are_reported_and_the_environment_sets_them() {
    let layout = layout("host-reported", None);
    let mut spawned = command(&layout.state, &["--store", text(&layout.store)]);
    spawned
        .env("ZWORD_MCP_ALLOW_PATH_OPEN", "1")
        .env("ZWORD_MCP_CALL_BUDGET_MS", "150")
        .env("ZWORD_MCP_MAX_OUTPUT_BYTES", "4096")
        .env("ZWORD_MCP_IDLE_SHUTDOWN_SECS", "600")
        .env("ZWORD_MCP_NO_LOCAL_SESSION", "1");
    let server = Server::spawn(spawned);
    let launch = server.initialized["_meta"]["zword/launch"].clone();
    assert_eq!(
        launch,
        json!({
            "path_open": "any_readable_file",
            "call_budget_ms": 150,
            "max_output_bytes": 4096,
            "idle_shutdown_secs": 600,
        })
    );
    let instructions = server.initialized["instructions"].as_str().unwrap();
    assert!(
        instructions.contains("budget_ms defaults to 150") && instructions.contains("4096 bytes"),
        "{instructions}"
    );
    // The flag wins over the environment.
    drop(server);
    let mut spawned = command(
        &layout.state,
        &[
            "--store",
            text(&layout.store),
            "--call-budget-ms",
            "900",
            "--no-local-session",
        ],
    );
    spawned.env("ZWORD_MCP_CALL_BUDGET_MS", "150");
    let server = Server::spawn(spawned);
    assert_eq!(
        server.initialized["_meta"]["zword/launch"]["call_budget_ms"],
        900
    );
}

#[test]
fn idle_shutdown_exits_cleanly_when_nothing_runs() {
    let layout = layout("host-idle", None);
    let started = Instant::now();
    let mut server = Server::start(
        &layout.state,
        &[
            "--store",
            text(&layout.store),
            "--allow-path-open",
            "--idle-shutdown-secs",
            "1",
        ],
    );
    let (failed, answer) = server.call("import_artifact", json!({"path": layout.fixture}));
    assert!(!failed, "{answer}");
    // stdin stays open: the server ends by itself.
    let status = server
        .exit_within(Duration::from_secs(30))
        .expect("the idle server exits");
    assert!(status.success(), "{status:?}");
    assert!(started.elapsed() >= Duration::from_secs(1));
    // The store is consistent and released: a new server reads it.
    let mut again = Server::start(
        &layout.state,
        &[
            "--store",
            text(&layout.store),
            "--allow-path-open",
            "--no-local-session",
        ],
    );
    let (failed, listed) = again.call("list_store", json!({}));
    assert!(!failed, "{listed}");
    assert!(
        listed
            .to_string()
            .contains(answer["binary_id"].as_str().unwrap())
    );
}

/// A call in flight keeps an idle-shutdown server running; it exits once
/// the call has answered (debug builds: the worker test hook).
#[cfg(debug_assertions)]
#[test]
fn idle_shutdown_waits_for_a_call_in_flight() {
    let layout = layout("host-idle-busy", None);
    let mut server = Server::start(
        &layout.state,
        &[
            "--store",
            text(&layout.store),
            "--idle-shutdown-secs",
            "1",
            "--no-local-session",
            "--worker-test-hooks",
        ],
    );
    let (failed, answer) = server.call(
        "zword_worker_test_hook",
        json!({"action": "sleep", "ms": 3000}),
    );
    assert!(!failed, "{answer}");
    assert_eq!(answer["status"], "complete", "{answer}");
    let status = server
        .exit_within(Duration::from_secs(30))
        .expect("the server exits after the call");
    assert!(status.success(), "{status:?}");
}

/// stdin closing ends the server while a background sweep job runs, in
/// a worker (the default) and in process: the job stops, what it
/// published stays, and the store serves a new server.
#[test]
fn stdin_close_ends_the_server_during_a_sweep() {
    for mode in [&[][..], &["--in-process"][..]] {
        let code = onecall_fixtures::many_calls(400);
        let layout = layout("host-stdin-close", Some(&code));
        let args = [
            &[
                "--store",
                text(&layout.store),
                "--allow-path-open",
                "--no-local-session",
            ][..],
            mode,
        ]
        .concat();
        let mut server = Server::start(&layout.state, &args);
        let (failed, job) = server.call("start_sweep", json!({"path": layout.fixture}));
        assert!(!failed, "{mode:?}: {job}");
        let binary_id = job["binary_id"].as_str().unwrap().to_owned();
        let sweep_id = job["sweep_id"].as_str().unwrap().to_owned();
        server.close_stdin();
        let status = server
            .exit_within(Duration::from_secs(60))
            .expect("the server exits when stdin closes");
        assert!(status.success(), "{mode:?}: {status:?}");
        // The sweep resumes, or reports it finished, from the same store.
        let mut again = Server::start(&layout.state, &args);
        let (failed, resumed) = again.call(
            "start_sweep",
            json!({"binary_id": binary_id, "sweep_id": sweep_id}),
        );
        assert!(!failed, "{mode:?}: {resumed}");
        assert_eq!(resumed["sweep_id"], sweep_id.as_str(), "{resumed}");
    }
}
