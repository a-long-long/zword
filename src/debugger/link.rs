//! Byte transports to a debug server: the standard input and output of a
//! command the user gives (`gdbserver - ./prog` style), or a Unix-domain
//! socket path the user's debug server listens on. Never a network socket.
//!
//! Reads go through a reader thread and a bounded channel, so every wait has
//! a deadline: a server that never answers costs a timeout, not a hang.

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};

/// Bytes one read of the reader thread takes.
const CHUNK: usize = 4096;
/// Chunks buffered between the reader thread and the client: 256 KiB.
const QUEUE: usize = 64;
/// Bytes of the pipe command's standard error kept for diagnostics.
const STDERR_TAIL: usize = 4096;
/// Most arguments of a pipe command, and bytes of each.
pub const MAX_COMMAND_ARGS: usize = 64;
pub const MAX_COMMAND_ARG_BYTES: usize = 4096;

/// The variables a debug profile's command starts with, when the server has
/// them: what a program needs to find its libraries, its temporary
/// directory and its locale. Nothing else of the server's environment.
pub const PROFILE_ENVIRONMENT: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SystemRoot",
    "SystemDrive",
    "windir",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "ProgramData",
    "PATHEXT",
    "ComSpec",
];

/// What a read with a deadline found.
#[derive(Debug)]
pub enum Received {
    Bytes(Vec<u8>),
    Timeout,
    /// The server closed the stream (end of file or a read error).
    Closed,
}

/// The transport kinds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// Run this argument vector (no shell) and talk over its stdin/stdout.
    /// The command line's form: the user typed the command. An MCP server
    /// never builds this from a request.
    Pipe(Vec<String>),
    /// A complete command the operator of an MCP server configured under a
    /// name: the program is an absolute path, no argument comes from a
    /// client, and the command starts with a small fixed environment.
    Profile { name: String, argv: Vec<String> },
    /// Connect to this Unix-domain socket path.
    Socket(String),
    /// Debug this program with the Win32 Debug API in this zword process
    /// (Windows, 64-bit host). The program starts under
    /// `CreateProcess(DEBUG_ONLY_THIS_PROCESS)`; the command line's form.
    Win32 {
        program: String,
        args: Vec<String>,
    },
}

impl Endpoint {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Pipe(_) | Self::Profile { .. } => "pipe",
            Self::Socket(_) => "socket",
            Self::Win32 { .. } => "win32",
        }
    }

    pub fn describe(&self) -> serde_json::Value {
        match self {
            Self::Pipe(argv) => serde_json::json!({"transport": "pipe", "command": argv}),
            // The operator's command is not shown to clients, only its name.
            Self::Profile { name, .. } => {
                serde_json::json!({"transport": "pipe", "profile": name})
            }
            Self::Socket(path) => serde_json::json!({"transport": "socket", "path": path}),
            Self::Win32 { program, args } => serde_json::json!({
                "transport": "win32",
                "program": program,
                "args": args,
            }),
        }
    }

    /// Whether zword starts the debug server (and with it, usually, the
    /// program): closing such a connection kills the program by default.
    pub fn launched(&self) -> bool {
        !matches!(self, Self::Socket(_))
    }

    pub fn check(&self) -> Result<()> {
        match self {
            Self::Pipe(argv) | Self::Profile { argv, .. } => {
                ensure!(!argv.is_empty(), "the pipe command is empty");
                ensure!(
                    argv.len() <= MAX_COMMAND_ARGS,
                    "the pipe command has more than {MAX_COMMAND_ARGS} arguments"
                );
                for arg in argv {
                    ensure!(
                        arg.len() <= MAX_COMMAND_ARG_BYTES && !arg.contains('\0'),
                        "a pipe command argument is longer than {MAX_COMMAND_ARG_BYTES} bytes or holds NUL"
                    );
                }
                ensure!(!argv[0].is_empty(), "the pipe command's program is empty");
                if matches!(self, Self::Profile { .. }) {
                    ensure!(
                        std::path::Path::new(&argv[0]).is_absolute(),
                        "the program of a debug profile is an absolute path"
                    );
                }
            }
            Self::Socket(path) => {
                ensure!(
                    !path.is_empty() && path.len() <= 1024 && !path.contains('\0'),
                    "the socket path must be 1 to 1024 bytes without NUL"
                );
                ensure!(
                    !path.contains("://") && !looks_like_host_port(path),
                    "socket takes a Unix-domain socket path; zword makes no network connections"
                );
            }
            Self::Win32 { program, args } => {
                ensure!(
                    !program.is_empty()
                        && program.len() <= MAX_COMMAND_ARG_BYTES
                        && !program.contains('\0'),
                    "the program must be 1 to {MAX_COMMAND_ARG_BYTES} bytes without NUL"
                );
                ensure!(
                    args.len() <= MAX_COMMAND_ARGS,
                    "the program has more than {MAX_COMMAND_ARGS} arguments"
                );
                for arg in args {
                    ensure!(
                        arg.len() <= MAX_COMMAND_ARG_BYTES && !arg.contains('\0'),
                        "a program argument is longer than {MAX_COMMAND_ARG_BYTES} bytes or holds NUL"
                    );
                }
            }
        }
        Ok(())
    }
}

/// `host:port` or `:port`: refused, zword makes no network connection.
fn looks_like_host_port(text: &str) -> bool {
    match text.rsplit_once(':') {
        Some((host, port)) => {
            !host.contains('/') && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
        }
        None => false,
    }
}

/// A connected transport.
pub struct Link {
    writer: Box<dyn Write + Send>,
    incoming: mpsc::Receiver<Vec<u8>>,
    child: Option<Child>,
    stderr: Arc<Mutex<Vec<u8>>>,
    /// Ends a socket in both directions, so the reader thread stops.
    closer: Option<Box<dyn FnOnce() + Send>>,
    closed: bool,
}

fn spawn_reader(mut reader: impl Read + Send + 'static) -> Result<mpsc::Receiver<Vec<u8>>> {
    let (sender, receiver) = mpsc::sync_channel(QUEUE);
    thread::Builder::new()
        .name("zword-debug-reader".to_owned())
        .spawn(move || {
            let mut buffer = vec![0_u8; CHUNK];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(count) => {
                        if sender.send(buffer[..count].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        })
        .context("cannot start the debug reader thread")?;
    Ok(receiver)
}

impl Link {
    /// Connect to an endpoint.
    pub fn connect(endpoint: &Endpoint) -> Result<Self> {
        endpoint.check()?;
        match endpoint {
            Endpoint::Pipe(argv) => Self::pipe(argv, false),
            Endpoint::Profile { argv, .. } => Self::pipe(argv, true),
            Endpoint::Socket(path) => Self::socket(path),
            Endpoint::Win32 { .. } => bail!(Unsupported(
                "the Win32 endpoint starts the program directly in zword, not a debug server \
                 command"
                    .to_owned()
            )),
        }
    }

    /// `minimal_environment`: the command gets only the variables of
    /// [`PROFILE_ENVIRONMENT`], not the server's own (which may hold keys
    /// and tokens of the MCP client that started it).
    fn pipe(argv: &[String], minimal_environment: bool) -> Result<Self> {
        let mut command = Command::new(&argv[0]);
        command.args(&argv[1..]);
        if minimal_environment {
            command.env_clear();
            for name in PROFILE_ENVIRONMENT {
                if let Some(value) = std::env::var_os(name) {
                    command.env(name, value);
                }
            }
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = crate::isolation::os_limits::spawn(&mut command)
            .with_context(|| format!("cannot start the pipe command {:?}", argv[0]))?;
        let stdin = child.stdin.take().context("pipe command has no stdin")?;
        let stdout = child.stdout.take().context("pipe command has no stdout")?;
        let stderr = Arc::new(Mutex::new(Vec::new()));
        if let Some(mut pipe) = child.stderr.take() {
            let tail = stderr.clone();
            let _ = thread::Builder::new()
                .name("zword-debug-stderr".to_owned())
                .spawn(move || {
                    let mut buffer = [0_u8; 1024];
                    while let Ok(count) = pipe.read(&mut buffer) {
                        if count == 0 {
                            break;
                        }
                        if let Ok(mut tail) = tail.lock() {
                            tail.extend_from_slice(&buffer[..count]);
                            if tail.len() > STDERR_TAIL {
                                let cut = tail.len() - STDERR_TAIL;
                                tail.drain(..cut);
                            }
                        }
                    }
                });
        }
        Ok(Self {
            writer: Box::new(stdin),
            incoming: spawn_reader(stdout)?,
            child: Some(child),
            stderr,
            closer: None,
            closed: false,
        })
    }

    #[cfg(unix)]
    fn socket(path: &str) -> Result<Self> {
        let stream = std::os::unix::net::UnixStream::connect(path)
            .with_context(|| format!("cannot connect to the Unix socket {path:?}"))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let reader = stream.try_clone()?;
        let closing = stream.try_clone()?;
        Ok(Self {
            writer: Box::new(stream),
            incoming: spawn_reader(reader)?,
            child: None,
            stderr: Arc::new(Mutex::new(Vec::new())),
            closer: Some(Box::new(move || {
                let _ = closing.shutdown(std::net::Shutdown::Both);
            })),
            closed: false,
        })
    }

    #[cfg(not(unix))]
    fn socket(_path: &str) -> Result<Self> {
        bail!(Unsupported(
            "Unix-domain sockets are not available to zword on this host; use a pipe command \
             instead (for example wsl socat - UNIX-CONNECT:/path, or wsl gdbserver - ./prog)"
                .to_owned()
        ))
    }

    /// A link over any reader and writer (tests: a scripted server).
    pub fn from_parts(
        reader: impl Read + Send + 'static,
        writer: impl Write + Send + 'static,
    ) -> Result<Self> {
        Ok(Self {
            writer: Box::new(writer),
            incoming: spawn_reader(reader)?,
            child: None,
            stderr: Arc::new(Mutex::new(Vec::new())),
            closer: None,
            closed: false,
        })
    }

    pub fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(!self.closed, "the connection is closed");
        if let Err(error) = self
            .writer
            .write_all(bytes)
            .and_then(|()| self.writer.flush())
        {
            self.closed = true;
            bail!(Lost(format!("write to the debug server failed: {error}")));
        }
        Ok(())
    }

    /// Wait until `deadline` for bytes.
    pub fn read(&mut self, deadline: Instant) -> Received {
        if self.closed {
            return Received::Closed;
        }
        let wait = deadline.saturating_duration_since(Instant::now());
        match self.incoming.recv_timeout(wait) {
            Ok(bytes) => Received::Bytes(bytes),
            Err(mpsc::RecvTimeoutError::Timeout) => Received::Timeout,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.closed = true;
                Received::Closed
            }
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// The tail of the pipe command's standard error, and its exit status
    /// when it has ended.
    pub fn diagnostics(&mut self) -> serde_json::Value {
        let stderr = self
            .stderr
            .lock()
            .map(|tail| String::from_utf8_lossy(&tail).into_owned())
            .unwrap_or_default();
        let exit = self
            .child
            .as_mut()
            .and_then(|child| child.try_wait().ok().flatten())
            .map(|status| status.to_string());
        serde_json::json!({
            "stderr_tail": (!stderr.is_empty()).then_some(stderr),
            "command_exit": exit,
        })
    }

    /// End the transport: close our side, give a pipe command `grace` to
    /// exit, then stop it.
    pub fn shutdown(&mut self, grace: Duration) {
        self.closed = true;
        // Dropping the writer closes the command's stdin (or our socket half).
        self.writer = Box::new(std::io::sink());
        if let Some(close) = self.closer.take() {
            close();
        }
        if let Some(mut child) = self.child.take() {
            let until = Instant::now() + grace;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) if Instant::now() < until => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    _ => break,
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.shutdown(Duration::from_millis(200));
    }
}

/// A transport or request the host or the server does not support.
#[derive(Debug)]
pub struct Unsupported(pub String);

impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unsupported {}

/// The connection ended.
#[derive(Debug)]
pub struct Lost(pub String);

impl std::fmt::Display for Lost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Lost {}

/// A deadline passed with no answer.
#[derive(Debug)]
pub struct TimedOut(pub String);

impl std::fmt::Display for TimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TimedOut {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_refuse_network_forms() {
        assert!(Endpoint::Socket("localhost:1234".into()).check().is_err());
        assert!(Endpoint::Socket(":1234".into()).check().is_err());
        assert!(Endpoint::Socket("tcp://x".into()).check().is_err());
        assert!(Endpoint::Socket("/tmp/gdb.sock".into()).check().is_ok());
        assert!(Endpoint::Socket("/tmp/dir:1/sock".into()).check().is_ok());
        assert!(Endpoint::Pipe(Vec::new()).check().is_err());
        assert!(Endpoint::Pipe(vec![String::new()]).check().is_err());
        assert!(
            Endpoint::Pipe(vec!["gdbserver".into(), "-".into()])
                .check()
                .is_ok()
        );
    }

    /// A profile's command sees the fixed variables only.
    #[test]
    fn a_profile_command_starts_with_the_minimal_environment() {
        let listing: Vec<String> = if cfg!(windows) {
            let Some(root) = std::env::var_os("SystemRoot") else {
                return;
            };
            let cmd = std::path::Path::new(&root).join("System32").join("cmd.exe");
            vec![cmd.to_str().unwrap().to_owned(), "/c".into(), "set".into()]
        } else if std::path::Path::new("/usr/bin/env").is_file() {
            vec!["/usr/bin/env".into()]
        } else {
            return;
        };
        // The variable must be in this process's own environment, and adding
        // it while other tests run is unsound on Unix, where C code may read
        // the environment at any time. Run this test again in a process that
        // starts with it.
        let secret = "ZWORD_TEST_SECRET_FOR_PROFILE_ENVIRONMENT";
        if std::env::var_os(secret).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("debugger::link::tests::a_profile_command_starts_with_the_minimal_environment")
                .env(secret, "leaked-value")
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && text.contains("1 passed"),
                "child test failed: stdout={text} stderr={}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let read = |endpoint: Endpoint| {
            let mut link = Link::connect(&endpoint).unwrap();
            let mut output = Vec::new();
            loop {
                match link.read(Instant::now() + Duration::from_secs(10)) {
                    Received::Bytes(bytes) => output.extend(bytes),
                    Received::Timeout | Received::Closed => break,
                }
            }
            String::from_utf8_lossy(&output).into_owned()
        };
        let inherited = read(Endpoint::Pipe(listing.clone()));
        assert!(inherited.contains("leaked-value"), "{inherited}");
        let minimal = read(Endpoint::Profile {
            name: "env".into(),
            argv: listing,
        });
        assert!(!minimal.contains("leaked-value"), "{minimal}");
        for line in minimal.lines().filter(|line| !line.trim().is_empty()) {
            let name = line.split('=').next().unwrap_or_default();
            assert!(
                PROFILE_ENVIRONMENT
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(name))
                    // cmd.exe adds this itself.
                    || name.eq_ignore_ascii_case("PROMPT"),
                "{line}"
            );
        }
        assert!(
            Endpoint::Profile {
                name: "x".into(),
                argv: vec!["gdbserver".into()]
            }
            .check()
            .is_err(),
            "a profile's program is never looked up on PATH"
        );
    }

    #[test]
    fn a_missing_pipe_command_is_an_error() {
        let endpoint = Endpoint::Pipe(vec!["zword-no-such-debug-server-command".into()]);
        assert!(Link::connect(&endpoint).is_err());
    }
}
