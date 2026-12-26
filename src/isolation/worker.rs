//! The worker side: read calls from stdin, run them through the server's
//! own tool dispatch, write replies to stdout.
//!
//! The worker exits when its stdin closes (the parent went away) or when a
//! frame from the parent is malformed. Its stdout carries only frames;
//! diagnostics go to stderr, which the parent reads.

use std::{
    collections::HashMap,
    future::Future,
    io::{self, Write},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
};

use anyhow::{Result, bail};
use serde_json::{Map, Value, json};

use super::protocol::{self, FromWorker, MAX_REPLY_FRAME, MAX_REQUEST_FRAME, ToWorker, VERSION};

/// A call's future and a function that asks it to stop.
pub type Running = (
    Box<dyn FnOnce() + Send>,
    Pin<Box<dyn Future<Output = Value> + Send>>,
);

/// Runs one tool call; returns an MCP `CallToolResult` document.
pub type Dispatch = Arc<dyn Fn(String, Option<Map<String, Value>>) -> Running + Send + Sync>;

/// Name of the containment test tool (debug builds with
/// `--worker-test-hooks` only).
pub const TEST_HOOK_TOOL: &str = "zword_worker_test_hook";

/// Wait for the parent's start message. Called before the worker opens the
/// store or reads anything else, so the parent has placed it under its
/// limits first.
pub fn await_start() -> Result<()> {
    match protocol::read_message::<ToWorker>(&mut io::stdin().lock(), MAX_REQUEST_FRAME) {
        Ok(Some(ToWorker::Start { version })) if version == VERSION => Ok(()),
        Ok(Some(ToWorker::Start { version })) => {
            bail!("worker protocol {version} does not match {VERSION}")
        }
        Ok(Some(_)) => bail!("worker expected a start message"),
        Ok(None) => bail!("parent closed the worker channel before start"),
        Err(error) => bail!("worker start: {error}"),
    }
}

fn text_result(value: Value, is_error: bool) -> Value {
    json!({"content": [{"type": "text", "text": value.to_string()}], "isError": is_error})
}

enum Output {
    Message(FromWorker),
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    Raw(Vec<u8>),
}

/// Whether nothing runs in the background of this worker (sweep jobs,
/// index preparations): asked when the parent wants to retire it.
pub type Quiescent = Arc<dyn Fn() -> bool + Send + Sync>;

/// Serve calls until the parent closes stdin.
pub async fn serve(
    dispatch: Dispatch,
    quiescent: Quiescent,
    notes: Vec<String>,
    test_hooks: bool,
) -> Result<()> {
    let (output, outputs) = mpsc::channel::<Output>();
    std::thread::Builder::new()
        .name("worker-writer".into())
        .spawn(move || {
            for message in outputs {
                // Locked per frame: a stray print elsewhere interleaves
                // between frames (and fails the worker) instead of blocking.
                let mut stdout = io::stdout().lock();
                let written = match message {
                    Output::Message(message) => {
                        protocol::write_message(&mut stdout, &message, MAX_REPLY_FRAME)
                    }
                    Output::Raw(bytes) => stdout.write_all(&bytes).and_then(|()| stdout.flush()),
                };
                if written.is_err() {
                    std::process::exit(3);
                }
            }
        })?;
    output
        .send(Output::Message(FromWorker::Ready {
            version: VERSION,
            pid: std::process::id(),
            notes,
        }))
        .ok();

    let (incoming, mut calls) = tokio::sync::mpsc::unbounded_channel::<ToWorker>();
    std::thread::Builder::new()
        .name("worker-reader".into())
        .spawn(move || {
            let mut stdin = io::stdin().lock();
            loop {
                match protocol::read_message::<ToWorker>(&mut stdin, MAX_REQUEST_FRAME) {
                    Ok(Some(message)) => {
                        if incoming.send(message).is_err() {
                            std::process::exit(0);
                        }
                    }
                    // The parent is gone: stop at once, whatever is running.
                    Ok(None) => std::process::exit(0),
                    Err(error) => {
                        eprintln!("worker: {error}");
                        std::process::exit(4);
                    }
                }
            }
        })?;

    type Cancels = Mutex<HashMap<u64, Box<dyn FnOnce() + Send>>>;
    let cancels: Arc<Cancels> = Arc::default();
    let in_flight = Arc::new(AtomicUsize::new(0));
    while let Some(message) = calls.recv().await {
        match message {
            ToWorker::Call {
                id,
                tool,
                arguments,
            } => {
                let guard = InFlight::enter(&in_flight);
                if test_hooks && tool == TEST_HOOK_TOOL {
                    test_hook(id, arguments, output.clone(), guard);
                    continue;
                }
                let (cancel, running) = dispatch(tool, arguments);
                if let Ok(mut cancels) = cancels.lock() {
                    cancels.insert(id, cancel);
                }
                let (output, cancels) = (output.clone(), cancels.clone());
                tokio::spawn(async move {
                    let _guard = guard;
                    let result = running.await;
                    if let Ok(mut cancels) = cancels.lock() {
                        cancels.remove(&id);
                    }
                    let reply = FromWorker::Reply { id, result };
                    // Keep a too-large reply from ending the connection.
                    let fits = serde_json::to_vec(&reply)
                        .is_ok_and(|bytes| bytes.len() <= MAX_REPLY_FRAME);
                    let reply = if fits {
                        reply
                    } else {
                        FromWorker::Reply {
                            id,
                            result: text_result(
                                json!({"status": "failed", "message": format!("the result exceeds the {MAX_REPLY_FRAME}-byte worker reply limit")}),
                                true,
                            ),
                        }
                    };
                    output.send(Output::Message(reply)).ok();
                });
            }
            ToWorker::Cancel { id } => {
                let cancel = cancels
                    .lock()
                    .ok()
                    .and_then(|mut cancels| cancels.remove(&id));
                if let Some(cancel) = cancel {
                    cancel();
                }
            }
            ToWorker::Retire => {
                // A call counts until its reply is queued, and the writer
                // sends in order: the parent reads every reply first.
                let accepted = in_flight.load(Ordering::SeqCst) == 0 && quiescent();
                output
                    .send(Output::Message(FromWorker::Retiring { accepted }))
                    .ok();
                // On acceptance the parent closes stdin; the reader exits.
            }
            ToWorker::Status => {
                let quiescent = in_flight.load(Ordering::SeqCst) == 0 && quiescent();
                output
                    .send(Output::Message(FromWorker::Status { quiescent }))
                    .ok();
            }
            ToWorker::Start { .. } => {
                eprintln!("worker: a second start message");
                std::process::exit(4);
            }
        }
    }
    Ok(())
}

/// One call in this worker, from its frame until its reply is queued.
struct InFlight(Arc<AtomicUsize>);

impl InFlight {
    fn enter(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(count.clone())
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(debug_assertions)]
fn test_hook(
    id: u64,
    arguments: Option<Map<String, Value>>,
    output: mpsc::Sender<Output>,
    guard: InFlight,
) {
    let arguments = arguments.unwrap_or_default();
    let action = arguments
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("echo")
        .to_owned();
    let ms = arguments.get("ms").and_then(Value::as_u64).unwrap_or(0);
    let delay = arguments
        .get("delay_ms")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    tokio::task::spawn_blocking(move || {
        let _guard = guard;
        std::thread::sleep(std::time::Duration::from_millis(delay));
        match action.as_str() {
            "stack_overflow" => {
                eprintln!("test hook: recursing");
                std::hint::black_box(recurse(0));
            }
            "out_of_memory" => {
                eprintln!("test hook: allocating");
                let mut held: Vec<Vec<u8>> = Vec::new();
                loop {
                    // Touched, so the memory is committed and resident.
                    held.push(vec![1_u8; 16 * 1024 * 1024]);
                    std::hint::black_box(&held);
                }
            }
            "malformed_reply" => {
                let mut bytes = 9_u32.to_le_bytes().to_vec();
                bytes.extend_from_slice(b"not json!");
                output.send(Output::Raw(bytes)).ok();
                return;
            }
            "oversized_reply" => {
                output
                    .send(Output::Raw(u32::MAX.to_le_bytes().to_vec()))
                    .ok();
                return;
            }
            // "preparing": answers as a call whose preparation ran out of
            // budget, after the same sleep.
            "sleep" | "preparing" => std::thread::sleep(std::time::Duration::from_millis(ms)),
            _ => {}
        }
        let status = if action == "preparing" {
            "preparing"
        } else {
            "complete"
        };
        let result = text_result(
            json!({"status": status, "action": action, "pid": std::process::id()}),
            false,
        );
        output
            .send(Output::Message(FromWorker::Reply { id, result }))
            .ok();
    });
}

#[cfg(not(debug_assertions))]
fn test_hook(
    id: u64,
    _arguments: Option<Map<String, Value>>,
    output: mpsc::Sender<Output>,
    _guard: InFlight,
) {
    let result = text_result(
        json!({"status": "unsupported", "message": "test hooks exist only in debug builds"}),
        true,
    );
    output
        .send(Output::Message(FromWorker::Reply { id, result }))
        .ok();
}

#[cfg(debug_assertions)]
#[allow(unconditional_recursion)]
#[inline(never)]
fn recurse(depth: u64) -> u64 {
    let mut frame = [0_u8; 4096];
    frame[(depth % 4096) as usize] = depth as u8;
    std::hint::black_box(&mut frame);
    recurse(depth + 1).wrapping_add(u64::from(frame[0]))
}
