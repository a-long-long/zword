//! Asks a one-call tool again while its reply says that it is preparing.
//!
//! A call whose budget ends before its answer is ready says so (`status:
//! "preparing"`) and names the call that continues from the saved work.
//! That is no answer yet, and on a loaded machine any cold call may say it.
//! So may a decompile whose budget ended before its second pass: its answer
//! holds a pending `refinement`, with a `retry` of its own.
//! A test about the answer asks on through this file, by the reply's own
//! `retry`; what it asserts about the answer stays as it is. A test about
//! the budget, or one that holds a call to the default budget, does not.
//!
//! This file is included with `#[path]` by unit, integration, and MCP tests.
#![allow(dead_code)]

use std::{
    io,
    process::{Command, Output},
    time::{Duration, Instant},
};

use serde_json::Value;

/// How long one question may be asked. Every reply keeps the work done so
/// far, so an answer that takes longer than this is not coming.
const LIMIT: Duration = Duration::from_secs(60);

/// One question, from its first call on.
pub struct Asking {
    started: Instant,
    limit: Duration,
}

impl Asking {
    pub fn new() -> Self {
        Self::within(LIMIT)
    }

    pub fn within(limit: Duration) -> Self {
        Self {
            started: Instant::now(),
            limit,
        }
    }

    /// The `retry` of a reply whose budget ended before the whole answer, or
    /// nothing when `reply` is that answer. Past the limit the test fails
    /// with `reply`.
    pub fn again(&self, reply: &Value) -> Option<Value> {
        let named = if reply["status"] == "preparing" {
            reply
        } else if reply["refinement"]["state"] == "pending" {
            &reply["refinement"]
        } else {
            return None;
        };
        self.may_ask(&reply.to_string());
        Some(named["retry"].clone())
    }

    /// Fails the test with `reply`, which is not the answer yet, past the
    /// limit.
    pub fn may_ask(&self, reply: &str) {
        assert!(
            self.started.elapsed() < self.limit,
            "still preparing after {:?}: {reply}",
            self.started.elapsed()
        );
    }
}

/// What the text forms of `decompile` print when a budget ended: before the
/// text, and before the second pass of a text that is there.
const BUDGET_ENDED: [&str; 2] = [
    "preparing: run the same command again",
    "warning: This call's budget ended",
];

/// Runs a `zword` command line to its answer.
pub trait Answer {
    /// As [`Command::output`], but of the command the reply names for as
    /// long as the reply is preparing. `--text` and `--emit-c` print no
    /// reply: they say on stderr that the budget ended, and are run again.
    /// Any other output is returned as is.
    fn answer(&mut self) -> io::Result<Output>;
}

impl Answer for Command {
    fn answer(&mut self) -> io::Result<Output> {
        let asking = Asking::new();
        let mut output = self.output()?;
        loop {
            let Some(reply) = printed(&output.stdout) else {
                let said = String::from_utf8_lossy(&output.stderr);
                if !BUDGET_ENDED.iter().any(|text| said.contains(text)) {
                    return Ok(output);
                }
                asking.may_ask(&said);
                output = self.output()?;
                continue;
            };
            let Some(retry) = asking.again(&reply) else {
                return Ok(output);
            };
            let line: Vec<&str> = retry["command"]
                .as_array()
                .expect("a preparing reply names the command to run")
                .iter()
                .map(|word| word.as_str().unwrap())
                .collect();
            let mut next = Command::new(self.get_program());
            next.args(&line[1..]);
            if let Some(directory) = self.get_current_dir() {
                next.current_dir(directory);
            }
            for (name, value) in self.get_envs() {
                match value {
                    Some(value) => next.env(name, value),
                    None => next.env_remove(name),
                };
            }
            output = next.output()?;
        }
    }
}

/// The JSON reply a command printed: all of its output or the last line.
fn printed(stdout: &[u8]) -> Option<Value> {
    let text = std::str::from_utf8(stdout).ok()?.trim();
    serde_json::from_str(text)
        .or_else(|_| serde_json::from_str(text.lines().last().unwrap_or_default()))
        .ok()
}
