// theme-lint: 0
//! Whole-binary analysis: one sweep job per tab, polled on its own thread,
//! the queue that starts automatic analyses a few at a time, and reading
//! what the store already holds for an artifact a session opened.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::mcp::tools::{Status, parse_address};
use crate::worker::Worker;

pub const AUTO_ANALYSIS_BYTES: u64 = 50_000_000;

/// Automatic analyses running at once, over every tab; more wait in a
/// queue (an analysis the user starts runs at once).
pub const MAX_SWEEPS: usize = 2;

/// A tab in the background repaints the window for its sweep at most this
/// often.
pub const BACKGROUND_REPAINT: Duration = Duration::from_secs(1);

/// How often the job asks the engine for progress.
const POLL: Duration = Duration::from_millis(300);

#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    Running,
    Finished(String),
    Failed(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Progress {
    pub sweep_id: String,
    pub outcome: Outcome,
    pub counts: Option<(u64, u64)>,
    pub totals: Option<[u64; 4]>,
    pub sample: Option<(u64, u64)>,
}

impl Progress {
    fn parse(reply: &Value, binary_id: &str, sweep_id: Option<&str>) -> Result<Self, String> {
        let id = reply["sweep_id"].as_str().ok_or("Missing sweep ID.")?;
        if reply["binary_id"].as_str() != Some(binary_id)
            || sweep_id.is_some_and(|expected| expected != id)
            || id.len() != 64
            || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err("Received status for a different analysis.".into());
        }
        let (outcome, progress) = match reply["status"].as_str() {
            Some("running") => (Outcome::Running, reply),
            Some("finished") => (
                Outcome::Finished(
                    reply["stop_reason"]
                        .as_str()
                        .ok_or("Missing analysis stop reason.")?
                        .to_owned(),
                ),
                &reply["report"]["progress"],
            ),
            Some("failed" | "no_job") => (
                Outcome::Failed(
                    reply["message"]
                        .as_str()
                        .unwrap_or("The server no longer has a running analysis.")
                        .to_owned(),
                ),
                reply,
            ),
            _ => return Err("Unknown analysis status.".into()),
        };
        let totals = (|| {
            Some([
                progress["complete"].as_u64()?,
                progress["partial"].as_u64()?,
                progress["unsupported"].as_u64()?,
                progress["failed"].as_u64()?,
            ])
        })();
        let counts = progress["candidate_count"]
            .as_u64()
            .zip(progress["pending"].as_u64())
            .and_then(|(total, pending)| total.checked_sub(pending).map(|done| (done, total)));
        Ok(Self {
            sweep_id: id.into(),
            outcome,
            counts,
            totals,
            sample: reply["elapsed_ms"]
                .as_u64()
                .zip(reply["published"].as_u64()),
        })
    }
}

#[derive(Default)]
pub struct Rate {
    sample: Option<(u64, u64)>,
    pub per_second: Option<u64>,
}

impl Rate {
    pub fn observe(&mut self, progress: &Progress) {
        let Some((elapsed, published)) = progress.sample.filter(|_| progress.counts.is_some())
        else {
            return;
        };
        if let Some((previous_elapsed, previous_published)) = self.sample {
            if elapsed <= previous_elapsed || published <= previous_published {
                return;
            }
            let milliseconds = elapsed - previous_elapsed;
            let count = published - previous_published;
            self.per_second = Some(count.saturating_mul(1000) / milliseconds);
        }
        self.sample = Some((elapsed, published));
    }
}

impl Progress {
    /// Whether a repaint would show `other` the same: the timing sample
    /// does not count.
    fn shows_as(&self, other: &Progress) -> bool {
        self.outcome == other.outcome && self.counts == other.counts && self.totals == other.totals
    }
}

/// Whether a sweep update repaints the window: only when what it shows
/// changed, and for a tab in the background at most once per
/// [`BACKGROUND_REPAINT`]. The update itself is always delivered; the tab
/// reads it at the next frame.
#[derive(Debug, Default)]
pub struct RepaintGate {
    last: Option<Instant>,
}

impl RepaintGate {
    pub fn admit(&mut self, now: Instant, changed: bool, foreground: bool) -> bool {
        if !changed {
            return false;
        }
        let due = foreground
            || self
                .last
                .is_none_or(|last| now.saturating_duration_since(last) >= BACKGROUND_REPAINT);
        if due {
            self.last = Some(now);
        }
        due
    }
}

pub struct AnalysisTask {
    updates: Receiver<Result<Progress, String>>,
    cancelled: Arc<AtomicBool>,
    abandoned: Arc<AtomicBool>,
    /// The tab is shown: its updates repaint at once.
    foreground: Arc<AtomicBool>,
}

impl AnalysisTask {
    pub fn start(
        worker: Worker,
        binary_id: String,
        sweep_id: Option<String>,
        ctx: egui::Context,
    ) -> Result<Self, String> {
        let client = worker.client().ok_or("zword-mcp is not running.")?;
        let (send, updates) = mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let abandoned = Arc::new(AtomicBool::new(false));
        let foreground = Arc::new(AtomicBool::new(true));
        let stop = cancelled.clone();
        let gone = abandoned.clone();
        let shown = foreground.clone();
        std::thread::Builder::new()
            .name("zword-analysis".into())
            .spawn(move || {
                let mut gate = RepaintGate::default();
                let mut last: Option<Progress> = None;
                let result = monitor(
                    &binary_id,
                    sweep_id.as_deref(),
                    |tool, arguments| {
                        worker.call_with_retry(&client, tool, arguments, None, || {
                            !gone.load(Ordering::Relaxed)
                        })
                    },
                    || stop.swap(false, Ordering::Relaxed),
                    |update| {
                        let changed = last.as_ref().is_none_or(|last| !last.shows_as(&update));
                        // The last update always repaints, so the tab never
                        // keeps showing a finished sweep as running.
                        let finished = update.outcome != Outcome::Running;
                        let foreground = shown.load(Ordering::Relaxed);
                        let repaint = gate.admit(Instant::now(), changed, foreground) || finished;
                        last = Some(update.clone());
                        let alive = send.send(Ok(update)).is_ok();
                        if repaint {
                            ctx.request_repaint();
                        }
                        alive
                    },
                    || {
                        std::thread::sleep(POLL);
                        !gone.load(Ordering::Relaxed)
                    },
                );
                if let Err(error) = result {
                    let _ = send.send(Err(error));
                    ctx.request_repaint();
                }
            })
            .map_err(|error| error.to_string())?;
        Ok(Self {
            updates,
            cancelled,
            abandoned,
            foreground,
        })
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    /// Whether the tab is shown: a background tab's updates repaint at
    /// most once a second.
    pub fn set_foreground(&self, shown: bool) {
        self.foreground.store(shown, Ordering::Relaxed);
    }

    pub fn read(&self) -> Result<Result<Progress, String>, TryRecvError> {
        self.updates.try_recv()
    }
}

impl Drop for AnalysisTask {
    fn drop(&mut self) {
        self.abandoned.store(true, Ordering::Relaxed);
    }
}

/// The waiting tabs (index, queued since) whose automatic analysis starts
/// now, longest waiting first, while fewer than [`MAX_SWEEPS`] run.
pub fn admit_queued(running: usize, waiting: &[(usize, Instant)]) -> Vec<usize> {
    let mut waiting = waiting.to_vec();
    waiting.sort_by_key(|&(index, since)| (since, index));
    waiting
        .into_iter()
        .take(MAX_SWEEPS.saturating_sub(running))
        .map(|(index, _)| index)
        .collect()
}

/// The stop reason of a stored sweep that still has pending candidates
/// and no job running it.
pub const NOT_FINISHED: &str = "not_finished";

/// The furthest native sweep the store holds for `binary_id`, from a
/// `list_store` reply: its ID and progress. Finished when nothing is
/// pending, else stopped with [`NOT_FINISHED`] (Analyze resumes it).
pub fn stored_sweep(list_store: &Value, binary_id: &str) -> Option<Progress> {
    let entry = list_store["binaries"]
        .as_array()?
        .iter()
        .find(|entry| entry["binary_id"] == binary_id)?;
    entry["sweeps"]
        .as_array()?
        .iter()
        .filter(|sweep| sweep["kind"] == "native")
        .filter_map(|sweep| {
            let id = sweep["sweep_id"].as_str()?;
            let progress = &sweep["progress"];
            let count = |key: &str| progress[key].as_u64();
            let totals = [
                count("complete")?,
                count("partial")?,
                count("unsupported")?,
                count("failed")?,
            ];
            let total = count("candidate_count")?;
            let pending = count("pending")?;
            let outcome = if pending == 0 {
                Outcome::Finished("finished".into())
            } else {
                Outcome::Finished(NOT_FINISHED.into())
            };
            Some(Progress {
                sweep_id: id.to_owned(),
                outcome,
                counts: Some((total.saturating_sub(pending), total)),
                totals: Some(totals),
                sample: None,
            })
        })
        // Most results first; ties to the smallest ID.
        .min_by(|a, b| {
            let done = |p: &Progress| p.totals.map_or(0, |t| t.iter().sum::<u64>());
            done(b)
                .cmp(&done(a))
                .then_with(|| a.sweep_id.cmp(&b.sweep_id))
        })
}

/// Functions per `read_sweep_page` page (the tool's maximum).
pub const SWEEP_PAGE: usize = 128;

/// One function of a stored sweep.
#[derive(Clone, Debug, PartialEq)]
pub struct SweepRow {
    pub address: u64,
    /// Its result: the status and the engine's error, if any. `None` while
    /// the function is pending.
    pub result: Option<(Status, Option<String>)>,
}

/// Every function of the stored sweep `sweep` of `id`, page by page, and
/// whether `max_pages` cut the list. A page of another binary, sweep or
/// place, and a result of another function, is an error.
pub fn sweep_rows(
    id: &str,
    sweep: &str,
    max_pages: usize,
    mut call: impl FnMut(&str, Value) -> Result<Value, String>,
) -> Result<(Vec<SweepRow>, bool), String> {
    let mut rows = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut offset = 0;
    for _ in 0..max_pages {
        let reply = call(
            "read_sweep_page",
            json!({
                "binary_id": id, "sweep_id": sweep, "offset": offset,
                "limit": SWEEP_PAGE, "max_reply_bytes": 256 * 1024,
            }),
        )?;
        if reply["binary_id"] != id || reply["sweep_id"] != sweep || reply["offset"] != offset {
            return Err("Unexpected stored sweep page.".into());
        }
        let entries = reply["entries"]
            .as_array()
            .filter(|rows| rows.len() <= SWEEP_PAGE)
            .ok_or("Invalid stored sweep rows.")?;
        for row in entries {
            let result = row.get("result").ok_or("Missing sweep result.")?;
            let address = parse_address(&row["candidate"]["address"])
                .ok_or("Invalid stored function address.")?;
            if result.is_null() {
                rows.push(SweepRow {
                    address,
                    result: None,
                });
                continue;
            }
            let of = parse_address(&result["address"]).ok_or("Invalid stored function address.")?;
            if of != address {
                return Err("Stored result belongs to a different function.".into());
            }
            // A legacy sweep can be partial even with complete pseudocode
            // when its graph has gaps. Keep the stored result status.
            let status = Status::parse(&result["status"]);
            if !matches!(
                status,
                Status::Complete | Status::Partial | Status::Unsupported | Status::Failed
            ) || !seen.insert(address)
            {
                return Err("Invalid or duplicate stored function status.".into());
            }
            rows.push(SweepRow {
                address,
                result: Some((status, result["error"].as_str().map(str::to_owned))),
            });
        }
        if reply["next_offset"].is_null() {
            return Ok((rows, false));
        }
        offset += entries.len();
        if entries.is_empty() || reply["next_offset"] != offset {
            return Err("Invalid stored sweep continuation.".into());
        }
    }
    Ok((rows, true))
}

fn monitor(
    binary_id: &str,
    sweep_id: Option<&str>,
    mut call: impl FnMut(&str, Value) -> Result<Value, String>,
    cancelled: impl Fn() -> bool,
    mut report: impl FnMut(Progress) -> bool,
    pause: impl Fn() -> bool,
) -> Result<(), String> {
    let mut args = json!({ "binary_id": binary_id });
    if let Some(id) = sweep_id {
        args["sweep_id"] = json!(id);
    }
    let mut progress = Progress::parse(&call("start_sweep", args)?, binary_id, sweep_id)?;
    let sweep_id = progress.sweep_id.clone();
    let args = json!({ "binary_id": binary_id, "sweep_id": &sweep_id });
    loop {
        let running = progress.outcome == Outcome::Running;
        if !report(progress) || !running || !pause() {
            return Ok(());
        }
        let tool = if cancelled() {
            "cancel_sweep"
        } else {
            "sweep_job_status"
        };
        progress = Progress::parse(&call(tool, args.clone())?, binary_id, Some(&sweep_id))?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINARY: &str = "example";
    const SWEEP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn background_sweeps_repaint_once_a_second_and_only_on_change() {
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let mut gate = RepaintGate::default();
        // Unchanged progress never repaints, shown or not.
        assert!(!gate.admit(at(0), false, true));
        assert!(!gate.admit(at(0), false, false));
        // In the background: the first change, then at most once a second.
        assert!(gate.admit(at(0), true, false));
        assert!(!gate.admit(at(300), true, false));
        assert!(!gate.admit(at(900), true, false));
        assert!(gate.admit(at(1000), true, false));
        assert!(!gate.admit(at(1300), true, false));
        // Shown: every change repaints.
        assert!(gate.admit(at(1400), true, true));
        assert!(gate.admit(at(1500), true, true));
        // Back in the background: a second after the last repaint.
        assert!(!gate.admit(at(2000), true, false));
        assert!(gate.admit(at(2500), true, false));
        // A sweep polled every 300 ms for 10 s in the background with a
        // change each time repaints about 10 times, not 33.
        let mut gate = RepaintGate::default();
        let repaints = (0..34)
            .filter(|i| gate.admit(at(i * 300), true, false))
            .count();
        assert!((9..=11).contains(&repaints), "{repaints}");
    }

    #[test]
    fn the_queue_starts_at_most_two_sweeps_longest_waiting_first() {
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        let waiting = [(4, at(3)), (1, at(1)), (7, at(2))];
        assert_eq!(admit_queued(0, &waiting), [1, 7]);
        assert_eq!(admit_queued(1, &waiting), [1]);
        assert!(admit_queued(2, &waiting).is_empty());
        assert!(admit_queued(5, &waiting).is_empty());
        assert!(admit_queued(0, &[]).is_empty());
    }

    #[test]
    fn the_store_says_whether_an_artifact_is_analyzed() {
        let id = "b".repeat(64);
        let sweep = |sweep_id: &str, pending: u64, complete: u64| {
            json!({"kind": "native", "sweep_id": sweep_id, "progress": {
                "candidate_count": 133, "pending": pending, "complete": complete,
                "partial": 2, "unsupported": 0, "failed": 0
            }})
        };
        let reply = |sweeps: Vec<Value>| {
            json!({"binaries": [
                {"binary_id": "a".repeat(64), "sweeps": [sweep(&"9".repeat(64), 0, 131)]},
                {"binary_id": id, "input": {"present": true, "size": 154448}, "sweeps": sweeps}
            ]})
        };
        // Nothing stored for it.
        assert_eq!(stored_sweep(&reply(vec![]), &id), None);
        assert_eq!(stored_sweep(&json!({}), &id), None);
        // A finished sweep.
        let done = stored_sweep(&reply(vec![sweep(&"1".repeat(64), 0, 131)]), &id).unwrap();
        assert_eq!(done.outcome, Outcome::Finished("finished".into()));
        assert_eq!(done.counts, Some((133, 133)));
        assert_eq!(done.totals, Some([131, 2, 0, 0]));
        // The furthest of two, an unfinished one, and other kinds ignored.
        let both = reply(vec![
            sweep(&"2".repeat(64), 100, 31),
            sweep(&"3".repeat(64), 0, 131),
            json!({"kind": "dex", "sweep_id": "4".repeat(64), "progress": {}}),
        ]);
        assert_eq!(stored_sweep(&both, &id).unwrap().sweep_id, "3".repeat(64));
        let part = stored_sweep(&reply(vec![sweep(&"2".repeat(64), 100, 31)]), &id).unwrap();
        assert_eq!(part.outcome, Outcome::Finished(NOT_FINISHED.into()));
        assert_eq!(part.counts, Some((33, 133)));
    }

    #[test]
    fn cancellation_waits_for_engine_confirmation_and_preserves_the_resume_id() {
        let mut calls = Vec::new();
        let mut updates = Vec::new();
        let cancelled = AtomicBool::new(true);
        monitor(
            BINARY,
            Some(SWEEP),
            |tool, args| {
                assert_eq!(args["binary_id"], BINARY);
                assert_eq!(args["sweep_id"], SWEEP);
                calls.push(tool.to_owned());
                Ok(if tool == "sweep_job_status" {
                    json!({
                        "binary_id": BINARY, "sweep_id": SWEEP, "status": "finished",
                        "stop_reason": "cancelled", "report": {"progress": {
                            "candidate_count": 10, "pending": 4, "complete": 3,
                            "partial": 1, "unsupported": 1, "failed": 1
                        }}
                    })
                } else {
                    json!({"binary_id": BINARY, "sweep_id": SWEEP, "status": "running"})
                })
            },
            || cancelled.swap(false, Ordering::Relaxed),
            |update| {
                updates.push(update);
                true
            },
            || true,
        )
        .unwrap();
        assert_eq!(calls, ["start_sweep", "cancel_sweep", "sweep_job_status"]);
        let last = updates.pop().unwrap();
        assert_eq!(last.outcome, Outcome::Finished("cancelled".into()));
        assert_eq!(last.counts, Some((6, 10)));
        assert_eq!(last.totals, Some([3, 1, 1, 1]));
    }

    #[test]
    fn ignores_pending_cancel_when_the_engine_has_already_finished() {
        let mut outcome = None;
        monitor(
            BINARY,
            None,
            |tool, _| {
                assert_eq!(tool, "start_sweep");
                Ok(json!({
                    "binary_id": BINARY, "sweep_id": SWEEP,
                    "status": "finished", "stop_reason": "finished"
                }))
            },
            || panic!("already finished"),
            |update| {
                outcome = Some(update.outcome);
                true
            },
            || panic!("already finished"),
        )
        .unwrap();
        assert_eq!(outcome, Some(Outcome::Finished("finished".into())));
    }

    #[test]
    fn rejects_a_stale_binary_or_malformed_sweep_id() {
        for (binary, sweep) in [("another binary", SWEEP), (BINARY, "short")] {
            assert!(
                Progress::parse(
                    &json!({"binary_id": binary, "sweep_id": sweep, "status": "running"}),
                    BINARY,
                    Some(SWEEP),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn rate_uses_only_newly_published_results_on_resume() {
        let mut rate = Rate::default();
        for (elapsed, published) in [(50, 6000), (250, 6000), (1050, 6450)] {
            let progress = Progress::parse(
                &json!({
                    "binary_id": BINARY, "sweep_id": SWEEP, "status": "running",
                    "candidate_count": 10_000, "pending": 10_000 - published,
                    "elapsed_ms": elapsed, "published": published
                }),
                BINARY,
                Some(SWEEP),
            )
            .unwrap();
            rate.observe(&progress);
        }
        assert_eq!(rate.per_second, Some(450));
    }

    #[test]
    fn real_engine_can_cancel_and_resume_a_sweep() {
        let (Ok(executable), Ok(base_store), Ok(sample)) = (
            std::env::var("ZWORD_GUI_MCP"),
            std::env::var("ZWORD_GUI_STORE"),
            std::env::var("ZWORD_GUI_SAMPLE"),
        ) else {
            eprintln!("skipped: no real MCP fixture");
            return;
        };
        // The engine refuses a store that others can read (tempfile makes 0755).
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let store = builder.tempdir_in(base_store).unwrap();
        let (worker, events) = Worker::new(|| {});
        worker.open(
            crate::worker::ServerSettings {
                executable: executable.into(),
                store: store.path().to_owned(),
                jobs: Some(1),
                debug: None,
            },
            sample.into(),
        );
        let binary_id = loop {
            use crate::worker::Event;
            match events.recv_timeout(Duration::from_secs(30)).unwrap() {
                Event::FunctionsPage { page, .. } => break page.binary_id.unwrap(),
                Event::FunctionsFailed { message, .. } => panic!("{message}"),
                _ => {}
            }
        };
        let client = worker.client().unwrap();
        let call =
            |tool: &str, args: Value| worker.call_with_retry(&client, tool, args, None, || true);
        let cancel = AtomicBool::new(true);
        let mut outcome = None;
        monitor(
            &binary_id,
            None,
            call,
            || cancel.swap(false, Ordering::Relaxed),
            |state| {
                outcome = Some(state);
                true
            },
            || {
                std::thread::sleep(Duration::from_millis(20));
                true
            },
        )
        .unwrap();
        let last = outcome.unwrap();
        assert!(
            matches!(&last.outcome, Outcome::Finished(reason) if reason == "cancelled"
            || reason == "finished"),
            "{last:?}"
        );
        let mut outcome = None;
        monitor(
            &binary_id,
            Some(&last.sweep_id),
            call,
            || false,
            |state| {
                outcome = Some(state);
                true
            },
            || {
                std::thread::sleep(Duration::from_millis(20));
                true
            },
        )
        .unwrap();
        let resumed = outcome.unwrap();
        assert_eq!(resumed.sweep_id, last.sweep_id);
        assert_eq!(resumed.outcome, Outcome::Finished("finished".into()));
        assert!(matches!(resumed.counts, Some((done, total)) if done > 0 && done == total));
        assert_eq!(
            crate::tab::stored_result_count(&binary_id, call) as u64,
            resumed.counts.unwrap().0,
            "The function list must be able to read every saved native result."
        );
        worker.stop_server();
    }
}
