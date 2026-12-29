// theme-lint: 0
//! The discovery list has no per-function results. Load them from an
//! existing native sweep, without launching analysis to populate the list.

use std::collections::HashMap;

use serde_json::{Value, json};

use super::Tab;
use crate::analysis_job::{SWEEP_PAGE, stored_sweep, sweep_rows};
use crate::mcp::session::valid_binary_id;
use crate::mcp::tools::{ListFunctions, Status};
use crate::remote::Remote;

const MAX_PAGES: usize = ListFunctions::MAX_ROWS.div_ceil(SWEEP_PAGE);

#[derive(Default)]
struct Results {
    rows: HashMap<u64, Status>,
    cut: bool,
}

#[derive(Default)]
pub(super) struct StoredStatuses {
    requested: bool,
    notified_sweep: Option<String>,
    remote: Remote<Results>,
}

impl StoredStatuses {
    pub(super) fn reset(&mut self) {
        self.remote.cancel();
        self.requested = false;
        self.notified_sweep = None;
    }

    pub(super) fn finished(&mut self, sweep: &str) {
        if valid_binary_id(sweep) {
            self.reset();
            self.notified_sweep = Some(sweep.into());
        }
    }
}

impl Drop for StoredStatuses {
    fn drop(&mut self) {
        self.remote.cancel();
    }
}

impl Tab {
    /// Once per open and again after a sweep stops. A change of binary
    /// cancels the previous read even if both have the same addresses.
    pub(super) fn poll_stored_status(&mut self, ctx: &egui::Context) {
        let Some(binary) = self.state.binary.as_mut() else {
            return;
        };
        let stored = &mut self.lifecycle.stored;
        if let Some(result) = stored.remote.poll() {
            match result {
                Ok(results) => {
                    binary.replace_stored_status(results.rows);
                    if results.cut {
                        self.state.activity.log("Stored function statuses reached the page limit. Some rows may be blank.");
                    }
                }
                Err(error) => self
                    .state
                    .activity
                    .log(format!("Stored function statuses unavailable. {error}")),
            }
        }
        if stored.requested
            || binary.loading
            || binary.functions.is_empty()
            || self.analysis.is_some()
        {
            return;
        }
        let Some(id) = binary
            .answered_id
            .as_ref()
            .or(binary.binary_id.as_ref())
            .cloned()
        else {
            return;
        };
        let sweep = stored.notified_sweep.take().or_else(|| {
            self.analysis_progress
                .as_ref()
                .map(|progress| progress.sweep_id.clone())
        });
        stored.requested = true;
        stored
            .remote
            .request(ctx, &self.worker, move |worker, current| {
                // One in-flight read per tab. Yield between pages so long
                // inventories leave room for interactive requests.
                read_statuses(&id, sweep, |tool, args| {
                    if args["offset"].as_u64().is_some_and(|n| n > 0) {
                        std::thread::sleep(std::time::Duration::from_millis(4));
                    }
                    worker.call(tool, args, current)
                })
            });
    }
}

fn read_statuses(
    id: &str,
    sweep: Option<String>,
    mut call: impl FnMut(&str, Value) -> Result<Value, String>,
) -> Result<Results, String> {
    let mut results = Results::default();
    let sweep = match sweep {
        Some(sweep) => sweep,
        None => {
            let store = call("list_store", json!({"binary_id": id, "limit": 1}))?;
            let Some(progress) = stored_sweep(&store, id) else {
                return Ok(results);
            };
            if matches!(progress.counts, Some((0, _))) {
                return Ok(results);
            }
            progress.sweep_id
        }
    };
    if !valid_binary_id(&sweep) {
        return Err("Invalid stored sweep ID.".into());
    }
    let (rows, cut) = sweep_rows(id, &sweep, MAX_PAGES, call)?;
    results.cut = cut;
    results.rows = rows
        .into_iter()
        .filter_map(|row| Some((row.address, row.result?.0)))
        .collect();
    Ok(results)
}

#[cfg(test)]
pub(crate) fn stored_result_count(
    id: &str,
    call: impl FnMut(&str, Value) -> Result<Value, String>,
) -> usize {
    let results = read_statuses(id, None, call).unwrap();
    assert!(!results.cut);
    results.rows.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_sweep_pages_without_saved_results() {
        let id = "a".repeat(64);
        for sweeps in [
            json!([]),
            json!([{
                "kind":"native", "sweep_id":"b".repeat(64), "progress": {
                    "candidate_count": 5, "pending": 5, "complete": 0, "partial": 0,
                    "unsupported": 0, "failed": 0
                }
            }]),
        ] {
            assert_eq!(
                stored_result_count(&id, |tool, _| {
                    assert_eq!(tool, "list_store");
                    Ok(json!({"binaries": [{"binary_id": id, "sweeps": sweeps}]}))
                }),
                0
            );
        }
    }

    #[test]
    fn stored_statuses_follow_the_selected_native_sweep_by_address() {
        let id = "a".repeat(64);
        let sweep = "b".repeat(64);
        let mut calls = Vec::new();
        let results = read_statuses(&id, None, |tool, args| {
            assert_eq!(args["binary_id"], id);
            calls.push(tool.to_owned());
            if tool == "list_store" {
                return Ok(json!({"binaries": [{"binary_id": id, "sweeps": [{
                    "kind": "native", "sweep_id": sweep, "progress": {
                        "candidate_count": 3, "complete": 0, "partial": 1, "unsupported": 0,
                        "failed": 1, "pending": 1
                    }
                }]}]}));
            }
            assert_eq!(args["sweep_id"], sweep);
            Ok(match args["offset"].as_u64().unwrap() {
                0 => json!({"binary_id": id, "sweep_id": sweep, "offset": 0, "entries": [
                    {"candidate": {"address": "0x20"}, "result": null},
                    {"candidate": {"address": "0x30"}, "result": {
                        "address": "0x30", "status": "partial", "decompilation_status": "complete"
                    }}
                ], "next_offset": 2}),
                2 => json!({"binary_id": id, "sweep_id": sweep, "offset": 2, "entries": [
                    {"candidate": {"address": "0x50"}, "result": {"address": "0x50", "status": "failed"}}
                ], "next_offset": null}),
                _ => panic!("unexpected continuation"),
            })
        }).unwrap();
        assert_eq!(calls, ["list_store", "read_sweep_page", "read_sweep_page"]);
        assert_eq!(
            results.rows,
            HashMap::from([(0x30, Status::Partial), (0x50, Status::Failed)])
        );
        assert!(!results.cut);
    }

    #[test]
    fn unrelated_malformed_or_stalled_pages_cannot_assign_status() {
        let id = "a".repeat(64);
        let sweep = "b".repeat(64);
        let page = json!({"binary_id": id, "sweep_id": sweep, "offset": 0, "entries": [
            {"candidate": {"address": "0x20"}, "result": {"address": "0x20", "status": "partial"}}
        ], "next_offset": null});
        for (path, wrong) in [
            ("/binary_id", json!(sweep)),
            ("/sweep_id", json!(id)),
            ("/offset", json!(4)),
            ("/next_offset", json!(0)),
            ("/entries/0/result/address", json!("0x21")),
            ("/entries/0/result/status", json!("ready")),
        ] {
            let mut invalid = page.clone();
            *invalid.pointer_mut(path).unwrap() = wrong;
            assert!(read_statuses(&id, Some(sweep.clone()), |_, _| Ok(invalid.clone())).is_err());
        }
    }
}
