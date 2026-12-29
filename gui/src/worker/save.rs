// theme-lint: 0
//! File > Save Pseudocode… and Save All Pseudocode…: read the texts from a
//! tab's engine and write them to one file ([`crate::pseudo_file`] has the
//! layout).
//!
//! Both read with `decompile`, as the pane does, so names, types and
//! comments are the ones it shows. Save All goes by the stored rows of the
//! last finished analysis: a function that failed or was never analyzed
//! has its comment with the reason, never a gap. The file is written
//! whole or not at all, and a cancelled save writes nothing.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::Worker;
use super::interop::{file_name, write_from};
use super::sync::whole_pseudocode;
use crate::analysis_job::{self, Outcome, SweepRow, stored_sweep};
use crate::mcp::tools::{Decompilation, Status};
use crate::pseudo_file::{self, Source};
use crate::theme::text;

/// Texts read at once: the engine's own analysis processes stay free for
/// what the user opens meanwhile.
const READERS: usize = 3;
/// Functions read before their texts are written, in order.
const BATCH: usize = 48;
/// Most `read_sweep_page` pages (over a million functions).
const MAX_SWEEP_PAGES: usize = 8192;

const SUPERSEDED: &str = "Request superseded";
/// Save All needs a finished analysis.
pub const NOT_ANALYZED: &str =
    "This file has no finished analysis. Choose Analysis > Analyze, then save again.";

/// What a save writes.
#[derive(Clone, Debug, PartialEq)]
pub enum What {
    /// The function at `address`.
    Function { address: u64, name: String },
    /// Every function of the finished analysis `sweep` (the store's
    /// furthest one when not known), stored for the binary `of`.
    All { sweep: Option<String>, of: String },
}

/// A save to run.
#[derive(Clone, Debug, PartialEq)]
pub struct SaveJob {
    pub source: Source,
    pub what: What,
    /// The names the function list shows, for functions without an answer
    /// of their own.
    pub names: Arc<HashMap<u64, String>>,
    pub destination: PathBuf,
}

/// Functions done and in all, for the status bar.
#[derive(Clone, Debug, Default)]
pub struct Progress(Arc<Mutex<(usize, usize)>>);

impl Progress {
    pub fn get(&self) -> (usize, usize) {
        *self.0.lock().unwrap()
    }

    fn set(&self, done: usize, total: usize) {
        *self.0.lock().unwrap() = (done, total);
    }
}

/// Run `job`. Returns the line for the flash and the Log.
pub fn save(
    worker: &Worker,
    job: &SaveJob,
    progress: &Progress,
    current: &(dyn Fn() -> bool + Sync),
) -> Result<String, String> {
    let client = worker.client().ok_or("zword-mcp is not running")?;
    let mut job = job.clone();
    job.source.engine = Some(client.info().version.clone());
    let id = job.source.binary_id.clone();
    // The comments of the lines, read now: the tab may not have them yet.
    let (notes, about) = match worker.read_annotations(&id, None, None, current) {
        Ok(read) => {
            let wide = read.wide.unwrap_or_default();
            (wide.comments, wide.partial)
        }
        Err(_) if !current() => return Err(SUPERSEDED.to_owned()),
        Err(message) => (
            Arc::default(),
            Some(format!("The saved comments could not be read ({message}).")),
        ),
    };
    let call = |tool: &str, arguments: Value| {
        worker.call_with_retry(&client, tool, arguments, None, current)
    };
    let engine = Engine {
        call: &call,
        alive: &|| client.is_alive(),
        current,
    };
    engine.save(&job, &notes, about, progress)
}

/// The calls a save makes, apart from the worker so tests can answer them.
struct Engine<'a> {
    call: &'a (dyn Fn(&str, Value) -> Result<Value, String> + Sync),
    alive: &'a (dyn Fn() -> bool + Sync),
    current: &'a (dyn Fn() -> bool + Sync),
}

impl Engine<'_> {
    fn save(
        &self,
        job: &SaveJob,
        notes: &BTreeMap<u64, String>,
        about: Option<String>,
        progress: &Progress,
    ) -> Result<String, String> {
        match &job.what {
            What::Function { address, name } => {
                let d = self.read(&job.source.binary_id, *address)?;
                if d.lines.is_empty() {
                    return Err(format!("{name} has no pseudocode."));
                }
                let name = shown_name(&d, *address, name);
                let mut out = pseudo_file::header(&job.source, about.as_slice());
                let entry = d.address.unwrap_or(*address);
                out += &pseudo_file::function(entry, &name, None, &d, notes);
                self.write(&job.destination, &mut out.as_bytes())?;
                Ok(format!(
                    "Saved {name} to {}: {}",
                    file_name(&job.destination),
                    text::counted(d.lines.len(), "line", "lines")
                ))
            }
            What::All { sweep, of } => {
                self.save_all(job, sweep.as_deref(), of, notes, about, progress)
            }
        }
    }

    fn save_all(
        &self,
        job: &SaveJob,
        sweep: Option<&str>,
        of: &str,
        notes: &BTreeMap<u64, String>,
        about: Option<String>,
        progress: &Progress,
    ) -> Result<String, String> {
        let sweep = match sweep {
            Some(sweep) => sweep.to_owned(),
            None => self.finished_sweep(of)?,
        };
        let (rows, cut) = analysis_job::sweep_rows(of, &sweep, MAX_SWEEP_PAGES, self.call)?;
        if rows.is_empty() {
            return Err("The analysis of this file has no functions.".to_owned());
        }
        progress.set(0, rows.len());
        // The texts wait in an unnamed file: the counts of the comment at
        // the top are known only after the last one.
        let mut body =
            tempfile::tempfile().map_err(|error| format!("No temporary file ({error})."))?;
        let mut unread = 0;
        for (index, batch) in rows.chunks(BATCH).enumerate() {
            let before = index * BATCH;
            let texts = self.read_batch(job, batch, notes, &|done| {
                progress.set(before + done, rows.len());
            });
            if !(self.current)() {
                return Err(SUPERSEDED.to_owned());
            }
            if !(self.alive)() {
                return Err("The engine for this tab ended.".to_owned());
            }
            for (text, read) in texts {
                unread += usize::from(!read);
                body.write_all(text.as_bytes())
                    .map_err(|error| format!("The temporary file failed ({error})."))?;
            }
        }
        let mut lines = counts(&rows, unread);
        lines.push("Code outside the functions the analysis found is not here.".to_owned());
        if cut {
            lines.push(format!(
                "The analysis has more functions: only the first {} are here.",
                rows.len()
            ));
        }
        lines.extend(about);
        let header = pseudo_file::header(&job.source, &lines);
        body.seek(SeekFrom::Start(0))
            .map_err(|error| format!("The temporary file failed ({error})."))?;
        self.write(&job.destination, &mut header.as_bytes().chain(body))?;
        let without = rows
            .iter()
            .filter(|row| !has_text(row))
            .count()
            .saturating_add(unread);
        let mut line = format!(
            "Saved {} to {}",
            text::counted(rows.len(), "function", "functions"),
            file_name(&job.destination)
        );
        if without > 0 {
            line += &format!(": {without} without pseudocode, with the reason");
        }
        Ok(line)
    }

    /// The store's furthest analysis of `id`, when it is finished.
    fn finished_sweep(&self, id: &str) -> Result<String, String> {
        let store = (self.call)("list_store", json!({"binary_id": id, "limit": 1}))?;
        stored_sweep(&store, id)
            .filter(|sweep| sweep.outcome == Outcome::Finished("finished".into()))
            .map(|sweep| sweep.sweep_id)
            .ok_or_else(|| NOT_ANALYZED.to_owned())
    }

    /// The texts of `rows` in their order, each with whether it could be
    /// read. `done` counts them as they arrive.
    fn read_batch(
        &self,
        job: &SaveJob,
        rows: &[SweepRow],
        notes: &BTreeMap<u64, String>,
        done: &(dyn Fn(usize) + Sync),
    ) -> Vec<(String, bool)> {
        let next = AtomicUsize::new(0);
        let count = AtomicUsize::new(0);
        let texts = Mutex::new(vec![(String::new(), true); rows.len()]);
        std::thread::scope(|scope| {
            for _ in 0..READERS.min(rows.len()) {
                scope.spawn(|| {
                    while let Some((index, row)) = {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        rows.get(index).map(|row| (index, row))
                    } {
                        if !(self.current)() || !(self.alive)() {
                            return;
                        }
                        let text = self.text(job, row, notes);
                        texts.lock().unwrap()[index] = text;
                        done(count.fetch_add(1, Ordering::Relaxed) + 1);
                    }
                });
            }
        });
        texts.into_inner().unwrap()
    }

    /// One function of an analysis: its pseudocode, or why it has none.
    fn text(&self, job: &SaveJob, row: &SweepRow, notes: &BTreeMap<u64, String>) -> (String, bool) {
        let address = row.address;
        let listed = job
            .names
            .get(&address)
            .cloned()
            .unwrap_or_else(|| format!("sub_{address:x}"));
        let missing =
            |status: &str, reason: &str| pseudo_file::missing(address, &listed, status, reason);
        let Some((status, error)) = &row.result else {
            return (missing("not analyzed", ""), true);
        };
        if !has_text(row) {
            let reason = error.as_deref().unwrap_or("The engine gave no reason.");
            return (missing(status.label(), reason), true);
        }
        match self.read(&job.source.binary_id, address) {
            Ok(d) if d.address.is_some_and(|entry| entry != address) => (
                missing(
                    "not read",
                    "The engine answered with a different function for this address.",
                ),
                false,
            ),
            Ok(d) => {
                let name = shown_name(&d, address, &listed);
                (
                    pseudo_file::function(address, &name, Some(status), &d, notes),
                    true,
                )
            }
            Err(message) => (
                missing(
                    "not read",
                    &format!(
                        "The analysis recorded it as {}, but its text could not be read. {message}",
                        status.label()
                    ),
                ),
                false,
            ),
        }
    }

    /// The whole pseudocode of a function and why it is partial.
    fn read(&self, id: &str, address: u64) -> Result<Decompilation, String> {
        let mut d = whole_pseudocode(id, address, |arguments| (self.call)("decompile", arguments))?;
        if let Some(arguments) = d.unknowns_request() {
            let reply = (self.call)("read_decompilation_diagnostics", arguments);
            d.set_unknowns(reply);
        }
        Ok(d)
    }

    fn write(&self, destination: &Path, from: &mut dyn Read) -> Result<(), String> {
        write_from(destination, from, self.current).map_err(|error| {
            if (self.current)() {
                format!("{} could not be written ({error}).", destination.display())
            } else {
                SUPERSEDED.to_owned()
            }
        })
    }
}

/// Whether the analysis has pseudocode for a function.
fn has_text(row: &SweepRow) -> bool {
    matches!(&row.result, Some((Status::Complete | Status::Partial, _)))
}

/// The saved name, else the one the function list shows, else the
/// engine's.
fn shown_name(d: &Decompilation, address: u64, listed: &str) -> String {
    let placeholder = listed.is_empty() || listed == format!("sub_{address:x}");
    d.annotated_name
        .clone()
        .or_else(|| (!placeholder).then(|| listed.to_owned()))
        .or_else(|| d.name.clone())
        .unwrap_or_else(|| format!("sub_{address:x}"))
}

/// "133 functions: 120 complete, 11 partial, …" for the top of the file.
fn counts(rows: &[SweepRow], unread: usize) -> Vec<String> {
    let of = |status: Option<Status>| {
        rows.iter()
            .filter(|row| row.result.as_ref().map(|(status, _)| status) == status.as_ref())
            .count()
    };
    let parts: Vec<String> = [
        (of(Some(Status::Complete)), "complete"),
        (of(Some(Status::Partial)), "partial"),
        (of(Some(Status::Unsupported)), "unsupported"),
        (of(Some(Status::Failed)), "failed"),
        (of(None), "not analyzed"),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, label)| format!("{count} {label}"))
    .collect();
    let mut lines = vec![format!(
        "{} of the last finished analysis: {}",
        text::counted(rows.len(), "function", "functions"),
        parts.join(", ")
    )];
    if unread > 0 {
        lines.push(format!(
            "{} could not be read and {} no pseudocode here.",
            text::counted(unread, "function", "functions"),
            if unread == 1 { "has" } else { "have" }
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::AtomicBool;

    const ID: &str = "b4bc6388a3045f2e306aaa62929522bea87485bd4374bad1aea3760894e031e7";

    /// A reply recorded from the engine.
    fn recorded(name: &str) -> Value {
        let path = format!(
            "{}/tests/fixtures/{name}.result.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let result: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        crate::mcp::client::parse_tool_result(&result).unwrap()
    }

    fn sweep_id() -> String {
        "c".repeat(64)
    }

    fn store(pending: u64) -> Value {
        json!({"binaries": [{"binary_id": ID, "sweeps": [{
            "kind": "native", "sweep_id": sweep_id(), "progress": {
                "candidate_count": 5, "complete": 1, "partial": 1, "unsupported": 1,
                "failed": 1, "pending": pending
            }
        }]}]})
    }

    fn result(address: &str, status: &str, error: Value) -> Value {
        json!({"candidate": {"address": address},
               "result": {"address": address, "status": status, "error": error}})
    }

    /// An engine with five functions: the recorded partial one, a renamed
    /// complete one of two pages, a failed, an unsupported and a pending
    /// one.
    fn answer(tool: &str, arguments: &Value) -> Result<Value, String> {
        assert_eq!(arguments["binary_id"], ID, "{tool}");
        let page = |entries: Value, offset: u64, next: Value| {
            json!({"binary_id": ID, "sweep_id": sweep_id(), "offset": offset,
                   "entries": entries, "next_offset": next})
        };
        Ok(match (tool, arguments["address"].as_str()) {
            ("list_store", _) => store(0),
            ("read_sweep_page", _) => match arguments["offset"].as_u64().unwrap() {
                0 => page(
                    json!([
                        result("0x56c", "partial", Value::Null),
                        result("0x600", "complete", Value::Null),
                        result("0x700", "failed", json!("out of\nmemory")),
                    ]),
                    0,
                    json!(3),
                ),
                3 => page(
                    json!([
                        result("0x800", "unsupported", Value::Null),
                        {"candidate": {"address": "0x900"}, "result": null},
                    ]),
                    3,
                    Value::Null,
                ),
                _ => panic!("unexpected page"),
            },
            ("decompile", Some("0x56c")) => recorded("decompile_partial_float"),
            ("read_decompilation_diagnostics", _) => recorded("decompilation_diagnostics"),
            ("decompile", Some("0x600")) => {
                let first = arguments["offset"].is_null();
                json!({
                    "status": "complete", "address": "0x600", "binary_id": ID,
                    "annotations": {"function": {"name": "parse_header"}},
                    "decompilation": {"status": "complete", "artifact_id": "d".repeat(64)},
                    "lines": if first {
                        json!([{"text": "int sub_600() {", "annotated_text": "int parse_header() {"},
                               {"text": "  return 1;",
                                "source": {"address": "0x604", "size": 4, "bytes": "00000000"}}])
                    } else {
                        json!([{"text": "}"}])
                    },
                    "next_offset": if first { json!(2) } else { Value::Null },
                })
            }
            other => panic!("not expected: {other:?}"),
        })
    }

    fn job(folder: &Path, what: What) -> SaveJob {
        SaveJob {
            source: Source {
                file: "shapes".into(),
                binary_id: ID.into(),
                digest: Some(ID.into()),
                engine: None,
            },
            what,
            names: Arc::new(HashMap::from([(0x700, "big_table".to_owned())])),
            destination: folder.join("out.c"),
        }
    }

    fn all(sweep: Option<String>) -> What {
        What::All {
            sweep,
            of: ID.into(),
        }
    }

    fn run(
        job: &SaveJob,
        call: &(dyn Fn(&str, Value) -> Result<Value, String> + Sync),
        progress: &Progress,
    ) -> Result<String, String> {
        let notes = BTreeMap::from([(0x604, "always one".to_owned())]);
        Engine {
            call,
            alive: &|| true,
            current: &|| true,
        }
        .save(job, &notes, None, progress)
    }

    #[test]
    fn save_all_has_every_function_of_the_analysis_in_order() {
        let folder = tempfile::tempdir().unwrap();
        let job = job(folder.path(), all(None));
        let progress = Progress::default();
        let line = run(&job, &|tool, arguments| answer(tool, &arguments), &progress).unwrap();
        assert_eq!(
            line,
            "Saved 5 functions to out.c: 3 without pseudocode, with the reason"
        );
        assert_eq!(progress.get(), (5, 5));
        let text = fs::read_to_string(&job.destination).unwrap();
        assert!(
            text.starts_with("// Pseudocode of shapes\n// SHA-256: b4bc6388"),
            "{text}"
        );
        assert!(
            text.contains(
                "// 5 functions of the last finished analysis: \
                 1 complete, 1 partial, 1 unsupported, 1 failed, 1 not analyzed\n"
            ),
            "{text}"
        );
        // In address order, each with its status.
        let places: Vec<usize> = [
            "// 0x56c ",
            "// 0x600 parse_header\n// Status: Pseudocode complete\nint parse_header() {\n  \
             return 1;  // always one\n}\n",
            "// 0x700 big_table\n// Status: failed. There is no pseudocode for it.\n\
             // out of\n// memory\n",
            "// 0x800 sub_800\n// Status: unsupported. There is no pseudocode for it.\n\
             // The engine gave no reason.\n",
            "// 0x900 sub_900\n// Status: not analyzed. There is no pseudocode for it.\n",
        ]
        .iter()
        .map(|part| {
            text.find(part)
                .unwrap_or_else(|| panic!("{part}\n---\n{text}"))
        })
        .collect();
        assert!(places.is_sorted(), "{places:?}");
        // The recorded partial function: its reason, and its text whole.
        assert!(text.contains("floating-point return value is not rendered"));
        let recorded = Decompilation::parse(&recorded("decompile_partial_float"));
        for line in &recorded.lines {
            assert!(text.contains(line.copy_source().trim_end()));
        }
        assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_text_that_cannot_be_read_is_said_to_be_so() {
        let folder = tempfile::tempdir().unwrap();
        let job = job(folder.path(), all(Some(sweep_id())));
        let line = run(
            &job,
            &|tool, arguments| {
                assert_ne!(tool, "list_store", "the sweep is known");
                if tool == "decompile" && arguments["address"] == "0x600" {
                    return Err("decompile: refused".into());
                }
                answer(tool, &arguments)
            },
            &Progress::default(),
        )
        .unwrap();
        assert!(line.contains("4 without pseudocode"), "{line}");
        let text = fs::read_to_string(&job.destination).unwrap();
        assert!(text.contains("// 1 function could not be read and has no pseudocode here.\n"));
        assert!(
            text.contains(
                "// 0x600 sub_600\n// Status: not read. There is no pseudocode for it.\n\
                 // The analysis recorded it as complete, but its text could not be read. \
                 decompile: refused\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn save_all_needs_a_finished_analysis() {
        let folder = tempfile::tempdir().unwrap();
        let job = job(folder.path(), all(None));
        for reply in [store(1), json!({"binaries": []})] {
            let refused = run(&job, &|_, _| Ok(reply.clone()), &Progress::default());
            assert_eq!(refused.unwrap_err(), NOT_ANALYZED);
        }
        assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 0);
    }

    #[test]
    fn one_function_is_saved_whole_or_not_at_all() {
        let folder = tempfile::tempdir().unwrap();
        let function = |address| What::Function {
            address,
            name: "sub_600".into(),
        };
        let good = job(folder.path(), function(0x600));
        let line = run(
            &good,
            &|tool, arguments| answer(tool, &arguments),
            &Progress::default(),
        );
        assert_eq!(line.unwrap(), "Saved parse_header to out.c: 3 lines");
        let text = fs::read_to_string(&good.destination).unwrap();
        assert!(text.ends_with("int parse_header() {\n  return 1;  // always one\n}\n"));
        // The second page fails: the file from before stays as it was.
        let failed = run(
            &good,
            &|tool, arguments| {
                if arguments["offset"] == 2 {
                    return Err("decompile: zword-mcp disconnected".into());
                }
                answer(tool, &arguments)
            },
            &Progress::default(),
        );
        assert!(failed.is_err());
        assert_eq!(fs::read_to_string(&good.destination).unwrap(), text);
        assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_cancelled_or_abandoned_save_writes_nothing() {
        let folder = tempfile::tempdir().unwrap();
        let job = job(folder.path(), all(Some(sweep_id())));
        let going = AtomicBool::new(true);
        // Cancelled while a function is read, and an engine that ends then.
        for cancelled in [true, false] {
            going.store(true, Ordering::SeqCst);
            let call = |tool: &str, arguments: Value| {
                if tool == "decompile" {
                    going.store(false, Ordering::SeqCst);
                }
                answer(tool, &arguments)
            };
            let engine = Engine {
                call: &call,
                alive: &|| cancelled || going.load(Ordering::SeqCst),
                current: &|| !cancelled || going.load(Ordering::SeqCst),
            };
            let error = engine
                .save(&job, &BTreeMap::new(), None, &Progress::default())
                .unwrap_err();
            assert_eq!(error == SUPERSEDED, cancelled, "{error}");
            assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 0);
        }
        // Cancelled once the text is read, before the file is in place.
        let error = write_from(&job.destination, &mut &b"text"[..], &|| false);
        assert!(error.is_err());
        assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 0);
    }
}
