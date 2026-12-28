// theme-lint: 0
//! The binary diff reads against a real zword-mcp, headless.
//!
//! Compare ZWORD_GUI_SAMPLE with itself. Every matched pair must be
//! identical. Nothing is added, removed or changed, and each inspected
//! pair has the same pseudocode on both sides.
//!
//! A separate test requires ZWORD_GUI_DIFF_OLD and ZWORD_GUI_DIFF_NEW.
//! The changed list names both sides, least similar first, and every
//! changed pair opens. Both tests require ZWORD_GUI_MCP and ZWORD_GUI_STORE.

use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use zword_gui::mcp::diff::{DiffList, DiffRow, ListReply, PairReply, Which};
use zword_gui::worker::{Event, ServerSettings, Worker};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// Stops the worker's server when the test ends, passed or panicked.
struct Server(Worker);

impl Drop for Server {
    fn drop(&mut self) {
        self.0.stop_server();
    }
}

/// Open `path` and wait for its function list: its binary ID and the
/// functions' entries.
fn open(mcp: &str, store: &str, path: &str) -> (Server, Receiver<Event>, String, Vec<u64>) {
    let (worker, events) = Worker::new(|| {});
    let server = Server(worker);
    let generation = server.0.open(
        ServerSettings {
            executable: mcp.into(),
            store: store.into(),
            jobs: None,
            debug: None,
        },
        PathBuf::from(path),
    );
    let mut binary = None;
    let mut functions = Vec::new();
    loop {
        let event = events
            .recv_timeout(Duration::from_secs(300))
            .expect("MCP worker event");
        match event {
            Event::FunctionsPage {
                generation: current,
                page,
            } if current == generation => {
                binary = binary.or(page.binary_id);
                functions.extend(page.rows.iter().map(|f| f.address));
            }
            Event::FunctionsDone {
                generation: current,
                ..
            } if current == generation => break,
            Event::FunctionsFailed { message, .. } => panic!("{message}"),
            _ => {}
        }
    }
    (server, events, binary.expect("binary ID"), functions)
}

fn list(worker: &Worker, old: &str, new: &str, list: DiffList) -> Vec<DiffRow> {
    let mut rows = Vec::new();
    let mut offset = 0;
    loop {
        let reply = worker
            .read_diff_list(old, new, list, offset, &|_| {}, &|| true)
            .expect("diff list");
        let ListReply::Page(page) = reply else {
            panic!("unsupported: {reply:?}");
        };
        rows.extend(page.rows);
        match page.next_offset {
            Some(next) => offset = next,
            None => return rows,
        }
    }
}

#[test]
#[ignore = "requires live fixtures, run scripts/live.rs"]
fn a_build_compared_with_itself_is_identical() {
    let (Some(mcp), Some(store), Some(sample)) = (
        env("ZWORD_GUI_MCP"),
        env("ZWORD_GUI_STORE"),
        env("ZWORD_GUI_SAMPLE"),
    ) else {
        panic!("live fixture required: set ZWORD_GUI_MCP, ZWORD_GUI_STORE and ZWORD_GUI_SAMPLE");
    };
    let (server, _events, binary, _) = open(&mcp, &store, &sample);
    let worker = &server.0;

    // The first call prepares; the read repeats it until the diff is in.
    let seen = std::sync::Mutex::new(Vec::new());
    let progress = |preparing: Option<zword_gui::mcp::diff::DiffPreparing>| {
        if let Some(preparing) = preparing {
            seen.lock().unwrap().push(preparing.describe());
        }
    };
    let reply = worker
        .read_diff_list(&binary, &binary, DiffList::Identical, 0, &progress, &|| {
            true
        })
        .expect("self diff");
    let ListReply::Page(page) = reply else {
        panic!("unsupported: {reply:?}");
    };
    let counts = page.meta.counts.clone().expect("counts");
    assert!(counts.matched > 0, "{counts:?}");
    assert_eq!(counts.identical, counts.matched, "{counts:?}");
    assert_eq!(
        (counts.changed, counts.added, counts.removed),
        (0, 0, 0),
        "{counts:?}"
    );
    assert!(list(worker, &binary, &binary, DiffList::Changed).is_empty());
    let identical = list(worker, &binary, &binary, DiffList::Identical);
    assert_eq!(identical.len(), counts.identical);
    let DiffRow::Pair(first) = &identical[0] else {
        panic!("{:?}", identical[0]);
    };
    assert_eq!(first.old.address, first.new.address);
    assert_eq!(first.similarity, 1000);
    let pair = worker
        .read_diff_pair(
            &binary,
            &binary,
            first.old.address,
            Which::Old,
            0,
            &|_| {},
            &|| true,
        )
        .expect("pair");
    let PairReply::Pair(detail) = pair else {
        panic!("{pair:?}");
    };
    assert!(detail.lines.equal, "{:?}", detail.lines);
    assert_eq!(detail.lines.lines_added + detail.lines.lines_removed, 0);
    eprintln!(
        "self diff: {counts:?}; preparing seen: {:?}",
        seen.lock().unwrap()
    );
}

#[test]
#[ignore = "requires two source builds, run scripts/live.rs"]
fn two_builds_have_reviewable_changes() {
    let mcp = env("ZWORD_GUI_MCP").expect("supply ZWORD_GUI_MCP");
    let store = env("ZWORD_GUI_STORE").expect("supply ZWORD_GUI_STORE");
    let (Some(old_path), Some(new_path)) = (env("ZWORD_GUI_DIFF_OLD"), env("ZWORD_GUI_DIFF_NEW"))
    else {
        panic!("live fixture required: set ZWORD_GUI_DIFF_OLD and ZWORD_GUI_DIFF_NEW");
    };
    let (old_server, _old_events, old, _) = open(&mcp, &store, &old_path);
    let (new_server, _new_events, new, _) = open(&mcp, &store, &new_path);
    // Both builds are in the store: the old build's engine compares them.
    let worker = &old_server.0;
    let changed = list(worker, &old, &new, DiffList::Changed);
    assert!(!changed.is_empty(), "the variants differ");
    let pairs: Vec<_> = changed
        .iter()
        .map(|row| match row {
            DiffRow::Pair(pair) => pair,
            other => panic!("{other:?}"),
        })
        .collect();
    assert!(
        pairs.windows(2).all(|w| w[0].similarity <= w[1].similarity),
        "least similar first"
    );
    for pair in &pairs {
        assert!(!pair.identical);
        assert!(pair.similarity < 1000 || !pair.changes.is_empty());
        let reply = worker
            .read_diff_pair(
                &old,
                &new,
                pair.old.address,
                Which::Old,
                0,
                &|_| {},
                &|| true,
            )
            .expect("pair");
        let PairReply::Pair(detail) = reply else {
            panic!("{reply:?}");
        };
        assert_eq!(detail.pair.old.address, pair.old.address);
        assert_eq!(detail.pair.new.address, pair.new.address);
    }
    // The other side of a pair names the same pair.
    let reply = worker
        .read_diff_pair(
            &old,
            &new,
            pairs[0].new.address,
            Which::New,
            0,
            &|_| {},
            &|| true,
        )
        .expect("pair by the new side");
    let PairReply::Pair(detail) = reply else {
        panic!("{reply:?}");
    };
    assert_eq!(detail.pair.old.address, pairs[0].old.address);
    eprintln!(
        "variants: {} changed, least similar {} at {:.1}%",
        pairs.len(),
        pairs[0].old.display(),
        f64::from(pairs[0].similarity) / 10.0
    );
    drop(new_server);
}
