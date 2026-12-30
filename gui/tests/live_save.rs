//! File > Save Pseudocode… and Save All Pseudocode… against a real
//! zword-mcp, headless: without a finished analysis Save All refuses and
//! writes nothing; after one the file has every function of it once, in
//! order, with the name and comment saved here, and the text of a function
//! saved alone.
//!
//! Requires ZWORD_GUI_MCP and ZWORD_GUI_SAMPLE (as for `live_server`). The
//! store is a fresh private directory beside ZWORD_GUI_STORE (or in the
//! system temp directory), removed afterwards.

use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Value, json};
use zword_gui::model::AppState;
use zword_gui::pseudo_file::Source;
use zword_gui::worker::save::{NOT_ANALYZED, Progress, SaveJob, What, save};
use zword_gui::worker::{Event, ServerSettings, Worker};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

#[test]
#[ignore = "requires live fixtures, run scripts/live.rs"]
fn every_function_of_a_finished_analysis_is_saved() {
    let (Some(mcp), Some(sample)) = (env("ZWORD_GUI_MCP"), env("ZWORD_GUI_SAMPLE")) else {
        panic!("live fixture required: set ZWORD_GUI_MCP and ZWORD_GUI_SAMPLE");
    };
    let parent = env("ZWORD_GUI_STORE")
        .map(PathBuf::from)
        .and_then(|store| store.parent().map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir);
    let store = tempfile::Builder::new()
        .prefix("save-")
        .tempdir_in(parent)
        .expect("private store");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(store.path(), std::fs::Permissions::from_mode(0o700))
            .expect("private store");
    }
    let (worker, events) = Worker::new(|| {});
    let mut state = AppState::default();
    let path = PathBuf::from(sample);
    let generation = worker.open(
        ServerSettings {
            executable: mcp.into(),
            store: store.path().to_path_buf(),
            jobs: None,
            debug: None,
        },
        path.clone(),
    );
    state.begin_open(path, generation);
    loop {
        let event = events
            .recv_timeout(Duration::from_secs(900))
            .expect("listing event");
        let done = matches!(
            event,
            Event::FunctionsDone { .. } | Event::FunctionsFailed { .. }
        );
        state.apply(event);
        if done {
            break;
        }
    }
    let binary = state.binary.as_ref().unwrap();
    assert!(binary.error.is_none(), "{:?}", binary.error);
    let id = binary.binary_id.clone().unwrap();
    let address = binary.functions[0].address;

    let out = tempfile::tempdir().unwrap();
    let job = |file: &str, what| SaveJob {
        source: Source {
            file: "sample".into(),
            binary_id: id.clone(),
            digest: Some(id.clone()),
            engine: None,
        },
        what,
        names: Default::default(),
        destination: out.path().join(file),
    };
    let all = job(
        "all.c",
        What::All {
            sweep: None,
            of: id.clone(),
        },
    );
    let progress = Progress::default();
    let refused = save(&worker, &all, &progress, &|| true).unwrap_err();
    assert_eq!(refused, NOT_ANALYZED);
    assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 0);

    let client = worker.client().unwrap();
    let call = |tool: &str, arguments: Value| {
        client
            .call_tool(tool, arguments, Duration::from_secs(600))
            .unwrap_or_else(|error| panic!("{tool}: {error}"))
    };
    call(
        "annotate",
        json!({"binary_id": id, "edits": [
            {"kind": "function_name", "address": format!("{address:#x}"), "value": "saved_here"}
        ]}),
    );
    let mut sweep = call("start_sweep", json!({"binary_id": id}));
    while sweep["status"] == "running" {
        std::thread::sleep(Duration::from_millis(200));
        sweep = call(
            "sweep_job_status",
            json!({"binary_id": id, "sweep_id": sweep["sweep_id"]}),
        );
    }
    assert_eq!(sweep["status"], "finished", "{sweep}");

    let line = save(&worker, &all, &progress, &|| true).unwrap();
    let text = std::fs::read_to_string(&all.destination).unwrap();
    eprintln!(
        "{line}\n{}",
        text.lines().take(16).collect::<Vec<_>>().join("\n")
    );
    let count = sweep["report"]["progress"]["candidate_count"]
        .as_u64()
        .unwrap() as usize;
    assert_eq!(progress.get(), (count, count));
    let addresses: Vec<u64> = text
        .lines()
        .filter_map(|line| line.strip_prefix("// 0x")?.split(' ').next())
        .filter_map(|hex| u64::from_str_radix(hex, 16).ok())
        .collect();
    assert_eq!(addresses.len(), count);
    assert!(addresses.is_sorted());
    assert_eq!(text.matches("// Status: ").count(), count);
    assert!(text.contains(&format!("// {address:#x} saved_here\n")));

    // One function alone is the same text under the same comment.
    let one = job(
        "one.c",
        What::Function {
            address,
            name: "sub".into(),
        },
    );
    let line = save(&worker, &one, &Progress::default(), &|| true).unwrap();
    assert!(line.starts_with("Saved saved_here to one.c: "), "{line}");
    let alone = std::fs::read_to_string(&one.destination).unwrap();
    let code = alone.split_once("// Status: ").unwrap().1;
    assert!(text.contains(code), "{code}");
    assert!(code.contains("saved_here("), "{code}");
}
