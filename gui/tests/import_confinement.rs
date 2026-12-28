//! Opt-in real MCP check using the same harmless sample and private store
//! environment as the headless GUI test.

use std::fs;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use serde_json::json;

use zword_gui::model::{AppState, ServerState};
use zword_gui::worker::{Event, ServerSettings, Worker};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

#[test]
#[ignore = "requires live fixtures, run scripts/live.rs"]
fn mcp_sees_only_the_current_staged_copy() {
    let (Some(executable), Some(store), Some(sample)) = (
        env("ZWORD_GUI_MCP"),
        env("ZWORD_GUI_STORE"),
        env("ZWORD_GUI_SAMPLE"),
    ) else {
        panic!("live fixture required: set ZWORD_GUI_MCP, ZWORD_GUI_STORE and ZWORD_GUI_SAMPLE");
    };
    let sample = PathBuf::from(sample);
    let source = tempfile::tempdir().unwrap();
    let chosen = source.path().join(sample.file_name().unwrap());
    let forbidden = source.path().join("unrelated-sibling.bin");
    fs::copy(&sample, &chosen).unwrap();
    fs::copy(&sample, &forbidden).unwrap();
    let settings = ServerSettings {
        executable: executable.into(),
        store: PathBuf::from(store).join("confinement"),
        jobs: None,
        debug: None,
    };
    let (worker, events) = Worker::new(|| {});
    let mut state = AppState::default();
    let generation = worker.open(settings.clone(), chosen.clone());
    state.begin_open(chosen.clone(), generation);
    wait_for_index(&events, &mut state, generation);
    let first_id = state.binary.as_ref().unwrap().binary_id.clone().unwrap();
    let first = worker.client().unwrap();
    let first_stage = first.config().unwrap().import_root.clone();
    assert_ne!(first_stage, source.path());
    let staged = fs::read_dir(&first_stage)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(staged.len(), 1);
    assert_eq!(fs::read(&staged[0]).unwrap(), fs::read(&chosen).unwrap());
    assert_eq!(state.binary.as_ref().unwrap().path, chosen);
    for path in [
        forbidden.display().to_string(),
        forbidden.file_name().unwrap().to_string_lossy().to_string(),
    ] {
        assert!(
            first
                .call_tool(
                    "inspect_artifact",
                    json!({"path": path}),
                    Duration::from_secs(15)
                )
                .is_err(),
            "server accepted an unrelated sibling path"
        );
    }

    let superseded = worker.open(settings.clone(), source.path().join("missing"));
    let reopened = worker.open(settings, chosen.clone());
    state.begin_open(chosen.clone(), reopened);
    wait_for_index(&events, &mut state, reopened);
    state.apply(Event::ServerFailed {
        generation: superseded,
        message: "obsolete open".into(),
        stderr: Vec::new(),
    });
    let second = worker.client().unwrap();
    let second_stage = second.config().unwrap().import_root.clone();
    assert_ne!(first_stage, second_stage);
    assert_eq!(state.binary.as_ref().unwrap().path, chosen);
    assert_eq!(
        state.binary.as_ref().unwrap().binary_id.as_deref(),
        Some(first_id.as_str())
    );
    assert!(
        matches!(&state.server, ServerState::Ready { import_root, .. } if *import_root == second_stage)
    );
    assert!(state.binary.as_ref().unwrap().error.is_none());

    let until = Instant::now() + Duration::from_secs(5);
    while first_stage.exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!first.is_alive());
    assert!(!first_stage.exists());
    worker.stop_server();
    assert!(!second.is_alive());
    assert!(!second_stage.exists());
    assert!(worker.client().is_none());
    assert_eq!(fs::read(&chosen).unwrap(), fs::read(&forbidden).unwrap());
}

fn wait_for_index(events: &Receiver<Event>, state: &mut AppState, generation: u64) {
    loop {
        let event = events
            .recv_timeout(Duration::from_secs(60))
            .expect("open event");
        let done = match &event {
            Event::FunctionsFailed {
                generation: actual,
                message,
            } if *actual == generation => {
                panic!("index failed: {message}");
            }
            Event::FunctionsDone {
                generation: actual, ..
            } => *actual == generation,
            _ => false,
        };
        state.apply(event);
        if done {
            break;
        }
    }
}
