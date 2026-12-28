//! Undo and redo of an annotation edit against a real zword-mcp, headless,
//! as Edit > Undo and Redo write them: a rename is taken back (the engine
//! name returns) and made again, an unrelated edit in between does not
//! block it, and an agent's later rename of the same function makes the
//! undo a conflict that names the agent and writes nothing.
//!
//! Requires ZWORD_GUI_MCP and ZWORD_GUI_SAMPLE (as for
//! `live_server`). The store is a fresh private directory beside
//! ZWORD_GUI_STORE (or in the system temp directory), removed afterwards.
//! ZWORD_GUI_SELECT picks the function (default: the first listed).

use std::path::PathBuf;
use std::time::Duration;

use serde_json::json;
use zword_gui::mcp::tools::{ADDRESS_COMMENT, AnnotationEdit, FUNCTION_NAME};
use zword_gui::model::AppState;
use zword_gui::worker::annotate::{EditBase, Reverted};
use zword_gui::worker::{Event, ServerSettings, Worker};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

#[test]
#[ignore = "requires live fixtures, run scripts/live.rs"]
fn undo_and_redo_a_rename_and_refuse_after_an_agent_edit() {
    let (Some(mcp), Some(sample)) = (env("ZWORD_GUI_MCP"), env("ZWORD_GUI_SAMPLE")) else {
        panic!("live fixture required: set ZWORD_GUI_MCP and ZWORD_GUI_SAMPLE");
    };
    let parent = env("ZWORD_GUI_STORE")
        .map(PathBuf::from)
        .and_then(|store| store.parent().map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir);
    let store = tempfile::Builder::new()
        .prefix("undo-")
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
    let binary_id = binary.binary_id.clone().unwrap();
    let entry = env("ZWORD_GUI_SELECT")
        .and_then(|a| u64::from_str_radix(a.trim_start_matches("0x"), 16).ok())
        .unwrap_or(binary.functions[0].address);
    let always = || true;
    let name = |worker: &Worker| {
        worker
            .read_annotations(&binary_id, Some(entry), None, &always)
            .expect("read")
            .function
            .and_then(|notes| notes.name)
    };
    let edit = |kind, address, value: Option<&str>| AnnotationEdit {
        kind,
        address,
        variable: None,
        value: value.map(str::to_owned),
    };
    let base = |edit: &AnnotationEdit, value: Option<&str>| EditBase {
        kind: edit.kind,
        key: edit.key(),
        value: value.map(str::to_owned),
    };
    assert_eq!(name(&worker), None);

    // The user's rename, as the editor saves it.
    let rename = edit(FUNCTION_NAME, entry, Some("zw_parse"));
    let saved = worker
        .write_annotations(
            &binary_id,
            std::slice::from_ref(&rename),
            None,
            &[base(&rename, None)],
        )
        .expect("rename")
        .expect("a revision");

    // Undo: remove the name, provided it is still the one saved.
    let undo = edit(FUNCTION_NAME, entry, None);
    let undone = worker
        .revert_annotations(
            &binary_id,
            std::slice::from_ref(&undo),
            Some(saved),
            &[base(&rename, Some("zw_parse"))],
        )
        .expect("undo");
    let Reverted::Saved(Some(undone)) = undone else {
        panic!("undo was not written: {undone:?}");
    };
    assert!(undone > saved);
    assert_eq!(name(&worker), None, "the engine name is back");

    // An unrelated edit in between does not block the redo.
    let comment = edit(ADDRESS_COMMENT, entry, Some("zw unrelated"));
    worker
        .write_annotations(&binary_id, std::slice::from_ref(&comment), None, &[])
        .expect("unrelated edit");
    let redone = worker
        .revert_annotations(
            &binary_id,
            std::slice::from_ref(&rename),
            Some(undone),
            &[base(&rename, None)],
        )
        .expect("redo");
    let Reverted::Saved(Some(redone)) = redone else {
        panic!("redo was not written: {redone:?}");
    };
    assert_eq!(name(&worker).as_deref(), Some("zw_parse"));

    // An agent renames the same function: undo must not overwrite it.
    let client = worker.client().expect("running");
    let agent = client
        .call_tool(
            "annotate",
            json!({
                "binary_id": binary_id,
                "edits": [{"kind": "function_name", "address": format!("{entry:#x}"),
                    "value": "agent_name"}],
                "by": "agent",
                "author": "birch",
            }),
            Duration::from_secs(120),
        )
        .expect("agent rename");
    assert_eq!(agent["status"], "applied", "{agent}");
    let refused = worker
        .revert_annotations(
            &binary_id,
            std::slice::from_ref(&undo),
            Some(redone),
            &[base(&rename, Some("zw_parse"))],
        )
        .expect("an answer");
    let Reverted::Conflict(reason) = refused else {
        panic!("undo overwrote the agent's name: {refused:?}");
    };
    assert!(reason.contains("birch"), "{reason}");
    assert!(reason.contains("agent_name"), "{reason}");
    assert_eq!(name(&worker).as_deref(), Some("agent_name"), "kept");

    // Without a revision (an engine that gave none) the check runs first.
    let refused = worker
        .revert_annotations(
            &binary_id,
            std::slice::from_ref(&undo),
            None,
            &[base(&rename, Some("zw_parse"))],
        )
        .expect("an answer");
    assert!(matches!(refused, Reverted::Conflict(_)), "{refused:?}");
    assert_eq!(name(&worker).as_deref(), Some("agent_name"), "kept");
    worker.stop_server();
}
