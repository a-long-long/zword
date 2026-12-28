//! The Changes view's reads and reverts against a real zword-mcp,
//! headless, as the view runs them: an agent renames ten functions and
//! comments one address, the feed lists them by that agent with the old
//! values, "Revert All by birch" takes every one back in one batch (a name
//! the user had set before the agent comes back; the others go), and a
//! revert after another agent changed an entry writes nothing and names
//! that agent.
//!
//! Requires ZWORD_GUI_MCP and ZWORD_GUI_SAMPLE (as for
//! `live_server`). The store is a fresh private directory beside
//! ZWORD_GUI_STORE (or in the system temp directory), removed afterwards.

use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Value, json};
use zword_gui::model::AppState;
use zword_gui::worker::annotate::{
    Author, ChangedEntry, EditBase, RevertScope, Reverted, keyed_edit,
};
use zword_gui::worker::{Event, ServerSettings, Worker};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// The edits and bases of a revert, written by key.
fn writes(planned: &[(ChangedEntry, Option<Value>)]) -> (Vec<Value>, Vec<EditBase>) {
    planned
        .iter()
        .map(|(entry, earlier)| {
            (
                keyed_edit(&entry.kind, &entry.key, earlier.as_ref()),
                entry.base().expect("revertible"),
            )
        })
        .unzip()
}

#[test]
#[ignore = "requires live fixtures, run scripts/live.rs"]
fn an_agents_renames_are_listed_and_reverted_together() {
    let (Some(mcp), Some(sample)) = (env("ZWORD_GUI_MCP"), env("ZWORD_GUI_SAMPLE")) else {
        panic!("live fixture required: set ZWORD_GUI_MCP and ZWORD_GUI_SAMPLE");
    };
    let parent = env("ZWORD_GUI_STORE")
        .map(PathBuf::from)
        .and_then(|store| store.parent().map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir);
    let store = tempfile::Builder::new()
        .prefix("changes-")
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
    assert!(binary.functions.len() >= 10, "ten functions to rename");
    let binary_id = binary.binary_id.clone().unwrap();
    let functions: Vec<u64> = binary.functions[..10].iter().map(|f| f.address).collect();
    let always = || true;
    let client = worker.client().expect("running");
    let annotate = |edits: Value, by: &str, author: Option<&str>| {
        let mut args = json!({"binary_id": binary_id, "edits": edits, "by": by});
        if let Some(author) = author {
            args["author"] = json!(author);
        }
        let reply = client
            .call_tool("annotate", args, Duration::from_secs(120))
            .expect("annotate");
        assert_eq!(reply["status"], "applied", "{reply}");
        reply["revision"].as_u64().expect("revision")
    };
    let name_edit = |address: u64, name: &str| json!({"kind": "function_name", "address": format!("{address:#x}"), "value": name});

    // The user named the first function before the agent came.
    annotate(json!([name_edit(functions[0], "user_named")]), "user", None);
    // The agent renames all ten (one batch each, as an agent works) and
    // comments one address.
    for (index, address) in functions.iter().enumerate() {
        annotate(
            json!([name_edit(*address, &format!("birch_fn_{index}"))]),
            "agent",
            Some("birch"),
        );
    }
    annotate(
        json!([{"kind": "address_comment", "address": format!("{:#x}", functions[1]),
            "value": "birch was here"}]),
        "agent",
        Some("birch"),
    );

    let read = worker.read_changes(&binary_id, &always).expect("feed");
    assert!(!read.cut);
    let birch = Author::of(Some("agent"), Some("birch"));
    let by_birch: Vec<ChangedEntry> = read
        .entries
        .iter()
        .filter(|entry| entry.author == birch)
        .cloned()
        .collect();
    assert_eq!(by_birch.len(), 11, "ten names and a comment");
    assert_eq!(read.entries[0].kind, "address_comment", "newest first");
    assert!(
        read.entries
            .windows(2)
            .all(|pair| pair[0].revision >= pair[1].revision)
    );

    // Old values: the user's name before birch, none before the others.
    let first = by_birch
        .iter()
        .find(|entry| entry.address() == Some(functions[0]))
        .unwrap();
    let plans = worker
        .plan_revert(
            &binary_id,
            std::slice::from_ref(first),
            RevertScope::One,
            &always,
        )
        .expect("history");
    assert_eq!(plans, vec![Ok(Some(json!("user_named")))]);

    // Revert All by birch: one batch at the feed's revision.
    let plans = worker
        .plan_revert(&binary_id, &by_birch, RevertScope::Author(&birch), &always)
        .expect("history");
    let planned: Vec<(ChangedEntry, Option<Value>)> = by_birch
        .iter()
        .cloned()
        .zip(plans)
        .map(|(entry, plan)| (entry, plan.expect("revertible")))
        .collect();
    let (edits, base) = writes(&planned);
    let reverted = worker
        .revert_edits(&binary_id, &edits, Some(read.revision), &base)
        .expect("revert");
    assert!(matches!(reverted, Reverted::Saved(Some(_))), "{reverted:?}");
    let after = worker.read_changes(&binary_id, &always).expect("feed");
    assert!(after.entries.iter().all(|entry| entry.author != birch));
    assert_eq!(after.entries.len(), 1, "only the user's name is left");
    assert_eq!(after.entries[0].value, json!("user_named"));
    assert_eq!(after.entries[0].address(), Some(functions[0]));

    // birch renames again; another agent changes it before the revert.
    annotate(
        json!([name_edit(functions[2], "birch_again")]),
        "agent",
        Some("birch"),
    );
    let read = worker.read_changes(&binary_id, &always).expect("feed");
    let again = read.entries[0].clone();
    assert_eq!(again.author, birch);
    let plans = worker
        .plan_revert(
            &binary_id,
            std::slice::from_ref(&again),
            RevertScope::One,
            &always,
        )
        .expect("history");
    let planned = vec![(again, plans[0].clone().expect("revertible"))];
    annotate(
        json!([name_edit(functions[2], "alpine_name")]),
        "agent",
        Some("alpine-edit"),
    );
    let (edits, base) = writes(&planned);
    let refused = worker
        .revert_edits(&binary_id, &edits, Some(read.revision), &base)
        .expect("an answer");
    let Reverted::Conflict(reason) = refused else {
        panic!("the revert overwrote another agent's name: {refused:?}");
    };
    assert!(reason.contains("alpine-edit"), "{reason}");
    let now = worker.read_changes(&binary_id, &always).expect("feed");
    assert!(
        now.entries
            .iter()
            .any(|entry| entry.value == json!("alpine_name")),
        "kept"
    );
    worker.stop_server();
}
