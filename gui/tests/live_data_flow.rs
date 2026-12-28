//! Data flow and Create Function Here against a real zword-mcp, headless:
//! a callee's parameter comes from its callers' argument setup, its uses
//! are listed, a store traces back to the parameter, and a function
//! defined inside another one joins the list read again.
//!
//! The test assembly and the macOS arm64e `ls` share the addresses below.
//! Each run uses a temporary private store beside ZWORD_GUI_STORE, so the
//! extra function stays out of the shared test store.

use std::path::PathBuf;
use std::time::Duration;

use zword_gui::mcp::tools::Status;
use zword_gui::model::AppState;
use zword_gui::worker::flow::{FlowKind, FlowQuestion, define_function, read_flow};
use zword_gui::worker::{Event, ServerSettings, Worker};

/// The QA sample's callee: `sub_100002404(uint64_t *x0, uint64_t x1, …)`.
const CALLEE: u64 = 0x1_0000_2404;
/// Its `str x1, …` (`local_50 = x1;`).
const STORE: u64 = 0x1_0000_2440;
/// An instruction inside it, not a function start.
const INSIDE: u64 = 0x1_0000_2470;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

#[test]
#[ignore = "requires live fixtures, run scripts/live.rs"]
fn a_parameter_comes_from_the_callers_setup_and_a_defined_start_is_listed() {
    let (Some(mcp), Some(sample)) = (env("ZWORD_GUI_MCP"), env("ZWORD_GUI_SAMPLE")) else {
        panic!("live fixture required: set ZWORD_GUI_MCP and ZWORD_GUI_SAMPLE");
    };
    let parent = env("ZWORD_GUI_STORE")
        .map(PathBuf::from)
        .and_then(|store| store.parent().map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir);
    let store = tempfile::Builder::new()
        .prefix("flow-")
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
    if !binary.functions.iter().any(|f| f.address == CALLEE) {
        panic!("live fixture required: the sample has no function at {CALLEE:#x}");
    }
    let binary_id = binary.binary_id.clone().unwrap();
    let listed = binary.functions.len();
    let always = || true;

    // Where x1 comes from: each caller's argument setup and the call.
    let callers = FlowQuestion::Callers {
        function: CALLEE,
        arg: 2,
    };
    let page = read_flow(&worker, &binary_id, &callers, 0, &always).expect("caller_args");
    assert!(page.status.has_answer(), "{:?}", page.message);
    assert!(!page.rows.is_empty(), "no caller passes x1");
    for row in &page.rows {
        assert_eq!(row.kind, Some(FlowKind::CallSite));
        let site = row.site.expect("call site");
        assert!(row.marks.contains(&site), "{row:?}");
        assert!(
            row.marks.iter().any(|&mark| mark < site),
            "the argument setup before the call: {row:?}"
        );
        assert!(row.function.is_some_and(|caller| caller < site));
    }

    // The store of x1 traces back to parameter 2.
    let origin = FlowQuestion::Origin {
        at: STORE,
        what: "reg:x1".into(),
    };
    let page = read_flow(&worker, &binary_id, &origin, 0, &always).expect("value_origin");
    assert_eq!(page.status, Status::Complete, "{:?}", page.message);
    assert_eq!(page.function, Some(CALLEE));
    assert!(
        page.rows
            .iter()
            .any(|row| row.kind == Some(FlowKind::Parameter(2))),
        "{:?}",
        page.rows
    );

    // Where x1 goes: at least the store, each use at an instruction.
    let uses = FlowQuestion::Uses {
        at: CALLEE,
        what: "param:2".into(),
    };
    let page = read_flow(&worker, &binary_id, &uses, 0, &always).expect("value_uses");
    assert!(page.status.has_answer(), "{:?}", page.message);
    assert!(page.rows.iter().any(|row| row.site == Some(STORE)));
    assert!(
        page.rows
            .iter()
            .all(|row| row.marks == row.site.into_iter().collect::<Vec<_>>())
    );

    // A question the instruction cannot answer says why, without rows.
    let wrong = FlowQuestion::Origin {
        at: CALLEE,
        what: "reg:x1".into(),
    };
    let page = read_flow(&worker, &binary_id, &wrong, 0, &always).expect("value_origin");
    assert!(page.rows.is_empty());
    assert!(page.message.is_some());

    // Create Function Here inside sub_100002404: saved, and the list read
    // again has one more function, the new one among them.
    let defined = define_function(&worker, &binary_id, INSIDE, &always).expect("define");
    assert!(defined.defined, "{:?}", defined.refused);
    assert_eq!(defined.inside, Some(CALLEE));
    let rows = defined.functions.expect("list read again");
    assert!(rows.iter().any(|row| row.address == INSIDE));
    assert_eq!(rows.len(), listed + 1);
    eprintln!("{listed} functions, then {}", rows.len());
    // A misaligned start is refused with the engine's reason.
    let refused = define_function(&worker, &binary_id, INSIDE + 1, &always).expect("define");
    assert!(!refused.defined);
    assert!(refused.refused.is_some_and(|why| why.contains("aligned")));
    worker.stop_server();
}
