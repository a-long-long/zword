//! Annotations of any item against a real zword-mcp, headless: a local's
//! name, a global name and an address comment are saved, read back (the
//! editor's and the code views' reads), shown in the pseudocode the engine
//! answers, kept through a stale revision when nothing edited changed, and
//! removed again.
//!
//! Requires ZWORD_GUI_MCP and ZWORD_GUI_SAMPLE (as for
//! `live_server`). The store is a fresh private directory beside
//! ZWORD_GUI_STORE (or in the system temp directory), removed afterwards,
//! so no other test sees these annotations. ZWORD_GUI_SELECT picks the
//! function (default: the first with a local).

use std::path::PathBuf;
use std::time::Duration;

use zword_gui::mcp::tools::{
    ADDRESS_COMMENT, AnnotationEdit, GLOBAL_NAME, PseudoLine, VARIABLE_NAME,
};
use zword_gui::model::AppState;
use zword_gui::worker::annotate::EditBase;
use zword_gui::worker::{Event, ServerSettings, Worker};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// The first generated local or parameter (`v<n>`, `a<n>`) a line prints.
fn local_in(lines: &[PseudoLine]) -> Option<String> {
    lines.iter().find_map(|line| {
        line.text
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .find(|word| {
                word.len() > 1
                    && word.starts_with('v')
                    && word[1..].bytes().all(|b| b.is_ascii_digit())
            })
            .map(str::to_owned)
    })
}

#[test]
#[ignore = "requires live fixtures, run scripts/live.rs"]
fn rename_locals_and_globals_and_comment_addresses() {
    let (Some(mcp), Some(sample)) = (env("ZWORD_GUI_MCP"), env("ZWORD_GUI_SAMPLE")) else {
        panic!("live fixture required: set ZWORD_GUI_MCP and ZWORD_GUI_SAMPLE");
    };
    let parent = env("ZWORD_GUI_STORE")
        .map(PathBuf::from)
        .and_then(|store| store.parent().map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir);
    let store = tempfile::Builder::new()
        .prefix("annot-")
        .tempdir_in(parent)
        .expect("private store");
    // The engine takes only a private store (set again: the engine's
    // trust check refuses the directory as tempfile leaves it).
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
    let wait = Duration::from_secs(900);
    loop {
        let event = events.recv_timeout(wait).expect("listing event");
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
    let chosen = env("ZWORD_GUI_SELECT")
        .and_then(|a| u64::from_str_radix(a.trim_start_matches("0x"), 16).ok())
        .unwrap_or(binary.functions[0].address);

    // Open the function and find a local in its pseudocode.
    let open = |state: &mut AppState, address: u64| {
        let size = state.function(address).and_then(|f| f.size);
        let selection = worker.select(binary_id.clone(), address, size);
        state.begin_select(address, selection);
        loop {
            let event = events.recv_timeout(wait).expect("decompile event");
            state.apply(event);
            let view = state.view.as_ref().unwrap();
            if !view.pseudocode_loading && !view.disasm_loading {
                break;
            }
        }
    };
    open(&mut state, chosen);
    let view = state.view.as_ref().unwrap();
    let decompilation = view.decompilation.as_ref().expect("decompiled");
    let entry = decompilation.address.unwrap_or(chosen);
    let local = local_in(&decompilation.lines).expect("a local in the pseudocode");
    let commented = view.instructions[0].address;
    let labelled = view.instructions.get(1).map_or(entry + 4, |i| i.address);
    let selection = view.selection;
    let always = || true;

    let before = worker
        .read_annotations(&binary_id, Some(entry), None, &always)
        .expect("read empty annotations");
    let notes = before.function.as_ref().unwrap();
    assert!(notes.variables.is_empty() && notes.name.is_none());
    let wide = before
        .wide
        .as_ref()
        .expect("binary-wide notes on a first read");
    assert!(wide.comments.is_empty() && wide.globals.is_empty() && wide.partial.is_none());
    // Nothing changed: the binary-wide notes are not read again.
    let again = worker
        .read_annotations(&binary_id, Some(entry), Some(before.revision), &always)
        .unwrap();
    assert!(again.wide.is_none());

    let edit = |kind, address, variable: Option<&str>, value: Option<&str>| AnnotationEdit {
        kind,
        address,
        variable: variable.map(str::to_owned),
        value: value.map(str::to_owned),
    };
    let base = |edit: &AnnotationEdit, value: Option<&str>| EditBase {
        kind: edit.kind,
        key: edit.key(),
        value: value.map(str::to_owned),
    };
    let edits = [
        edit(VARIABLE_NAME, entry, Some(&local), Some("zw_count")),
        edit(ADDRESS_COMMENT, commented, None, Some("zw note")),
        edit(GLOBAL_NAME, labelled, None, Some("zw_label")),
    ];
    let bases: Vec<_> = edits.iter().map(|e| base(e, None)).collect();
    let saved = worker
        .write_annotations(&binary_id, &edits, Some(before.revision), &bases)
        .expect("save a local, a comment and a label")
        .expect("a revision");
    assert!(saved > before.revision);

    let after = worker
        .read_annotations(&binary_id, Some(entry), Some(before.revision), &always)
        .unwrap();
    assert_eq!(after.revision, saved);
    let notes = after.function.as_ref().unwrap();
    assert_eq!(
        notes.variables.get(&local).map(|(name, _)| name.as_str()),
        Some("zw_count")
    );
    assert_eq!(notes.identifier("zw_count"), local);
    let wide = after.wide.as_ref().expect("the set changed");
    assert_eq!(
        wide.comments.get(&commented).map(String::as_str),
        Some("zw note")
    );
    assert_eq!(
        wide.globals.get(&labelled).map(String::as_str),
        Some("zw_label")
    );

    // The engine prints the new name; the comment is left to the views.
    worker.refresh_decompile(binary_id.clone(), entry, selection);
    loop {
        let event = events.recv_timeout(wait).expect("refresh event");
        let done = matches!(event, Event::DecompileRefreshed { .. });
        state.apply(event);
        if done {
            break;
        }
    }
    let decompilation = state.view.as_ref().unwrap().decompilation.as_ref().unwrap();
    assert_eq!(decompilation.annotation_revision, Some(saved));
    assert!(
        decompilation
            .lines
            .iter()
            .any(|line| line.shown().contains("zw_count")),
        "the renamed local shows"
    );
    assert!(
        decompilation
            .lines
            .iter()
            .all(|line| !line.shown().contains("zw note")),
        "the inline comment is drawn by the views only"
    );

    // A stale revision: the edited entry did not change, so it is saved.
    let renamed = edit(VARIABLE_NAME, entry, Some(&local), Some("zw_total"));
    let saved_again = worker
        .write_annotations(
            &binary_id,
            std::slice::from_ref(&renamed),
            Some(before.revision),
            &[base(&renamed, Some("zw_count"))],
        )
        .expect("an unrelated change of the set does not block the save")
        .unwrap();
    assert!(saved_again > saved);
    // The edited entry changed since: refused, with a plain reason.
    let refused = worker
        .write_annotations(
            &binary_id,
            &[edit(VARIABLE_NAME, entry, Some(&local), Some("zw_other"))],
            Some(saved),
            &[base(&renamed, Some("zw_count"))],
        )
        .expect_err("the entry changed under the editor");
    assert!(refused.contains("changed elsewhere"), "{refused}");
    // A bad name is the engine's refusal, shown as it says.
    let bad = worker
        .write_annotations(
            &binary_id,
            &[edit(
                VARIABLE_NAME,
                entry,
                Some("zz_not_a_local"),
                Some("x"),
            )],
            None,
            &[],
        )
        .expect_err("not a local of this pseudocode");
    assert!(bad.contains("zz_not_a_local"), "{bad}");

    // Removed again.
    let removals = [
        edit(VARIABLE_NAME, entry, Some(&local), None),
        edit(ADDRESS_COMMENT, commented, None, None),
        edit(GLOBAL_NAME, labelled, None, None),
    ];
    worker
        .write_annotations(&binary_id, &removals, None, &[])
        .expect("remove");
    let cleared = worker
        .read_annotations(&binary_id, Some(entry), None, &always)
        .unwrap();
    assert!(cleared.function.unwrap().variables.is_empty());
    let wide = cleared.wide.unwrap();
    assert!(wide.comments.is_empty() && wide.globals.is_empty());
    worker.stop_server();
}
