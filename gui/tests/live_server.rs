//! End-to-end check of the worker against a real zword-mcp, headless.
//!
//! Required settings:
//!   ZWORD_GUI_MCP     path of zword-mcp
//!   ZWORD_GUI_STORE   a private store directory
//!   ZWORD_GUI_SAMPLE  a harmless binary (it is analyzed, never executed)
//! Optional: ZWORD_GUI_SELECT (hex address to decompile; default first function).
//! Set ZWORD_GUI_TEST_ANNOTATION_WRITES=1 with a fresh isolated store to
//! exercise rename, comment, and stale-revision rejection.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use zword_gui::mcp::tools::{FunctionAnnotations, ReferenceDirection};
use zword_gui::model::AppState;
use zword_gui::worker::{DisasmSource, Event, ServerSettings, Worker};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

#[test]
#[ignore = "requires live fixtures, run scripts/live.rs"]
fn open_list_decompile_disassemble() {
    let (Some(mcp), Some(store), Some(sample)) = (
        env("ZWORD_GUI_MCP"),
        env("ZWORD_GUI_STORE"),
        env("ZWORD_GUI_SAMPLE"),
    ) else {
        panic!("live fixture required: set ZWORD_GUI_MCP, ZWORD_GUI_STORE and ZWORD_GUI_SAMPLE");
    };
    let (worker, events) = Worker::new(|| {});
    let mut state = AppState::default();
    let settings = ServerSettings {
        executable: mcp.into(),
        store: store.into(),
        jobs: None,
        debug: None,
    };
    let path = PathBuf::from(sample);
    let started = Instant::now();
    let generation = worker.open(settings, path.clone());
    state.begin_open(path, generation);
    let deadline = Duration::from_secs(900);
    let mut first_page = None;
    loop {
        let event = events.recv_timeout(deadline).expect("no event");
        let done = matches!(
            event,
            Event::FunctionsDone { .. } | Event::FunctionsFailed { .. }
        );
        if matches!(event, Event::FunctionsPage { .. }) && first_page.is_none() {
            first_page = Some(started.elapsed());
        }
        state.apply(event);
        if done {
            break;
        }
    }
    let binary = state.binary.as_ref().unwrap();
    assert!(binary.error.is_none(), "{:?}", binary.error);
    let total = binary.total.unwrap();
    assert_eq!(binary.functions.len(), total, "every page loaded");
    assert!(
        binary
            .functions
            .windows(2)
            .all(|w| w[0].address < w[1].address)
    );
    eprintln!(
        "listed {} functions: first page {:?}, all {:?}, status {:?}",
        total,
        first_page.unwrap(),
        started.elapsed(),
        binary.list_status
    );

    let chosen = env("ZWORD_GUI_SELECT")
        .and_then(|a| u64::from_str_radix(a.trim_start_matches("0x"), 16).ok())
        .unwrap_or(binary.functions[0].address);
    // Also the largest function with a declared extent: many graph pages.
    // Mach-O function starts declare no extents; then take the largest.
    let largest = binary
        .functions
        .iter()
        .filter(|f| f.extent.as_deref() == Some("declared"))
        .max_by_key(|f| f.size)
        .or_else(|| binary.functions.iter().max_by_key(|f| f.size))
        .map(|f| f.address)
        .unwrap();
    let binary_id = binary.binary_id.clone().unwrap();
    for address in [chosen, largest] {
        check_function(&worker, &events, &mut state, &binary_id, address);
    }
    let view = state.view.as_ref().unwrap();
    check_inspection(
        &worker,
        &events,
        &binary_id,
        generation,
        view.selection,
        largest,
    );
}

fn check_inspection(
    worker: &Worker,
    events: &std::sync::mpsc::Receiver<Event>,
    binary_id: &str,
    generation: u64,
    selection: u64,
    address: u64,
) {
    worker.load_references(
        binary_id.to_string(),
        address,
        selection,
        ReferenceDirection::Callers,
        0,
    );
    worker.load_strings(binary_id.to_string(), generation, 1, String::new(), 0);
    worker.load_hex(binary_id.to_string(), address, 16, selection, 1);
    worker.load_annotations(binary_id.to_string(), address, selection);
    let (mut references, mut strings, mut hex) = (false, false, false);
    let mut annotations = None;
    while !(references && strings && hex && annotations.is_some()) {
        let event = events
            .recv_timeout(Duration::from_secs(900))
            .expect("inspection reply");
        match event {
            Event::References { result, .. } => {
                let page = result.expect("callers page");
                assert!(page.status.has_answer(), "{page:?}");
                references = true;
            }
            Event::Strings { result, .. } => {
                let page = result.expect("string index page");
                assert!(page.status.has_answer(), "{page:?}");
                strings = true;
            }
            Event::Hex { result, .. } => {
                let page = result.expect("observed hex bytes");
                assert_eq!(page.address, address);
                assert!(!page.bytes.is_empty() && page.bytes.len() <= page.requested_length);
                hex = true;
            }
            Event::Annotations { result, .. } => {
                annotations = Some(result.expect("read existing annotations"));
            }
            _ => {}
        }
    }
    if env("ZWORD_GUI_TEST_ANNOTATION_WRITES").as_deref() == Some("1") {
        check_annotation_writes(
            worker,
            events,
            binary_id,
            selection,
            address,
            annotations.unwrap(),
        );
    }
}

fn check_annotation_writes(
    worker: &Worker,
    events: &std::sync::mpsc::Receiver<Event>,
    binary_id: &str,
    selection: u64,
    address: u64,
    initial: FunctionAnnotations,
) {
    assert_eq!(
        initial,
        FunctionAnnotations::default(),
        "use a fresh isolated store"
    );
    let read = || {
        worker.load_annotations(binary_id.to_string(), address, selection);
        loop {
            if let Event::Annotations { result, .. } = events
                .recv_timeout(Duration::from_secs(60))
                .expect("annotation readback")
            {
                break result.expect("read annotation revision");
            }
        }
    };
    let save = |name: &str, comment: Option<&str>, revision| {
        worker.save_annotation(
            binary_id.to_string(),
            address,
            selection,
            Some(name.to_string()),
            comment.map(str::to_string),
            revision,
        );
        loop {
            if let Event::AnnotationSaved { result, .. } = events
                .recv_timeout(Duration::from_secs(60))
                .expect("annotation write reply")
            {
                break result;
            }
        }
    };

    let name = "zword_gui_smoke_name";
    let comment = "GUI smoke-test function comment";
    save(name, Some(comment), initial.revision).expect("save rename and comment");
    let written = read();
    assert!(written.revision > initial.revision);
    assert_eq!(written.rename.as_deref(), Some(name));
    assert_eq!(written.comment.as_deref(), Some(comment));
    assert_eq!(written.rename_by.as_deref(), Some("user"));
    assert_eq!(written.comment_by.as_deref(), Some("user"));
    let conflict = save("zword_gui_stale_name", None, initial.revision)
        .expect_err("stale revision must not overwrite the saved name");
    assert!(conflict.contains("expected_revision"), "{conflict}");
    assert_eq!(read(), written);
}

fn check_function(
    worker: &Worker,
    events: &std::sync::mpsc::Receiver<Event>,
    state: &mut AppState,
    binary_id: &str,
    address: u64,
) {
    let deadline = Duration::from_secs(900);
    let size = state.function(address).and_then(|f| f.size);
    let binary_id = binary_id.to_string();
    let started = Instant::now();
    let selection = worker.select(binary_id, address, size);
    state.begin_select(address, selection);
    loop {
        let event = events.recv_timeout(deadline).expect("no event");
        state.apply(event);
        let view = state.view.as_ref().unwrap();
        if !view.pseudocode_loading && !view.disasm_loading {
            break;
        }
    }
    let view = state.view.as_ref().unwrap();
    let dec = view.decompilation.as_ref().expect("decompiled");
    eprintln!(
        "decompiled 0x{address:x} ({:?} bytes) in {:?}: {} lines, status {:?}/{:?}/{:?}; {} instructions from {:?}",
        size,
        started.elapsed(),
        dec.lines.len(),
        dec.coverage_status,
        dec.ir_status,
        dec.graph_status,
        view.instructions.len(),
        view.disasm_source
    );
    assert!(view.disasm_error.is_none(), "{:?}", view.disasm_error);
    assert!(view.decompile_error.is_none(), "{:?}", view.decompile_error);
    assert!(
        view.pseudocode_page_error.is_none(),
        "{:?}",
        view.pseudocode_page_error
    );
    if let Some(total) = dec.total_lines {
        assert_eq!(dec.lines.len(), total, "every pseudocode page loaded");
    }
    assert!(!dec.lines.is_empty());
    assert!(!view.instructions.is_empty());
    assert_eq!(view.disasm_source, Some(DisasmSource::PinnedGraph));
    // Every byte citation resolves to an instruction in the disassembly.
    let cited: Vec<_> = dec
        .lines
        .iter()
        .flat_map(|l| l.cited().into_iter().cloned())
        .collect();
    assert!(!cited.is_empty(), "compact_evidence lines carry sources");
    for span in &cited {
        assert!(
            view.instructions
                .iter()
                .any(|i| i.address == span.address && i.bytes == span.bytes),
            "cited 0x{:x} missing from disassembly",
            span.address
        );
    }
}
