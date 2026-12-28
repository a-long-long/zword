//! Run with ZWORD_GUI_MCP, ZWORD_GUI_STORE, ZWORD_GUI_SAMPLE and ZWORD_GUI_SELECT.
//! Set ZWORD_GUI_TEST_HIR=1 to require archived HIR on a compatible engine.

use std::path::PathBuf;
use std::time::Duration;

use zword_gui::mcp::inspection::{GRAPH_BLOCK_LIMIT, SemanticKind};
use zword_gui::mcp::tools::Status;
use zword_gui::worker::{Event, ServerSettings, Worker};

#[test]
#[ignore = "requires live fixtures, run scripts/live.rs"]
fn live_graph_and_archived_semantics() {
    let (Ok(mcp), Ok(store), Ok(sample), Ok(address)) = (
        std::env::var("ZWORD_GUI_MCP"),
        std::env::var("ZWORD_GUI_STORE"),
        std::env::var("ZWORD_GUI_SAMPLE"),
        std::env::var("ZWORD_GUI_SELECT"),
    ) else {
        panic!("live fixture required: configure the GUI live fixture and selected function");
    };
    let address = u64::from_str_radix(address.trim_start_matches("0x"), 16).unwrap();
    let (worker, events) = Worker::new(|| {});
    let next = || {
        events
            .recv_timeout(Duration::from_secs(150))
            .expect("MCP worker event")
    };
    let generation = worker.open(
        ServerSettings {
            executable: mcp.into(),
            store: store.into(),
            jobs: None,
            debug: None,
        },
        PathBuf::from(sample),
    );
    let mut binary = None;
    loop {
        match next() {
            Event::FunctionsPage {
                generation: current,
                page,
            } if current == generation => {
                binary = binary.or(page.binary_id);
            }
            Event::FunctionsDone {
                generation: current,
                ..
            } if current == generation => break,
            Event::FunctionsFailed { message, .. } => panic!("{message}"),
            _ => {}
        }
    }
    let binary = binary.expect("fixture binary ID");
    let selection = worker.select(binary.clone(), address, None);
    let result = loop {
        match next() {
            Event::Decompiled {
                selection: current,
                result,
                ..
            } if current == selection => break result,
            Event::DecompileFailed { message, .. } => panic!("{message}"),
            _ => {}
        }
    };
    let entry = result.address.unwrap();
    let graph_id = result.graph_artifact_id.unwrap();
    let semantic_id = result.artifact_id.unwrap();
    worker.load_graph(binary.clone(), entry, graph_id, selection);
    let graph = loop {
        if let Event::Graph {
            selection: current,
            result,
        } = next()
            && current == selection
        {
            break result.expect("saved graph");
        }
    };
    assert_eq!(graph.entry, entry);
    assert!(graph.read_error.is_none(), "{:?}", graph.read_error);
    assert_eq!(
        graph.blocks.len(),
        graph.total_blocks.min(GRAPH_BLOCK_LIMIT)
    );
    assert!(graph.blocks.iter().any(|block| block.address == entry));
    assert!(
        graph
            .blocks
            .iter()
            .any(|block| !block.successors.is_empty())
    );
    eprintln!(
        "saved graph: {} of {} blocks",
        graph.blocks.len(),
        graph.total_blocks
    );

    for kind in [SemanticKind::Ir, SemanticKind::Ssa, SemanticKind::Hir] {
        worker.load_semantic(binary.clone(), entry, semantic_id.clone(), selection, kind);
        let document = loop {
            if let Event::Semantic {
                selection: current,
                kind: got,
                result,
            } = next()
                && current == selection
                && got == kind
            {
                break result.expect("semantic document reply");
            }
        };
        if kind == SemanticKind::Hir
            && std::env::var("ZWORD_GUI_TEST_HIR").as_deref() != Ok("1")
            && document.status == Status::Unsupported
        {
            assert!(
                document
                    .message
                    .as_deref()
                    .is_some_and(|why| !why.trim().is_empty())
            );
            eprintln!("HIR unavailable on this server: {:?}", document.message);
            continue;
        }
        let pin = document.pin.expect("saved document metadata");
        assert_eq!(pin.artifact_id, semantic_id);
        assert!(!document.lines.is_empty());
        eprintln!(
            "{}: {} archived bytes, {} rendered lines, {:?}",
            kind.label(),
            pin.byte_count,
            document.lines.len(),
            document.status
        );
    }
    worker.stop_server();
}
