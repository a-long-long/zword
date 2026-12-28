// theme-lint: 0
//! The stripped PE, ELF and arm64e macOS `ls` samples each have an
//! eight-byte zero at 0x10000c0d8 that 0x1000016e0 reads. They have no
//! class metadata. The C++ hierarchy has known bases and virtual methods.

use std::path::PathBuf;
use std::time::Duration;

use zword_gui::mcp::classes::{Access, ClassDetail, ClassSource, group_globals};
use zword_gui::worker::{Event, ServerSettings, Worker};

const GLOBAL: u64 = 0x1_0000_c0d8;
const READER: u64 = 0x1_0000_16e0;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn open(sample: &str) -> (Worker, std::sync::mpsc::Receiver<Event>, String, Vec<u64>) {
    let mcp = env("ZWORD_GUI_MCP").expect("supply ZWORD_GUI_MCP");
    let store = env("ZWORD_GUI_STORE").expect("supply ZWORD_GUI_STORE");
    let sample = env(sample).unwrap_or_else(|| panic!("supply {sample}"));
    let (worker, events) = Worker::new(|| {});
    let next = || {
        events
            .recv_timeout(Duration::from_secs(300))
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
    let mut functions = Vec::new();
    loop {
        match next() {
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
    (
        worker,
        events,
        binary.expect("fixture binary ID"),
        functions,
    )
}

#[test]
#[ignore = "requires the source-built hier.cpp fixture, run scripts/live.rs"]
fn a_class_has_its_known_base_and_virtual_methods() {
    let (worker, _events, binary, _) = open("ZWORD_GUI_CLASS_SAMPLE");
    let page = worker
        .read_class_page(&binary, ClassSource::Cpp, "", 0, &|| true)
        .expect("class list");
    let circle = page
        .rows
        .iter()
        .find(|row| row.name == "Circle")
        .expect("Circle");
    assert!(circle.vtables > 0 && circle.slots > 0, "{circle:?}");
    let detail = worker
        .read_class_detail(&binary, ClassSource::Cpp, "Circle", 0, &|| true)
        .expect("read Circle");
    let ClassDetail::Cpp(class) = detail else {
        panic!("C++ class expected");
    };
    assert_eq!(class.name, "Circle");
    assert!(
        class
            .bases
            .iter()
            .any(|base| base.name == "Shape" && base.offset == Some(0))
    );
    assert!(class.vtables.iter().any(
        |table| table.address.is_some() && table.slots.iter().any(|slot| slot.target.is_some())
    ));
    worker.stop_server();
}

#[test]
#[ignore = "requires live fixtures, run scripts/live.rs"]
fn a_global_shows_its_section_size_and_value_and_who_reads_it() {
    let (worker, events, binary, functions) = open("ZWORD_GUI_SAMPLE");
    let next = || {
        events
            .recv_timeout(Duration::from_secs(300))
            .expect("MCP worker event")
    };
    assert!(
        functions.contains(&READER),
        "the sample has no function at {READER:#x}"
    );
    let current = || true;

    // resolve_data: section, size read, value.
    let facts = worker
        .read_global(&binary, GLOBAL, &current)
        .expect("facts");
    assert_eq!(facts.address, GLOBAL);
    let section = match env("ZWORD_GUI_FIXTURE").as_deref() {
        Some("pe" | "elf") => ".data",
        None => "__DATA,__bss",
        Some(other) => panic!("unknown fixture {other}"),
    };
    assert_eq!(facts.place().as_deref(), Some(section));
    assert_eq!(facts.writable, Some(true));
    assert_eq!(facts.value.as_deref(), Some("0x0"));
    assert_eq!(facts.bytes_read(), Some(8));
    assert!(facts.symbol_name().is_none(), "stripped: no symbol");

    // The reader's saved graph lists it as a read.
    let selection = worker.select(binary.clone(), READER, None);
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
    let graph = result.graph_artifact_id.expect("saved graph");
    let read = worker
        .read_function_globals(&binary, &graph, READER, &current)
        .expect("data references");
    assert_eq!(read.function, READER);
    let (used, _) = group_globals(&read.refs, &|address| functions.contains(&address));
    let global = used
        .iter()
        .find(|global| global.address == GLOBAL)
        .expect("the reader uses the global");
    assert!(
        global
            .sites
            .iter()
            .any(|(_, access)| *access == Access::Read)
    );

    // No C++ classes, no metadata: an empty list, not an error.
    let page = worker
        .read_class_page(&binary, ClassSource::Cpp, "", 0, &current)
        .expect("class page");
    assert!(page.rows.is_empty());
    let summary = worker
        .read_metadata_summary(&binary, &current)
        .expect("metadata summary");
    assert!(!summary.has(ClassSource::Objc));
    assert!(!summary.has(ClassSource::Swift));
    // Stopping the server removes its import stage.
    worker.stop_server();
}
