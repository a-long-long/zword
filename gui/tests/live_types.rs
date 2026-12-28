// theme-lint: 0
//! Types against a real zword-mcp on PE, ELF or macOS arm64e `ls`,
//! as the Types view, the declaration editor and Set Type write
//! them: a struct laid out live (offsets, padding, total size) and an
//! error with its place, then stored; applied to a parameter through the
//! function's prototype so the pseudocode names its fields; a signature
//! change that the caller shows; a global typed and named (the engine's
//! partial message kept); undo of a type write through `annotate`; a
//! stored struct's field renamed through the type; and a removal.
//!
//! `sub_1000041d0(x0)` reads `*(uint32_t*)(x0 + 0x38)` and writes
//! `*(uint64_t*)(x0 + 0x18)`; `sub_1000016e0` calls `sub_1000040f4`;
//! `g_10000c02c` is read at 0x1000007f4 in `ls` and 0x100001400 in the
//! test assembly. Each run gets its own private store.

use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use zword_gui::mcp::types::{
    ApplyStatus, DefineStatus, LayoutRow, TypeFilter, TypeKind, TypesQuery, rename_field,
};
use zword_gui::views::types::set_type::{self, SetTarget};
use zword_gui::worker::annotate::Reverted;
use zword_gui::worker::{Event, ServerSettings, Worker};

const READER: u64 = 0x1_0000_41d0;
const REPORT: u64 = 0x1_0000_40f4;
const CALLER: u64 = 0x1_0000_16e0;
const GLOBAL: u64 = 0x1_0000_c02c;

const STRUCT: &str = "struct s {\n    uint8_t pad_0[0x18];\n    uint64_t b;\n    uint8_t pad_20[0x18];\n    uint32_t code;\n};";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// Stops the server however the test ends.
struct Stop(Worker);

impl Drop for Stop {
    fn drop(&mut self) {
        self.0.stop_server();
    }
}

/// The pseudocode of `address`, decompiled now.
fn pseudocode(worker: &Worker, events: &Receiver<Event>, binary: &str, address: u64) -> String {
    let selection = worker.select(binary.to_owned(), address, None);
    let mut lines = Vec::new();
    loop {
        match events
            .recv_timeout(Duration::from_secs(300))
            .expect("decompile event")
        {
            Event::Decompiled {
                selection: current,
                result,
                ..
            } if current == selection => {
                lines.extend(result.lines.iter().map(|line| line.shown().to_owned()));
                if result.next_offset.is_none() {
                    break;
                }
            }
            Event::DecompileMore {
                selection: current,
                lines: page,
                done,
                ..
            } if current == selection => {
                lines.extend(page.iter().map(|line| line.shown().to_owned()));
                if done {
                    break;
                }
            }
            Event::DecompileFailed { message, .. } => panic!("{message}"),
            _ => {}
        }
    }
    lines.join("\n")
}

#[test]
#[ignore = "requires live fixtures, run scripts/live.rs"]
fn define_apply_rename_undo_and_remove_types() {
    let (Some(mcp), Some(sample)) = (env("ZWORD_GUI_MCP"), env("ZWORD_GUI_SAMPLE")) else {
        panic!("live fixture required: set ZWORD_GUI_MCP and ZWORD_GUI_SAMPLE");
    };
    let parent = env("ZWORD_GUI_STORE")
        .map(PathBuf::from)
        .and_then(|store| store.parent().map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir);
    let store = tempfile::Builder::new()
        .prefix("types-")
        .tempdir_in(parent)
        .expect("private store");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(store.path(), std::fs::Permissions::from_mode(0o700))
            .expect("private store");
    }
    let (worker, events) = Worker::new(|| {});
    let _stop = Stop(worker.clone());
    let generation = worker.open(
        ServerSettings {
            executable: mcp.into(),
            store: store.path().to_path_buf(),
            jobs: None,
            debug: None,
        },
        PathBuf::from(sample),
    );
    let mut binary = None;
    let mut functions = Vec::new();
    loop {
        match events
            .recv_timeout(Duration::from_secs(900))
            .expect("listing event")
        {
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
    let sorter = match env("ZWORD_GUI_FIXTURE").as_deref() {
        Some("pe" | "elf") => 0x1_0000_1400,
        None => 0x1_0000_07f4,
        Some(other) => panic!("unknown fixture {other}"),
    };
    if ![READER, REPORT, CALLER, sorter]
        .iter()
        .all(|address| functions.contains(address))
    {
        panic!("live fixture required: missing reader, report, caller or sorter");
    }
    let binary = binary.expect("binary ID");
    let current = || true;

    // The editor's live layout: an error with its place, then the fix.
    let broken = worker
        .check_types(
            &binary,
            "struct s { uint64_t a; uint64_t b }",
            false,
            &current,
        )
        .expect("check");
    assert_eq!(broken.status, DefineStatus::Rejected);
    let error = &broken.errors[0];
    assert_eq!((error.line, error.column), (Some(1), Some(35)));
    assert!(
        error.text().starts_with("Line 1, column 35: "),
        "{}",
        error.text()
    );
    let checked = worker
        .check_types(&binary, STRUCT, false, &current)
        .expect("check");
    assert_eq!(checked.status, DefineStatus::Checked);
    let layout = &checked.types[0];
    assert_eq!((layout.kind, layout.name.as_str()), (TypeKind::Struct, "s"));
    assert_eq!(
        layout.size,
        Some(0x40),
        "0x3c rounded to its 8-byte alignment"
    );
    assert_eq!(
        layout.rows().last(),
        Some(&LayoutRow::Padding {
            offset: 0x3c,
            size: 4
        })
    );
    let b = layout.fields.iter().find(|f| f.name == "b").unwrap();
    assert_eq!((b.offset, b.size), (0x18, Some(8)));
    // Nothing stored by a check.
    let listed = worker
        .read_types_page(&binary, &TypesQuery::default(), 0, &current)
        .expect("types");
    assert!(listed.rows.is_empty(), "{:?}", listed.rows);

    // Save: stored, with its entry before (none) and after.
    let defined = worker.define_types(&binary, STRUCT, false).expect("define");
    assert_eq!(defined.reply.status, DefineStatus::Applied);
    assert_eq!(defined.steps.len(), 1);
    assert!(defined.steps[0].before.is_none() && defined.steps[0].after.is_some());

    // Set Type on the parameter x0: through the prototype.
    let before = pseudocode(&worker, &events, &binary, READER);
    assert!(before.contains("(x0 + 0x18)"), "{before}");
    let header = before
        .lines()
        .find(|line| line.starts_with("void sub_1000041d0("))
        .expect("header");
    let prototype = zword_gui::mcp::types::Prototype::parse(header).expect("prototype");
    let target = SetTarget::Parameter {
        function: READER,
        identifier: "x0".into(),
        shown: "x0".into(),
        prototype,
    };
    let (write, request) =
        set_type::apply(&worker, &binary, &target, "struct s *", None).expect("apply");
    assert!(write.reply.status.stored(), "{:?}", write.reply);
    assert_eq!(request.text, "void sub_1000041d0(struct s *x0)");
    let after = pseudocode(&worker, &events, &binary, READER);
    assert!(after.contains("x0->b = 1"), "{after}");
    assert!(after.contains("x0->code"), "{after}");
    assert!(!after.contains("(x0 + 0x18)"), "{after}");

    // Undo the signature: the raw access returns.
    let undone = worker
        .revert_types(&binary, &write.steps, false, write.revision)
        .expect("undo");
    assert!(matches!(undone, Reverted::Saved(_)), "{undone:?}");
    let again = pseudocode(&worker, &events, &binary, READER);
    assert!(again.contains("(x0 + 0x18)"), "{again}");
    // Redo.
    let redone = worker
        .revert_types(&binary, &write.steps, true, None)
        .expect("redo");
    assert!(matches!(redone, Reverted::Saved(_)), "{redone:?}");
    assert!(pseudocode(&worker, &events, &binary, READER).contains("x0->b"));

    // A signature change: the caller shows it.
    let report = SetTarget::Signature {
        address: REPORT,
        name: "sub_1000040f4".into(),
        current: None,
    };
    let (write, _) = set_type::apply(&worker, &binary, &report, "void report(struct s *e)", None)
        .expect("signature");
    assert_eq!(
        write.reply.status,
        ApplyStatus::Applied,
        "{:?}",
        write.reply
    );
    assert!(pseudocode(&worker, &events, &binary, REPORT).contains("void report(struct s *e)"));
    let caller = pseudocode(&worker, &events, &binary, CALLER);
    assert!(caller.contains("report("), "{caller}");

    // A global's type and name; a partial answer keeps the engine's words.
    let global = SetTarget::Global {
        address: GLOBAL,
        name: "g_10000c02c".into(),
    };
    let (write, _) =
        set_type::apply(&worker, &binary, &global, "uint32_t", Some("f_reverse")).expect("global");
    assert!(write.reply.status.stored(), "{:?}", write.reply);
    if write.reply.status == ApplyStatus::Partial {
        assert!(!write.reply.explanation().is_empty());
    }
    let written = set_type::written(&binary, &global, "uint32_t", &write).expect("stored");
    assert_eq!(written.global, Some(GLOBAL));
    let sorter = pseudocode(&worker, &events, &binary, sorter);
    assert!(sorter.contains("extern uint32_t f_reverse;"), "{sorter}");

    // Rename a field through the stored struct.
    let row = worker
        .read_definition(&binary, "s", &current)
        .expect("definition")
        .expect("stored");
    let decl = row.decl.expect("decl");
    let renamed = rename_field(&decl, "code", "error_code").expect("renamed");
    let replaced = worker
        .define_types(&binary, &renamed, true)
        .expect("replace");
    assert_eq!(replaced.reply.status, DefineStatus::Applied);
    assert!(
        replaced.steps[0].before.is_some(),
        "the old definition, for undo"
    );
    assert!(pseudocode(&worker, &events, &binary, READER).contains("x0->error_code"));

    // The Types view lists them, by filter.
    let structs = worker
        .read_types_page(
            &binary,
            &TypesQuery {
                filter: TypeFilter::Structs,
                query: String::new(),
            },
            0,
            &current,
        )
        .expect("structs");
    assert_eq!(structs.rows.len(), 1);
    let functions = worker
        .read_types_page(
            &binary,
            &TypesQuery {
                filter: TypeFilter::Functions,
                query: "report".into(),
            },
            0,
            &current,
        )
        .expect("signatures");
    assert_eq!(functions.rows.len(), 1, "{:?}", functions.rows);
    let signature = &functions.rows[0];
    assert_eq!(signature.address, Some(REPORT));

    // Remove the signature (Remove… in the Types view), then undo it.
    let removed = worker.remove_type(&binary, signature).expect("remove");
    assert_eq!(removed.reply, 1);
    assert!(removed.steps[0].after.is_none());
    assert!(!pseudocode(&worker, &events, &binary, CALLER).contains("report("));
    let restored = worker
        .revert_types(&binary, &removed.steps, false, removed.revision)
        .expect("undo remove");
    assert!(matches!(restored, Reverted::Saved(_)), "{restored:?}");
    assert!(pseudocode(&worker, &events, &binary, CALLER).contains("report("));
    eprintln!("types: defined, applied, renamed, undone and removed on {binary}");
}
