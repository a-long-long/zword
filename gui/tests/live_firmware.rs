//! File > Open Firmware Image… against a real zword-mcp, headless: a raw
//! image does not open as an ordinary file, the dialog's engine says that
//! it recognizes nothing in it and refuses a choice in its own words, and
//! the view of the right choice lists and decompiles like any other file.
//!
//! Requires ZWORD_GUI_MCP (as for `live_server`); the images are the
//! engine's own test inputs. The stores are fresh private directories
//! beside ZWORD_GUI_STORE (or in the system temp directory), removed
//! afterwards.

use std::path::{Path, PathBuf};
use std::time::Duration;

use zword_gui::mcp::firmware::{Choice, unknown_format};
use zword_gui::model::{AppState, BinaryState};
use zword_gui::worker::{Event, ServerSettings, Worker};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn listed(settings: &ServerSettings, path: &Path, choice: Option<Choice>) -> (Worker, BinaryState) {
    let (worker, events) = Worker::new(|| {});
    let mut state = AppState::default();
    let path = path.to_path_buf();
    let generation = match choice {
        Some(choice) => worker.open_firmware(settings.clone(), path.clone(), None, choice),
        None => worker.open(settings.clone(), path.clone()),
    };
    state.begin_open(path, generation);
    loop {
        let event = events
            .recv_timeout(Duration::from_secs(300))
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
    (worker, state.binary.take().unwrap())
}

#[test]
#[ignore = "requires live fixtures, run scripts/live.rs"]
fn a_raw_image_opens_as_the_view_that_was_chosen() {
    let mcp = env("ZWORD_GUI_MCP").expect("live fixture required: set ZWORD_GUI_MCP");
    let parent = env("ZWORD_GUI_STORE")
        .map(PathBuf::from)
        .and_then(|store| store.parent().map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir);
    let store = tempfile::Builder::new()
        .prefix("firmware-")
        .tempdir_in(parent)
        .expect("private store");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(store.path(), std::fs::Permissions::from_mode(0o700))
            .expect("private store");
    }
    let settings = ServerSettings {
        executable: mcp.into(),
        store: store.path().to_path_buf(),
        jobs: None,
        debug: None,
    };
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/fixtures");
    let image = fixtures.join("every_kind/a32.raw");

    // An ordinary open fails for a reason that offers the dialog.
    let (_, plain) = listed(&settings, &image, None);
    let error = plain.error.expect("a raw image has no format");
    assert!(unknown_format(&error), "{error}");

    let (dialog, _events) = Worker::new(|| {});
    dialog.set_private_session(true);
    let probe = dialog.probe_firmware(&settings, &image, &|| true).unwrap();
    assert_eq!(probe.inspected.arch, None);
    assert_eq!(probe.inspected.base, None);
    let refused = dialog
        .select_firmware(
            &probe.binary_id,
            &Choice::typed(Some("m68k"), "", ""),
            &|| true,
        )
        .unwrap_err();
    assert!(refused.contains("--base"), "{refused}");

    // Where the code is, by the user's word: the start and Thumb code behind it.
    let image = fixtures.join("raw_arm32/thumb.bin");
    let probe = dialog.probe_firmware(&settings, &image, &|| true).unwrap();
    assert!(probe.takes_code);
    let with_code = |code: &str| Choice::typed(Some("arm"), "20040000", code);
    let refused = dialog
        .select_firmware(
            &probe.binary_id,
            &with_code("0x20040000:0x30000000"),
            &|| true,
        )
        .unwrap_err();
    assert!(refused.contains("is outside the image"), "{refused}");
    let (_, inferred) = listed(&settings, &image, Some(with_code("")));
    let code = 0x2004_0000..0x2004_0318;
    let (_, stated) = listed(&settings, &image, Some(with_code("0x20040000:0x20040318")));
    assert!(stated.error.is_none(), "{:?}", stated.error);
    assert_ne!(stated.binary_id, inferred.binary_id);
    eprintln!(
        "thumb.bin: {} functions, {} with the code range",
        inferred.functions.len(),
        stated.functions.len()
    );
    assert!(stated.functions.len() > 1);
    for function in &stated.functions {
        assert!(code.contains(&function.address), "{:#x}", function.address);
    }

    for (file, arch, base) in [
        ("every_kind/a32.raw", "arm", "8000"),
        ("every_kind/a64.raw", "aarch64", "100000"),
        ("every_kind/m68k.raw", "m68k", "1000"),
        ("gba/mixed.gba", "gba", ""),
    ] {
        let choice = Choice::typed(Some(arch), base, "");
        let (worker, binary) = listed(&settings, &fixtures.join(file), Some(choice));
        assert!(binary.error.is_none(), "{file}: {:?}", binary.error);
        let id = binary.binary_id.clone().unwrap();
        assert_ne!(
            Some(&id),
            binary
                .source_digest
                .map(|digest| digest.iter().map(|b| format!("{b:02x}")).collect())
                .as_ref(),
            "{file}: the view has an ID of its own"
        );
        let function = binary.functions.first().expect("a function");
        let reply = worker
            .client()
            .unwrap()
            .call_tool(
                "decompile",
                serde_json::json!({"binary_id": id, "address": format!("{:#x}", function.address)}),
                Duration::from_secs(300),
            )
            .unwrap();
        eprintln!(
            "{file}: {} functions, {:#x} is {}",
            binary.functions.len(),
            function.address,
            reply["status"]
        );
        assert!(
            matches!(reply["status"].as_str(), Some("complete" | "partial")),
            "{file}: {reply}"
        );
    }
}
