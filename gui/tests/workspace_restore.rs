use std::path::PathBuf;
use std::time::Duration;

use zword_gui::model::AppState;
use zword_gui::worker::{Event, ServerSettings, Worker};

#[test]
#[ignore = "requires live fixtures, run scripts/live.rs"]
fn same_length_changed_file_is_rejected_before_server_start() {
    let (Ok(executable), Ok(base_store), Ok(sample)) = (
        std::env::var("ZWORD_GUI_MCP"),
        std::env::var("ZWORD_GUI_STORE"),
        std::env::var("ZWORD_GUI_SAMPLE"),
    ) else {
        panic!("live fixture required: no real MCP fixture");
    };
    // The engine refuses a store that others can read (tempfile makes 0755).
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
    let store = builder.tempdir_in(base_store).unwrap();
    let sources = tempfile::tempdir().unwrap();
    let sample = PathBuf::from(sample);
    let input = sources.path().join(sample.file_name().unwrap());
    let original = std::fs::read(sample).unwrap();
    std::fs::write(&input, &original).unwrap();
    let settings = ServerSettings {
        executable: executable.into(),
        store: store.path().to_owned(),
        jobs: Some(1),
        debug: None,
    };
    let (worker, events) = Worker::new(|| {});
    let next = || events.recv_timeout(Duration::from_secs(30)).unwrap();
    let mut state = AppState::default();
    state.begin_open(input.clone(), worker.open(settings.clone(), input.clone()));
    while state.binary.as_ref().unwrap().loading {
        state.apply(next());
    }
    let source = state.binary.as_ref().unwrap();
    let digest = source.source_digest.unwrap();
    let binary_id = source.binary_id.clone().unwrap();

    let mut changed = original.clone();
    *changed.last_mut().unwrap() ^= 1;
    std::fs::write(&input, changed).unwrap();

    let rejected = worker.open_verified(settings.clone(), input.clone(), digest);
    assert!(matches!(next(), Event::WorkspaceChanged { generation } if generation == rejected));
    assert!(matches!(next(), Event::FunctionsFailed { generation, .. } if generation == rejected));
    assert!(worker.client().is_none());

    std::fs::write(&input, original).unwrap();
    let restored = worker.open_verified(settings, input.clone(), digest);
    state.begin_open(input, restored);
    while state.binary.as_ref().unwrap().loading {
        state.apply(next());
    }
    let actual = state.binary.as_ref().unwrap();
    assert_eq!(actual.source_digest, Some(digest));
    assert_eq!(actual.binary_id.as_deref(), Some(binary_id.as_str()));
    assert!(actual.error.is_none());
    worker.stop_server();
}
