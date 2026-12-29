//! An export or import name longer than releases up to 0.2.6 read, through
//! the `zword` CLI: the other names of the table stay, and an index stored
//! by such a release is built again (issue #188).

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

#[path = "pe_export_fixture.rs"]
mod exports;
#[path = "pe_import_fixture.rs"]
mod imports;

fn zword(store: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .arg("--store")
        .arg(store)
        .answer()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{args:?} failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("{args:?} printed invalid JSON ({error}): {stdout}"))
}

fn written(scratch: &fixtures::Scratch, name: &str, bytes: &[u8]) -> PathBuf {
    let path = scratch.0.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn an_export_after_a_long_name_is_found() {
    let scratch = fixtures::Scratch::new("pe-long-export");
    let store = scratch.0.join("store");
    for (bytes, status) in [(1341, "complete"), (5000, "partial")] {
        let long = "n".repeat(bytes);
        let library = exports::library(&[
            ("First", exports::Leads::Code),
            (&long, exports::Leads::Code),
            ("OwnApiBase", exports::Leads::Code),
        ]);
        let path = written(&scratch, &format!("long-{bytes}.dll"), &library);
        let path = path.to_str().unwrap();
        let imported = zword(&store, &["import", path]);
        let id = imported["binary_id"].as_str().unwrap();
        let page = zword(&store, &["pe-exports", id, "--limit", "256"]);
        assert_eq!(page["status"], status, "{page}");
        assert_eq!(page["records"].as_array().unwrap().len(), 3, "{page}");
        let found = zword(&store, &["find-function", path, "OwnApiBase"]);
        let address = format!("0x{:x}", exports::BASE + 0x1020);
        assert!(found.to_string().contains(&address), "{found}");
        assert!(!found.to_string().contains("were not read"), "{found}");
        assert_eq!(
            found.to_string().contains("PE exports were read in part"),
            status == "partial",
            "{found}"
        );
    }
}

#[test]
fn a_call_beside_a_long_import_name_keeps_its_name() {
    use imports::{Body, Import, image, kernel32};
    let scratch = fixtures::Scratch::new("pe-long-import");
    let store = scratch.0.join("store");
    for bytes in [1341, 5000] {
        let mut library = kernel32();
        library.imports.push(Import::Name("n".repeat(bytes)));
        for wide in [true, false] {
            let made = image(wide, &[library.clone()], &[(Body::Call, 0)]);
            let path = written(&scratch, &format!("{bytes}-{wide}.exe"), &made.bytes);
            let address = format!("0x{:x}", made.functions[0]);
            let answer = zword(&store, &["decompile", path.to_str().unwrap(), &address]);
            let text = answer["pseudocode"].as_str().unwrap();
            assert!(text.contains("Sleep("), "{bytes} {wide}: {answer}");
        }
    }
}
