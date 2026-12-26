//! find_string on a member of a kernel collection. The member's string
//! index is built from the whole collection, so the answer must say so
//! (`string_scope`) rather than present another member's strings as the
//! member's own. Expected values come from the fixture's layout constants.

mod kernel_fixture;

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use kernel_fixture::*;
use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "zword-fileset-strings-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn zword(args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .answer()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{args:?} failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(stdout.trim()).expect("JSON output")
}

#[test]
fn strings_of_a_kernel_collection_member_say_they_are_the_collections() {
    let scratch = Scratch::new("member");
    let path = scratch.0.join("kc");
    fs::write(&path, fileset_kernelcache()).unwrap();
    let store = scratch.0.join("store");
    let (path, store) = (path.to_str().unwrap(), store.to_str().unwrap());
    // KEXT_ID is written into the kext's kmod_info (KMOD_INFO + 16), a part
    // of the collection outside the kernel member.
    let answer = zword(&[
        "find-string",
        path,
        KEXT_ID,
        "--kext",
        "com.apple.kernel",
        "--store",
        store,
    ]);
    assert!(
        answer["total"].as_u64().is_some_and(|total| total >= 1),
        "{answer}"
    );
    let scope = &answer["string_scope"];
    assert_eq!(scope["scope"], "kernel_collection", "{answer}");
    assert!(scope["note"].as_str().unwrap().contains("whole collection"));
}
