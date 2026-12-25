//! An ELF PLT stub is named `<symbol>@plt` while the import slot it jumps
//! through carries the bare `<symbol>`. The stub is the slot's import thunk,
//! so a caller of the stub is a caller of the symbol: `callers`, `xrefs` and
//! the `->name` constraint of `search-insns` must answer a bare name with the
//! sites too, not only with the slot. The suffixed name keeps working.
//!
//! The first fixture is GCC output for `tests/fixtures/classes/hier.cpp`, a
//! static PIE that defines `_Znwm` (operator new) and calls it through its
//! PLT stub from `run_all`.

use std::{path::Path, path::PathBuf, process::Command};

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/classes")
        .join("hier-gcc-O2")
}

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

fn total(answer: &Value) -> u64 {
    answer["total"].as_u64().unwrap_or_else(|| {
        panic!("answer has no total: {answer}");
    })
}

#[test]
fn bare_symbol_name_reaches_the_plt_stub_call_sites() {
    let scratch = fixtures::Scratch::new("elf-plt-alias");
    let store = scratch.0.join("store");
    let path = fixture();
    let path = path.to_str().expect("fixture path is UTF-8");

    // The import slot and the PLT stub are two names for one symbol.
    let bare = zword(&store, &["callers", path, "_Znwm"]);
    let suffixed = zword(&store, &["callers", path, "_Znwm@plt"]);
    let sites = total(&bare);
    assert!(
        sites >= 1,
        "`_Znwm` has call sites through its PLT stub, got {sites}: {bare}"
    );
    assert_eq!(
        sites,
        total(&suffixed),
        "the bare name and the `@plt` name must reach the same call sites:\n\
         bare {bare}\nsuffixed {suffixed}"
    );

    // No row may be the stub itself calling through its own slot.
    for caller in bare["callers"].as_array().expect("callers is a list") {
        assert_ne!(
            caller["name"].as_str(),
            Some("_Znwm@plt"),
            "a caller row is the symbol's own thunk: {caller}"
        );
    }

    // The instruction pattern resolves a bare name to the stub too.
    let bare_pattern = zword(&store, &["search-insns", path, "call ->_Znwm"]);
    let suffixed_pattern = zword(&store, &["search-insns", path, "call ->_Znwm@plt"]);
    assert!(
        total(&bare_pattern) >= 4,
        "`call ->_Znwm` finds the fixture's calls: {bare_pattern}"
    );
    assert_eq!(
        total(&bare_pattern),
        total(&suffixed_pattern),
        "a bare target name and the `@plt` name must match the same instructions"
    );
}

/// The issue #25 library (`tests/fixtures/elf_plt`): `malloc` is an import
/// whose slot the library names, and `obj_release` an export that the
/// library calls (`obj_new`) and jumps to (`obj_rename`) through its own PLT
/// stub.
fn library() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/elf_plt/libplt-gcc-O2.x64.so")
        .to_str()
        .expect("fixture path is UTF-8")
        .to_owned()
}

/// The caller rows of an answer: address, how the sites transfer, and the
/// sites.
fn caller_rows(answer: &Value) -> Vec<(String, String, Value)> {
    answer["callers"]
        .as_array()
        .unwrap_or_else(|| panic!("callers is a list: {answer}"))
        .iter()
        .map(|row| {
            (
                row["address"].as_str().unwrap_or_default().to_owned(),
                row["via"].as_str().unwrap_or_default().to_owned(),
                row["call_sites"].clone(),
            )
        })
        .collect()
}

fn address_of(answer: &Value) -> String {
    let matches = answer["matches"].as_array().expect("matches is a list");
    assert_eq!(matches.len(), 1, "one match: {answer}");
    matches[0]["address"]
        .as_str()
        .expect("an address")
        .to_owned()
}

/// An import: the bare name answers with the stub as well as the slot, as a
/// PE import answers with its thunk. `callers` and `search-insns` give the
/// rows of the `@plt` name, and `xrefs` adds the one reference to the slot,
/// the stub's own jump, which `callers` does not count as a caller.
#[test]
fn an_imported_symbol_answers_with_its_plt_stub() {
    let scratch = fixtures::Scratch::new("elf-plt-alias-import");
    let store = scratch.0.join("store");
    let path = library();

    let stub = address_of(&zword(&store, &["find-function", &path, "malloc@plt"]));
    let found = zword(
        &store,
        &["find-function", &path, "malloc", "--detail", "full"],
    );
    let kinds: Vec<(&str, &str)> = found["matches"]
        .as_array()
        .expect("matches is a list")
        .iter()
        .map(|row| {
            assert!(
                row.get("library").is_none(),
                "an ELF import names no library: {row}"
            );
            (
                row["kind"].as_str().unwrap_or_default(),
                row["address"].as_str().unwrap_or_default(),
            )
        })
        .collect();
    assert!(kinds.contains(&("import_thunk", stub.as_str())), "{found}");
    assert!(kinds.iter().any(|(kind, _)| *kind == "import"), "{found}");
    assert_eq!(kinds.len(), 2, "the slot and the stub: {found}");

    let bare = zword(&store, &["callers", &path, "malloc"]);
    let suffixed = zword(&store, &["callers", &path, "malloc@plt"]);
    assert!(total(&bare) >= 1, "malloc is called: {bare}");
    assert_eq!(
        caller_rows(&bare),
        caller_rows(&suffixed),
        "{bare}\n{suffixed}"
    );
    for (address, via, _) in caller_rows(&bare) {
        assert_ne!(address, stub, "the stub is not its own caller: {bare}");
        assert!(matches!(via.as_str(), "call" | "tail_jump"), "{bare}");
    }

    let pattern = zword(&store, &["search-insns", &path, "call ->malloc"]);
    assert!(total(&pattern) >= 1, "{pattern}");
    assert_eq!(
        total(&pattern),
        total(&zword(
            &store,
            &["search-insns", &path, "call ->malloc@plt"]
        ))
    );

    let xrefs = zword(&store, &["xrefs", &path, "malloc"]);
    let at_stub = zword(&store, &["xrefs", &path, "malloc@plt"]);
    assert_eq!(total(&xrefs), total(&at_stub) + 1, "{xrefs}\n{at_stub}");
}

/// An export the library calls through its own PLT stub (issue #25). The
/// stub now also answers to the bare name, which already reached it through
/// the `plt` section: each call site is still counted once, whether asked
/// by the export's name, by the `@plt` name or by the stub's address, and
/// `search-insns` now finds the call by the bare name too.
#[test]
fn an_own_export_counts_each_plt_call_once() {
    let scratch = fixtures::Scratch::new("elf-plt-alias-export");
    let store = scratch.0.join("store");
    let path = library();
    let stub = address_of(&zword(&store, &["find-function", &path, "obj_release@plt"]));

    let bare = zword(&store, &["callers", &path, "obj_release"]);
    let vias: Vec<(String, String)> = caller_rows(&bare)
        .into_iter()
        .map(|(address, via, sites)| {
            assert_eq!(sites.as_array().map(Vec::len), Some(1), "{bare}");
            (address, via)
        })
        .collect();
    assert_eq!(vias.len(), 2, "obj_new and obj_rename: {bare}");
    assert!(
        vias.iter().any(|(_, via)| via == "call_through_plt")
            && vias.iter().any(|(_, via)| via == "jump_through_plt"),
        "{bare}"
    );
    assert_eq!(bare["plt"]["stubs"][0]["stub"], stub.as_str(), "{bare}");
    assert_eq!(
        bare["plt"]["stubs"].as_array().map(Vec::len),
        Some(1),
        "{bare}"
    );
    for asked in ["obj_release@plt", stub.as_str()] {
        let other = zword(&store, &["callers", &path, asked]);
        let sites: Vec<(String, Value)> = caller_rows(&other)
            .into_iter()
            .map(|(address, _, sites)| (address, sites))
            .collect();
        let expected: Vec<(String, Value)> = caller_rows(&bare)
            .into_iter()
            .map(|(address, _, sites)| (address, sites))
            .collect();
        assert_eq!(sites, expected, "{asked}: {other}");
    }

    let xrefs = zword(&store, &["xrefs", &path, "obj_release"]);
    assert_eq!(total(&xrefs), 2, "one row per site: {xrefs}");
    assert_eq!(
        total(&zword(&store, &["xrefs", &path, "obj_release@plt"])),
        2
    );

    for pattern in ["call ->obj_release", "call ->obj_release@plt"] {
        let found = zword(&store, &["search-insns", &path, pattern]);
        assert_eq!(total(&found), 1, "{pattern}: {found}");
    }
}
