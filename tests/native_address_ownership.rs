//! Inferred index extents can include code that the proposed owner never reached.

use std::{path::Path, process::Command};

use serde_json::Value;
use zword::{
    lookup, native_view,
    onecall::{self, DecompileOptions, FunctionListing, Session, Subject},
    store,
};

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

const ENTRY: u64 = 0x1000;
const INTERIOR: u64 = 0x1005;
const HIDDEN: u64 = 0x1010;
const LEAF: u64 = 0x1020;

fn stripped_fixture() -> Vec<u8> {
    // The entry calls the leaf and returns 41. The separate routine that
    // returns 137 is neither reachable nor named in this sectionless ELF.
    let mut code = vec![0x90; 0x21];
    code[..0xb].copy_from_slice(&[
        0xe8, 0x1b, 0, 0, 0, // call 0x1020
        0xb8, 0x29, 0, 0, 0,    // mov eax, 41
        0xc3, // ret
    ]);
    code[0x10..0x16].copy_from_slice(&[0xb8, 0x89, 0, 0, 0, 0xc3]);
    code[0x20] = 0xc3;
    fixtures::elf64_code(&code)
}

fn assert_unresolved_decompile(answer: &Value) {
    assert_eq!(answer["status"], "partial", "{answer}");
    assert_eq!(answer["address"], "0x1010", "{answer}");
    assert_eq!(answer["address_match"], "unresolved", "{answer}");
    assert!(answer["pseudocode"].is_null(), "{answer}");
    assert!(answer["lines"].is_null(), "{answer}");
    assert!(answer["graph"].is_null(), "{answer}");
    assert!(answer["decompilation"].is_null(), "{answer}");
}

fn assert_unresolved_owner(answer: &Value) {
    assert_eq!(answer["status"], "partial", "{answer}");
    assert_eq!(answer["match"], "unresolved", "{answer}");
    assert!(answer["function"].is_null(), "{answer}");
    assert!(answer["offset_in_function"].is_null(), "{answer}");
}

#[test]
fn onecall_requires_reachable_code_to_confirm_an_inferred_owner() -> anyhow::Result<()> {
    let scratch = fixtures::Scratch::new("native-owner-library");
    let root = &scratch.0;
    let image = stripped_fixture();
    let input = fixtures::write(root, &image);
    let snapshot = store::snapshot_input(&input, root, image.len() as u64)?;
    let open = || {
        let image = lookup::open_image(&snapshot.path, |path| {
            native_view::ImageSource::resolve_in_store(root, path)
        })?;
        Ok((snapshot.path.clone(), image))
    };
    let session = || Session::new(root, &snapshot.binary_id, &open);

    let inventory = onecall::list_functions(
        &session(),
        &FunctionListing {
            limit: 8,
            ..FunctionListing::default()
        },
    )?;
    let rows = inventory["functions"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{inventory}");
    assert_eq!(rows[0]["address"], "0x1000");
    assert_eq!(rows[0]["end"], "0x1020");
    assert_eq!(rows[0]["extent"], "next_start");
    assert_eq!(rows[1]["address"], format!("0x{LEAF:x}"));

    let hidden = Subject::Address(HIDDEN);
    let unanswered = onecall::decompile(&session(), &hidden, DecompileOptions::default())?;
    assert_unresolved_decompile(&unanswered);
    assert_eq!(unanswered["candidate_function"]["address"], "0x1000");

    let owner = onecall::function_at(&session(), HIDDEN)?;
    assert_unresolved_owner(&owner);
    assert_eq!(owner["candidate_function"]["address"], "0x1000");

    // The real leaf edge belongs to the entry, not to the hidden function
    // that happens to lie inside the entry's inferred extent.
    let entry_edges = onecall::call_graph(&session(), &Subject::Address(ENTRY), true, 0, 8)?;
    assert_eq!(
        entry_edges["callees"][0]["address"], "0x1020",
        "{entry_edges}"
    );
    let unowned_edges = onecall::call_graph(&session(), &hidden, true, 0, 8)?;
    assert_eq!(unowned_edges["status"], "partial", "{unowned_edges}");
    assert_eq!(unowned_edges["subject"]["address_match"], "unresolved");
    assert!(unowned_edges["subject"]["function"].is_null());
    assert_eq!(unowned_edges["total"], 0);
    assert!(
        unowned_edges["callees"]
            .as_array()
            .is_some_and(Vec::is_empty)
    );

    let references = onecall::xrefs(&session(), &hidden, 0, 8)?;
    assert_eq!(references["status"], "partial", "{references}");
    assert_eq!(references["subject"]["address_match"], "unresolved");
    assert!(references["subject"]["function"].is_null());
    assert_eq!(
        references["subject"]["targets"].as_array().unwrap().len(),
        1
    );
    assert_eq!(references["subject"]["targets"][0]["address"], "0x1010");

    let inside = onecall::decompile(
        &session(),
        &Subject::Address(INTERIOR),
        DecompileOptions::default(),
    )?;
    assert_eq!(inside["address_match"], "body", "{inside}");
    assert_eq!(inside["address"], "0x1000");
    assert!(
        inside["pseudocode"]
            .as_str()
            .is_some_and(|text| !text.is_empty())
    );
    let inside_owner = onecall::function_at(&session(), INTERIOR)?;
    assert_eq!(inside_owner["match"], "body", "{inside_owner}");
    assert_eq!(inside_owner["function"]["address"], "0x1000");
    Ok(())
}

fn cli(root: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .arg("--store")
        .arg(root)
        .answer()
        .expect("running zword");
    assert!(
        output.status.success(),
        "{args:?}: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("zword returned JSON")
}

#[test]
fn cli_offers_explicit_entry_analysis_without_returning_the_wrong_pseudocode() {
    let scratch = fixtures::Scratch::new("native-owner-cli");
    let root = &scratch.0;
    let path = fixtures::write(root, &stripped_fixture());
    let imported = cli(root, &["import", path.to_str().unwrap()]);
    let binary = imported["binary_id"].as_str().unwrap();

    let brief = cli(root, &["decompile", binary, "0x1010"]);
    assert_unresolved_decompile(&brief);
    assert!(
        brief["next"]
            .as_str()
            .is_some_and(|next| next.contains("--assume-entry")),
        "{brief}"
    );
    let full = cli(root, &["decompile", binary, "0x1010", "--detail", "full"]);
    assert_unresolved_decompile(&full);
    assert_eq!(full["candidate_function"]["address"], "0x1000");
    assert_unresolved_owner(&cli(root, &["function-at", binary, "0x1010"]));

    let assumed = cli(
        root,
        &[
            "decompile",
            binary,
            "0x1010",
            "--detail",
            "full",
            "--assume-entry",
        ],
    );
    assert_eq!(assumed["address_match"], "assumed_entry", "{assumed}");
    assert_eq!(assumed["address"], "0x1010");
    assert!(
        assumed["pseudocode"]
            .as_str()
            .is_some_and(|text| !text.is_empty())
    );
    let graph = assumed["graph"]["artifact_id"].as_str().unwrap();
    let pinned = store::read_function_page_artifact(root, binary, HIDDEN, 0, 1, Some(graph))
        .expect("reading the returned graph pin");
    assert_eq!(pinned.address, HIDDEN);
    let instructions = &pinned.blocks[0].instructions;
    assert_eq!(instructions[0].address, HIDDEN);
    assert_eq!(instructions[0].bytes, "b889000000");
    assert_eq!(instructions[1].address, HIDDEN + 5);
    assert_eq!(instructions[1].bytes, "c3");
}

#[test]
fn assumed_entries_warn_unless_known_code_reaches_them() {
    // The hidden routine calls below the image, as decoded data often does.
    let mut code = vec![0x90; 0x21];
    code[..6].copy_from_slice(&[0xe8, 0x1b, 0, 0, 0, 0xc3]); // call 0x1020; ret
    code[0x10..0x16].copy_from_slice(&[0xe8, 0, 0, 0, 0xf0, 0xc3]);
    code[0x20] = 0xc3;
    let scratch = fixtures::Scratch::new("native-assumed-entry");
    let root = &scratch.0;
    let path = fixtures::write(root, &fixtures::elf64_code(&code));
    let imported = cli(root, &["import", path.to_str().unwrap()]);
    let binary = imported["binary_id"].as_str().unwrap();
    let assumed = |address: &str| cli(root, &["decompile", binary, address, "--assume-entry"]);

    // Without a saved function index only the decoded code can tell.
    let cold = assumed("0x1010");
    let warning = cold["entry_warning"].as_str().unwrap_or_default();
    assert!(warning.contains("hold no code"), "{cold}");
    assert!(!warning.contains("found no function start"), "{cold}");
    assert!(assumed("0x1020")["entry_warning"].is_null());

    cli(root, &["function-at", binary, "0x1010"]);
    let hidden = assumed("0x1010");
    let warning = hidden["entry_warning"].as_str().unwrap_or_default();
    assert!(warning.contains("found no function start"), "{hidden}");
    assert!(warning.contains("hold no code"), "{hidden}");
    assert_eq!(hidden["status"], cold["status"]);
    assert_eq!(hidden["pseudocode"], cold["pseudocode"]);
    // Only a saved reference index shows that no code reaches the address.
    // `function-at` saves a function index and no reference index.
    assert!(warning.contains("were not checked"), "{hidden}");
    assert!(!warning.contains("no code that reaches it"), "{hidden}");
    cli(root, &["xrefs", binary, "0x1010"]);
    let checked = assumed("0x1010");
    let warning = checked["entry_warning"].as_str().unwrap_or_default();
    assert!(warning.contains("no code that reaches it"), "{checked}");
    assert!(!warning.contains("were not checked"), "{checked}");
    assert_eq!(checked["pseudocode"], cold["pseudocode"]);
    // A known start, and an address the entry's own code covers.
    for address in ["0x1020", "0x1005"] {
        let known = assumed(address);
        assert!(known["entry_warning"].is_null(), "{known}");
    }
    let entry = cli(root, &["decompile", binary, "--entry"]);
    assert!(entry["entry_warning"].is_null(), "{entry}");
}
