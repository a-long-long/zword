//! End-to-end checks of the navigation commands through the `zword` binary.
//! Expected offsets and addresses are the literals documented in
//! `common/native_fixtures.rs`.

use std::{path::Path, process::Command};

use serde_json::Value;

#[path = "common/native_fixtures.rs"]
mod fixtures;

/// Run one command against `store` and parse its single JSON line.
fn zword(store: &Path, args: &[&str]) -> (bool, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .arg("--store")
        .arg(store)
        .output()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.trim().is_empty() {
        // Argument errors are reported by the parser on stderr.
        return (output.status.success(), Value::Null);
    }
    let value = serde_json::from_str(stdout.trim()).unwrap_or_else(|error| {
        panic!(
            "{args:?} printed invalid JSON ({error}): {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.success(), value)
}

fn ok(store: &Path, args: &[&str]) -> Value {
    let (success, value) = zword(store, args);
    assert!(success, "{args:?} failed: {value}");
    value
}

fn import(store: &Path, bytes: &[u8]) -> String {
    let path = fixtures::write(store, bytes);
    ok(store, &["import", path.to_str().unwrap()])["binary_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn row<'a>(page: &'a Value, list: &str, key: &str, value: &str) -> &'a Value {
    page[list]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row[key] == value)
        .unwrap_or_else(|| panic!("no {key}={value} in {page}"))
}

#[test]
fn strings_functions_symbols_catalog_and_decompile_work_from_the_cli() {
    let scratch = fixtures::Scratch::new("cli-elf");
    let store = &scratch.0;
    let id = import(store, &fixtures::elf64());

    // The first listing builds the index. The second reuses it.
    let listed = ok(store, &["strings", &id, "--limit", "200"]);
    assert_eq!(listed["status"], "complete");
    let index_id = listed["index"]["index_id"].as_str().unwrap().to_owned();
    let hello = row(&listed, "strings", "text", "Hello, zword!");
    assert_eq!(hello["file_offset"], 0x200);
    assert_eq!(hello["address"], 0x600200);
    assert_eq!(hello["section"], ".rodata");
    assert_eq!(hello["byte_length"], 13);
    assert_eq!(hello["evidence"], "terminated_read_only_data");
    let wide = row(&listed, "strings", "text", "Wide Zword");
    assert_eq!(wide["encoding"], "utf16le");
    assert_eq!(wide["file_offset"], 0x210);
    assert_eq!(
        row(&listed, "strings", "text", "CODEXYZ1")["confidence"],
        "low"
    );
    assert_eq!(
        ok(store, &["strings-build", &id])["index_id"],
        index_id.as_str()
    );

    let searched = ok(
        store,
        &[
            "strings",
            &id,
            "--query",
            "ZWORD",
            "--ignore-case",
            "--limit",
            "1",
        ],
    );
    assert_eq!(searched["index"]["index_id"], index_id.as_str());
    assert_eq!(searched["total"], 2);
    assert_eq!(searched["next_offset"], 1);
    let utf16 = ok(store, &["strings", &id, "--encoding", "utf16le"]);
    assert_eq!(utf16["total"], 1);
    // A section filter says whether the index holds the whole section.
    assert!(listed.get("section_coverage").is_none());
    let rodata = ok(store, &["strings", &id, "--section", ".rodata"]);
    assert!(rodata["total"].as_u64().unwrap() >= 4, "{rodata}");
    assert_eq!(rodata["section_coverage"]["section"], ".rodata");
    assert_eq!(rodata["section_coverage"]["status"], "complete");
    let unknown = ok(store, &["strings", &id, "--section", ".nothere"]);
    assert_eq!(unknown["total"], 0);
    assert_eq!(unknown["section_coverage"]["status"], "not_found");
    let long = ok(store, &["strings", &id, "--min-length", "16"]);
    assert!(long["total"].as_u64().unwrap() < listed["total"].as_u64().unwrap());
    let (success, error) = zword(store, &["strings", &id, "--limit", "0"]);
    assert!(!success);
    assert_eq!(error["status"], "error");

    // Without a data-reference index the join names the missing step.
    let query = ["strings-xrefs", &id, "--query", "Hello, zword!"];
    let missing = ok(store, &query);
    assert_eq!(missing["status"], "index_not_built");
    assert_eq!(missing["reference_index"]["state"], "not_built");
    assert!(missing["reference_index"]["next"].is_string());
    assert_eq!(missing["strings"][0]["references_state"], "index_not_built");
    let unswept = ok(store, &["functions", &id, "--name", "main"]);
    assert_eq!(unswept["status"], "sweep_not_prepared");

    let prepared = ok(store, &["sweep-prepare", &id, "--max-scan-bytes", "0"]);
    let sweep_id = prepared["sweep_id"].as_str().unwrap().to_owned();
    let pending = ok(store, &["functions", &id, "--status", "pending"]);
    assert_eq!(pending["total"], prepared["candidate_count"]);
    assert_eq!(pending["status"], "partial");
    loop {
        let progress = ok(store, &["sweep-run", &id, &sweep_id]);
        if progress["pending"] == 0 {
            break;
        }
    }
    ok(store, &["xref-build", &id, &sweep_id]);
    assert_eq!(
        ok(store, &query)["reference_index"]["state"],
        "no_data_references"
    );
    let data = ok(store, &["xref-build", &id, &sweep_id, "--include-data"]);
    let joined = ok(store, &query);
    assert_eq!(joined["reference_index"]["state"], "ready");
    assert_eq!(
        joined["reference_index"]["index"]["index_id"],
        data["index_id"]
    );
    let user = &joined["strings"][0]["references"][0];
    assert_eq!(joined["strings"][0]["reference_total"], 1);
    // `main` at 0x400100 starts with `lea rax, [rip+0x2000f9]`.
    assert_eq!(user["source"], 0x400100);
    assert_eq!(user["function_address"], 0x400100);
    assert_eq!(user["function_name"], "main");
    assert_eq!(user["kind"], "data_address");

    let by_name = ok(store, &["functions", &id, "--name", "main"]);
    assert_eq!(by_name["sweep_id"], sweep_id.as_str());
    assert_eq!(by_name["total"], 1);
    assert_eq!(by_name["functions"][0]["address"], 0x400100);
    let inside = ok(store, &["functions", &id, "--containing", "0x400107"]);
    assert_eq!(inside["total"], 1);
    assert_eq!(inside["functions"][0]["address"], 0x400100);
    assert_eq!(inside["functions"][0]["address_match"], "body");
    assert_eq!(inside["functions"][0]["instruction_address"], 0x400107);
    let at = ok(
        store,
        &[
            "functions",
            &id,
            "--address",
            "400110",
            "--sweep-id",
            &sweep_id,
        ],
    );
    assert_eq!(at["total"], 1);
    let (success, _) = zword(store, &["functions", &id, "--status", "finished"]);
    assert!(!success);

    let imports = ok(store, &["symbols", &id, "--view", "imports"]);
    assert_eq!(imports["total"], 1);
    assert_eq!(imports["symbols"][0]["name"], "puts");
    assert_eq!(imports["symbols"][0]["entry_file_offset"], 0x3d8);
    assert_eq!(imports["symbols"][0]["slots"][0]["address"], 0x700290);
    let rust = ok(store, &["symbols", &id, "--query", "fmt::write"]);
    assert_eq!(rust["total"], 1);
    assert_eq!(rust["symbols"][0]["name"], fixtures::RUST_LEGACY_SYMBOL);
    assert_eq!(rust["symbols"][0]["demangled"], "core::fmt::write");

    let catalog = ok(store, &["catalog"]);
    assert_eq!(catalog["total"], 1);
    let entry = &catalog["binaries"][0];
    assert_eq!(entry["binary_id"], id.as_str());
    assert_eq!(entry["input"]["kind"], "elf");
    assert_eq!(entry["sweeps_total"], 1);
    assert_eq!(entry["sweeps"][0]["sweep_id"], sweep_id.as_str());
    assert_eq!(entry["sweeps"][0]["progress"]["pending"], 0);
    assert_eq!(entry["indexes_total"], 3);
    assert_eq!(
        row(entry, "indexes", "kind", "strings")["index_id"],
        index_id.as_str()
    );
    let one = ok(store, &["catalog", "--binary-id", &id]);
    assert_eq!(one["total"], 1);

    let first = ok(store, &["decompile-at", &id, "0x400110", "--limit", "8"]);
    // `helper` is `xor eax, eax; ret`.
    assert_eq!(first["address"], 0x400110);
    assert_eq!(first["graph"]["instruction_count"], 2);
    assert!(first["decompilation"]["artifact_id"].is_string());
    assert!(
        !first["decompilation"]["lines"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let pinned = ok(
        store,
        &[
            "read-decompilation",
            &id,
            "0x400110",
            first["decompilation"]["artifact_id"].as_str().unwrap(),
            "--limit",
            "8",
        ],
    );
    assert_eq!(pinned["next_offset"], first["decompilation"]["next_offset"]);
    assert_eq!(pinned["lines"], first["decompilation"]["lines"]);
}

#[test]
fn pe_and_macho_inputs_report_strings_symbols_and_unsupported_states() {
    let scratch = fixtures::Scratch::new("cli-formats");
    let store = &scratch.0;

    let pe = import(store, &fixtures::pe64());
    let strings = ok(store, &["strings", &pe, "--limit", "64"]);
    assert_eq!(strings["index"]["format"], "pe");
    let narrow = row(&strings, "strings", "text", "Hello from PE");
    assert_eq!(narrow["file_offset"], 0x400);
    assert_eq!(narrow["address"], 0x1_4000_2000_u64);
    assert_eq!(narrow["section"], ".rdata");
    let wide = row(&strings, "strings", "text", "Wide PE string");
    assert_eq!(wide["encoding"], "utf16le");
    assert_eq!(wide["address"], 0x1_4000_2020_u64);
    assert_eq!(wide["byte_length"], 28);
    let symbols = ok(store, &["symbols", &pe]);
    assert_eq!(symbols["status"], "unsupported");
    assert!(symbols["message"].as_str().unwrap().contains("pe-imports"));

    let macho = import(store, &fixtures::macho64());
    let strings = ok(store, &["strings", &macho, "--section", "__cstring"]);
    assert_eq!(strings["total"], 2);
    let hello = row(&strings, "strings", "text", "Hello Mach-O");
    assert_eq!(hello["address"], 0x1_0000_0320_u64);
    assert_eq!(hello["segment"], "__TEXT");
    let imports = ok(store, &["symbols", &macho, "--view", "imports"]);
    assert_eq!(imports["symbols"][0]["name"], "_puts");
    assert_eq!(imports["symbols"][0]["entry_file_offset"], 0x420);
    assert_eq!(imports["symbols"][0]["library"], fixtures::MACHO_LIBRARY);
    let exports = ok(store, &["symbols", &macho, "--view", "exports"]);
    assert_eq!(exports["symbols"][0]["name"], "_main");
    assert_eq!(exports["symbols"][0]["address"], 0x1_0000_0300_u64);

    // A universal file needs a slice. The view reports parent file offsets.
    let fat = import(store, &fixtures::fat_macho());
    assert_eq!(ok(store, &["strings", &fat])["status"], "unsupported");
    assert_eq!(ok(store, &["symbols", &fat])["status"], "unsupported");
    let view = ok(store, &["macho-slice-select", &fat, "0"])["binary_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let sliced = ok(store, &["strings", &view, "--query", "Hello Mach-O"]);
    assert_eq!(sliced["index"]["file_offset_base"], "universal_parent");
    assert_eq!(sliced["strings"][0]["file_offset"], 0x1320);
    assert_eq!(sliced["strings"][0]["address"], 0x1_0000_0320_u64);
    let sliced = ok(store, &["symbols", &view, "--view", "exports"]);
    assert_eq!(sliced["symbols"][0]["entry_file_offset"], 0x1410);

    let catalog = ok(store, &["catalog", "--limit", "64"]);
    assert_eq!(catalog["total"], 4);
    let entry = row(&catalog, "binaries", "binary_id", &view);
    assert_eq!(entry["input"]["kind"], "mach_o_slice_view");
    assert_eq!(entry["view"]["parent_binary_id"], fat.as_str());
    let paged = ok(store, &["catalog", "--limit", "3"]);
    assert_eq!(paged["next_offset"], 3);
}

/// Every file under `root`, by path relative to it.
fn store_files(root: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, directory: &Path, out: &mut std::collections::BTreeMap<String, Vec<u8>>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let name = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            // Do not follow links: a store may hold a symbolic link whose
            // target is relative or absent, and the link itself is content.
            let kind = std::fs::symlink_metadata(&path)
                .unwrap_or_else(|error| panic!("{name}: {error}"))
                .file_type();
            if kind.is_symlink() {
                let target =
                    std::fs::read_link(&path).unwrap_or_else(|error| panic!("{name}: {error}"));
                out.insert(
                    name,
                    format!("symlink:{}", target.to_string_lossy()).into_bytes(),
                );
            } else if kind.is_dir() {
                walk(root, &path, out);
            } else if name.ends_with(".verify") {
                // Snapshot verification records are per-store caches (a
                // random sample key and file times), not published content.
            } else {
                let bytes = std::fs::read(&path).unwrap_or_else(|error| panic!("{name}: {error}"));
                out.insert(name, bytes);
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// The one-call command must publish exactly what the separate analyze and
/// decompile commands publish, so graph and decompilation IDs made by either
/// route are interchangeable and earlier stores stay valid.
#[test]
fn decompile_at_publishes_the_same_artifacts_as_the_separate_commands() {
    let stepwise = fixtures::Scratch::new("cli-compat-steps");
    let one_call = fixtures::Scratch::new("cli-compat-one");
    // The same source path gives both stores the same import record.
    let source = fixtures::Scratch::new("cli-compat-source");
    let input = fixtures::write(&source.0, &fixtures::elf64());
    let input = input.to_str().unwrap();

    let id = ok(&stepwise.0, &["import", input])["binary_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let graph = ok(&stepwise.0, &["analyze-id", &id, "--address", "0x400100"]);
    let decompiled = ok(&stepwise.0, &["decompile-id", &id, "--address", "0x400100"]);
    assert_eq!(decompiled["graph_artifact_id"], graph["artifact_id"]);

    assert_eq!(
        ok(&one_call.0, &["import", input])["binary_id"],
        id.as_str()
    );
    let quick = ok(&one_call.0, &["decompile-at", &id, "0x400100"]);
    assert_eq!(quick["graph"]["cached"], false);
    assert_eq!(quick["graph"]["artifact_id"], graph["artifact_id"]);
    assert_eq!(
        quick["decompilation"]["artifact_id"],
        decompiled["artifact_id"]
    );

    let expected = store_files(&stepwise.0);
    let actual = store_files(&one_call.0);
    assert!(expected.len() >= 3, "{:?}", expected.keys());
    assert_eq!(
        actual.keys().collect::<Vec<_>>(),
        expected.keys().collect::<Vec<_>>()
    );
    for (name, bytes) in &expected {
        assert_eq!(&actual[name], bytes, "{name} differs");
    }

    // A second call in the stepwise store reuses both artifacts.
    let reused = ok(&stepwise.0, &["decompile-at", &id, "0x400100"]);
    assert_eq!(reused["graph"]["cached"], true);
    assert_eq!(reused["decompilation_cached"], true);
    assert_eq!(
        reused["decompilation"]["artifact_id"],
        decompiled["artifact_id"]
    );
    assert_eq!(store_files(&stepwise.0), expected);
}

#[test]
fn pe_x64_vex_register_extraction_lifts_in_fresh_sweep_and_selected_paths() {
    let scratch = fixtures::Scratch::new("pe-x64-vex-extract");
    let store = &scratch.0;
    let mut input = fixtures::pe64();
    input[0x200..0x205].copy_from_slice(&[0xc5, 0xf9, 0x7e, 0xc0, 0xc3]);
    let id = import(store, &input);
    let entry = "0x140001000";

    ok(store, &["analyze-id", &id, "--address", entry]);
    let standalone = ok(store, &["decompile-id", &id, "--address", entry]);
    assert_eq!(standalone["ir_schema_version"], 46);
    assert_eq!(standalone["coverage"]["rendered_opaque"], 0);
    let selected = ok(store, &["decompile-at", &id, entry]);
    assert_eq!(
        selected["decompilation"]["artifact_id"],
        standalone["artifact_id"]
    );

    let prepared = ok(store, &["sweep-prepare", &id, "--max-scan-bytes", "0"]);
    let sweep = prepared["sweep_id"].as_str().unwrap();
    let progress = ok(store, &["sweep-run", &id, sweep]);
    assert_eq!(progress["pending"], 0);
    let sweep_page = ok(store, &["sweep-page", &id, sweep]);
    let result = &sweep_page["entries"][0]["result"];
    assert_eq!(result["address"], 0x1_4000_1000_u64);
    let pin = result["decompilation_artifact_id"].as_str().unwrap();
    let page = zword::decomp_store::read_semantic_document_page(
        store,
        &id,
        0x1_4000_1000,
        pin,
        zword::decomp_store::SemanticDocument::Ir,
        0,
        4096,
    )
    .unwrap();
    assert_eq!(page.schema_version, 46);
}

#[test]
fn pe_x64_packed_conversion_lifts_in_fresh_sweep_and_selected_paths() {
    let scratch = fixtures::Scratch::new("pe-x64-packed-convert");
    let store = &scratch.0;
    let mut input = fixtures::pe64();
    // cvtdq2pd xmm1, xmm0; movq rax, xmm1; ret. The general register
    // carries the result out: a value left only in an XMM register is not
    // rendered as a return value.
    input[0x200..0x20a]
        .copy_from_slice(&[0xf3, 0x0f, 0xe6, 0xc8, 0x66, 0x48, 0x0f, 0x7e, 0xc8, 0xc3]);
    let id = import(store, &input);
    let entry = "0x140001000";

    ok(store, &["analyze-id", &id, "--address", entry]);
    let standalone = ok(store, &["decompile-id", &id, "--address", entry]);
    assert_eq!(standalone["ir_schema_version"], 48);
    assert_eq!(standalone["status"], "complete", "{standalone}");
    assert_eq!(standalone["ir_status"], "complete");
    assert_eq!(standalone["coverage"]["rendered_opaque"], 0);
    assert_eq!(standalone["unknown_count"], 0);
    let selected = ok(store, &["decompile-at", &id, entry]);
    assert_eq!(
        selected["decompilation"]["artifact_id"],
        standalone["artifact_id"]
    );

    let prepared = ok(store, &["sweep-prepare", &id, "--max-scan-bytes", "0"]);
    let sweep = prepared["sweep_id"].as_str().unwrap();
    let progress = ok(store, &["sweep-run", &id, sweep]);
    assert_eq!(progress["pending"], 0);
    let sweep_page = ok(store, &["sweep-page", &id, sweep]);
    let result = &sweep_page["entries"][0]["result"];
    assert_eq!(result["address"], 0x1_4000_1000_u64);
    assert_eq!(result["status"], "complete", "{result}");
    let pin = result["decompilation_artifact_id"].as_str().unwrap();
    let page = zword::decomp_store::read_semantic_document_page(
        store,
        &id,
        0x1_4000_1000,
        pin,
        zword::decomp_store::SemanticDocument::Ir,
        0,
        4096,
    )
    .unwrap();
    assert_eq!(page.schema_version, 48);
    // The pseudocode names the conversion; nothing is left unknown.
    let text = zword::decomp_store::read_decompilation_page(store, &id, 0x1_4000_1000, pin, 0, 64)
        .unwrap()
        .lines
        .iter()
        .map(|line| line.text.clone())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(text.contains("packed_from_signed"), "{text}");
    assert!(!text.contains("unknown"), "{text}");
}

#[test]
fn pe_x64_vex_packed_conversion_stays_opaque_and_partial() {
    let scratch = fixtures::Scratch::new("pe-x64-vex-packed-convert");
    let store = &scratch.0;
    let mut input = fixtures::pe64();
    // vcvtdq2pd xmm1, xmm0; ret: the VEX form also clears the upper half
    // of YMM1, which the IR does not track.
    input[0x200..0x205].copy_from_slice(&[0xc5, 0xfa, 0xe6, 0xc8, 0xc3]);
    let id = import(store, &input);
    let entry = "0x140001000";

    ok(store, &["analyze-id", &id, "--address", entry]);
    let standalone = ok(store, &["decompile-id", &id, "--address", entry]);
    // XMM1 is named first, so the function selects row 72 (IR schema 48),
    // which lifts no VEX conversion either.
    assert_eq!(standalone["ir_schema_version"], 48);
    assert_eq!(standalone["status"], "partial", "{standalone}");
    assert_eq!(standalone["coverage"]["rendered_opaque"], 1);
}

/// `decompile-id` at the fixture's entry with its text as `lines`, and
/// its diagnostics as (address, reason).
fn entry_diagnostics(store: &Path, code: &[u8]) -> (Value, Vec<(Option<u64>, String)>) {
    let mut input = fixtures::pe64();
    input[0x200..0x200 + code.len()].copy_from_slice(code);
    let id = import(store, &input);
    let entry = "0x140001000";
    ok(store, &["analyze-id", &id, "--address", entry]);
    let mut standalone = ok(store, &["decompile-id", &id, "--address", entry]);
    // The text, as `read-decompilation` pages it.
    let artifact = standalone["artifact_id"].as_str().unwrap().to_owned();
    let pinned = ok(
        store,
        &["read-decompilation", &id, entry, &artifact, "--limit", "64"],
    );
    standalone["lines"] = pinned["lines"].clone();
    let diagnostics = zword::decomp_store::read_decompilation_diagnostics(
        store,
        &id,
        0x1_4000_1000,
        standalone["artifact_id"].as_str().unwrap(),
    )
    .unwrap()
    .into_iter()
    .map(|unknown| (unknown.address, unknown.reason))
    .collect();
    // The sweep reports the same status as the selected path.
    let prepared = ok(store, &["sweep-prepare", &id, "--max-scan-bytes", "0"]);
    let sweep = prepared["sweep_id"].as_str().unwrap();
    assert_eq!(ok(store, &["sweep-run", &id, sweep])["pending"], 0);
    let page = ok(store, &["sweep-page", &id, sweep]);
    assert_eq!(
        page["entries"][0]["result"]["status"], standalone["status"],
        "{page}"
    );
    (standalone, diagnostics)
}

#[test]
fn pe_x64_float_result_is_rendered_or_partial_with_its_reason() {
    // cvtsi2sd xmm0, ecx; ret: the function returns a double in XMM0,
    // which the return statement shows (semantic row 74).
    let scratch = fixtures::Scratch::new("pe-x64-float-return");
    let (standalone, diagnostics) = entry_diagnostics(&scratch.0, &[0xf2, 0x0f, 0x2a, 0xc1, 0xc3]);
    assert_eq!(standalone["status"], "complete", "{standalone}");
    assert_eq!(standalone["ir_schema_version"], 48);
    assert_eq!(standalone["coverage"]["rendered_opaque"], 0);
    assert_eq!(diagnostics, []);
    let text: Vec<&str> = standalone["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line["text"].as_str().unwrap())
        .collect();
    assert_eq!(
        text,
        [
            "/*double*/ uint64_t sub_140001000(uint64_t rcx) {",
            "    return /*double*/ (uint64_t)__x86_float_bits64_integer_bits32_from_signed__xmm0(mxcsr=mxcsr, xmm0=0, src=(uint32_t)rcx);",
            "}",
        ]
    );

    // cvtsi2sd xmm0, ecx; mov eax, 1; ret: a value in XMM0 and one in RAX,
    // each made for the return alone. The text shows RAX's, as before, and
    // the function keeps its reason.
    let scratch = fixtures::Scratch::new("pe-x64-float-or-integer-return");
    let (standalone, diagnostics) = entry_diagnostics(
        &scratch.0,
        &[0xf2, 0x0f, 0x2a, 0xc1, 0xb8, 1, 0, 0, 0, 0xc3],
    );
    assert_eq!(standalone["status"], "partial", "{standalone}");
    assert_eq!(
        diagnostics,
        [(
            Some(0x1_4000_1000),
            "floating-point return value is not rendered".to_owned()
        )]
    );

    // cvtsi2ss xmm1, ecx; jmp rax: a floating-point argument of a tail call.
    let scratch = fixtures::Scratch::new("pe-x64-float-argument");
    let (standalone, diagnostics) =
        entry_diagnostics(&scratch.0, &[0xf3, 0x0f, 0x2a, 0xc9, 0xff, 0xe0]);
    assert_eq!(standalone["status"], "partial", "{standalone}");
    assert!(
        diagnostics.contains(&(
            Some(0x1_4000_1000),
            "floating-point call argument is not rendered".to_owned()
        )),
        "{diagnostics:?}"
    );
}

#[test]
fn pe_x64_integer_result_and_shown_float_value_stay_complete() {
    // lea eax, [rcx+rdx]; ret: an integer result, no XMM register. The
    // function keeps the profile and the answer it had.
    let scratch = fixtures::Scratch::new("pe-x64-integer-return");
    let (standalone, diagnostics) = entry_diagnostics(&scratch.0, &[0x8d, 0x04, 0x11, 0xc3]);
    assert_eq!(standalone["status"], "complete", "{standalone}");
    assert_eq!(standalone["ir_schema_version"], 36);
    assert_eq!(diagnostics, []);

    // cvtsi2sd xmm0, ecx; movq rax, xmm0; ret: the value leaves through a
    // general register, so the text shows the conversion.
    let scratch = fixtures::Scratch::new("pe-x64-float-shown");
    let (standalone, diagnostics) = entry_diagnostics(
        &scratch.0,
        &[0xf2, 0x0f, 0x2a, 0xc1, 0x66, 0x48, 0x0f, 0x7e, 0xc0, 0xc3],
    );
    assert_eq!(standalone["status"], "complete", "{standalone}");
    assert_eq!(standalone["ir_schema_version"], 48);
    assert_eq!(diagnostics, []);
}

#[test]
fn unsupported_and_partial_states_are_explicit_from_the_cli() {
    let scratch = fixtures::Scratch::new("cli-states");
    let store = &scratch.0;

    // i386 code has no data references in the reference index.
    let elf32 = import(store, &fixtures::elf32());
    let strings = ok(store, &["strings", &elf32, "--query", "Hello, elf32!"]);
    assert_eq!(strings["index"]["architecture"], "i386");
    assert_eq!(strings["strings"][0]["address"], 0x0804_8120);
    let users = ok(
        store,
        &["strings-xrefs", &elf32, "--query", "Hello, elf32!"],
    );
    assert_eq!(users["status"], "unsupported");
    assert_eq!(
        users["reference_index"]["state"],
        "unsupported_architecture"
    );
    assert_eq!(users["strings"][0]["references_state"], "unsupported");
    let symbols = ok(store, &["symbols", &elf32, "--view", "imports"]);
    assert_eq!(symbols["symbols"][0]["name"], "write");
    assert_eq!(symbols["symbols"][0]["slots"][0]["address"], 0x0804_a000);

    // A relocatable object: no addresses, and symbol values are offsets.
    let object = import(store, &fixtures::elf64_relocatable());
    let strings = ok(store, &["strings", &object, "--query", "second-text"]);
    assert_eq!(strings["strings"][0]["file_offset"], 0x200);
    assert_eq!(strings["strings"][0]["address"], Value::Null);
    assert_eq!(
        strings["strings"][0]["evidence"],
        "terminated_read_only_data"
    );
    let users = ok(store, &["strings-xrefs", &object, "--query", "second-text"]);
    assert_eq!(users["status"], "index_not_built");
    let symbols = ok(store, &["symbols", &object]);
    assert_eq!(symbols["address_kind"], "section_offset");

    // No section headers: the symbol listing is partial, not empty.
    let bare = import(store, &fixtures::elf64_code(&[0x31, 0xc0, 0xc3]));
    let symbols = ok(store, &["symbols", &bare]);
    assert_eq!(symbols["status"], "partial");
    assert_eq!(symbols["total"], 0);

    // A universal file is analyzed through its default slice, and the answer
    // says so.
    let fat = import(store, &fixtures::fat_macho());
    let quick = ok(store, &["decompile-at", &fat, "0x100000300"]);
    let selection = &quick["image_selection"];
    assert_eq!(selection["selected_by"], "default", "{quick}");
    assert_eq!(selection["architecture"], "x86_64", "{quick}");
    assert_eq!(quick["binary_id"], selection["binary_id"], "{quick}");
    assert_ne!(quick["binary_id"], fat, "{quick}");
    let lines = quick["decompilation"]["lines"].as_array().unwrap();
    assert!(!lines.is_empty(), "{quick}");

    // The row bound of a string reference page names what to lower.
    let (success, error) = zword(
        store,
        &[
            "strings-xrefs",
            &elf32,
            "--limit",
            "32",
            "--max-references",
            "128",
        ],
    );
    assert!(!success);
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("must not exceed 1024"),
        "{error}"
    );
}

/// Issue #89: an index that stops at a bound names the bound and the option
/// that raises it, and the build with that option raised holds the whole
/// sweep.
#[test]
fn xref_build_names_the_bound_it_stopped_at_and_completes_when_raised() {
    let scratch = fixtures::Scratch::new("cli-xref-budget");
    let store = &scratch.0;
    // A sectionless x86-64 ELF with one executable LOAD at 0x1000:
    // 0x1000: call 0x1010; ret    0x1010: call 0x1020; ret    0x1020: ret
    let mut code = [0xcc_u8; 0x21];
    code[..6].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]);
    code[0x10..0x16].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]);
    code[0x20] = 0xc3;
    let mut bytes = vec![0_u8; 0x100 + code.len()];
    bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
    bytes[24..32].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
    bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&1_u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&5_u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
    bytes[80..88].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&(code.len() as u64).to_le_bytes());
    bytes[104..112].copy_from_slice(&(code.len() as u64).to_le_bytes());
    bytes[0x100..].copy_from_slice(&code);
    let id = import(store, &bytes);
    let prepared = ok(store, &["sweep-prepare", &id]);
    let sweep_id = prepared["sweep_id"].as_str().unwrap().to_owned();
    while ok(store, &["sweep-run", &id, &sweep_id])["pending"] != 0 {}
    let build = |options: &[&str]| {
        let mut args = vec!["xref-build", &id, &sweep_id, "--include-data"];
        args.extend(options);
        zword(store, &args)
    };

    // Without an option the build holds every graph and names no bound.
    let (success, whole) = build(&[]);
    assert!(success, "{whole}");
    let coverage = &whole["coverage"];
    assert_eq!(coverage["budget_limited"], false);
    assert!(coverage.get("limit_hit").is_none(), "{whole}");
    let graphs = coverage["graphs_indexed"].as_u64().unwrap();
    let instructions = coverage["instructions_indexed"].as_u64().unwrap();
    let references = coverage["references"].as_u64().unwrap();
    assert_eq!(graphs, prepared["candidate_count"].as_u64().unwrap());
    assert_eq!((graphs, instructions, references), (3, 5, 2), "{whole}");

    for (option, parameter, limit, cap, needed) in [
        ("--max-graphs", "max_graphs", "graphs", 1_048_576, graphs),
        (
            "--max-instructions",
            "max_instructions",
            "instructions",
            256_000_000,
            instructions,
        ),
        (
            "--max-references",
            "max_references",
            "references",
            33_554_432_u64,
            references,
        ),
    ] {
        // A bound of one stops the build, which says which bound it was.
        let (success, limited) = build(&[option, "1"]);
        assert!(success, "{limited}");
        assert_eq!(limited["status"], "partial");
        let coverage = &limited["coverage"];
        assert_eq!(coverage["budget_limited"], true);
        assert_eq!(
            coverage["limit_hit"],
            serde_json::json!({
                "limit": limit,
                "value": 1,
                "hard_cap": cap,
                "cli_option": option,
                "mcp_parameter": parameter,
            })
        );
        assert!(coverage["graphs_indexed"].as_u64().unwrap() < graphs);
        assert_eq!(coverage["partial_graphs"], 0, "{limited}");
        assert_ne!(limited["index_id"], whole["index_id"]);
        // A query of the stopped index repeats the bound and the option.
        let page = ok(
            store,
            &[
                "xref-to",
                &id,
                limited["index_id"].as_str().unwrap(),
                "0x1000",
            ],
        );
        let reasons = page["incomplete"].to_string();
        assert!(
            reasons.contains(&format!("the index reached its bound of 1 {limit}:"))
                && reasons.contains(&format!("build it again with a higher {option}")),
            "{reasons}"
        );

        // Raised to what the sweep needs, the build is the whole index.
        let (success, raised) = build(&[option, &needed.to_string()]);
        assert!(success, "{raised}");
        assert_eq!(raised, whole);
        // So is a build at the hard cap.
        let (success, capped) = build(&[option, &cap.to_string()]);
        assert!(success, "{capped}");
        assert_eq!(capped, whole);

        // Zero and a value above the hard cap are refused with the range.
        for refused in ["0".to_owned(), (cap + 1).to_string()] {
            let (success, error) = build(&[option, &refused]);
            assert!(!success, "{error}");
            assert_eq!(error["status"], "error");
            assert!(
                error
                    .to_string()
                    .contains(&format!("{option} ({parameter}) must be 1..={cap}")),
                "{error}"
            );
        }
    }
}

/// A big-endian ELF32 executable whose only segment holds `words` at `base`.
fn elf32_be(machine: u16, flags: u32, base: u32, words: &[u32]) -> Vec<u8> {
    let size = (words.len() * 4) as u32;
    let mut elf = b"\x7fELF\x01\x02\x01".to_vec();
    elf.resize(16, 0);
    for half in [2, machine] {
        elf.extend(half.to_be_bytes());
    }
    for word in [1, base, 52, 0, flags] {
        elf.extend(word.to_be_bytes());
    }
    for half in [52_u16, 32, 1, 40, 0, 0] {
        elf.extend(half.to_be_bytes());
    }
    for word in [1, 0x1000, base, base, size, size, 5, 0x1000] {
        elf.extend(word.to_be_bytes());
    }
    elf.resize(0x1000, 0);
    elf.extend(words.iter().flat_map(|word| word.to_be_bytes()));
    elf
}

/// Every reference to `target` in a fresh whole index, as (source, kind).
/// The index must have no direct transfer it could not place.
fn delay_slot_references(name: &str, bytes: &[u8], targets: &[u32]) -> Vec<Vec<(u64, String)>> {
    let scratch = fixtures::Scratch::new(name);
    let store = &scratch.0;
    let id = import(store, bytes);
    let plan = ok(store, &["sweep-prepare", &id]);
    let sweep = plan["sweep_id"].as_str().unwrap();
    ok(store, &["sweep-run", &id, sweep, "--all"]);
    let index = ok(store, &["xref-build", &id, sweep]);
    assert_eq!(index["coverage"]["unresolved_direct_sites"], 0, "{index}");
    let key = index["index_id"].as_str().unwrap();
    targets
        .iter()
        .map(|target| {
            let page = ok(store, &["xref-to", &id, key, &format!("{target:#x}")]);
            page["references"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    let kind = row["kind"].as_str().unwrap().to_owned();
                    (row["source"].as_u64().unwrap(), kind)
                })
                .collect()
        })
        .collect()
}

#[test]
fn mips_transfers_reach_their_targets_through_the_delay_slot() {
    let base = 0x40_0000;
    let words = [
        0x1480_0007, // 00: bnez $a0, 0x20
        0x2402_0001, // 04: addiu $v0, $zero, 1
        0x50a0_0007, // 08: beql $a1, $zero, 0x28 (the slot is its own block)
        0x2402_0002, // 0c: addiu $v0, $zero, 2
        0x0490_0007, // 10: bltzal $a0, 0x30 (a conditional call)
        0,           // 14: nop
        0x0810_0008, // 18: j 0x20
        0,           // 1c: nop
        0x03e0_0008, // 20: jr $ra
        0,
        0x03e0_0008, // 28: jr $ra
        0,
        0x03e0_0008, // 30: jr $ra
        0,
    ];
    let elf = elf32_be(8, 0x5000_1000, base, &words);
    let found = delay_slot_references(
        "mips-delay-refs",
        &elf,
        &[base + 0x20, base + 0x28, base + 0x30, base + 4],
    );
    let at = |offset: u32, kind: &str| (u64::from(base + offset), kind.to_owned());
    assert_eq!(
        found[0],
        [at(0, "conditional_branch"), at(0x18, "jump")],
        "{found:?}"
    );
    assert_eq!(found[1], [at(8, "conditional_branch")], "{found:?}");
    assert_eq!(found[2], [at(0x10, "call")], "{found:?}");
    // The step from a branch to its own slot is no reference.
    assert!(found[3].is_empty(), "{found:?}");
}

#[test]
fn sparc_transfers_reach_their_targets_through_the_delay_slot() {
    let base = 0x1_0000;
    let words = [
        0x80a2_2000, // 00: cmp %o0, 0
        0x1280_0008, // 04: bne 0x24
        0x9210_2001, // 08: mov 1, %o1
        0x3280_0008, // 0c: bne,a 0x2c (the slot is its own block)
        0x9210_2002, // 10: mov 2, %o1
        0x1080_0004, // 14: ba 0x24
        0x0100_0000, // 18: nop
        0x0100_0000,
        0x0100_0000,
        0x81c3_e008, // 24: retl
        0x0100_0000,
        0x81c3_e008, // 2c: retl
        0x0100_0000,
    ];
    let elf = elf32_be(2, 0, base, &words);
    let found = delay_slot_references("sparc-delay-refs", &elf, &[base + 0x24, base + 0x2c]);
    let at = |offset: u32, kind: &str| (u64::from(base + offset), kind.to_owned());
    assert_eq!(
        found[0],
        [at(4, "conditional_branch"), at(0x14, "jump")],
        "{found:?}"
    );
    assert_eq!(found[1], [at(0xc, "conditional_branch")], "{found:?}");
}

/// The same transfers in MIPS I code, which has its own decoder. Here the
/// fixture is a PlayStation executable, which is little-endian.
#[test]
fn playstation_transfers_reach_their_targets_through_the_delay_slot() {
    let base = 0x8001_0000_u32;
    let words = [
        0x1080_0005_u32, // 00: beqz $a0, 0x18
        0x2402_0001,     // 04: addiu $v0, $zero, 1
        0x0c00_4008,     // 08: jal 0x20
        0,               // 0c: nop
        0x0800_4006,     // 10: j 0x18
        0,               // 14: nop
        0x03e0_0008,     // 18: jr $ra
        0,
        0x03e0_0008, // 20: jr $ra
        0,
    ];
    let mut exe = vec![0; 0x1000];
    exe[..8].copy_from_slice(b"PS-X EXE");
    for (offset, value) in [(0x10, base), (0x18, base), (0x1c, 0x800)] {
        exe[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    for (index, word) in words.iter().enumerate() {
        exe[0x800 + index * 4..][..4].copy_from_slice(&word.to_le_bytes());
    }
    let found = delay_slot_references("psx-delay-refs", &exe, &[base + 0x18, base + 0x20]);
    let at = |offset: u32, kind: &str| (u64::from(base + offset), kind.to_owned());
    assert_eq!(
        found[0],
        [at(0, "conditional_branch"), at(0x10, "jump")],
        "{found:?}"
    );
    assert_eq!(found[1], [at(8, "call")], "{found:?}");
}
