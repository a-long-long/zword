//! Record raw zword-mcp replies for the unit-test fixtures and as a headless
//! end-to-end check of the client.
//!
//! cargo run --example capture -- <zword-mcp> <store> <binary> <out-dir>

use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Value, json};
use zword_gui::mcp::{McpClient, ServerConfig};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [exe, store, binary, out] = &args[..] else {
        eprintln!("usage: capture <zword-mcp> <store> <binary> <out-dir>");
        std::process::exit(2);
    };
    let binary = PathBuf::from(binary);
    let out = PathBuf::from(out);
    std::fs::create_dir_all(&out).unwrap();
    let client = McpClient::start(ServerConfig {
        executable: exe.into(),
        store: store.into(),
        import_root: binary.parent().unwrap().to_path_buf(),
        jobs: None,
        debug: None,
    })
    .expect("start");
    println!("server {:?}", client.info());
    let tools = client.list_tools().unwrap();
    println!("{} tools", tools.len());
    let file = binary.file_name().unwrap().to_string_lossy().to_string();
    let save = |name: &str, v: &Value| {
        std::fs::write(out.join(name), serde_json::to_string_pretty(v).unwrap()).unwrap();
    };
    let t = Duration::from_secs(600);
    let raw = |tool: &str, args: Value| {
        client
            .request("tools/call", json!({"name": tool, "arguments": args}), t)
            .unwrap()
    };
    let started = std::time::Instant::now();
    let first = raw(
        "list_functions",
        json!({"path": file, "limit": 8, "budget_ms": 120000}),
    );
    println!("list_functions first page in {:?}", started.elapsed());
    save("list_functions_raw.json", &first);
    let page = zword_gui::mcp::client::parse_tool_result(&first).unwrap();
    let id = page["binary_id"].as_str().unwrap().to_string();
    let second = raw(
        "list_functions",
        json!({"binary_id": id, "offset": page["next_offset"], "limit": 8}),
    );
    save("list_functions_page2_raw.json", &second);
    let rows = page["functions"].as_array().unwrap();
    let pick = rows
        .iter()
        .find(|r| r["name"].is_string())
        .unwrap_or(&rows[0]);
    let address = pick["address"].as_str().unwrap().to_string();
    println!("decompile {address}");
    let dec = raw(
        "decompile",
        json!({"binary_id": id, "address": address, "compact_evidence": true, "budget_ms": 120000}),
    );
    save("decompile_compact_raw.json", &dec);
    let ins = raw(
        "instructions_at",
        json!({"binary_id": id, "address": address, "count": 8}),
    );
    save("instructions_at_raw.json", &ins);
    let dec_v = zword_gui::mcp::client::parse_tool_result(&dec).unwrap();
    if let Some(graph) = dec_v["decompilation"]["graph_artifact_id"].as_str() {
        let g = raw(
            "read_pinned_function",
            json!({"binary_id": id, "address": dec_v["address"].as_str().unwrap_or(&address), "artifact_id": graph, "limit": 2}),
        );
        save("read_pinned_function_raw.json", &g);
    }
    let bad = raw("decompile", json!({"binary_id": id, "address": "0x1"}));
    save("decompile_bad_address_raw.json", &bad);
    println!("done in {:?}", started.elapsed());
}
