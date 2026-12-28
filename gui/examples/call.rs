//! Call one zword-mcp tool and print its JSON answer: a developer aid for
//! looking at reply shapes.
//!
//! cargo run --example call -- <zword-mcp> <store> <import-root> <tool> '<json arguments>'

use std::time::Duration;

use zword_gui::mcp::{McpClient, ServerConfig};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [exe, store, root, tool, arguments] = &args[..] else {
        eprintln!("usage: call <zword-mcp> <store> <import-root> <tool> '<json arguments>'");
        std::process::exit(2);
    };
    let client = McpClient::start(ServerConfig {
        executable: exe.into(),
        store: store.into(),
        import_root: root.into(),
        jobs: None,
        debug: None,
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let arguments = serde_json::from_str(arguments).expect("arguments must be JSON");
    match client.call_tool(tool, arguments, Duration::from_secs(900)) {
        Ok(value) => println!("{}", serde_json::to_string_pretty(&value).unwrap()),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}
