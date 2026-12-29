// theme-lint: 0
//! A raw firmware image: inspected for the Open Firmware Image dialog on an
//! engine of the dialog's own, then selected as a view on the tab's.
//!
//! The view is stored under its own binary ID; the tab lists, decompiles
//! and analyzes that ID like any other binary.

use std::path::Path;
use std::sync::Arc;

use serde_json::{Value, json};

use super::{ServerSettings, Worker};
use crate::import_stage::StagedImport;
use crate::mcp::client::McpClient;
use crate::mcp::firmware::{self, Choice, Inspected};
use crate::mcp::session::valid_binary_id;
use crate::mcp::tools;

const SUPERSEDED: &str = "Request superseded";

/// What the dialog knows once the engine has read the image.
#[derive(Clone, Debug, PartialEq)]
pub struct Probe {
    /// The image as imported, for `select`.
    pub binary_id: String,
    pub inspected: Inspected,
    /// The engine takes ranges that hold code.
    pub takes_code: bool,
}

impl Worker {
    /// Stage `path`, start this worker's engine on it and inspect it.
    pub fn probe_firmware(
        &self,
        settings: &ServerSettings,
        path: &Path,
        current: &dyn Fn() -> bool,
    ) -> Result<Probe, String> {
        let (generation, previous) = self.begin_open();
        self.retire_server(previous);
        let stage = StagedImport::new(path, current)
            .map_err(|error| format!("Cannot stage {} ({error})", path.display()))?;
        let name = stage.name().to_owned();
        let digest = crate::tab::hex_digest(&stage.digest());
        let client = self
            .start_server(settings, stage, generation)?
            .ok_or(SUPERSEDED)?;
        let probe = client
            .tools()
            .map_err(|error| error.to_string())
            .and_then(|tools| {
                probe(&tools, &name, &digest, |tool, arguments| {
                    self.call_with_retry(&client, tool, arguments, None, current)
                })
            });
        if !current() {
            return Err(SUPERSEDED.into());
        }
        probe
    }

    /// Make the view of `binary_id` that `choice` asks for; returns its ID.
    pub fn select_firmware(
        &self,
        binary_id: &str,
        choice: &Choice,
        current: &dyn Fn() -> bool,
    ) -> Result<String, String> {
        let reply = self.call(firmware::TOOL, choice.select(binary_id), current)?;
        firmware::selected(&reply)
    }

    /// Import the staged file `name` on a tab's engine and select its view.
    pub(super) fn firmware_view(
        &self,
        client: &Arc<McpClient>,
        name: &str,
        digest: &str,
        choice: &Choice,
        current: &dyn Fn() -> bool,
    ) -> Result<String, String> {
        view(name, digest, choice, |tool, arguments| {
            self.call_with_retry(client, tool, arguments, None, current)
        })
    }
}

/// Import the staged file `name`; the engine must have read the bytes the
/// app staged (`digest`).
fn import(
    name: &str,
    digest: &str,
    call: &impl Fn(&str, Value) -> Result<Value, String>,
) -> Result<String, String> {
    let reply = call("import_artifact", json!({"path": name}))?;
    let id = reply["binary_id"]
        .as_str()
        .filter(|id| valid_binary_id(id))
        .ok_or_else(|| tools::reply_message(&reply, "The engine did not import the file."))?;
    if id != digest {
        return Err("The engine read a different file than the app staged.".into());
    }
    Ok(id.to_owned())
}

fn probe(
    tools: &Value,
    name: &str,
    digest: &str,
    call: impl Fn(&str, Value) -> Result<Value, String>,
) -> Result<Probe, String> {
    let takes_code =
        firmware::takes_code(tools).ok_or("This engine does not open raw firmware images.")?;
    let binary_id = import(name, digest, &call)?;
    let inspected = Inspected::parse(&call(firmware::TOOL, firmware::inspect(&binary_id))?)?;
    Ok(Probe {
        binary_id,
        inspected,
        takes_code,
    })
}

fn view(
    name: &str,
    digest: &str,
    choice: &Choice,
    call: impl Fn(&str, Value) -> Result<Value, String>,
) -> Result<String, String> {
    let id = import(name, digest, &call)?;
    firmware::selected(&call(firmware::TOOL, choice.select(&id))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn recorded(name: &str) -> Value {
        let path = format!(
            "{}/tests/fixtures/firmware/{name}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// The SHA-256 of `a32.raw`.
    const DIGEST: &str = "d210be064f3b145b127c210030f990e5a8171aab190488b15b0ba2cf2da4ed03";

    fn engine(tool: &str, arguments: &Value) -> Result<Value, String> {
        Ok(match (tool, arguments["operation"].as_str()) {
            ("import_artifact", _) => {
                assert_eq!(arguments["path"], "input");
                json!({"status": "complete", "binary_id": DIGEST})
            }
            (firmware::TOOL, Some("inspect")) => recorded("inspect-unknown"),
            (firmware::TOOL, Some("select")) if arguments["arch"] == "arm" => {
                recorded("select-arm")
            }
            (firmware::TOOL, Some("select")) => recorded("select-failed"),
            other => panic!("not expected: {other:?}"),
        })
    }

    #[test]
    fn the_dialog_offers_code_ranges_only_where_the_engine_takes_them() {
        for (tools, takes_code) in [("tools-0.2.7", false), ("tools-code", true)] {
            let probe = probe(&recorded(tools), "input", DIGEST, |tool, arguments| {
                engine(tool, &arguments)
            })
            .unwrap();
            assert_eq!(probe.takes_code, takes_code);
            assert_eq!(probe.binary_id, DIGEST);
            assert_eq!(probe.inspected.arch, None);
        }
        // An engine without the tool is not asked further.
        let error = probe(&json!({"tools": []}), "input", DIGEST, |_, _| panic!());
        assert!(error.unwrap_err().contains("does not open raw firmware"));
    }

    #[test]
    fn a_tab_imports_and_selects_what_was_chosen() {
        let calls = RefCell::new(Vec::new());
        let call = |tool: &str, arguments: Value| {
            let reply = engine(tool, &arguments);
            calls.borrow_mut().push((tool.to_owned(), arguments));
            reply
        };
        let choice = Choice::typed(Some("arm"), "0x8000", "");
        let id = view("input", DIGEST, &choice, call).unwrap();
        assert_eq!(
            id,
            recorded("select-arm")["binary_id"].as_str().unwrap(),
            "the view's ID, not the file's"
        );
        let calls = calls.into_inner();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[1].1,
            json!({"operation": "select", "binary_id": DIGEST, "arch": "arm", "base": "0x8000"})
        );
        let refused = view(
            "input",
            DIGEST,
            &Choice::typed(Some("m68k"), "", ""),
            |tool, arguments| engine(tool, &arguments),
        );
        assert!(refused.unwrap_err().starts_with("--arch m68k needs --base"));
        let swapped = view("input", &"0".repeat(64), &choice, |tool, arguments| {
            engine(tool, &arguments)
        });
        assert!(swapped.unwrap_err().contains("different file"));
    }
}
