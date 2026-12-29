// theme-lint: 0
//! Typed requests and replies for `emulate_function` and `emulate_until`:
//! run a function in zword's lifted emulator and read the stop, the calls
//! made and the memory written.

use serde_json::{Value, json};

use super::tools::{BinaryRef, Status, hex, parse_address};

/// Arguments for one emulation run: `emulate_function`, or `emulate_until`
/// when `until` names an address to stop at.
#[derive(Debug, Clone, PartialEq)]
pub struct Emulate {
    pub binary: BinaryRef,
    /// A function name or address.
    pub function: String,
    /// Calling-convention arguments: integers or `str:`, `wstr:`, `hex:`,
    /// `buf:`.
    pub args: Vec<String>,
    /// Stop at this static address (hex); selects `emulate_until`.
    pub until: Option<String>,
    /// Which hit of `until` to stop at (1 by default).
    pub hit: u64,
    /// Views `ADDR:LEN` read when the run stops at `until`.
    pub show: Vec<String>,
    /// Instruction limit (at most 50,000,000).
    pub max_instructions: Option<u64>,
}

impl Emulate {
    pub fn tool(&self) -> &'static str {
        if self.until.is_some() {
            "emulate_until"
        } else {
            "emulate_function"
        }
    }

    pub fn arguments(&self) -> Value {
        let mut args = json!({
            "function": self.function,
            "detail": "full",
        });
        self.binary.insert(&mut args);
        if !self.args.is_empty() {
            args["args"] = json!(self.args);
        }
        if let Some(until) = &self.until {
            args["until"] = json!(until);
            args["hit"] = json!(self.hit);
            args["show"] = json!(self.show);
        }
        if let Some(max) = self.max_instructions {
            args["max_instructions"] = json!(max);
        }
        args
    }

    /// One run's report from the tool's reply.
    pub fn parse(reply: &Value) -> EmulateReport {
        EmulateReport::parse(reply)
    }
}

/// One call the emulation made (or stopped at).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmulateCall {
    pub at: Option<u64>,
    pub target: Option<u64>,
    pub name: String,
    pub kind: String,
    pub depth: u32,
    pub returned: Option<u64>,
}

impl EmulateCall {
    fn parse(v: &Value) -> Self {
        Self {
            at: parse_address(&v["at"]),
            target: parse_address(&v["target"]),
            name: v["name"].as_str().unwrap_or_default().to_owned(),
            kind: v["kind"].as_str().unwrap_or_default().to_owned(),
            depth: v["depth"].as_u64().unwrap_or_default() as u32,
            returned: parse_address(&v["returned"]),
        }
    }

    /// The target's name, or its address when it has no name.
    pub fn label(&self) -> String {
        if !self.name.is_empty() {
            self.name.clone()
        } else if let Some(target) = self.target {
            hex(target)
        } else {
            "?".into()
        }
    }
}

/// One written memory range from an emulation run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmulateBytes {
    pub address: Option<u64>,
    pub length: u64,
    pub region: String,
    pub bytes: String,
    pub text: Option<String>,
    pub truncated: bool,
}

impl EmulateBytes {
    fn parse(v: &Value) -> Self {
        Self {
            address: parse_address(&v["address"]),
            length: v["length"].as_u64().unwrap_or_default(),
            region: v["region"].as_str().unwrap_or_default().to_owned(),
            bytes: v["bytes"].as_str().unwrap_or_default().to_owned(),
            text: v["text"].as_str().map(str::to_owned),
            truncated: v["truncated"].as_bool().unwrap_or(false),
        }
    }
}

/// One emulation run's report (`emulate_function` / `emulate_until`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EmulateReport {
    pub status: Status,
    pub function_address: Option<u64>,
    pub function_name: String,
    pub function_indexed: bool,
    pub stop_reason: String,
    pub stop_at: Option<u64>,
    /// Other stop fields (`target`, `name`, instruction text, ...).
    pub stop_detail: String,
    pub instructions: u64,
    pub returned: Option<u64>,
    pub returned_text: Option<String>,
    pub calls: Vec<EmulateCall>,
    pub calls_total: u64,
    pub memory: Vec<EmulateBytes>,
    pub memory_total: u64,
    pub memory_bytes_written: u64,
    pub registers: Vec<(String, String)>,
    pub assumptions: Vec<String>,
    pub partial_reasons: Vec<String>,
    pub message: String,
}

impl EmulateReport {
    pub fn parse(v: &Value) -> Self {
        let stop = &v["stop"];
        let mut detail = Vec::new();
        if let Some(fields) = stop.as_object() {
            for (key, value) in fields {
                if key == "reason" || key == "at" {
                    continue;
                }
                let text = match value {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                detail.push(format!("{key} {text}"));
            }
        }
        let returned = &v["return"];
        let returned_value =
            parse_address(&returned["rax"]).or_else(|| parse_address(&returned["x0"]));
        let calls = v["calls"]["rows"]
            .as_array()
            .map(|rows| rows.iter().map(EmulateCall::parse).collect())
            .unwrap_or_default();
        let memory = v["memory_written"]["ranges"]
            .as_array()
            .map(|rows| rows.iter().map(EmulateBytes::parse).collect())
            .unwrap_or_default();
        let registers = v["registers"]
            .as_object()
            .map(|map| {
                map.iter()
                    .map(|(name, value)| {
                        let text = match value {
                            Value::String(text) => text.clone(),
                            other => other.to_string(),
                        };
                        (name.clone(), text)
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            status: Status::parse(&v["status"]),
            function_address: parse_address(&v["function"]["address"]),
            function_name: v["function"]["name"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            function_indexed: v["function"]["indexed_start"].as_bool().unwrap_or(false),
            stop_reason: stop["reason"].as_str().unwrap_or_default().to_owned(),
            stop_at: parse_address(&stop["at"]),
            stop_detail: detail.join(" · "),
            instructions: v["instructions"].as_u64().unwrap_or_default(),
            returned: returned_value,
            returned_text: returned["points_to"].as_str().map(str::to_owned),
            calls,
            calls_total: v["calls"]["total"].as_u64().unwrap_or_default(),
            memory,
            memory_total: v["memory_written"]["total_ranges"]
                .as_u64()
                .unwrap_or_default(),
            memory_bytes_written: v["memory_written"]["bytes_written"]
                .as_u64()
                .unwrap_or_default(),
            registers,
            assumptions: string_list(&v["assumptions"]),
            partial_reasons: string_list(&v["partial_reasons"]),
            message: v["message"].as_str().unwrap_or_default().to_owned(),
        }
    }
}

fn string_list(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn function_and_until_requests_build_their_own_tools() {
        let function = Emulate {
            binary: BinaryRef::BinaryId("b1".into()),
            function: "decode".into(),
            args: vec!["str:abc".into(), "0x10".into()],
            until: None,
            hit: 1,
            show: Vec::new(),
            max_instructions: Some(1000),
        };
        assert_eq!(function.tool(), "emulate_function");
        let args = function.arguments();
        assert_eq!(args["function"], "decode");
        assert_eq!(args["args"], json!(["str:abc", "0x10"]));
        assert_eq!(args["max_instructions"], 1000);
        assert_eq!(args["detail"], "full");
        assert!(args.get("until").is_none());

        let until = Emulate {
            binary: BinaryRef::BinaryId("b1".into()),
            function: "decode".into(),
            args: Vec::new(),
            until: Some("0x401000".into()),
            hit: 2,
            show: vec!["arg:0:16".into()],
            max_instructions: None,
        };
        assert_eq!(until.tool(), "emulate_until");
        let args = until.arguments();
        assert_eq!(args["until"], "0x401000");
        assert_eq!(args["hit"], 2);
        assert_eq!(args["show"], json!(["arg:0:16"]));
        assert!(args.get("args").is_none());
    }

    #[test]
    fn a_report_parses_the_stop_calls_and_memory() {
        let reply = json!({
            "status": "complete",
            "function": {"address": "0x401000", "name": "decode", "indexed_start": true},
            "stop": {"reason": "returned", "at": "0x401020"},
            "instructions": 42,
            "return": {"rax": "0x2a", "signed": 42, "points_to": "hello"},
            "calls": {
                "total": 1,
                "rows": [
                    {"at": "0x401010", "target": "0x402000", "name": "strlen",
                     "kind": "builtin", "depth": 1, "returned": "0x5"}
                ]
            },
            "memory_written": {
                "ranges": [
                    {"address": "0x500000", "length": 4, "region": "heap",
                     "bytes": "68 65 6c 6c", "text": "hell"}
                ],
                "total_ranges": 1,
                "bytes_written": 4
            },
            "assumptions": ["x86-64 SysV"],
            "partial_reasons": []
        });
        let report = Emulate::parse(&reply);
        assert_eq!(report.status, Status::Complete);
        assert_eq!(report.function_address, Some(0x401000));
        assert_eq!(report.function_name, "decode");
        assert_eq!(report.stop_reason, "returned");
        assert_eq!(report.stop_at, Some(0x401020));
        assert_eq!(report.instructions, 42);
        assert_eq!(report.returned, Some(0x2a));
        assert_eq!(report.returned_text.as_deref(), Some("hello"));
        assert_eq!(report.calls.len(), 1);
        assert_eq!(report.calls[0].label(), "strlen");
        assert_eq!(report.calls[0].returned, Some(5));
        assert_eq!(report.memory.len(), 1);
        assert_eq!(report.memory[0].text.as_deref(), Some("hell"));
        assert_eq!(report.memory_bytes_written, 4);
        assert_eq!(report.assumptions, ["x86-64 SysV"]);
    }

    #[test]
    fn a_failed_run_keeps_its_message() {
        let reply = json!({
            "status": "not_found",
            "message": "The name is not a function with code in this image.",
        });
        let report = EmulateReport::parse(&reply);
        assert_eq!(report.status, Status::NotFound);
        assert!(report.message.contains("not a function"));
        assert!(report.calls.is_empty());
    }
}
