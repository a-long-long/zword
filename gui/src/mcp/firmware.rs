// theme-lint: 0
//! `apple_firmware` for a raw firmware image: what `inspect` inferred, the
//! choices `select` takes, and the view it makes.
//!
//! A raw image declares neither its architecture nor its load address.
//! What the engine says of them is inferred and stays marked as such; what
//! the user types is passed on as typed.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::session::valid_binary_id;
use super::text;
use super::tools::reply_message;

pub const TOOL: &str = "apple_firmware";

/// The architectures `apple_firmware` takes for a raw image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arch {
    /// The engine's word.
    pub id: &'static str,
    pub label: &'static str,
}

pub const ARCHS: [Arch; 6] = [
    Arch {
        id: "aarch64",
        label: "ARM64 (aarch64)",
    },
    Arch {
        id: "arm",
        label: "ARM 32-bit (arm)",
    },
    Arch {
        id: "cortex-m",
        label: "ARM Cortex-M (cortex-m)",
    },
    Arch {
        id: "m68k",
        label: "Motorola 68000 (m68k)",
    },
    Arch {
        id: "m68020",
        label: "Motorola 68020 (m68020)",
    },
    Arch {
        id: "gba",
        label: "Game Boy Advance (gba)",
    },
];

/// How a file is opened as a firmware image. Empty parts are the engine's
/// to infer. Kept with the tab, so it opens the same way again.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Choice {
    /// One of [`ARCHS`].
    pub arch: Option<String>,
    /// The address of the file's first byte.
    pub base: Option<String>,
    /// Ranges that hold code, `0xSTART:0xEND`.
    pub code: Vec<String>,
}

impl Choice {
    /// The choice as typed: addresses are hexadecimal, with or without
    /// `0x`, as everywhere in the app (the engine reads bare digits as
    /// decimal). Other text goes to the engine as it is, which says what is
    /// wrong with it.
    pub fn typed(arch: Option<&str>, base: &str, code: &str) -> Self {
        Self {
            arch: arch.map(str::to_owned),
            base: Some(address(base)).filter(|base| !base.is_empty()),
            code: code
                .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
                .filter(|range| !range.is_empty())
                .map(|range| range.split(':').map(address).collect::<Vec<_>>().join(":"))
                .collect(),
        }
    }

    pub fn select(&self, binary_id: &str) -> Value {
        let mut arguments = json!({"operation": "select", "binary_id": binary_id});
        if let Some(arch) = &self.arch {
            arguments["arch"] = json!(arch);
        }
        if let Some(base) = &self.base {
            arguments["base"] = json!(base);
        }
        if !self.code.is_empty() {
            arguments["code"] = json!(self.code);
        }
        arguments
    }

    /// "arm, load base 0x8000", for the Log.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        parts.push(match &self.arch {
            Some(arch) => arch.clone(),
            None => "architecture inferred".to_owned(),
        });
        parts.push(match &self.base {
            Some(base) => format!("load base {base}"),
            None => "load base inferred".to_owned(),
        });
        if !self.code.is_empty() {
            parts.push(format!("code {}", self.code.join(" ")));
        }
        parts.join(", ")
    }
}

fn address(typed: &str) -> String {
    let typed = typed.trim();
    let digits = typed.replace('_', "");
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        format!("0x{digits}")
    } else {
        typed.to_owned()
    }
}

pub fn inspect(binary_id: &str) -> Value {
    json!({"operation": "inspect", "binary_id": binary_id})
}

/// Whether a `tools/list` reply has `apple_firmware`, and its `code`
/// argument (executable ranges), which older engines lack.
pub fn takes_code(tools: &Value) -> Option<bool> {
    let tool = tools["tools"]
        .as_array()?
        .iter()
        .find(|tool| tool["name"] == TOOL)?;
    Some(tool["inputSchema"]["properties"]["code"].is_object())
}

/// What `inspect` said about an image: rows of a label and its value, all
/// inferred by the engine.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Inspected {
    /// What the image was taken for ("raw code"); `None` when no supported
    /// format matches.
    pub kind: Option<String>,
    pub arch: Option<String>,
    pub base: Option<u64>,
    /// "high", "medium" or "low".
    pub confidence: Option<String>,
    /// What the base rests on, one line each.
    pub evidence: Vec<String>,
    /// The engine's own remarks.
    pub notes: Vec<String>,
    /// An Intel HEX, S-record or UF2 file: observed, as are its addresses.
    pub file_format: Option<String>,
}

impl Inspected {
    /// Read an `inspect` reply. A reply without an answer (an encrypted or
    /// broken container) is an error in the engine's words.
    pub fn parse(reply: &Value) -> Result<Self, String> {
        let mut read = Self::default();
        let note = |value: &Value| value.as_str().map(text::label);
        let file = &reply["firmware_file"];
        if file.is_object() {
            read.file_format = match file["format"].as_str() {
                Some("intel_hex") => Some("Intel HEX".to_owned()),
                Some("s_record") => Some("Motorola S-record".to_owned()),
                Some("uf2") => Some("UF2".to_owned()),
                other => other.map(|format| text::label(&words(format))),
            };
            read.arch = note(&reply["processor"]["architecture"]);
            read.notes.extend(note(&reply["processor"]["evidence"]));
            if let Some(first) = file["images"][0]["ranges"][0]["address"].as_u64() {
                read.notes.push(format!(
                    "The file states its addresses, which begin at {first:#x}. Leave the load \
                     base empty."
                ));
            }
            read.notes.extend(note(&reply["note"]));
            return Ok(read);
        }
        if reply["payload_kind"] == "unknown" {
            read.notes.extend(note(&reply["note"]));
            return Ok(read);
        }
        let part = ["iboot", "cortex_m", "m68k", "gba"]
            .into_iter()
            .find(|part| reply[part].is_object());
        let Some(part) = part else {
            return Err(note(&reply["reason"]).unwrap_or_else(|| {
                reply_message(reply, "This file is not a raw firmware image.")
            }));
        };
        let report = &reply[part];
        read.kind = Some(match part {
            "gba" => "Game Boy Advance ROM".to_owned(),
            "iboot" if reply["payload_kind"] == "raw_code" => "raw code".to_owned(),
            _ => reply["payload_kind"]
                .as_str()
                .map_or_else(|| part.to_owned(), |kind| text::label(&words(kind))),
        });
        read.arch = match part {
            "gba" => Some("gba".to_owned()),
            "cortex_m" => Some("cortex-m".to_owned()),
            _ => note(&report["architecture"]),
        };
        let base = &report["base"];
        if base.is_object() {
            // `state` is unknown when there is no base; one the user gave
            // is not the engine's inference.
            if base["state"] == "inferred" {
                read.base = base["base"].as_u64();
                read.confidence = note(&base["confidence"]);
                read.evidence = base["evidence"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(evidence)
                    .collect();
            }
        } else if report["base_state"] != "user_supplied" {
            read.base = base.as_u64();
        }
        read.notes.extend(note(&report["note"]));
        read.notes.extend(
            report["notes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(note),
        );
        Ok(read)
    }
}

/// `self_relocation_compare` → "self relocation compare".
fn words(id: &str) -> String {
    id.replace('_', " ")
}

/// One piece of evidence: its kind, then its numbers as the engine names
/// them ("string pointer vote: runner up votes 1, votes 5").
fn evidence(value: &Value) -> Option<String> {
    let kind = value["kind"].as_str()?;
    let facts: Vec<String> = value
        .as_object()?
        .iter()
        .filter(|(key, _)| *key != "kind")
        .filter_map(|(key, value)| {
            let value = match value.as_u64() {
                Some(n) if key.ends_with("offset") || key == "value" => format!("{n:#x}"),
                Some(n) => n.to_string(),
                None => value.as_str()?.to_owned(),
            };
            Some(format!("{} {value}", words(key)))
        })
        .collect();
    let kind = crate::theme::text::sentence_case(&words(kind));
    Some(text::label(&if facts.is_empty() {
        kind
    } else {
        format!("{kind}: {}", facts.join(", "))
    }))
}

/// The ID of the view a `select` reply made, or its error in the engine's
/// words.
pub fn selected(reply: &Value) -> Result<String, String> {
    if reply["status"] != "complete" {
        return Err(reply["reason"].as_str().map_or_else(
            || reply_message(reply, "The engine made no view of this image."),
            text::label,
        ));
    }
    reply["binary_id"]
        .as_str()
        .filter(|id| valid_binary_id(id))
        .map(str::to_owned)
        .ok_or_else(|| "The engine did not name the view it made.".to_owned())
}

/// Whether `error`, from opening a file, means that the engine does not
/// know its format, or needs a choice for it: then it may be a raw image, or
/// a firmware file with addresses.
pub fn unknown_format(error: &str) -> bool {
    error.contains("unrecognized input format")
        || error.contains("map it with CLI firmware select <file>")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recorded(name: &str) -> Value {
        let path = format!(
            "{}/tests/fixtures/firmware/{name}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn an_inferred_base_comes_with_its_confidence_and_evidence() {
        let read = Inspected::parse(&recorded("inspect-raw-code")).unwrap();
        assert_eq!(read.kind.as_deref(), Some("raw code"));
        assert_eq!(read.arch.as_deref(), Some("aarch64"));
        assert_eq!(read.base, Some(0x1_8001_c000));
        assert_eq!(read.confidence.as_deref(), Some("high"));
        assert_eq!(read.evidence.len(), 3);
        assert_eq!(
            read.evidence[1],
            "String pointer vote: runner up votes 1, votes 5"
        );
        assert!(read.evidence[0].contains("literal offset 0x800"));
        assert!(read.notes[0].starts_with("No iBoot-family banner"));
    }

    #[test]
    fn an_unknown_image_is_an_answer_without_inference() {
        let read = Inspected::parse(&recorded("inspect-unknown")).unwrap();
        assert_eq!(
            read,
            Inspected {
                notes: vec!["The payload matches no supported firmware format.".into()],
                ..Default::default()
            }
        );
        let gba = Inspected::parse(&recorded("inspect-gba")).unwrap();
        assert_eq!(gba.kind.as_deref(), Some("Game Boy Advance ROM"));
        assert_eq!(gba.arch.as_deref(), Some("gba"));
        assert_eq!((gba.base, gba.confidence), (None, None));
    }

    #[test]
    fn an_encrypted_or_failed_image_is_refused_in_the_engines_words() {
        let encrypted = json!({"status": "encrypted", "container": "im4p", "reason": "no key"});
        assert_eq!(Inspected::parse(&encrypted).unwrap_err(), "no key");
        assert_eq!(
            Inspected::parse(&json!({"status": "failed", "message": "invalid base"})).unwrap_err(),
            "invalid base"
        );
        // A base that was given is not shown as inferred.
        let mut given = recorded("inspect-raw-code");
        given["iboot"]["base"]["state"] = json!("user_supplied");
        let read = Inspected::parse(&given).unwrap();
        assert_eq!((read.base, read.evidence.len()), (None, 0));
    }

    #[test]
    fn a_view_has_its_own_id_and_a_refusal_its_words() {
        assert_eq!(
            selected(&recorded("select-arm")).unwrap(),
            "afe9ac4778b8f51bb196ba9755be578eedc2f519be38003e883493af41d4aed8"
        );
        assert!(selected(&recorded("select-cortex-m")).is_ok());
        assert_eq!(
            selected(&recorded("select-failed")).unwrap_err(),
            "--arch m68k needs --base (the address of the file's first byte)"
        );
        assert!(selected(&json!({"status": "complete", "binary_id": "x"})).is_err());
    }

    #[test]
    fn the_code_argument_is_offered_only_by_an_engine_that_has_it() {
        assert_eq!(takes_code(&recorded("tools-0.2.7")), Some(false));
        assert_eq!(takes_code(&recorded("tools-code")), Some(true));
        assert_eq!(takes_code(&json!({"tools": []})), None);
    }

    #[test]
    fn typed_addresses_are_hexadecimal() {
        let choice = Choice::typed(Some("arm"), " 8000 ", "8000:80f0, 0x9000:0x9100");
        assert_eq!(
            choice.select("id"),
            json!({"operation": "select", "binary_id": "id", "arch": "arm", "base": "0x8000",
                   "code": ["0x8000:0x80f0", "0x9000:0x9100"]})
        );
        assert_eq!(
            choice.describe(),
            "arm, load base 0x8000, code 0x8000:0x80f0 0x9000:0x9100"
        );
        // Nothing typed: the engine infers; what is no address goes as is.
        assert_eq!(
            Choice::typed(None, "", " ").select("id"),
            json!({"operation": "select", "binary_id": "id"})
        );
        assert_eq!(
            Choice::typed(None, "here", "").base.as_deref(),
            Some("here")
        );
    }

    #[test]
    fn only_an_unknown_format_offers_the_firmware_dialog() {
        assert!(unknown_format(
            "list_functions: Native analysis needs an ELF, PE, or Mach-O image or a view of one: \
             unrecognized input format: it has no ELF, PE, Mach-O"
        ));
        assert!(unknown_format(
            "list_functions: Native analysis needs an ELF, PE, or Mach-O image or a view of one: \
             this is an Intel HEX file: pass its path instead of its binary ID, or map it with CLI \
             firmware select <file> (MCP apple_firmware with operation select)"
        ));
        assert!(!unknown_format("list_functions: the file is encrypted"));
    }

    #[test]
    fn a_file_with_addresses_shows_what_it_states() {
        let mut reply = json!({
            "status": "complete",
            "payload_kind": "cortex_m",
            "firmware_file": {
                "format": "intel_hex",
                "images": [{"ranges": [{"address": 0x0800_0000, "end": 0x0800_0010, "size": 16}]}],
            },
            "processor": {
                "architecture": "cortex-m",
                "basis": "inferred",
                "evidence": "vector table at 0x8000000",
            },
        });
        let read = Inspected::parse(&reply).unwrap();
        assert_eq!(read.file_format.as_deref(), Some("Intel HEX"));
        assert_eq!(read.arch.as_deref(), Some("cortex-m"));
        assert_eq!((read.kind, read.base), (None, None));
        assert_eq!(read.notes[0], "vector table at 0x8000000");
        assert!(read.notes[1].contains("begin at 0x8000000"));
        reply["payload_kind"] = json!("unknown");
        reply["note"] = json!("it does not name its processor");
        reply.as_object_mut().unwrap().remove("processor");
        let read = Inspected::parse(&reply).unwrap();
        assert_eq!(read.arch, None);
        assert_eq!(read.notes[1], "it does not name its processor");
    }
}
