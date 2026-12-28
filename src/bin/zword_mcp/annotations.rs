//! Requests of the saved-annotation tools (batch 10, track annot). The
//! logic is in `zword::annotations::tools`.

use rmcp::schemars::{self, JsonSchema};
use serde::Deserialize;
use serde_json::Value;
use zword::annotations::{Source, tools::Writer};

use super::BinaryRef;

#[derive(Deserialize, JsonSchema)]

pub(crate) struct AnnotateRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// 1 to 4096 edits, applied together as one revision or not at all.
    /// Each edit is an object with `kind` and, by kind:
    /// function_name {address, value: name}; function_comment {address,
    /// value: text}; address_comment {address, value: text} (shown at the
    /// end of the pseudocode line of that instruction); global_name
    /// {address, value: name}; variable_name {address: the function,
    /// variable: the identifier the pseudocode prints such as v3 or
    /// stack_28, value: new name}; note {key, value: text}; tag {key}.
    /// Add `op: "remove"` (and no value) to delete an entry. Example:
    /// [{"kind":"function_name","address":"0x401000","value":"parse_header"},
    /// {"kind":"variable_name","address":"0x401000","variable":"v3","value":"length"}].
    pub edits: Vec<Value>,
    /// agent (default) or user: who states these annotations. A label the
    /// caller chooses; the server does not check it.
    pub by: Option<String>,
    /// Optional writer label (1 to 64 bytes).
    pub author: Option<String>,
    /// Apply only at this revision; otherwise status conflict.
    pub expected_revision: Option<u64>,
}

impl AnnotateRequest {
    pub fn writer(&self) -> anyhow::Result<Writer> {
        writer(self.by.as_deref(), &self.author, self.expected_revision)
    }
}

#[derive(Deserialize, JsonSchema)]
pub(crate) struct AutoNameRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// How many functions to examine (1 to 256).
    pub limit: Option<usize>,
    /// Apply the resulting edits with annotate (offline suggestions, or
    /// `edits` when given).
    pub apply: Option<bool>,
    /// Agent-refined edits applied instead of the offline suggestions when
    /// `apply` is true. Same format as `annotate`'s `edits`.
    pub edits: Option<Vec<Value>>,
    /// agent (default) or user: who states the applied annotations.
    pub by: Option<String>,
    /// Optional writer label (1 to 64 bytes).
    pub author: Option<String>,
    /// Apply only at this revision; otherwise status conflict.
    pub expected_revision: Option<u64>,
}

impl AutoNameRequest {
    pub fn writer(&self) -> anyhow::Result<Writer> {
        writer(self.by.as_deref(), &self.author, self.expected_revision)
    }
}

#[derive(Deserialize, JsonSchema)]

pub(crate) struct DefineFunctionRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// 1 to 4096 function starts, each {"address": "0x...", "name": "..."}
    /// (name optional) or an address string. On ARM32, bit 0 of the address
    /// selects a Thumb start. Example:
    /// [{"address":"0xfffffff00814bfe0","name":"_thread_block"},"0x401000"].
    pub functions: Vec<Value>,
    /// true deletes the definitions of the listed starts instead.
    #[serde(default)]
    pub remove: bool,
    /// agent (default) or user: who states these starts.
    pub by: Option<String>,
    /// Optional writer label (1 to 64 bytes).
    pub author: Option<String>,
    /// Apply only at this annotation revision; otherwise status conflict.
    pub expected_revision: Option<u64>,
}

impl DefineFunctionRequest {
    pub fn writer(&self) -> anyhow::Result<Writer> {
        writer(self.by.as_deref(), &self.author, self.expected_revision)
    }

    /// The entries, bounded before any is read.
    pub fn requests(&self) -> anyhow::Result<Vec<zword::function_definitions::Requested>> {
        use zword::function_definitions::{MAX_BATCH, requested_of_json};
        anyhow::ensure!(
            (1..=MAX_BATCH).contains(&self.functions.len()),
            "functions must hold 1 to {MAX_BATCH} entries"
        );
        self.functions
            .iter()
            .enumerate()
            .map(|(index, row)| {
                requested_of_json(row)
                    .map_err(|error| anyhow::anyhow!("functions[{index}]: {error}"))
            })
            .collect()
    }
}

fn writer(
    by: Option<&str>,
    author: &Option<String>,
    expected: Option<u64>,
) -> anyhow::Result<Writer> {
    Ok(Writer {
        by: by.map(str::parse).transpose()?.unwrap_or(Source::Agent),
        author: author.clone(),
        expected_revision: expected,
    })
}

#[derive(Deserialize, JsonSchema)]

pub(crate) struct ListAnnotationsRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// Only this kind.
    pub kind: Option<String>,
    /// Text in the key or value, any case.
    pub query: Option<String>,
    /// Only this address (hex), with its function's variables.
    pub address: Option<String>,
    /// Only this key.
    pub key: Option<String>,
    /// Only keys starting with this text, case-sensitive (e.g. bookmark.).
    pub key_prefix: Option<String>,
    /// History of one entry (kind and address or key).
    #[serde(default)]
    pub history: bool,
    /// History: the previous next_before.
    pub before: Option<u64>,
    /// Zero-based offset among matching entries. Use the previous next_offset.
    pub offset: Option<usize>,
    /// Entries per page, from 1 to 256. Defaults to 64.
    pub limit: Option<usize>,
    /// brief (default) cuts values at 512 bytes; full does not.
    pub detail: Option<String>,
}

#[derive(Deserialize, JsonSchema)]

pub(crate) struct ExportAnnotationsRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// The previous next_offset.
    pub offset: Option<usize>,
    /// When paging: the first page's revision.
    pub revision: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]

pub(crate) struct ImportAnnotationsRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// A document returned by export_annotations. For a PlayStation Vita
    /// module, also the text of a VitaSDK NID database (YAML) as a string.
    pub document: Value,
    /// merge (default) or replace.
    pub mode: Option<String>,
    /// Accept another binary's document; addresses are kept.
    #[serde(default)]
    pub allow_other_binary: bool,
    /// agent (default) or user, for entries without one.
    pub by: Option<String>,
    /// Optional writer label.
    pub author: Option<String>,
    /// Apply only at this revision.
    pub expected_revision: Option<u64>,
}

impl ImportAnnotationsRequest {
    pub fn writer(&self) -> anyhow::Result<Writer> {
        writer(self.by.as_deref(), &self.author, self.expected_revision)
    }

    pub fn replace(&self) -> anyhow::Result<bool> {
        match self.mode.as_deref() {
            None | Some("merge") => Ok(false),
            Some("replace") => Ok(true),
            Some(other) => anyhow::bail!("mode must be merge or replace, not {other}"),
        }
    }
}
