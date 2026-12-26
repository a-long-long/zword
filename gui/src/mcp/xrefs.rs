// theme-lint: 0
//! Typed requests and replies for cross-references and the string table.
//!
//! - `xrefs` lists every site that refers to a function, import, global or
//!   string, with its kind and containing function, paged by `next_offset`.
//!   The rows are inferred from a bounded linear decode, so an empty answer
//!   is inconclusive; the reply says so and the view repeats it.
//! - `search_strings` pages the binary's string index, 256 rows a page.
//! - A string's users come from `xrefs` on its address (one row is enough
//!   to count them and, when there is one, to jump to it).
//! - `instructions_at` gives the instruction at a site for a row preview.

use serde_json::{Value, json};

use super::tools::{InstructionPage, Status, hex, parse_address, partial_reasons, reply_message};

/// Rows a page: the engine's largest page for both tools.
pub const PAGE: usize = 256;

/// What cross-references are asked for: an exact address (a function
/// entry, a global, a string) or a name (a function, import or symbol).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum XrefTarget {
    Address(u64),
    Name(String),
}

impl XrefTarget {
    /// The target as the header shows it: `0x…` or the name.
    pub fn label(&self) -> String {
        match self {
            XrefTarget::Address(address) => hex(*address),
            XrefTarget::Name(name) => name.clone(),
        }
    }

    pub fn address(&self) -> Option<u64> {
        match self {
            XrefTarget::Address(address) => Some(*address),
            XrefTarget::Name(_) => None,
        }
    }

    /// The arguments of one `xrefs` page. `full` detail adds each row's
    /// target and size, the note and the data words that hold an address.
    pub fn arguments(&self, binary_id: &str, offset: usize, limit: usize) -> Value {
        let mut arguments = json!({
            "binary_id": binary_id,
            "offset": offset,
            "limit": limit.clamp(1, PAGE),
            "detail": "full",
        });
        match self {
            XrefTarget::Address(address) => arguments["address"] = json!(hex(*address)),
            XrefTarget::Name(name) => arguments["name"] = json!(name),
        }
        arguments
    }
}

/// The kind of a reference, from the engine's `kind`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum XrefKind {
    Call,
    Jump,
    /// A conditional branch that leaves the function.
    Branch,
    /// An entry of a jump table.
    Table,
    /// A call or jump through an import slot.
    ImportCall,
    ImportJump,
    /// The address is taken (adr/adrp+add, lea): an offset.
    Offset,
    Read,
    Write,
    ReadWrite,
    /// An Objective-C message send of the method's selector.
    Message,
    /// A data word that holds the address (a pointer in a table).
    Pointer,
    Other(String),
}

impl XrefKind {
    pub fn parse(kind: &str) -> Self {
        match kind {
            "call" => Self::Call,
            "jump" | "tail_jump" => Self::Jump,
            "conditional_branch" => Self::Branch,
            "jump_table" => Self::Table,
            "import_call" | "call_through_slot" => Self::ImportCall,
            "import_jump" | "jump_through_slot" => Self::ImportJump,
            "data_address" => Self::Offset,
            "data_read" => Self::Read,
            "data_write" => Self::Write,
            "data_read_write" => Self::ReadWrite,
            "objc_message_send" | "message_send" => Self::Message,
            "data_word" | "pointer" => Self::Pointer,
            other => Self::Other(super::text::label(other)),
        }
    }

    /// The short word in the Kind column.
    pub fn label(&self) -> String {
        match self {
            Self::Call | Self::ImportCall => "call".into(),
            Self::Jump | Self::ImportJump => "jump".into(),
            Self::Branch => "branch".into(),
            Self::Table => "table".into(),
            Self::Offset => "offset".into(),
            Self::Read => "read".into(),
            Self::Write => "write".into(),
            Self::ReadWrite => "read/write".into(),
            Self::Message => "message".into(),
            Self::Pointer => "pointer".into(),
            Self::Other(kind) => kind.replace('_', " "),
        }
    }

    /// What the kind means, for the Kind cell's tooltip.
    pub fn describe(&self) -> &'static str {
        match self {
            Self::Call => "A direct call",
            Self::Jump => "A direct jump (a tail call when it leaves the function)",
            Self::Branch => "A conditional branch that leaves the function",
            Self::Table => "An entry of a jump table",
            Self::ImportCall => "A call through an import slot",
            Self::ImportJump => "A jump through an import slot",
            Self::Offset => "The address is taken (adr, adrp+add, lea)",
            Self::Read => "A load from the address",
            Self::Write => "A store to the address",
            Self::ReadWrite => "A load and a store",
            Self::Message => "An Objective-C message send of this method's selector",
            Self::Pointer => "A data word holds the address",
            Self::Other(_) => "A reference",
        }
    }

    /// The site is an instruction (not a data word).
    pub fn is_code(&self) -> bool {
        !matches!(self, Self::Pointer)
    }
}

/// One reference: where it is, what kind, and the function that holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XrefRow {
    pub kind: XrefKind,
    /// The instruction (or data word) that refers to the target. Observed
    /// bytes; that they refer to it is inferred.
    pub site: Option<u64>,
    /// The address it refers to (an import's slot or thunk, or the target).
    pub target: Option<u64>,
    /// The function that holds the site (inferred).
    pub function: Option<u64>,
    /// A saved name of that function, or the engine's.
    pub function_name: Option<String>,
    /// The name is a saved annotation.
    pub annotated: bool,
    /// For a data word: its section and how it was found.
    pub section: Option<String>,
    pub evidence: Option<String>,
    pub confidence: Option<String>,
}

impl XrefRow {
    fn parse(row: &Value) -> Self {
        let function = &row["function"];
        let annotated = function["annotation"]["name"].as_str();
        Self {
            kind: XrefKind::parse(row["kind"].as_str().unwrap_or("reference")),
            site: parse_address(&row["source"]),
            target: parse_address(&row["target"]),
            function: parse_address(&function["address"]),
            function_name: annotated
                .or_else(|| function["name"].as_str())
                .map(super::text::label),
            annotated: annotated.is_some(),
            section: None,
            evidence: None,
            confidence: row["confidence"].as_str().map(super::text::label),
        }
    }

    /// A data word that holds the target (`data_references`).
    fn parse_data_word(row: &Value) -> Option<Self> {
        Some(Self {
            kind: XrefKind::Pointer,
            site: Some(parse_address(&row["address"])?),
            target: None,
            function: None,
            function_name: None,
            annotated: false,
            section: row["section"].as_str().map(super::text::label),
            evidence: row["evidence"].as_str().map(super::text::label),
            confidence: None,
        })
    }
}

/// One page of `xrefs`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct XrefPage {
    pub status: Status,
    pub rows: Vec<XrefRow>,
    /// References in all pages (instruction sites; data words are extra).
    pub total: Option<usize>,
    /// Counts by kind over all pages, in the engine's order of kinds.
    pub by_kind: Vec<(XrefKind, usize)>,
    pub next_offset: Option<usize>,
    /// The engine's word on what the rows mean (an empty answer is
    /// inconclusive, the index is partial).
    pub note: Option<String>,
    /// Why there is no answer (`not_found`, `unsupported`).
    pub message: Option<String>,
    /// The name the engine resolved the target to.
    pub subject: Option<String>,
    pub warnings: Vec<String>,
    /// The bound that stopped the reference index (`coverage.limit_hit`):
    /// the rows are limited. Also the first of `warnings`.
    pub limit_hit: Option<super::states::LimitHit>,
}

impl XrefPage {
    pub fn parse(reply: &Value) -> Result<Self, String> {
        let status = Status::parse(&reply["status"]);
        let Some(rows) = reply["references"].as_array() else {
            if matches!(status, Status::NotFound | Status::Unsupported) {
                return Ok(Self {
                    status,
                    message: Some(reply_message(reply, "The server found nothing to look up.")),
                    ..Self::default()
                });
            }
            return Err(reply_message(reply, "The server returned no references."));
        };
        let mut rows: Vec<XrefRow> = rows.iter().map(XrefRow::parse).collect();
        rows.extend(
            reply["data_references"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(XrefRow::parse_data_word),
        );
        let mut by_kind: Vec<(XrefKind, usize)> = reply["by_kind"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(kind, count)| {
                Some((
                    XrefKind::parse(kind),
                    usize::try_from(count.as_u64()?).ok()?,
                ))
            })
            .collect();
        by_kind.sort();
        if let Some(words) = reply["data_references_total"].as_u64().filter(|&n| n > 0) {
            by_kind.push((XrefKind::Pointer, words as usize));
        }
        let subject = &reply["subject"];
        let subject = subject["name"]
            .as_str()
            .or_else(|| subject["function"]["name"].as_str())
            .map(super::text::label);
        let limit_hit = super::states::LimitHit::parse(reply);
        let mut warnings: Vec<String> = limit_hit.iter().map(|hit| hit.describe()).collect();
        for reason in partial_reasons(reply) {
            if !warnings.contains(&reason) {
                warnings.push(reason);
            }
        }
        Ok(Self {
            status,
            rows,
            total: ordinal(&reply["total"]),
            by_kind,
            next_offset: ordinal(&reply["next_offset"]),
            note: reply["note"].as_str().map(super::text::label),
            message: reply["message"].as_str().map(super::text::label),
            subject,
            warnings,
            limit_hit,
        })
    }
}

/// The arguments of one page of the string table: 256 strings from
/// `offset`, matching `query` (any case) when there is one.
pub fn strings_arguments(binary_id: &str, query: &str, offset: usize) -> Value {
    let mut arguments = json!({
        "binary_id": binary_id,
        "offset": offset,
        "limit": PAGE,
        "ignore_case": true,
    });
    let query = query.trim();
    if !query.is_empty() {
        arguments["query"] = json!(query);
    }
    arguments
}

/// Who uses an address: how many references, and the first one (enough
/// to jump to the only user).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Users {
    pub total: usize,
    /// The first reference: its site and function.
    pub first: Option<(u64, Option<u64>)>,
    /// The engine's index is partial: zero is not evidence of none.
    pub partial: bool,
}

impl Users {
    /// One `xrefs` row is enough: the total counts the rest.
    pub fn arguments(binary_id: &str, address: u64) -> Value {
        json!({
            "binary_id": binary_id,
            "address": hex(address),
            "limit": 1,
        })
    }

    pub fn parse(reply: &Value) -> Result<Self, String> {
        let page = XrefPage::parse(reply)?;
        if let Some(message) = page.message.filter(|_| page.rows.is_empty()) {
            if page.status == Status::NotFound {
                return Ok(Self {
                    partial: true,
                    ..Self::default()
                });
            }
            return Err(message);
        }
        let code = page.rows.iter().find(|row| row.kind.is_code());
        Ok(Self {
            total: page.total.unwrap_or(page.rows.len()),
            first: code.and_then(|row| Some((row.site?, row.function))),
            partial: page.status != Status::Complete,
        })
    }

    /// The only user's site and function, when there is exactly one.
    pub fn single(&self) -> Option<(u64, Option<u64>)> {
        self.first.filter(|_| self.total == 1)
    }
}

/// The arguments for the one instruction at `site` (a row preview).
pub fn preview_arguments(binary_id: &str, site: u64) -> Value {
    json!({
        "binary_id": binary_id,
        "address": hex(site),
        "count": 1,
    })
}

/// The instruction text at the site, from `instructions_at`.
pub fn parse_preview(reply: &Value, site: u64) -> Result<String, String> {
    let page = InstructionPage::parse_linear(reply);
    page.instructions
        .into_iter()
        .find(|instruction| instruction.address == site)
        .map(|instruction| instruction.text)
        .ok_or_else(|| {
            page.message
                .unwrap_or_else(|| "No instruction decodes at this site.".into())
        })
}

fn ordinal(value: &Value) -> Option<usize> {
    usize::try_from(value.as_u64()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn fixture(name: &str) -> Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/xrefs")
            .join(name);
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn a_string_reference_names_its_site_and_function() {
        let page = XrefPage::parse(&fixture("xrefs-string.json")).unwrap();
        assert_eq!(page.status, Status::Partial);
        assert_eq!(page.total, Some(1));
        assert_eq!(page.next_offset, None);
        assert_eq!(page.by_kind, vec![(XrefKind::Offset, 1)]);
        let row = &page.rows[0];
        assert_eq!(row.kind, XrefKind::Offset);
        assert_eq!(row.kind.label(), "offset");
        assert_eq!(row.site, Some(0x1_0000_4308));
        assert_eq!(row.target, Some(0x1_0000_4e06));
        assert_eq!(row.function, Some(0x1_0000_42ec));
        assert!(page.note.is_some());
    }

    #[test]
    fn a_global_lists_its_readers_and_writers() {
        let page = XrefPage::parse(&fixture("xrefs-global.json")).unwrap();
        let kinds: Vec<String> = page.rows.iter().map(|row| row.kind.label()).collect();
        assert_eq!(kinds, ["write", "read"]);
        assert_eq!(
            page.by_kind,
            vec![(XrefKind::Read, 1), (XrefKind::Write, 1)]
        );
        assert_eq!(page.rows[0].function, Some(0x1_0000_0960));
        assert_eq!(page.rows[1].function, Some(0x1_0000_16e0));
    }

    #[test]
    fn pages_follow_next_offset_to_the_end() {
        let pages: Vec<XrefPage> = ["1", "2", "3"]
            .iter()
            .map(|n| XrefPage::parse(&fixture(&format!("xrefs-strcoll-page{n}.json"))).unwrap())
            .collect();
        assert_eq!(pages[0].next_offset, Some(4));
        assert_eq!(pages[1].next_offset, Some(8));
        assert_eq!(pages[2].next_offset, None);
        assert!(pages.iter().all(|page| page.total == Some(9)));
        let rows: usize = pages.iter().map(|page| page.rows.len()).sum();
        assert_eq!(rows, 9);
        assert_eq!(pages[0].subject.as_deref(), Some("_strcoll"));
        assert_eq!(
            pages[0].by_kind,
            vec![(XrefKind::Jump, 8), (XrefKind::Offset, 1)]
        );
    }

    #[test]
    fn an_empty_answer_keeps_the_engines_note() {
        let page = XrefPage::parse(&fixture("xrefs-none.json")).unwrap();
        assert!(page.rows.is_empty());
        assert_eq!(page.total, Some(0));
        assert!(
            page.note
                .as_deref()
                .is_some_and(|note| note.contains("not evidence"))
        );
    }

    #[test]
    fn an_unknown_name_is_an_answer_with_a_message() {
        let page = XrefPage::parse(&fixture("xrefs-unknown-name.json")).unwrap();
        assert_eq!(page.status, Status::NotFound);
        assert!(page.rows.is_empty());
        assert!(
            page.message
                .as_deref()
                .unwrap()
                .starts_with("No indexed name")
        );
        let failed = json!({"status": "failed", "message": "boom"});
        assert_eq!(XrefPage::parse(&failed).unwrap_err(), "boom");
    }

    #[test]
    fn kinds_have_short_labels() {
        for (wire, label) in [
            ("call", "call"),
            ("jump", "jump"),
            ("data_read", "read"),
            ("data_write", "write"),
            ("data_address", "offset"),
            ("data_read_write", "read/write"),
            ("conditional_branch", "branch"),
            ("jump_through_slot", "jump"),
            ("something_new", "something new"),
        ] {
            assert_eq!(XrefKind::parse(wire).label(), label, "{wire}");
        }
    }

    #[test]
    fn data_words_are_pointer_rows() {
        let reply = json!({
            "status": "complete",
            "references": [],
            "total": 0,
            "by_kind": {},
            "data_references_total": 2,
            "data_references": [
                {"address": "0x10000c010", "section": "__const", "evidence": "relocation"},
                {"address": "0x10000c018", "section": "__const", "evidence": "value_equality"}
            ]
        });
        let page = XrefPage::parse(&reply).unwrap();
        assert_eq!(page.rows.len(), 2);
        assert_eq!(page.rows[0].kind, XrefKind::Pointer);
        assert_eq!(page.rows[0].site, Some(0x1_0000_c010));
        assert_eq!(page.rows[0].section.as_deref(), Some("__const"));
        assert_eq!(page.by_kind, vec![(XrefKind::Pointer, 2)]);
    }

    #[test]
    fn users_count_and_name_the_only_one() {
        let users = Users::parse(&fixture("xrefs-string.json")).unwrap();
        assert_eq!(users.total, 1);
        assert_eq!(users.single(), Some((0x1_0000_4308, Some(0x1_0000_42ec))));
        assert!(users.partial);
        let many = Users::parse(&fixture("xrefs-global.json")).unwrap();
        assert_eq!(many.total, 2);
        assert_eq!(many.single(), None);
        let none = Users::parse(&fixture("xrefs-none.json")).unwrap();
        assert_eq!(none.total, 0);
        assert_eq!(none.single(), None);
    }

    #[test]
    fn arguments_name_the_target_and_page() {
        let arguments = XrefTarget::Address(0x1000).arguments("b", 256, 999);
        assert_eq!(arguments["address"], "0x1000");
        assert_eq!(arguments["offset"], 256);
        assert_eq!(arguments["limit"], PAGE);
        let arguments = XrefTarget::Name("strcoll".into()).arguments("b", 0, 4);
        assert_eq!(arguments["name"], "strcoll");
        assert!(arguments.get("address").is_none());
        let strings = strings_arguments("b", "  usage ", 512);
        assert_eq!(strings["query"], "usage");
        assert_eq!(strings["limit"], 256);
        assert_eq!(strings["offset"], 512);
        assert!(strings_arguments("b", " ", 0).get("query").is_none());
    }

    #[test]
    fn a_preview_is_the_instruction_at_the_site() {
        let reply = json!({
            "status": "complete",
            "instructions": [
                {"address": "0x100004308", "size": 4, "bytes": "00 00 00 90", "text": "adrp x0, 0x100004000"}
            ]
        });
        assert_eq!(
            parse_preview(&reply, 0x1_0000_4308).unwrap(),
            "adrp x0, 0x100004000"
        );
        assert!(parse_preview(&reply, 0x1_0000_430c).is_err());
    }
}
