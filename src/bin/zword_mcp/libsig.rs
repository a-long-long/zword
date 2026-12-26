//! Requests of the library signature tools (batch 10b, track libsig). The
//! logic is in `zword::libsig`.

use anyhow::{Result, bail};
use rmcp::schemars::{self, JsonSchema};
use serde::Deserialize;
use serde_json::{Value, json};
use zword::libsig::{ApplyOptions, DEFAULT_LIMIT, Listing, cli::parse_address};

use super::BinaryRef;

fn full(detail: Option<&str>) -> Result<bool> {
    match detail.unwrap_or("brief") {
        "brief" => Ok(false),
        "full" => Ok(true),
        other => bail!("detail is brief or full, not {other}"),
    }
}

#[derive(Deserialize, JsonSchema)]
pub(super) struct ApplySignaturesRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// Stored sets to use, by name (for example libc, libstdc++) or id (8
    /// or more hex digits). Default: every stored set for the binary's
    /// architecture and object format.
    pub sets: Option<Vec<String>>,
    /// When the store has no set for this architecture, first build sets
    /// from the static libraries installed on the server's machine.
    /// Default true.
    pub build_system_sets: Option<bool>,
    /// Remove this binary's library names instead (publishes an empty
    /// revision). Default false.
    #[serde(default)]
    pub clear: bool,
    /// Shown matches in the reply, 1 to 256. Default 32.
    pub limit: Option<usize>,
    /// Milliseconds of matching at most. Default 120000.
    pub time_limit_ms: Option<u64>,
    /// brief (default) or full.
    pub detail: Option<String>,
}

impl ApplySignaturesRequest {
    pub(super) fn options(&self) -> Result<(ApplyOptions, Value)> {
        let options = ApplyOptions {
            sets: self.sets.clone().unwrap_or_default(),
            set_files: Vec::new(),
            build_system: self.build_system_sets.unwrap_or(true),
            clear: self.clear,
            limit: self.limit.unwrap_or(DEFAULT_LIMIT),
            time_limit_ms: self.time_limit_ms,
            full: full(self.detail.as_deref())?,
        };
        if options.sets.len() > 256 {
            bail!("sets holds at most 256 names");
        }
        let arguments = json!({
            "sets": options.sets, "build_system_sets": options.build_system,
            "clear": options.clear, "limit": self.limit,
            "time_limit_ms": self.time_limit_ms, "detail": self.detail,
        });
        Ok((options, arguments))
    }
}

#[derive(Deserialize, JsonSchema)]
pub(super) struct SignatureMatchesRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// Row offset; pass next_offset to continue.
    pub offset: Option<usize>,
    /// Rows per page, 1 to 256. Default 32.
    pub limit: Option<usize>,
    /// matched, ambiguous or rejected.
    pub status: Option<String>,
    /// low, medium or high: rows of at least this confidence.
    pub min_confidence: Option<String>,
    /// Rows whose name, alias or candidate contains this text (any case).
    pub name_contains: Option<String>,
    /// Only the row of this function start, "0x...".
    pub address: Option<String>,
    /// Only the rows other answers show as library_match. Default false.
    #[serde(default)]
    pub shown_only: bool,
    /// brief (default) or full (adds set ids, solid bytes, length, score).
    pub detail: Option<String>,
}

impl SignatureMatchesRequest {
    pub(super) fn listing(&self) -> Result<(Listing, bool, Value)> {
        if let Some(status) = &self.status
            && !matches!(status.as_str(), "matched" | "ambiguous" | "rejected")
        {
            bail!("status is matched, ambiguous or rejected");
        }
        if let Some(confidence) = &self.min_confidence
            && !matches!(confidence.as_str(), "low" | "medium" | "high")
        {
            bail!("min_confidence is low, medium or high");
        }
        let listing = Listing {
            offset: self.offset.unwrap_or(0),
            limit: self.limit.unwrap_or(DEFAULT_LIMIT),
            status: self.status.clone(),
            min_confidence: self.min_confidence.clone(),
            name_contains: self.name_contains.clone(),
            address: self.address.as_deref().map(parse_address).transpose()?,
            shown_only: self.shown_only,
        };
        let arguments = json!({
            "offset": self.offset, "limit": self.limit, "status": self.status,
            "min_confidence": self.min_confidence, "name_contains": self.name_contains,
            "address": self.address, "shown_only": self.shown_only, "detail": self.detail,
        });
        Ok((listing, full(self.detail.as_deref())?, arguments))
    }
}
