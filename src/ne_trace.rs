//! Offline translation of 16-bit runtime traces into Win16 catalog and
//! annotation feedback.
//!
//! A `zword-ne-trace` v1 document records observations collected outside
//! zword (for example from DOSBox-X running a Windows 98 guest). Translation
//! is pure: it reads the trace, never launches a debugger or process, never
//! writes a store, and never overrides a static fact. The two outputs are
//! existing artifact formats: a `Win16ApiCatalog` JSON document
//! (`ZWORD_WIN16_API`) and a `zword-annotations` document
//! (`import_annotations`). See `docs/ne-trace-feedback.md` for the contract.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::annotations::tools::{EXPORT_FORMAT, MAX_BATCH_EDITS};
use crate::annotations::{self, ADDRESS_COMMENT, Edit, FUNCTION_DEFINITION, Source, address_key};
use crate::image::Image;
use crate::win16_api::{Win16ApiCatalog, normalize_module};

pub const TRACE_FORMAT: &str = "zword-ne-trace";
pub const TRACE_VERSION: u32 = 1;
pub const MAX_TRACE_BYTES: u64 = 64 << 20;
pub const MAX_TRACE_EVENTS: usize = 1_000_000;
/// Suffix of a trace document placed beside the NE module it describes.
pub const SIDECAR_SUFFIX: &str = ".ne-trace.json";
const MAX_SIDECAR_TRACES: usize = 8;
const MAX_SIDECAR_TOTAL_BYTES: u64 = MAX_TRACE_BYTES * 2;
const MAX_COMMENT_BYTES: usize = 256;
const MAX_TEXT_BYTES: usize = 128;
const MAX_PARAM_BYTES: u16 = 255;

/// Who collected the trace, for provenance in generated artifacts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    #[serde(default)]
    pub collector: String,
    #[serde(default)]
    pub guest: String,
    #[serde(default)]
    pub session: String,
    #[serde(default)]
    pub confidence: String,
}

/// What the trace covered. Absence from a trace is not evidence of absence.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    #[serde(default)]
    pub instructions: u64,
    #[serde(default)]
    pub time_us: u64,
    #[serde(default)]
    pub functions_seen: u64,
    #[serde(default)]
    pub imports_seen: u64,
    #[serde(default)]
    pub partial: bool,
}

/// Where a `call`, `branch`, or `ret` happened or went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceTarget {
    Address(u64),
    ImportOrdinal { module: String, ordinal: u16 },
    ImportName { module: String, name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceEvent {
    Call {
        at: u64,
        target: TraceTarget,
        far: bool,
        indirect: bool,
        sp_before: u16,
        sp_after: u16,
    },
    Ret {
        at: u64,
        far: bool,
        pops: u16,
    },
    Branch {
        at: u64,
        taken: bool,
        indirect: bool,
        target: Option<TraceTarget>,
    },
    Interrupt {
        at: u64,
        vector: u8,
        ah: Option<u8>,
        ax: Option<u16>,
        dx: Option<u16>,
    },
    Memory {
        at: u64,
        address: u32,
        width: u8,
        value: u64,
        write: bool,
    },
}

impl TraceEvent {
    pub fn at(&self) -> u64 {
        match self {
            Self::Call { at, .. }
            | Self::Ret { at, .. }
            | Self::Branch { at, .. }
            | Self::Interrupt { at, .. }
            | Self::Memory { at, .. } => *at,
        }
    }

    fn referenced_address(&self) -> Option<u64> {
        match self {
            Self::Call {
                target: TraceTarget::Address(address),
                ..
            }
            | Self::Branch {
                target: Some(TraceTarget::Address(address)),
                ..
            } => Some(*address),
            _ => None,
        }
    }
}

/// A validated `zword-ne-trace` v1 document.
#[derive(Debug, Clone)]
pub struct TraceDocument {
    pub binary_id: String,
    pub module: String,
    pub provenance: Provenance,
    pub coverage: Coverage,
    pub events: Vec<TraceEvent>,
}

/// One disagreement between a static fact (or the first trace hint) and a
/// trace observation. Static facts always win.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Conflict {
    /// Import such as `MFC200.7`, or a linearized address `0x10024`.
    pub subject: String,
    pub static_fact: String,
    pub trace_fact: String,
    /// `kept_static` or `kept_trace_hint`.
    pub resolution: &'static str,
}

/// The pure translation of a trace into catalog entries and annotation edits.
#[derive(Debug, Clone)]
pub struct Feedback {
    pub catalog: Win16ApiCatalog,
    pub edits: Vec<Edit>,
    pub conflicts: Vec<Conflict>,
    pub coverage: Coverage,
    pub provenance: Provenance,
}

impl Feedback {
    /// A JSON report for operators reviewing the translation before applying
    /// any of it.
    pub fn report_json(&self) -> Value {
        json!({
            "format": TRACE_FORMAT,
            "version": TRACE_VERSION,
            "provenance": self.provenance,
            "coverage": self.coverage,
            "catalog_entries": self.catalog.len(),
            "annotation_edits": self.edits.len(),
            "conflicts": self.conflicts,
            "complete_coverage": !self.coverage.partial,
        })
    }
}

#[derive(Deserialize)]
struct RawDocument {
    format: String,
    version: u32,
    binary_id: String,
    module: String,
    #[serde(default)]
    provenance: Provenance,
    #[serde(default)]
    coverage: Coverage,
    events: Vec<RawEvent>,
}

#[derive(Deserialize)]
struct RawEvent {
    kind: String,
    at: String,
    #[serde(default)]
    target: Option<Value>,
    #[serde(default)]
    far: Option<bool>,
    #[serde(default)]
    indirect: Option<bool>,
    #[serde(default)]
    sp_before: Option<Value>,
    #[serde(default)]
    sp_after: Option<Value>,
    #[serde(default)]
    pops: Option<Value>,
    #[serde(default)]
    taken: Option<bool>,
    #[serde(default)]
    vector: Option<Value>,
    #[serde(default)]
    ah: Option<Value>,
    #[serde(default)]
    ax: Option<Value>,
    #[serde(default)]
    dx: Option<Value>,
    #[serde(default)]
    address: Option<Value>,
    #[serde(default)]
    width: Option<Value>,
    #[serde(default)]
    value: Option<Value>,
}

fn parse_hex(text: &str) -> Result<u64> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .ok_or_else(|| anyhow::anyhow!("address {text:?} must start with 0x"))?;
    ensure!(
        (1..=8).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_hexdigit()),
        "address {text:?} must be 1 to 8 hexadecimal digits"
    );
    Ok(u64::from_str_radix(digits, 16)?)
}

fn parse_value(value: &Value, field: &str) -> Result<u64> {
    match value {
        Value::Number(number) => number.as_u64().ok_or_else(|| {
            anyhow::anyhow!("{field} must be a non-negative integer or 0x-prefixed hex string")
        }),
        Value::String(text) => {
            let digits = text
                .strip_prefix("0x")
                .or_else(|| text.strip_prefix("0X"))
                .unwrap_or(text);
            ensure!(
                (1..=16).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_hexdigit()),
                "{field} must be a non-negative integer or 0x-prefixed hex string"
            );
            Ok(u64::from_str_radix(digits, 16)?)
        }
        _ => bail!("{field} must be a non-negative integer or 0x-prefixed hex string"),
    }
}

fn parse_u16(value: &Value, field: &str) -> Result<u16> {
    let number = parse_value(value, field)?;
    u16::try_from(number).map_err(|_| anyhow::anyhow!("{field} exceeds 16 bits"))
}

fn parse_u8(value: &Value, field: &str) -> Result<u8> {
    let number = parse_value(value, field)?;
    u8::try_from(number).map_err(|_| anyhow::anyhow!("{field} exceeds 8 bits"))
}

fn parse_text(value: &str, field: &str) -> Result<()> {
    ensure!(
        !value.is_empty() && value.len() <= MAX_TEXT_BYTES && !value.chars().any(char::is_control),
        "{field} must be 1 to {MAX_TEXT_BYTES} printable bytes"
    );
    Ok(())
}

fn parse_optional_text(value: &str, field: &str) -> Result<()> {
    ensure!(
        value.len() <= MAX_TEXT_BYTES && !value.chars().any(char::is_control),
        "{field} must be at most {MAX_TEXT_BYTES} printable bytes"
    );
    Ok(())
}

fn parse_target(value: &Value, field: &str) -> Result<TraceTarget> {
    match value {
        Value::String(text) => Ok(TraceTarget::Address(parse_hex(text)?)),
        Value::Object(object) => {
            let import = object
                .get("import")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("{field} object needs an `import` string"))?;
            parse_import(import)
        }
        _ => bail!("{field} must be a 0x-prefixed address or an import object"),
    }
}

fn parse_import(text: &str) -> Result<TraceTarget> {
    parse_text(text, "import")?;
    if let Some((module, name)) = text.split_once('!') {
        let module = normalize_module(module);
        parse_text(&module, "import module")?;
        parse_text(name, "import name")?;
        return Ok(TraceTarget::ImportName {
            module,
            name: name.to_owned(),
        });
    }
    if let Some((module, ordinal)) = text.rsplit_once('.') {
        let module = normalize_module(module);
        parse_text(&module, "import module")?;
        if let Ok(ordinal) = ordinal.parse::<u16>() {
            return Ok(TraceTarget::ImportOrdinal { module, ordinal });
        }
    }
    bail!("import {text:?} must be MODULE.ordinal or MODULE!name")
}

fn parse_event(raw: RawEvent) -> Result<TraceEvent> {
    let at = parse_hex(&raw.at)?;
    let target = raw.target;
    match raw.kind.as_str() {
        "call" => {
            let target = parse_target(
                target
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("call needs a target"))?,
                "target",
            )?;
            let far = raw.far.ok_or_else(|| anyhow::anyhow!("call needs far"))?;
            let sp_before = parse_u16(
                raw.sp_before
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("call needs sp_before"))?,
                "sp_before",
            )?;
            let sp_after = parse_u16(
                raw.sp_after
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("call needs sp_after"))?,
                "sp_after",
            )?;
            Ok(TraceEvent::Call {
                at,
                target,
                far,
                indirect: raw.indirect.unwrap_or(false),
                sp_before,
                sp_after,
            })
        }
        "ret" => {
            let far = raw.far.ok_or_else(|| anyhow::anyhow!("ret needs far"))?;
            let pops = parse_u16(
                raw.pops
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("ret needs pops"))?,
                "pops",
            )?;
            Ok(TraceEvent::Ret { at, far, pops })
        }
        "branch" => {
            let taken = raw
                .taken
                .ok_or_else(|| anyhow::anyhow!("branch needs taken"))?;
            let target = target
                .as_ref()
                .map(|value| parse_target(value, "target"))
                .transpose()?;
            Ok(TraceEvent::Branch {
                at,
                taken,
                indirect: raw.indirect.unwrap_or(false),
                target,
            })
        }
        "interrupt" => {
            let vector = parse_u8(
                raw.vector
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("interrupt needs vector"))?,
                "vector",
            )?;
            let ah = raw
                .ah
                .as_ref()
                .map(|value| parse_u8(value, "ah"))
                .transpose()?;
            let ax = raw
                .ax
                .as_ref()
                .map(|value| parse_u16(value, "ax"))
                .transpose()?;
            let dx = raw
                .dx
                .as_ref()
                .map(|value| parse_u16(value, "dx"))
                .transpose()?;
            Ok(TraceEvent::Interrupt {
                at,
                vector,
                ah,
                ax,
                dx,
            })
        }
        "memory_write" | "memory_read" => {
            let address = u32::try_from(parse_value(
                raw.address
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("memory event needs address"))?,
                "address",
            )?)
            .map_err(|_| anyhow::anyhow!("address exceeds 32 bits"))?;
            let width = parse_u8(
                raw.width
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("memory event needs width"))?,
                "width",
            )?;
            ensure!(matches!(width, 1 | 2 | 4), "memory width must be 1, 2 or 4");
            let value = parse_value(
                raw.value
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("memory event needs value"))?,
                "value",
            )?;
            Ok(TraceEvent::Memory {
                at,
                address,
                width,
                value,
                write: raw.kind == "memory_write",
            })
        }
        other => bail!("unknown trace event kind {other:?}"),
    }
}

impl TraceDocument {
    /// Parses and validates the envelope and every event's shape.
    pub fn parse(text: &str) -> Result<Self> {
        ensure!(
            text.len() as u64 <= MAX_TRACE_BYTES,
            "trace exceeds the {MAX_TRACE_BYTES}-byte limit"
        );
        let raw: RawDocument = serde_json::from_str(text)
            .map_err(|error| anyhow::anyhow!("invalid trace JSON: {error}"))?;
        ensure!(
            raw.format == TRACE_FORMAT,
            "trace format must be {TRACE_FORMAT}"
        );
        ensure!(
            raw.version == TRACE_VERSION,
            "trace version must be {TRACE_VERSION}"
        );
        ensure!(
            raw.binary_id.len() == 64 && raw.binary_id.bytes().all(|b| b.is_ascii_hexdigit()),
            "binary_id must be a 64-digit SHA-256 hex digest"
        );
        parse_text(&raw.module, "module")?;
        parse_optional_text(&raw.provenance.collector, "provenance.collector")?;
        parse_optional_text(&raw.provenance.guest, "provenance.guest")?;
        parse_optional_text(&raw.provenance.session, "provenance.session")?;
        parse_optional_text(&raw.provenance.confidence, "provenance.confidence")?;
        ensure!(
            raw.events.len() <= MAX_TRACE_EVENTS,
            "trace exceeds the {MAX_TRACE_EVENTS}-event limit"
        );
        let events = raw
            .events
            .into_iter()
            .map(parse_event)
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            binary_id: raw.binary_id.to_ascii_lowercase(),
            module: raw.module,
            provenance: raw.provenance,
            coverage: raw.coverage,
            events,
        })
    }

    /// Checks that the trace belongs to `binary_id` (case-insensitive).
    pub fn validate_binary_id(&self, binary_id: &str) -> Result<()> {
        ensure!(
            self.binary_id.eq_ignore_ascii_case(binary_id),
            "trace is for binary {}, not {binary_id}",
            self.binary_id
        );
        Ok(())
    }

    /// Checks that every observed address falls inside a declared NE segment
    /// of `image`. The image must be an NE module.
    pub fn validate_against(&self, image: &Image) -> Result<()> {
        ensure!(
            image.info.format == crate::ne::FORMAT,
            "trace feedback applies to NE images, not {}",
            image.info.format
        );
        let segments = &image.info.segments;
        ensure!(!segments.is_empty(), "the NE image declares no segments");
        for event in &self.events {
            let address = event.at();
            ensure!(
                segments.iter().any(|segment| {
                    address >= segment.address && address - segment.address < segment.memory_size
                }),
                "trace address 0x{address:x} is outside the NE segment table"
            );
            if let Some(target) = event.referenced_address() {
                ensure!(
                    segments.iter().any(|segment| {
                        target >= segment.address && target - segment.address < segment.memory_size
                    }),
                    "trace target 0x{target:x} is outside the NE segment table"
                );
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ImportKey {
    Ordinal(u16),
    Name(String),
}

#[derive(Debug, Clone)]
struct ImportHint {
    param_bytes: u16,
    site: u64,
}

fn add_comment(
    edits: &mut Vec<Edit>,
    seen: &mut BTreeSet<(String, String, String)>,
    at: u64,
    text: String,
) {
    if text.len() > MAX_COMMENT_BYTES {
        return;
    }
    let comment = format!("/* trace: {text} */");
    let key = address_key(at);
    if seen.insert((ADDRESS_COMMENT.to_owned(), key.clone(), comment.clone())) {
        edits.push(Edit::set(ADDRESS_COMMENT, key, comment));
    }
}

fn add_definition(edits: &mut Vec<Edit>, seen: &mut BTreeSet<(String, String, String)>, at: u64) {
    let key = address_key(at);
    if seen.insert((FUNCTION_DEFINITION.to_owned(), key.clone(), "{}".to_owned())) {
        edits.push(Edit::set(FUNCTION_DEFINITION, key, json!({})));
    }
}

fn evidence_for(doc: &TraceDocument, site: u64) -> Value {
    json!({
        "format": TRACE_FORMAT,
        "binary_id": doc.binary_id,
        "module": doc.module,
        "site": format!("0x{site:x}"),
        "guest": doc.provenance.guest,
        "collector": doc.provenance.collector,
        "partial": doc.coverage.partial,
    })
}

/// Pure translation of a validated trace. No store writes, no image opening,
/// no global state. Static facts from the built-in core catalog and the first
/// consistent trace observation take precedence over later observations.
pub fn translate(doc: &TraceDocument) -> Result<Feedback> {
    let core = Win16ApiCatalog::core();
    let mut catalog = Win16ApiCatalog::default();
    let mut edits = Vec::new();
    let mut seen = BTreeSet::new();
    let mut conflicts = Vec::new();
    let mut hints: BTreeMap<(String, ImportKey), ImportHint> = BTreeMap::new();
    let mut memory: BTreeMap<u32, Vec<(u64, bool, u8, u64)>> = BTreeMap::new();

    for event in &doc.events {
        match event {
            TraceEvent::Call {
                at,
                target,
                far,
                indirect,
                sp_before,
                sp_after,
            } => {
                let ret_bytes = if *far { 4 } else { 2 };
                let pops = i64::from(*sp_before) - i64::from(*sp_after) - i64::from(ret_bytes);
                let import = match target {
                    TraceTarget::ImportOrdinal { module, ordinal } => {
                        Some((module.as_str(), Some(*ordinal), None))
                    }
                    TraceTarget::ImportName { module, name } => {
                        Some((module.as_str(), None, Some(name.as_str())))
                    }
                    TraceTarget::Address(_) => None,
                };
                if let Some((module, ordinal, name)) = import {
                    let subject = match (ordinal, name) {
                        (Some(ordinal), _) => format!("{module}.{ordinal}"),
                        (_, Some(name)) => format!("{module}!{name}"),
                        _ => unreachable!("import target"),
                    };
                    let static_bytes = ordinal
                        .and_then(|ordinal| core.ordinal(module, ordinal))
                        .or_else(|| name.and_then(|name| core.name(module, name)))
                        .and_then(|api| api.param_bytes);
                    let observed =
                        (0..=i64::from(MAX_PARAM_BYTES)).contains(&pops) && pops % 2 == 0;
                    if !observed {
                        conflicts.push(Conflict {
                            subject,
                            static_fact: static_bytes
                                .map(|bytes| format!("core catalog param_bytes={bytes}"))
                                .unwrap_or_else(|| "no static ABI fact".to_owned()),
                            trace_fact: format!(
                                "sp_before=0x{:x}, sp_after=0x{:x}, far={}",
                                sp_before, sp_after, far
                            ),
                            resolution: "kept_static",
                        });
                        add_comment(
                            &mut edits,
                            &mut seen,
                            *at,
                            format!("sp mismatch at 0x{at:x}"),
                        );
                        continue;
                    }
                    let pops = pops as u16;
                    if let Some(static_bytes) = static_bytes
                        && static_bytes != pops
                    {
                        conflicts.push(Conflict {
                            subject,
                            static_fact: format!("core catalog param_bytes={static_bytes}"),
                            trace_fact: format!("observed callee_pops={pops}"),
                            resolution: "kept_static",
                        });
                        add_comment(
                            &mut edits,
                            &mut seen,
                            *at,
                            format!("abi disagreement at 0x{at:x}"),
                        );
                        continue;
                    }
                    let key = match (ordinal, name) {
                        (Some(ordinal), _) => (module.to_owned(), ImportKey::Ordinal(ordinal)),
                        (_, Some(name)) => (module.to_owned(), ImportKey::Name(name.to_owned())),
                        _ => unreachable!("import target"),
                    };
                    if let Some(known) = hints.get(&key)
                        && known.param_bytes != pops
                    {
                        conflicts.push(Conflict {
                            subject,
                            static_fact: format!(
                                "first observed callee_pops={} at 0x{:x}",
                                known.param_bytes, known.site
                            ),
                            trace_fact: format!("observed callee_pops={pops} at 0x{at:x}"),
                            resolution: "kept_trace_hint",
                        });
                        continue;
                    }
                    hints.entry(key).or_insert(ImportHint {
                        param_bytes: pops,
                        site: *at,
                    });
                } else if let TraceTarget::Address(address) = target {
                    if *indirect {
                        add_comment(
                            &mut edits,
                            &mut seen,
                            *at,
                            format!("indirect call to 0x{address:x}"),
                        );
                        add_definition(&mut edits, &mut seen, *address);
                    }
                }
            }
            TraceEvent::Ret { at, far, pops } => {
                let mnemonic = if *far { "retf" } else { "ret" };
                add_comment(
                    &mut edits,
                    &mut seen,
                    *at,
                    format!("{mnemonic} {pops}, callee pops {pops} bytes"),
                );
            }
            TraceEvent::Branch {
                at,
                taken,
                indirect,
                target,
            } => {
                if *indirect {
                    let text = match target {
                        Some(TraceTarget::Address(address)) if *taken => {
                            format!("taken 0x{address:x}")
                        }
                        _ => format!("branch {}", if *taken { "taken" } else { "not taken" }),
                    };
                    add_comment(&mut edits, &mut seen, *at, text);
                }
            }
            TraceEvent::Interrupt {
                at,
                vector,
                ah,
                ax,
                dx,
            } => {
                let mut text = format!("int 0x{vector:02x}");
                if let Some(ah) = ah {
                    text.push_str(&format!(" ah=0x{ah:02x}"));
                } else if let Some(ax) = ax {
                    text.push_str(&format!(" ax=0x{ax:04x}"));
                }
                if let Some(dx) = dx {
                    text.push_str(&format!(" dx=0x{dx:04x}"));
                }
                add_comment(&mut edits, &mut seen, *at, text);
            }
            TraceEvent::Memory {
                at,
                address,
                width,
                value,
                write,
            } => {
                memory
                    .entry(*address)
                    .or_default()
                    .push((*at, *write, *width, *value));
            }
        }
    }

    for (address, accesses) in &memory {
        if accesses.len() < 2 {
            continue;
        }
        let (at, write, width, value) = accesses[0];
        add_comment(
            &mut edits,
            &mut seen,
            at,
            format!(
                "{} {}-byte at 0x{address:x} = 0x{value:x} ({} observations)",
                if write { "write" } else { "read" },
                width,
                accesses.len()
            ),
        );
    }

    for ((module, key), hint) in hints {
        let evidence = evidence_for(doc, hint.site);
        match key {
            ImportKey::Ordinal(ordinal) => catalog.insert_ordinal(
                &module,
                ordinal,
                None,
                Some(hint.param_bytes),
                None,
                Some(evidence),
            ),
            ImportKey::Name(name) => catalog.insert_name(
                &module,
                &name,
                None,
                Some(hint.param_bytes),
                None,
                Some(evidence),
            ),
        }
    }

    ensure!(
        edits.len() <= MAX_BATCH_EDITS,
        "trace produced {} annotation edits, exceeding the {MAX_BATCH_EDITS} batch limit",
        edits.len()
    );
    Ok(Feedback {
        catalog,
        edits,
        conflicts,
        coverage: doc.coverage.clone(),
        provenance: doc.provenance.clone(),
    })
}

/// Serializes the trace-derived catalog in the `ZWORD_WIN16_API` format.
pub fn to_catalog_json(feedback: &Feedback) -> String {
    feedback.catalog.to_json()
}

/// Serializes the trace-derived annotation edits in the `zword-annotations`
/// interchange format, ready for `import_annotations`.
pub fn to_annotations_document(feedback: &Feedback, binary_id: &str) -> Value {
    let author = if feedback.provenance.collector.is_empty() {
        "trace-ingest:unknown".to_owned()
    } else {
        format!("trace-ingest:{}", feedback.provenance.collector)
    };
    let entries = feedback
        .edits
        .iter()
        .filter_map(|edit| match edit {
            Edit::Set { kind, key, value }
            | Edit::Restore {
                kind, key, value, ..
            } => Some(json!({
                "kind": kind,
                "key": key,
                "value": value,
                "by": Source::Agent.as_str(),
                "author": author,
            })),
            Edit::Remove { .. } => None,
        })
        .collect::<Vec<_>>();
    json!({
        "format": EXPORT_FORMAT,
        "version": annotations::FORMAT_VERSION,
        "binary_id": binary_id,
        "entries": entries,
    })
}

thread_local! {
    static AUTO_LOADING: Cell<bool> = const { Cell::new(false) };
}

struct AutoGuard;

impl AutoGuard {
    fn enter() -> Option<Self> {
        AUTO_LOADING.with(|loading| {
            if loading.get() {
                return None;
            }
            loading.set(true);
            Some(Self)
        })
    }
}

impl Drop for AutoGuard {
    fn drop(&mut self) {
        AUTO_LOADING.with(|loading| loading.set(false));
    }
}

fn sidecar_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for entry in entries.take(1024).flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if name.len() > SIDECAR_SUFFIX.len()
            && name.to_ascii_lowercase().ends_with(SIDECAR_SUFFIX)
            && entry.file_type().is_ok_and(|kind| kind.is_file())
        {
            files.push(path);
        }
    }
    files.sort();
    files.truncate(MAX_SIDECAR_TRACES);
    files
}

fn sidecar_docs(files: &[PathBuf], binary_id: &str) -> Vec<TraceDocument> {
    let mut docs = Vec::new();
    let mut total = 0u64;
    for path in files {
        let Ok(metadata) = std::fs::metadata(path) else {
            continue;
        };
        if !metadata.is_file() || metadata.len() > MAX_TRACE_BYTES {
            continue;
        }
        if total.saturating_add(metadata.len()) > MAX_SIDECAR_TOTAL_BYTES {
            break;
        }
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        total += metadata.len();
        let Ok(doc) = TraceDocument::parse(&text) else {
            continue;
        };
        if doc.validate_binary_id(binary_id).is_ok() {
            docs.push(doc);
        }
    }
    docs
}

fn register_docs(
    docs: &[TraceDocument],
    image: &Image,
    target: Option<(&Path, &str)>,
    dir: &Path,
) {
    let mut catalog = Win16ApiCatalog::default();
    let mut edits = Vec::new();
    let mut author = "trace-ingest:auto".to_owned();
    let mut applied = 0usize;
    for doc in docs {
        if doc.validate_against(image).is_err() {
            continue;
        }
        let Ok(feedback) = translate(doc) else {
            continue;
        };
        if applied == 0 {
            let collector = feedback.provenance.collector.trim();
            author = if collector.is_empty() {
                "trace-ingest:auto".to_owned()
            } else {
                format!("trace-ingest:{collector}")
            };
        }
        applied += 1;
        catalog.merge_from(&feedback.catalog);
        for edit in feedback.edits {
            if edits.len() < MAX_BATCH_EDITS {
                edits.push(edit);
            }
        }
    }
    if applied == 0 {
        return;
    }
    crate::win16_api::register_trace_catalog(catalog);
    if let Some((root, binary_id)) = target
        && !edits.is_empty()
    {
        crate::annotations::register_trace_overlay(root, binary_id, &edits, &author);
    }
    crate::win16_api::note_image_dir(dir);
}

/// Applies matching sidecar traces (`*.ne-trace.json`) beside an image file
/// opened directly. Malformed or mismatched traces are ignored.
pub(crate) fn auto_register_opened(path: &Path, image: &Image) {
    if image.info.format != crate::ne::FORMAT || path.as_os_str().is_empty() {
        return;
    }
    let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) else {
        return;
    };
    let files = sidecar_files(dir);
    if files.is_empty() {
        return;
    }
    let Some(_guard) = AutoGuard::enter() else {
        return;
    };
    let Ok(binary_id) = crate::store::hash_file(path) else {
        return;
    };
    let docs = sidecar_docs(&files, &binary_id);
    if docs.is_empty() {
        return;
    }
    register_docs(&docs, image, None, dir);
}

/// Applies matching sidecar traces beside an imported file to the store's
/// snapshot of it. Does nothing when no trace file is present.
pub(crate) fn auto_register_imported(root: &Path, canonical: &Path, binary_id: &str) {
    let Some(dir) = canonical
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
    else {
        return;
    };
    let files = sidecar_files(dir);
    if files.is_empty() {
        return;
    }
    let Some(_guard) = AutoGuard::enter() else {
        return;
    };
    let docs = sidecar_docs(&files, binary_id);
    if docs.is_empty() {
        return;
    }
    let Ok(snapshot) = crate::store::open_snapshot(root, binary_id) else {
        return;
    };
    let Ok(image) = Image::open(&snapshot) else {
        return;
    };
    if image.info.format != crate::ne::FORMAT {
        return;
    }
    register_docs(&docs, &image, Some((root, binary_id)), dir);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_trace() -> Value {
        let binary_id = "0123456789abcdef".repeat(4);
        json!({
            "format": TRACE_FORMAT,
            "version": TRACE_VERSION,
            "binary_id": binary_id,
            "module": "APP.EXE",
            "provenance": { "collector": "dosbox-x", "guest": "windows-98" },
            "coverage": { "instructions": 412, "partial": true },
            "events": [
                { "kind": "call", "at": "0x10024",
                  "target": { "import": "MFC200.7" },
                  "far": true, "sp_before": 0x8ef0, "sp_after": 0x8eea },
                { "kind": "call", "at": "0x10060",
                  "target": "0x20010", "far": true, "indirect": true,
                  "sp_before": 0x8ef8, "sp_after": 0x8eea },
                { "kind": "ret", "at": "0x2003a", "far": true, "pops": 6 },
                { "kind": "interrupt", "at": "0x10110", "vector": "0x21", "ah": "0x09" },
                { "kind": "memory_write", "at": "0x10150", "address": "0x30220", "width": 2, "value": 0x42 },
                { "kind": "memory_read", "at": "0x10164", "address": "0x30220", "width": 2, "value": 0x42 }
            ]
        })
    }

    #[test]
    fn parse_rejects_bad_envelopes_and_events() {
        let text = sample_trace().to_string();
        assert!(TraceDocument::parse(&text).is_ok());

        let mut bad = sample_trace();
        bad["version"] = json!(2);
        assert!(TraceDocument::parse(&bad.to_string()).is_err());

        let mut bad = sample_trace();
        bad["binary_id"] = json!("short");
        assert!(TraceDocument::parse(&bad.to_string()).is_err());

        let mut bad = sample_trace();
        bad["events"][0]["kind"] = json!("mystery");
        assert!(TraceDocument::parse(&bad.to_string()).is_err());

        let mut bad = sample_trace();
        bad["events"][0]["target"] = json!({"import": "MFC200"});
        assert!(TraceDocument::parse(&bad.to_string()).is_err());

        let mut bad = sample_trace();
        bad["events"][0]["sp_before"] = json!(0x8ef0);
        bad["events"][0]["sp_after"] = json!(0x8ef0);
        assert!(TraceDocument::parse(&bad.to_string()).is_ok());
    }

    #[test]
    fn translate_emits_abi_hint_and_annotations_with_provenance() {
        let doc = TraceDocument::parse(&sample_trace().to_string()).unwrap();
        let feedback = translate(&doc).unwrap();
        assert!(feedback.conflicts.is_empty(), "{:?}", feedback.conflicts);
        let api = feedback.catalog.ordinal("MFC200", 7).unwrap();
        assert_eq!(api.name, None);
        assert_eq!(api.param_bytes, Some(2));
        assert_eq!(api.evidence.as_ref().unwrap()["site"], "0x10024");
        assert_eq!(api.evidence.as_ref().unwrap()["guest"], "windows-98");

        let catalog_json = to_catalog_json(&feedback);
        assert!(
            Win16ApiCatalog::from_json(&catalog_json).is_ok(),
            "{catalog_json}"
        );

        let annotations = to_annotations_document(&feedback, &doc.binary_id);
        assert_eq!(annotations["format"], EXPORT_FORMAT);
        assert_eq!(annotations["binary_id"], doc.binary_id);
        let entries = annotations["entries"].as_array().unwrap();
        assert_eq!(entries[0]["by"], "agent");
        assert_eq!(entries[0]["author"], "trace-ingest:dosbox-x");
        assert!(entries.iter().any(|row| row["kind"] == ADDRESS_COMMENT
            && row["key"] == "0x10060"
            && row["value"] == "/* trace: indirect call to 0x20010 */"));
        assert!(
            entries
                .iter()
                .any(|row| row["kind"] == FUNCTION_DEFINITION && row["key"] == "0x20010")
        );
        assert!(
            entries
                .iter()
                .any(|row| row["value"] == "/* trace: int 0x21 ah=0x09 */")
        );
        assert!(
            entries.iter().any(|row| row["value"]
                .as_str()
                .is_some_and(|text| text.contains("2 observations")))
        );
    }

    #[test]
    fn static_core_fact_and_sp_mismatch_win_over_trace() {
        let doc = TraceDocument::parse(
            &json!({
                "format": TRACE_FORMAT,
                "version": TRACE_VERSION,
                "binary_id": "0123456789abcdef".repeat(4),
                "module": "APP.EXE",
                "events": [
                    { "kind": "call", "at": "0x10024", "target": {"import": "KERNEL.15"},
                      "far": true, "sp_before": 0x8ef0, "sp_after": 0x8eea },
                    { "kind": "call", "at": "0x10030", "target": {"import": "MFC200.7"},
                      "far": true, "sp_before": 0x8ef0, "sp_after": 0x8ef0 }
                ]
            })
            .to_string(),
        )
        .unwrap();
        let feedback = translate(&doc).unwrap();
        assert_eq!(feedback.conflicts.len(), 2);
        assert_eq!(feedback.conflicts[0].resolution, "kept_static");
        assert_eq!(feedback.conflicts[1].resolution, "kept_static");
        assert!(feedback.catalog.ordinal("KERNEL", 15).is_none());
        assert!(feedback.catalog.ordinal("MFC200", 7).is_none());
        assert!(
            feedback
                .edits
                .iter()
                .any(|edit| matches!(edit, Edit::Set { value, .. }
            if value == "/* trace: sp mismatch at 0x10030 */"))
        );
    }

    #[test]
    fn conflicting_trace_observations_keep_the_first_hint() {
        let doc = TraceDocument::parse(
            &json!({
                "format": TRACE_FORMAT,
                "version": TRACE_VERSION,
                "binary_id": "0123456789abcdef".repeat(4),
                "module": "APP.EXE",
                "events": [
                    { "kind": "call", "at": "0x10024", "target": {"import": "MFC200!CWndCreate"},
                      "far": true, "sp_before": 0x8ef0, "sp_after": 0x8eea },
                    { "kind": "call", "at": "0x10040", "target": {"import": "MFC200!CWndCreate"},
                      "far": true, "sp_before": 0x8ef0, "sp_after": 0x8ee6 }
                ]
            })
            .to_string(),
        )
        .unwrap();
        let feedback = translate(&doc).unwrap();
        assert_eq!(feedback.conflicts.len(), 1);
        assert_eq!(feedback.conflicts[0].resolution, "kept_trace_hint");
        assert_eq!(
            feedback
                .catalog
                .name("MFC200", "CWndCreate")
                .unwrap()
                .param_bytes,
            Some(2)
        );
    }
}
