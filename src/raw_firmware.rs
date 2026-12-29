//! Raw Cortex-M flash dumps and Apple firmware: loading (IM4P unwrap, decompression, user-keyed
//! decryption), inspection, and analysis views.
//!
//! A raw firmware view is a small store object (`ZWRFV001` + JSON) naming a
//! parent snapshot, an architecture, an entry and segments that map ranges
//! of the parent at a load address. The load address is inferred (with
//! evidence), user supplied, or declared by an embedded Mach-O. Opening the
//! view yields an ordinary [`Image`](crate::image::Image), so discovery,
//! decompilation, cross references, callers and sweeps work on it.

use std::{
    fs::File,
    io::{Cursor, Read},
    path::Path,
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    arm32::ArmMode,
    devicetree,
    firmware_base::RawArch,
    iboot, iboot_symbols, img4,
    img4_crypt::{self, DecryptOutcome},
    img4_decode::{self, DecodeOutcome},
    native_view,
    secret::SecretText,
    sep, store, trustcache,
};

const MAGIC: &[u8; 8] = b"ZWRFV001";
const MAX_VIEW_BYTES: u64 = 64 * 1024;
pub(crate) const MAX_VIEW_SEGMENTS: usize = 64;
const MAX_VIEW_ENTRIES: usize = 256;
/// Largest firmware input read into memory.
pub const MAX_FIRMWARE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewSegment {
    pub name: String,
    pub address: u64,
    /// Absolute offset in the parent snapshot.
    pub file_offset: u64,
    pub file_size: u64,
    pub memory_size: u64,
    pub executable: bool,
    pub writable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawFirmwareView {
    pub version: u32,
    pub parent_binary_id: String,
    pub label: String,
    pub architecture: String,
    pub entry: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_mode: Option<ArmMode>,
    pub base: Option<u64>,
    /// `inferred`, `user_supplied`, or `declared` (embedded Mach-O).
    pub base_state: String,
    pub base_confidence: String,
    /// `inferred_layout`, `declared`, or `user_supplied` ([`CodeRange`]).
    pub layout_state: String,
    pub segments: Vec<ViewSegment>,
    /// Entry points besides `entry`: exception vectors and addresses the
    /// user named (68000-family images). Absent from every other view.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<ViewEntry>,
    /// The calling convention the user chose for a 68000-family view
    /// (`gcc`); absent when none is assumed and from every other view. The
    /// architecture name carries it too (`m68k_gcc`), which is what keys
    /// graphs and plans.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi: Option<String>,
    /// The console whose memory map and rules the image follows (`gba`,
    /// see `crate::gba_view`), or `mz` for a DOS .COM program
    /// (`crate::dos_view`); absent from every other view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// The Intel HEX, S-record or UF2 file the bytes and their addresses come
    /// from; the parent then holds the bytes alone. Absent from every other
    /// view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<ContainerFile>,
}

/// See [`RawFirmwareView::container`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerFile {
    /// `intel_hex`, `s_record` or `uf2`.
    pub format: String,
    pub binary_id: String,
    /// `user_supplied`, `uf2_family` or `inferred`.
    pub processor_basis: String,
    /// What the processor was inferred from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processor_evidence: Option<String>,
    /// How many separate address ranges the file has.
    pub ranges: usize,
}

impl RawFirmwareView {
    /// The length of the file at `parent`, which holds every segment.
    pub(crate) fn parent_size(&self, parent: &Path) -> Result<u64> {
        let length = std::fs::metadata(parent)?.len();
        ensure!(
            self.segments.iter().all(|segment| segment
                .file_offset
                .checked_add(segment.file_size)
                .is_some_and(|end| end <= length)),
            "a raw firmware segment extends beyond its parent"
        );
        Ok(length)
    }

    /// Whether this is a view of a DOS .COM program (`crate::dos_view`).
    pub(crate) fn is_dos_com(&self) -> bool {
        self.platform.as_deref() == Some(crate::mz::FORMAT)
    }

    /// Whether this is a view of a Game Boy Advance ROM.
    pub(crate) fn is_gba(&self) -> bool {
        self.platform.as_deref() == Some(crate::gba::FORMAT)
    }
}

/// An entry point of a view besides its `entry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewEntry {
    pub address: u64,
    /// The vector's name (`autovector_level_6`), or `user_entry`.
    pub name: String,
    /// The instruction set there; only in a GBA view, which has two.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ArmMode>,
    /// File offset of the four vector bytes that hold the address; absent
    /// for an address the user gave.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u64>,
}

pub fn has_view_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// Read and validate a view descriptor whose 8-byte magic was consumed.
pub(crate) fn read_view_body(file: &mut File) -> Result<RawFirmwareView> {
    let length = file.metadata()?.len();
    ensure!(
        (8..=MAX_VIEW_BYTES).contains(&length),
        "invalid raw firmware view size"
    );
    let mut body = Vec::new();
    file.take(MAX_VIEW_BYTES).read_to_end(&mut body)?;
    let view: RawFirmwareView =
        serde_json::from_slice(&body).context("decoding raw firmware view")?;
    validate_view(&view)?;
    Ok(view)
}

fn validate_view(view: &RawFirmwareView) -> Result<()> {
    ensure!(view.version == 1, "unsupported raw firmware view version");
    store::validate_binary_id(&view.parent_binary_id)?;
    ensure!(
        view.parent_binary_id
            .bytes()
            .all(|byte| !byte.is_ascii_uppercase()),
        "noncanonical raw firmware view digest"
    );
    if let Some(container) = &view.container {
        store::validate_binary_id(&container.binary_id)?;
    }
    let m68k = crate::m68k::is_m68k(&view.architecture);
    ensure!(
        matches!(view.architecture.as_str(), "aarch64" | "arm") || m68k || view.is_dos_com(),
        "raw firmware view architecture must be aarch64, arm, m68k or m68020"
    );
    ensure!(
        view.entries.is_empty() || m68k || view.is_gba(),
        "raw firmware view entries need a 68000-family architecture"
    );
    ensure!(
        view.platform.is_none()
            || view.is_gba() && view.architecture == "arm"
            || view.is_dos_com() && crate::dos_view::valid(view),
        "raw firmware view platform must be gba with the arm architecture, or mz with the layout \
         of a DOS .COM program"
    );
    ensure!(
        view.entries
            .iter()
            .all(|entry| entry.mode.is_some() == view.is_gba()),
        "raw firmware view entry modes belong to GBA views, which need them"
    );
    ensure!(
        view.abi.as_deref()
            == crate::m68k::Abi::for_architecture(&view.architecture)
                .filter(|abi| *abi != crate::m68k::Abi::None)
                .map(crate::m68k::Abi::name),
        "raw firmware view calling convention does not match its architecture"
    );
    ensure!(
        view.entries.len() <= MAX_VIEW_ENTRIES
            && view
                .entries
                .iter()
                .all(|entry| entry.address.is_multiple_of(2) && entry.name.len() <= 64),
        "raw firmware view has too many entries or an invalid one"
    );
    ensure!(
        view.entry_mode.is_none() || view.architecture == "arm",
        "raw firmware view entry mode needs the arm architecture"
    );
    ensure!(
        !view.segments.is_empty() && view.segments.len() <= MAX_VIEW_SEGMENTS,
        "raw firmware view needs 1..={MAX_VIEW_SEGMENTS} segments"
    );
    for segment in &view.segments {
        ensure!(
            segment.file_size <= segment.memory_size
                && segment.address.checked_add(segment.memory_size).is_some()
                && segment.file_offset.checked_add(segment.file_size).is_some(),
            "raw firmware view segment {} has an invalid range",
            segment.name
        );
        if view.architecture == "arm" {
            ensure!(
                segment.address.saturating_add(segment.memory_size) <= 1 << 32,
                "ARM32 raw firmware segment exceeds the 32-bit address space"
            );
        }
        if m68k {
            ensure!(
                segment.address.saturating_add(segment.memory_size) <= 1 << 32,
                "68000-family raw image segment exceeds the 32-bit address space"
            );
        }
    }
    Ok(())
}

fn encode_view(view: &RawFirmwareView) -> Result<Vec<u8>> {
    let mut encoded = MAGIC.to_vec();
    encoded.extend(serde_json::to_vec(view)?);
    ensure!(
        encoded.len() as u64 <= MAX_VIEW_BYTES,
        "raw firmware view exceeds {MAX_VIEW_BYTES} bytes"
    );
    Ok(encoded)
}

/// Read a whole input file, bounded.
pub fn read_input(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let length = file.metadata()?.len();
    ensure!(
        length <= MAX_FIRMWARE_BYTES,
        "firmware input is {length} bytes; the in-memory limit is {MAX_FIRMWARE_BYTES}"
    );
    let mut bytes = Vec::with_capacity(length as usize);
    file.take(MAX_FIRMWARE_BYTES).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// An in-memory expansion may produce at most this many bytes plus
/// [`IN_MEMORY_EXPANSION_RATIO`] times the compressed payload, and never
/// more than [`MAX_FIRMWARE_BYTES`]. A few-KiB stream that declares hundreds
/// of MiB is refused before anything is allocated; real firmware (iBoot,
/// SEP, kernelcaches) expands well below this ratio. Larger payloads are
/// materialized to the store as a stream instead (`artifact` decode).
pub const IN_MEMORY_EXPANSION_ALLOWANCE: u64 = 64 * 1024 * 1024;
pub const IN_MEMORY_EXPANSION_RATIO: u64 = 32;

/// The largest in-memory expansion of a `compressed`-byte payload.
pub fn in_memory_output_limit(compressed: u64) -> u64 {
    IN_MEMORY_EXPANSION_RATIO
        .saturating_mul(compressed)
        .saturating_add(IN_MEMORY_EXPANSION_ALLOWANCE)
        .min(MAX_FIRMWARE_BYTES)
}

/// The plaintext an analysis works on, and how it was obtained.
pub struct Loaded {
    pub bytes: Vec<u8>,
    /// Offset of `bytes` in the input when they are a verbatim range of it.
    pub verbatim_offset: Option<u64>,
    pub origin: Value,
    /// Set when `bytes` were decrypted or expanded: they are derived, not
    /// observed, and are published only with this record.
    pub provenance: Option<native_view::DerivedProvenance>,
}

impl Loaded {
    /// Publish derived bytes with their provenance; the record (also kept in
    /// `self.provenance` for the reply) names the parent snapshot when known.
    pub fn publish_derived(
        &mut self,
        root: &Path,
        parent_binary_id: Option<&str>,
    ) -> Result<store::Snapshot> {
        let provenance = self
            .provenance
            .as_mut()
            .context("verbatim payload bytes are observed, not derived")?;
        provenance.parent_binary_id = parent_binary_id.map(str::to_ascii_lowercase);
        native_view::publish_derived(root, &self.bytes, provenance)
    }
}

fn derived(
    container: &str,
    transform: &str,
    key_source: &str,
    algorithm: String,
    validated: bool,
    validation: &str,
    warnings: &[&str],
) -> native_view::DerivedProvenance {
    native_view::DerivedProvenance {
        version: 1,
        observation: "derived".to_owned(),
        parent_binary_id: None,
        container: container.to_owned(),
        transform: transform.to_owned(),
        key_source: key_source.to_owned(),
        algorithm,
        validated,
        validation: validation.to_owned(),
        warnings: warnings.iter().map(|&warning| warning.to_owned()).collect(),
    }
}

fn codec_name(decoded: &img4_decode::DecodedPayload) -> &'static str {
    match decoded.codec {
        crate::img4::Img4CompressionSignature::Complzss => "complzss",
        crate::img4::Img4CompressionSignature::Lzfse => "lzfse",
    }
}

fn decode_validation(decoded: &img4_decode::DecodedPayload) -> &'static str {
    if decoded.adler32.is_some() {
        "complzss Adler-32 and expanded length matched"
    } else {
        "LZFSE stream consumed exactly and expanded length matched the DER metadata (LZFSE has no checksum)"
    }
}

/// Keep `bytes[start..start + length]` in the same allocation: no copy of
/// a payload that may be hundreds of MiB.
fn keep_range(mut bytes: Vec<u8>, start: usize, length: usize) -> Vec<u8> {
    bytes.truncate(start + length);
    bytes.drain(..start);
    bytes
}

pub enum LoadOutcome {
    Loaded(Loaded),
    /// Not analysable: encrypted without a key, failed decryption, or an
    /// unsupported codec. The value is the explicit state to report.
    Unavailable(Value),
}

/// Unwrap an IM4P/IMG4 (decrypting with `iv_key` when given and decoding
/// complzss/LZFSE) or pass a raw image through.
///
/// Memory: the input is decrypted or sliced in its own allocation, and an
/// expansion is reserved once at its declared size within
/// [`in_memory_output_limit`], so one call holds at most the input plus that
/// limit. Beyond it the state is `refused`, before any output is allocated.
pub fn load(bytes: Vec<u8>, iv_key: Option<&str>) -> Result<LoadOutcome> {
    let kind = img4::probe(&mut Cursor::new(&bytes), 0, bytes.len() as u64)?;
    let Some(kind) = kind else {
        return Ok(LoadOutcome::Loaded(Loaded {
            bytes,
            verbatim_offset: Some(0),
            origin: json!({"container": "raw", "transform": "none"}),
            provenance: None,
        }));
    };
    let encryption = img4_crypt::encryption_state(&bytes)?;
    let container = match kind {
        img4::Img4Kind::Img4 => "img4",
        img4::Img4Kind::Im4p => "im4p",
    };
    let output_limit = in_memory_output_limit(encryption.payload_length);
    let refused = |declared: u64| {
        LoadOutcome::Unavailable(json!({
            "status": "refused",
            "container": kind,
            "reason": "in_memory_expansion_limit",
            "declared_expanded_length": declared,
            "in_memory_limit": output_limit,
            "detail": "The payload declares more expanded bytes than one in-memory call may hold \
                       for its compressed size; nothing was expanded. Materialize it to the store \
                       to expand it as a stream.",
        }))
    };
    if encryption.state != "plaintext" {
        let Some(iv_key) = iv_key else {
            return Ok(LoadOutcome::Unavailable(json!({
                "status": "encrypted",
                "container": kind,
                "encryption": encryption,
            })));
        };
        let (iv, key) = img4_crypt::parse_iv_key(iv_key)?;
        let mut output = Vec::new();
        return Ok(
            match img4_crypt::decrypt(bytes, &iv, key.expose(), output_limit, &mut output)? {
                DecryptOutcome::Decrypted(result) => {
                    let transform = if result.decoded.is_some() {
                        "decrypted_decompressed"
                    } else {
                        "decrypted"
                    };
                    let algorithm = match &result.decoded {
                        Some(decoded) => format!("{}+{}", result.cipher, codec_name(decoded)),
                        None => result.cipher.clone(),
                    };
                    let validation = if result.iv_verified {
                        format!(
                            "plaintext recognized as {} by magic bytes in the first AES block{}",
                            result.plaintext_kind,
                            result
                                .decoded
                                .as_ref()
                                .map_or(String::new(), |decoded| format!(
                                    "; {}",
                                    decode_validation(decoded)
                                ))
                        )
                    } else {
                        format!(
                            "plaintext recognized as {} by a marker past the first AES block: \
                             bytes 0..16 depend on the IV and were not checked",
                            result.plaintext_kind
                        )
                    };
                    let mut provenance = derived(
                        container,
                        transform,
                        "user_supplied_iv_key",
                        algorithm,
                        result.iv_verified,
                        "",
                        &result.warnings,
                    );
                    provenance.validation = validation;
                    LoadOutcome::Loaded(Loaded {
                        bytes: output,
                        verbatim_offset: None,
                        origin: json!({
                            "container": kind,
                            "transform": transform,
                            "observation": "derived",
                            "validated": result.iv_verified,
                            "encryption": encryption,
                            "decryption": result,
                        }),
                        provenance: Some(provenance),
                    })
                }
                DecryptOutcome::Failed {
                    reason: "decrypted_stream_not_expandable",
                    detail,
                } if detail == "im4p_expanded_length_exceeds_limit" => {
                    refused(encryption.payload_length)
                }
                outcome => LoadOutcome::Unavailable(json!({
                    "status": "failed",
                    "container": kind,
                    "encryption": encryption,
                    "decryption": outcome,
                })),
            },
        );
    }
    if let Some(signature) = encryption.compression_signature {
        let start = encryption.payload_offset as usize;
        let payload = &bytes[start..start + encryption.payload_length as usize];
        let declared = img4_decode::declared_expanded_length(
            payload,
            signature,
            img4::inspect_range(&mut Cursor::new(&bytes), 0, bytes.len() as u64, 64)?
                .payload
                .declared_uncompressed_length,
        );
        let mut output = Vec::new();
        match declared {
            Some(declared) if declared > output_limit => return Ok(refused(declared)),
            Some(declared) => {
                if output.try_reserve_exact(declared as usize).is_err() {
                    return Ok(refused(declared));
                }
            }
            None => {}
        }
        let outcome = img4_decode::decode_range(
            &mut Cursor::new(&bytes),
            0,
            bytes.len() as u64,
            output_limit,
            &mut output,
        );
        drop(bytes);
        return Ok(match outcome {
            Ok(DecodeOutcome::Decoded(decoded)) => LoadOutcome::Loaded(Loaded {
                bytes: output,
                verbatim_offset: None,
                provenance: Some(derived(
                    container,
                    "decompressed",
                    "none",
                    codec_name(&decoded).to_owned(),
                    true,
                    decode_validation(&decoded),
                    &[],
                )),
                origin: json!({
                    "container": kind,
                    "transform": "decompressed",
                    "observation": "derived",
                    "decoded": decoded,
                }),
            }),
            Ok(DecodeOutcome::Unsupported {
                reason: "im4p_expanded_length_exceeds_limit",
            }) => refused(declared.unwrap_or(0)),
            Ok(DecodeOutcome::Unsupported { reason }) => LoadOutcome::Unavailable(json!({
                "status": "unsupported", "container": kind, "reason": reason,
            })),
            Err(error) => LoadOutcome::Unavailable(json!({
                "status": "failed", "container": kind, "reason": format!("{error:#}"),
            })),
        });
    }
    let start = encryption.payload_offset;
    let length = encryption.payload_length;
    Ok(LoadOutcome::Loaded(Loaded {
        bytes: keep_range(bytes, start as usize, length as usize),
        verbatim_offset: Some(start),
        origin: json!({
            "container": kind,
            "transform": "none",
            "payload_type": encryption.component_type,
            "payload_offset": start,
        }),
        provenance: None,
    }))
}

/// What a plaintext payload is, by its own bytes.
pub fn payload_kind(bytes: &[u8]) -> &'static str {
    if sep::looks_like_sep_firmware(bytes) {
        return "sep_firmware";
    }
    if iboot::identify_banner(bytes).is_some() {
        return "iboot_family";
    }
    img4_crypt::recognize_plaintext(bytes).unwrap_or(if iboot::guess_arch(bytes).is_some() {
        "raw_code"
    } else {
        "unknown"
    })
}

#[derive(Debug, Clone, Default)]
pub struct InspectOptions {
    pub base: Option<u64>,
    pub arch: Option<RawArch>,
    /// IV+key text; cleared on drop and redacted from Debug.
    pub iv_key: Option<SecretText>,
    pub offset: usize,
    pub limit: usize,
}

/// One-call inspection of a firmware component.
pub fn inspect(bytes: Vec<u8>, options: &InspectOptions) -> Result<Value> {
    let input_size = bytes.len();
    let loaded = match load(bytes, options.iv_key.as_ref().map(SecretText::expose))? {
        LoadOutcome::Loaded(loaded) => loaded,
        LoadOutcome::Unavailable(mut state) => {
            state["input_size"] = json!(input_size);
            state["next_steps"] = json!([
                "Encrypted payloads stay encrypted: supply the unwrapped IV+key (hex) to decrypt. \
                 Keys are never searched for or recovered."
            ]);
            return Ok(state);
        }
    };
    let kind = payload_kind(&loaded.bytes);
    let mut report = json!({
        "status": "complete",
        "input_size": input_size,
        "payload_size": loaded.bytes.len(),
        "origin": loaded.origin,
        "payload_kind": kind,
    });
    match kind {
        "iboot_family" | "raw_code" => {
            let inspection = iboot::inspect(&loaded.bytes, options.arch, options.base);
            if let (Some(arch), Some(base), Some(layout)) = (
                inspection.architecture,
                inspection.base.base,
                &inspection.layout,
            ) {
                let symbols =
                    iboot_symbols::symbolicate(&loaded.bytes, arch, base, layout.code_end);
                report["symbol_summary"] = json!({
                    "commands": symbols.commands.len(),
                    "env_defaults": symbols.env_defaults.len(),
                    "tasks": symbols.tasks.len(),
                    "function_labels": symbols.functions.len(),
                    "source_paths": symbols.source_paths.len(),
                    "unsupported": symbols.unsupported,
                    "note": "Labels are inferred; page them with the iboot-symbols operation.",
                });
            }
            report["status"] = json!(inspection.status);
            report["iboot"] = serde_json::to_value(inspection)?;
        }
        "sep_firmware" => {
            let mut inspection = sep::inspect(&loaded.bytes);
            report["status"] = json!(inspection.status);
            let total = inspection.children.len();
            inspection.children.truncate(sep::MAX_PAGE);
            inspection.cross_image_calls.truncate(64);
            report["sep"] = serde_json::to_value(&inspection)?;
            report["sep"]["children_total"] = json!(total);
        }
        "devicetree" => {
            let page = devicetree::nodes(&loaded.bytes, 0, 1)?;
            report["devicetree"] = json!({
                "total_nodes": page.total_nodes,
                "status": page.status,
                "root": page.nodes.first(),
            });
        }
        "trust_cache" => {
            let page = trustcache::page(&loaded.bytes, 0, 0)?;
            report["trust_cache"] = serde_json::to_value(page)?;
        }
        "macho" => {
            report["next_steps"] = json!([
                "The payload is a Mach-O image: materialize it and use the regular Mach-O analysis."
            ]);
        }
        _ => {
            report["status"] = json!("unsupported");
            report["note"] = json!("The payload matches no supported firmware format.");
        }
    }
    Ok(report)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind {
    Commands,
    Env,
    Tasks,
    Functions,
    SourcePaths,
}

/// A page of iBoot symbolication records of one kind.
pub fn iboot_symbol_page(
    bytes: Vec<u8>,
    kind: SymbolKind,
    options: &InspectOptions,
) -> Result<Value> {
    let loaded = match load(bytes, options.iv_key.as_ref().map(SecretText::expose))? {
        LoadOutcome::Loaded(loaded) => loaded,
        LoadOutcome::Unavailable(state) => return Ok(state),
    };
    let inspection = iboot::inspect(&loaded.bytes, options.arch, options.base);
    let (Some(arch), Some(base), Some(layout)) = (
        inspection.architecture,
        inspection.base.base,
        &inspection.layout,
    ) else {
        return Ok(json!({
            "status": "unsupported",
            "reason": "the architecture or load base is unknown; pass --arch/--base",
            "base": inspection.base,
        }));
    };
    let symbols = iboot_symbols::symbolicate(&loaded.bytes, arch, base, layout.code_end);
    let limit = options.limit.min(1000);
    fn page<T: Serialize>(items: &[T], offset: usize, limit: usize) -> Result<(Value, usize)> {
        let end = offset.saturating_add(limit).min(items.len());
        let slice = items.get(offset.min(items.len())..end).unwrap_or_default();
        Ok((serde_json::to_value(slice)?, items.len()))
    }
    let (records, total) = match kind {
        SymbolKind::Commands => page(&symbols.commands, options.offset, limit)?,
        SymbolKind::Env => page(&symbols.env_defaults, options.offset, limit)?,
        SymbolKind::Tasks => page(&symbols.tasks, options.offset, limit)?,
        SymbolKind::Functions => page(&symbols.functions, options.offset, limit)?,
        SymbolKind::SourcePaths => page(&symbols.source_paths, options.offset, limit)?,
    };
    let end = options
        .offset
        .saturating_add(records.as_array().map_or(0, Vec::len));
    Ok(json!({
        "status": if symbols.truncated { "partial" } else { "complete" },
        "base": base,
        "base_state": inspection.base.state,
        "base_confidence": inspection.base.confidence,
        "total": total,
        "offset": options.offset,
        "next_offset": (end < total).then_some(end),
        "records": records,
        "unsupported": symbols.unsupported,
        "basis_note": "Strings and pointers are observed bytes; labels are inferred from usage or shape.",
    }))
}

#[derive(Debug, Clone, Default)]
pub struct SelectOptions {
    pub base: Option<u64>,
    pub arch: Option<RawArch>,
    pub child: Option<usize>,
    /// IV+key text; cleared on drop and redacted from Debug.
    pub iv_key: Option<SecretText>,
    /// Where the code is, by the user's word; empty to infer it.
    pub code: Vec<CodeRange>,
}

/// Addresses of code the user states, the end not included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeRange {
    pub start: u64,
    pub end: u64,
}

const USER_LAYOUT: &str = "user_supplied";

/// The segments of an image of `size` bytes at `base` whose code is in `code`:
/// one for each range, and one for each stretch between them, which is data.
/// Ranges that touch are one, so the order and the cuts of the same statement
/// make no other view.
fn user_layout(
    code: &[CodeRange],
    architecture: RawArch,
    base: u64,
    size: u64,
) -> Result<Vec<iboot::RawSegment>> {
    let alignment = match architecture {
        RawArch::Aarch64 => 4,
        RawArch::Arm32 => 2,
    };
    let image_end = base
        .checked_add(size)
        .context("the image does not fit in the address space at this base")?;
    let mut code = code.to_vec();
    code.sort_by_key(|range| (range.start, range.end));
    let mut joined: Vec<CodeRange> = Vec::new();
    for range in code {
        let CodeRange { start, end } = range;
        let text = format!("--code 0x{start:x}:0x{end:x}");
        ensure!(start != end, "{text} is empty");
        ensure!(
            start < end,
            "{text} ends before it starts; write START:END, the end not included"
        );
        ensure!(
            start.is_multiple_of(alignment) && end.is_multiple_of(alignment),
            "{text} is not aligned: both addresses must be multiples of {alignment} \
             (Thumb code is named by its even address)"
        );
        ensure!(
            base <= start && end <= image_end,
            "{text} is outside the image, which is at 0x{base:x}:0x{image_end:x}"
        );
        match joined.last_mut() {
            Some(last) if start < last.end => {
                bail!("{text} overlaps --code 0x{:x}:0x{:x}", last.start, last.end)
            }
            Some(last) if start == last.end => last.end = end,
            _ => joined.push(range),
        }
    }
    let mut segments = Vec::new();
    let mut segment = |start: u64, end: u64, executable: bool| {
        if start < end {
            segments.push(iboot::RawSegment {
                name: if executable { "code" } else { "data" }.to_owned(),
                offset: start - base,
                size: end - start,
                executable,
                writable: !executable,
            });
        }
    };
    let mut at = base;
    for range in joined {
        segment(at, range.start, false);
        segment(range.start, range.end, true);
        at = range.end;
    }
    segment(at, image_end, false);
    ensure!(
        segments.len() <= MAX_VIEW_SEGMENTS,
        "too many --code ranges: with the data between them they make {} segments, and a view \
         holds {MAX_VIEW_SEGMENTS}",
        segments.len()
    );
    Ok(segments)
}

/// Pin a firmware image (or one SEP child) for native analysis. Returns
/// the view snapshot and a report with every intermediate child published.
pub fn select(
    root: &Path,
    parent_path: &Path,
    parent_binary_id: &str,
    options: &SelectOptions,
) -> Result<(store::Snapshot, RawFirmwareView, Value)> {
    store::validate_binary_id(parent_binary_id)?;
    let bytes = read_input(parent_path)?;
    let mut report = json!({});
    let mut loaded = match load(bytes, options.iv_key.as_ref().map(SecretText::expose))? {
        LoadOutcome::Loaded(loaded) => loaded,
        LoadOutcome::Unavailable(state) => {
            bail!(
                "the firmware payload is not available for analysis: {}",
                serde_json::to_string(&state)?
            )
        }
    };
    // Analyse verbatim payload ranges in place; publish transformed bytes.
    let (backing_id, backing_offset) = match loaded.verbatim_offset {
        Some(offset) => (parent_binary_id.to_ascii_lowercase(), offset),
        None => {
            let snapshot = loaded.publish_derived(root, Some(parent_binary_id))?;
            report["plaintext_child"] = json!({
                "binary_id": snapshot.binary_id,
                "size": snapshot.size,
                "observation": "derived",
                "origin": loaded.origin,
                "provenance": loaded.provenance,
            });
            (snapshot.binary_id, 0)
        }
    };
    let bytes = &loaded.bytes;
    let view = match options.child {
        Some(index) => {
            let inspection = sep::inspect(bytes);
            let child = inspection
                .children
                .get(index)
                .with_context(|| format!("the firmware has no child {index}"))?;
            report["child"] = serde_json::to_value(child)?;
            if child.segments.is_empty() {
                let start = child.file_offset as usize;
                let slice = &bytes[start..start + child.size as usize];
                raw_view(
                    slice,
                    &backing_id,
                    backing_offset + child.file_offset,
                    options,
                    format!("SEP child {index} ({})", child.role),
                    &mut report,
                )?
            } else {
                ensure!(
                    options.code.is_empty(),
                    "child {index} declares its own segments: --code does not apply to it"
                );
                let architecture = options
                    .arch
                    .map(RawArch::name)
                    .or(child.architecture)
                    .context("the child's architecture is unknown; pass --arch")?;
                let segments = child
                    .segments
                    .iter()
                    .filter(|segment| segment.memory_size != 0)
                    .map(|segment| ViewSegment {
                        name: segment.name.clone(),
                        address: segment.address,
                        file_offset: backing_offset + segment.file_offset,
                        file_size: segment.file_size,
                        memory_size: segment.memory_size,
                        executable: segment.executable,
                        writable: segment.writable,
                    })
                    .collect();
                let declared = child.format == "macho";
                RawFirmwareView {
                    version: 1,
                    parent_binary_id: backing_id.clone(),
                    label: format!(
                        "SEP child {index} {}",
                        child.name.as_deref().unwrap_or(child.role)
                    ),
                    architecture: architecture.to_owned(),
                    entry: child.entry,
                    entry_mode: None,
                    base: child.vm_address,
                    entries: Vec::new(),
                    abi: None,
                    platform: None,
                    container: None,
                    base_state: if declared { "declared" } else { "app_table" }.to_owned(),
                    base_confidence: if declared { "declared" } else { "table" }.to_owned(),
                    layout_state: "declared".to_owned(),
                    segments,
                }
            }
        }
        None => raw_view(
            bytes,
            &backing_id,
            backing_offset,
            options,
            iboot::identify_banner(bytes).map_or_else(
                || "raw firmware".to_owned(),
                |banner| format!("{} {}", banner.family, banner.build_tag.unwrap_or_default()),
            ),
            &mut report,
        )?,
    };
    let code_ranges = view.layout_state != "declared";
    let mut published = publish_view(root, view, report)?;
    if code_ranges {
        published.2["next_steps"][1] = json!(
            "The load base and code/data layout are labelled in the view; rerun with --base or \
             --code START:END (repeat for several) to state them."
        );
    }
    Ok(published)
}

pub(crate) fn publish_view(
    root: &Path,
    view: RawFirmwareView,
    mut report: Value,
) -> Result<(store::Snapshot, RawFirmwareView, Value)> {
    validate_view(&view)?;
    let snapshot = native_view::publish(root, &encode_view(&view)?)?;
    report["status"] = json!("complete");
    report["binary_id"] = json!(snapshot.binary_id);
    report["kind"] = json!("raw_firmware_view");
    report["view"] = serde_json::to_value(&view)?;
    report["next_steps"] = json!([
        "Use this binary_id with find/decompile/xrefs/callers/sweep like any other image.",
        "The load base and code/data layout are labelled in the view; rerun with --base to override."
    ]);
    Ok((snapshot, view, report))
}

pub(crate) fn raw_view(
    bytes: &[u8],
    backing_id: &str,
    backing_offset: u64,
    options: &SelectOptions,
    label: String,
    report: &mut Value,
) -> Result<RawFirmwareView> {
    let inspection = iboot::inspect(bytes, options.arch, options.base);
    let architecture = inspection
        .architecture
        .context("the image architecture is unknown; pass --arch aarch64 or --arch arm")?;
    let base = inspection.base.base.with_context(|| {
        format!(
            "no load base could be inferred ({}); pass --base",
            serde_json::to_string(&inspection.base).unwrap_or_default()
        )
    })?;
    let layout = inspection.layout.clone().context("no layout")?;
    let (layout_state, layout_segments) = if options.code.is_empty() {
        (layout.state, layout.segments.clone())
    } else {
        let size = bytes.len() as u64;
        let segments = user_layout(&options.code, architecture, base, size)?;
        (USER_LAYOUT, segments)
    };
    let is_code = |address: u64| {
        layout_segments.iter().any(|segment| {
            segment.executable && (segment.offset..segment.offset + segment.size).contains(&address)
        })
    };
    let segments: Vec<ViewSegment> = layout_segments
        .iter()
        .filter(|segment| segment.size != 0)
        .map(|segment| ViewSegment {
            name: segment.name.clone(),
            address: base + segment.offset,
            file_offset: backing_offset + segment.offset,
            file_size: segment.size,
            memory_size: segment.size,
            executable: segment.executable,
            writable: segment.writable,
        })
        .collect();
    let view = RawFirmwareView {
        version: 1,
        parent_binary_id: backing_id.to_owned(),
        label,
        architecture: architecture.name().to_owned(),
        // The first byte, unless the user says that no code is there.
        entry: is_code(0).then_some(base),
        entry_mode: None,
        base: Some(base),
        entries: Vec::new(),
        abi: None,
        platform: None,
        container: None,
        base_state: inspection.base.state.to_owned(),
        base_confidence: inspection.base.confidence.to_owned(),
        layout_state: layout_state.to_owned(),
        segments,
    };
    report["base"] = serde_json::to_value(&inspection.base)?;
    report["layout"] = if options.code.is_empty() {
        serde_json::to_value(&layout)?
    } else {
        json!({"state": layout_state, "segments": layout_segments})
    };
    report["banner"] = serde_json::to_value(&inspection.banner)?;
    Ok(view)
}

/// The rules for the first two words of a vector table that hold wherever the
/// image is.
pub(crate) fn check_cortex_m_vectors(initial_sp: u32, reset_vector: u32) -> Result<()> {
    ensure!(
        initial_sp != 0,
        "invalid Cortex-M initial stack pointer 0x{initial_sp:08x}: it is zero"
    );
    ensure!(
        initial_sp.is_multiple_of(4),
        "invalid Cortex-M initial stack pointer 0x{initial_sp:08x}: it is not 4-byte aligned"
    );
    ensure!(
        reset_vector & 1 != 0,
        "Cortex-M reset vector 0x{reset_vector:08x} is missing the Thumb bit"
    );
    Ok(())
}

/// Inspect an explicitly selected little-endian Cortex-M dump. When selecting,
/// pin the same validated mapping for native analysis.
pub(crate) fn cortex_m(bytes: &[u8], base: u64, selection: Option<(&Path, &str)>) -> Result<Value> {
    let vectors = bytes
        .first_chunk::<8>()
        .context("truncated Cortex-M vector table")?;
    let initial_sp = u32::from_le_bytes(vectors[..4].try_into()?);
    let reset_vector = u32::from_le_bytes(vectors[4..].try_into()?);
    let entry = u64::from(reset_vector & !1);
    let size = bytes.len() as u64;
    ensure!(
        base.is_multiple_of(4) && base.checked_add(size).is_some_and(|end| end <= 1 << 32),
        "Cortex-M flash mapping needs a word-aligned base and must fit in the 32-bit address space"
    );
    check_cortex_m_vectors(initial_sp, reset_vector)?;
    ensure!(
        entry >= base + 8 && entry + 2 <= base + size,
        "Cortex-M reset handler 0x{entry:x} is outside the mapped flash payload [0x{:x}, 0x{:x}); check --base",
        base + 8,
        base + size
    );

    let report = json!({
        "status": "complete", "payload_kind": "cortex_m", "input_size": size, "payload_size": size,
        "origin": {"container": "raw", "transform": "none"},
        "cortex_m": {"base": base, "base_state": "user_supplied", "initial_sp": initial_sp,
            "reset_vector": reset_vector, "entry": entry, "entry_mode": ArmMode::Thumb},
    });
    let Some((root, parent_id)) = selection else {
        return Ok(report);
    };
    // Only the first two vector words are known. Other handlers may precede reset.
    let segments = [
        ("initial_vectors", 0, 8, false),
        ("flash", 8, size - 8, true),
    ]
    .into_iter()
    .map(|(name, offset, length, executable)| ViewSegment {
        name: name.to_owned(),
        address: base + offset,
        file_offset: offset,
        file_size: length,
        memory_size: length,
        executable,
        writable: false,
    })
    .collect();
    let view = RawFirmwareView {
        version: 1,
        parent_binary_id: parent_id.to_ascii_lowercase(),
        label: "Cortex-M flash".to_owned(),
        architecture: "arm".to_owned(),
        entry: Some(entry),
        entry_mode: Some(ArmMode::Thumb),
        base: Some(base),
        base_state: "user_supplied".to_owned(),
        base_confidence: "user".to_owned(),
        layout_state: "flat_flash".to_owned(),
        segments,
        entries: Vec::new(),
        abi: None,
        platform: None,
        container: None,
    };
    Ok(publish_view(root, view, report)?.2)
}

/// How a raw 68000-family image is mapped.
pub(crate) struct M68kOptions<'a> {
    pub cpu: crate::m68k::Cpu,
    /// The address of the first byte of the file.
    pub base: u64,
    /// Addresses of code the user named.
    pub entries: &'a [u64],
    /// The image starts with the exception vector table.
    pub vectors: bool,
    /// What the same file maps above the image, in address order.
    pub others: &'a [ViewSegment],
}

/// The first bytes of `path` hold a Sega Mega Drive / Genesis ROM header.
pub(crate) fn file_is_mega_drive(path: &Path) -> bool {
    let mut prefix = [0_u8; crate::m68k::MEGA_DRIVE_HEADER_END];
    File::open(path)
        .and_then(|mut file| file.read_exact(&mut prefix))
        .is_ok()
        && crate::m68k::is_mega_drive(&prefix)
}

/// Inspect a raw 68000-family image mapped at a user-given base, or a Sega
/// Mega Drive / Genesis ROM (recognized by its header; `options` is then
/// `None`, or names base 0). When selecting, pin the mapping for native
/// analysis.
///
/// Observed: the vector table words and the ROM header fields. Chosen by
/// the user: the base, the processor and the extra entries. That a vector
/// names code is the processor's rule for the table, and holds only when
/// the image really starts with it.
pub(crate) fn m68k(
    bytes: &[u8],
    options: Option<&M68kOptions<'_>>,
    abi: crate::m68k::Abi,
    selection: Option<(&Path, &str)>,
) -> Result<Value> {
    let parent = selection.map_or("", |(_, id)| id);
    let (report, view) = m68k_view(bytes, options, abi, parent)?;
    Ok(match selection {
        Some((root, _)) => publish_view(root, view, report)?.2,
        None => report,
    })
}

/// The report and the view of [`m68k`]; the view is not stored.
pub(crate) fn m68k_view(
    bytes: &[u8],
    options: Option<&M68kOptions<'_>>,
    abi: crate::m68k::Abi,
    parent_id: &str,
) -> Result<(Value, RawFirmwareView)> {
    use crate::m68k::{Cpu, MEGA_DRIVE_HEADER, MEGA_DRIVE_HEADER_END, VECTOR_TABLE_BYTES};
    let size = bytes.len() as u64;
    let mega_drive = crate::m68k::is_mega_drive(bytes)
        && options.is_none_or(|options| options.base == 0 && options.cpu == Cpu::M68000);
    let default = M68kOptions {
        cpu: Cpu::M68000,
        base: 0,
        entries: &[],
        vectors: true,
        others: &[],
    };
    let options = match options {
        Some(options) => options,
        None => {
            ensure!(
                mega_drive,
                "not a Sega Mega Drive ROM: pass --arch m68k (or m68020) and --base"
            );
            &default
        }
    };
    let base = options.base;
    let vectors = options.vectors || mega_drive;
    ensure!(
        size >= 2
            && base.is_multiple_of(2)
            && base.checked_add(size).is_some_and(|end| end <= 1 << 32),
        "a 68000-family image needs an even base and must fit in the 32-bit address space"
    );
    // Non-executable prefix: the vector table, and the ROM header.
    let code_start = match (mega_drive, vectors) {
        (true, _) => MEGA_DRIVE_HEADER_END as u64,
        (false, true) => VECTOR_TABLE_BYTES as u64,
        (false, false) => 0,
    };
    ensure!(
        size > code_start || size == code_start && !options.others.is_empty(),
        "the image ends within its exception vector table or ROM header"
    );
    let is_code = |address: u64| {
        let within = |start: u64, end: u64| address >= start && address + 2 <= end;
        address.is_multiple_of(2)
            && (within(base + code_start, base + size)
                || options.others.iter().any(|other| {
                    other.executable && within(other.address, other.address + other.memory_size)
                }))
    };
    let mut report = json!({
        "status": "complete",
        "payload_kind": if mega_drive { "sega_mega_drive" } else { "m68k_raw" },
        "input_size": size, "payload_size": size,
        "origin": {"container": "raw", "transform": "none"},
    });
    let mut details = json!({
        "architecture": options.cpu.architecture(abi),
        "abi": abi.name(),
        "base": base,
        "base_state": if mega_drive { "platform" } else { "user_supplied" },
        "byte_order": "big_endian",
    });
    let mut entry = None;
    let mut entries = Vec::<ViewEntry>::new();
    if vectors {
        let (ssp, table) =
            crate::m68k::vector_table(bytes).context("truncated exception vector table")?;
        details["initial_ssp"] = json!(ssp);
        let mut rows = Vec::new();
        for vector in table {
            let slot = (vector.index * 4) as u64;
            let code = is_code(vector.address);
            let name = crate::m68k::vector_name(vector.index);
            if vector.index == 1 {
                details["reset_pc"] = json!(vector.address);
                ensure!(
                    code,
                    "the reset vector 0x{:x} is odd or outside the image's code; check --base \
                     and --vectors",
                    vector.address
                );
                entry = Some(vector.address);
            } else if code
                && Some(vector.address) != entry
                && !entries.iter().any(|known| known.address == vector.address)
            {
                entries.push(ViewEntry {
                    address: vector.address,
                    name: name.clone(),
                    slot: Some(slot),
                    mode: None,
                });
            }
            // Vectors that name no code of the image are counted, not listed.
            if code {
                rows.push(
                    json!({"vector": vector.index, "name": name, "address": vector.address,
                    "file_offset": slot}),
                );
            }
        }
        details["vectors_into_code"] = json!(rows);
        details["vectors_read"] = json!(crate::m68k::VECTOR_COUNT);
    }
    for &address in options.entries {
        ensure!(
            is_code(address),
            "entry 0x{address:x} is odd or outside the image's code"
        );
        if entry.is_none() {
            entry = Some(address);
        } else if Some(address) != entry && !entries.iter().any(|known| known.address == address) {
            entries.push(ViewEntry {
                address,
                name: "user_entry".to_owned(),
                slot: None,
                mode: None,
            });
        }
    }
    details["entry"] = json!(entry);
    details["entry_points"] = json!(usize::from(entry.is_some()) + entries.len());
    if entry.is_none() {
        details["note"] =
            json!("no entry point: pass --entry or --vectors, or analyze addresses with --address");
    }
    if mega_drive {
        let text = |offset: usize, length: usize| {
            String::from_utf8_lossy(&bytes[offset..offset + length])
                .trim_end()
                .to_owned()
        };
        let mut header = json!({"file_offset": MEGA_DRIVE_HEADER});
        for (name, offset, length) in crate::m68k::MEGA_DRIVE_TEXT_FIELDS {
            header[name] = json!(text(offset, length));
        }
        for (name, offset) in crate::m68k::MEGA_DRIVE_ADDRESS_FIELDS {
            header[name] = json!(u32::from_be_bytes(bytes[offset..offset + 4].try_into()?));
        }
        header["checksum"] = json!(u16::from_be_bytes(bytes[0x18e..0x190].try_into()?));
        details["rom_header"] = header;
    }
    report["m68k"] = details;
    let mut segments = Vec::new();
    let mut segment = |name: &str, start: u64, end: u64, executable: bool| {
        if end > start {
            segments.push(ViewSegment {
                name: name.to_owned(),
                address: base + start,
                file_offset: start,
                file_size: end - start,
                memory_size: end - start,
                executable,
                writable: false,
            });
        }
    };
    if vectors {
        segment("vectors", 0, VECTOR_TABLE_BYTES as u64, false);
    }
    if mega_drive {
        segment(
            "rom_header",
            MEGA_DRIVE_HEADER as u64,
            MEGA_DRIVE_HEADER_END as u64,
            false,
        );
    }
    segment(
        if mega_drive { "rom" } else { "image" },
        code_start,
        size,
        true,
    );
    segments.extend_from_slice(options.others);
    let view = RawFirmwareView {
        version: 1,
        parent_binary_id: parent_id.to_ascii_lowercase(),
        label: if mega_drive {
            "Sega Mega Drive ROM".to_owned()
        } else {
            format!(
                "{} raw image",
                options.cpu.architecture(crate::m68k::Abi::None)
            )
        },
        architecture: options.cpu.architecture(abi).to_owned(),
        entry,
        entry_mode: None,
        base: Some(base),
        base_state: if mega_drive {
            "platform"
        } else {
            "user_supplied"
        }
        .to_owned(),
        base_confidence: if mega_drive { "platform" } else { "user" }.to_owned(),
        layout_state: if mega_drive {
            "mega_drive_rom"
        } else if vectors {
            "m68k_vector_image"
        } else {
            "m68k_flat"
        }
        .to_owned(),
        segments,
        entries,
        abi: (abi != crate::m68k::Abi::None).then(|| abi.name().to_owned()),
        platform: None,
        container: None,
    };
    Ok((report, view))
}

/// Warnings an analysis of a view must carry: what was inferred.
pub(crate) fn view_warnings(view: &RawFirmwareView) -> Vec<String> {
    if view.is_gba() {
        return crate::gba_view::warnings(view);
    }
    if view.is_dos_com() {
        return crate::dos_view::warnings();
    }
    let mut warnings = Vec::new();
    if view.base_state != "declared" {
        warnings.push(format!(
            "raw firmware view: load base 0x{:x} is {} (confidence {}), not declared by the image",
            view.base.unwrap_or(0),
            view.base_state,
            view.base_confidence
        ));
    }
    if let Some(container) = &view.container {
        if container.processor_basis == "inferred" {
            warnings.push(format!(
                "the processor is inferred, the file does not name it: {}",
                container
                    .processor_evidence
                    .as_deref()
                    .unwrap_or("no evidence recorded")
            ));
        }
        if container.ranges > 1 {
            warnings.push(format!(
                "the file has {} separate address ranges; it has no bytes between them, and \
                 nothing is mapped there",
                container.ranges
            ));
        }
    }
    if view.layout_state == "flat_flash" {
        warnings.push(
            "raw Cortex-M flash: memory after the initial vectors may contain both code and data"
                .to_owned(),
        );
    } else if crate::m68k::is_m68k(&view.architecture) {
        warnings.push(
            "raw 68000-family image: executable ranges hold data as well as code; functions \
             start only at the entry, exception vectors, user-given addresses and direct call \
             targets, and no calling convention is assumed"
                .to_owned(),
        );
    } else if view.layout_state == USER_LAYOUT {
        warnings.push(
            "raw firmware view: the code ranges are supplied by the user; everything outside \
             them is taken for data"
                .to_owned(),
        );
    } else if view.layout_state != "declared" {
        warnings.push(
            "raw firmware view: the code/data split is an inferred layout (page classification)"
                .to_owned(),
        );
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_descriptor_round_trips_and_rejects_invalid_ranges() -> Result<()> {
        let view = RawFirmwareView {
            version: 1,
            parent_binary_id: "a".repeat(64),
            label: "iBoot".into(),
            architecture: "aarch64".into(),
            entry: Some(0x1000),
            entry_mode: None,
            base: Some(0x1000),
            entries: Vec::new(),
            abi: None,
            platform: None,
            container: None,
            base_state: "inferred".into(),
            base_confidence: "high".into(),
            layout_state: "inferred_layout".into(),
            segments: vec![ViewSegment {
                name: "__TEXT".into(),
                address: 0x1000,
                file_offset: 0,
                file_size: 0x100,
                memory_size: 0x100,
                executable: true,
                writable: false,
            }],
        };
        let encoded = encode_view(&view)?;
        assert!(has_view_magic(&encoded));
        let decoded: RawFirmwareView = serde_json::from_slice(&encoded[8..])?;
        assert_eq!(decoded, view);
        let mut bad = view.clone();
        bad.segments[0].file_size = 0x200;
        assert!(validate_view(&bad).is_err());
        let mut bad = view.clone();
        bad.architecture = "x86_64".into();
        assert!(validate_view(&bad).is_err());
        let mut bad = view;
        bad.parent_binary_id = "A".repeat(64);
        assert!(validate_view(&bad).is_err());
        Ok(())
    }

    #[test]
    fn invalid_cortex_m_mappings_are_not_selected() {
        let base = 0x0800_0000;
        let error = |bytes: &[u8], base: u64| {
            format!(
                "{:#}",
                cortex_m(bytes, base, None).expect_err("mapping is refused")
            )
        };
        let outside = |entry: u64| {
            format!(
                "Cortex-M reset handler 0x{entry:x} is outside the mapped flash payload [0x8000008, 0x800000c); check --base"
            )
        };
        let mut bytes = [0; 12];
        bytes[..4].copy_from_slice(&0x2000_8000_u32.to_le_bytes());
        for (vector, expected) in [
            (
                base + 8,
                "Cortex-M reset vector 0x08000008 is missing the Thumb bit".to_owned(),
            ),
            (base + 5, outside(base + 4)),
            (base + 13, outside(base + 12)),
            (base - 1, outside(base - 2)),
        ] {
            bytes[4..8].copy_from_slice(&(vector as u32).to_le_bytes());
            assert_eq!(error(&bytes, base), expected);
        }
        bytes[4..8].copy_from_slice(&((base + 9) as u32).to_le_bytes());
        assert!(cortex_m(&bytes, base, None).is_ok());
        assert_eq!(error(&bytes[..7], base), "truncated Cortex-M vector table");
        assert_eq!(
            error(&bytes[..9], base),
            "Cortex-M reset handler 0x8000008 is outside the mapped flash payload [0x8000008, 0x8000009); check --base"
        );
        assert_eq!(
            error(&bytes, u64::MAX - 3),
            "Cortex-M flash mapping needs a word-aligned base and must fit in the 32-bit address space"
        );
        bytes[0] = 1;
        assert_eq!(
            error(&bytes, base),
            "invalid Cortex-M initial stack pointer 0x20008001: it is not 4-byte aligned"
        );
        bytes[..4].fill(0);
        assert_eq!(
            error(&bytes, base),
            "invalid Cortex-M initial stack pointer 0x00000000: it is zero"
        );
    }

    use crate::img4_crypt::tests::{der, im4p};
    use sha2::{Digest, Sha256};

    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "zword-raw-firmware-{label}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn iboot_plaintext() -> Vec<u8> {
        let mut image = vec![0_u8; 0x4000];
        for word in image[..0x200].chunks_exact_mut(4) {
            word.copy_from_slice(&0xd503_201f_u32.to_le_bytes()); // nop
        }
        image[..4].copy_from_slice(&0x1400_0100_u32.to_le_bytes());
        image[0x200..0x200 + 9].copy_from_slice(b"iBoot for");
        image[0x200 + 9..0x200 + 46].copy_from_slice(b" j42d, Copyright 2007-2015, Apple Inc");
        image[0x280..0x280 + 15].copy_from_slice(b"iBoot-2817.1.94");
        image
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// C2-M1: a decrypted payload is stored with a provenance record (never
    /// the key), labelled derived, and unverified when the IV was not
    /// checked; every later reader of the child gets that label.
    #[test]
    fn decrypted_children_carry_provenance_and_an_unverified_iv_is_labelled() -> Result<()> {
        let scratch = Scratch::new("provenance");
        let store = scratch.0.join("store");
        let iv = [9_u8; 16];
        let key: Vec<u8> = (0..32).collect();
        let plaintext = iboot_plaintext();
        let mut ciphertext = plaintext.clone();
        crate::img4_crypt_aes::Aes::new(&key)
            .unwrap()
            .cbc_encrypt(&iv, &mut ciphertext);
        let file = im4p(b"ibot", &ciphertext, &[(1, [0; 16], vec![0; 32])]);
        let input = scratch.0.join("ibot.im4p");
        std::fs::write(&input, &file)?;
        let parent_id = format!("{:x}", Sha256::digest(&file));
        // The wrong IV corrupts block 0 only; the banner past it still matches.
        let mut wrong_iv = iv;
        wrong_iv[0] ^= 0x80;
        let iv_key = format!("{}{}", hex(&wrong_iv), hex(&key));

        let mut args = crate::raw_firmware_cli::FirmwareArgs::default();
        args.iv_key = Some(iv_key.clone());
        let reply = crate::raw_firmware_cli::run_operation(
            crate::raw_firmware_cli::Operation::Decrypt,
            &input,
            Some(&parent_id),
            None,
            &store,
            &args,
        )?;
        assert_eq!(reply["observation"], "derived");
        assert_eq!(reply["provenance"]["validated"], false);
        assert_eq!(reply["provenance"]["key_source"], "user_supplied_iv_key");
        assert_eq!(reply["provenance"]["algorithm"], "aes-256-cbc");
        assert_eq!(reply["provenance"]["parent_binary_id"], parent_id.as_str());
        let child = reply["binary_id"].as_str().unwrap();
        let snapshot = store::open_snapshot(&store, child)?;
        let records = native_view::derived_records(&snapshot);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].observation, "derived");
        assert!(!records[0].validated);
        assert_eq!(records[0].transform, "decrypted");
        // Neither the key nor the IV is stored or repeated.
        let mut stored_text = String::new();
        for entry in std::fs::read_dir(snapshot.parent().unwrap())? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with("derived-") {
                stored_text.push_str(&std::fs::read_to_string(entry.path())?);
            }
        }
        assert!(!stored_text.is_empty());
        for secret in [hex(&key), hex(&wrong_iv), iv_key.clone()] {
            assert!(!stored_text.contains(&secret));
            assert!(!reply.to_string().contains(&secret));
        }
        assert!(!format!("{args:?}").contains(&hex(&key)));

        // Select publishes the same child; the view's image carries the label.
        let (view_snapshot, _, report) = select(
            &store,
            &input,
            &parent_id,
            &SelectOptions {
                base: Some(0x1_8000_0000),
                arch: Some(RawArch::Aarch64),
                child: None,
                iv_key: Some(SecretText::from(iv_key)),
                code: Vec::new(),
            },
        )?;
        assert_eq!(report["plaintext_child"]["binary_id"], child);
        assert_eq!(report["plaintext_child"]["observation"], "derived");
        let image =
            native_view::ImageSource::resolve_in_store(&store, &view_snapshot.path)?.open()?;
        assert!(
            image.dyld_warnings().iter().any(
                |warning| warning.contains("derived payload") && warning.contains("UNVERIFIED")
            ),
            "{:?}",
            image.dyld_warnings()
        );
        // The right IV is still derived, but validated only as far as the
        // banner: block 0 is not checked for iBoot either.
        let right = format!("{}{}", hex(&iv), hex(&key));
        let LoadOutcome::Loaded(loaded) = load(file.clone(), Some(&right))? else {
            anyhow::bail!("expected a decrypted payload");
        };
        assert_eq!(loaded.bytes, plaintext);
        assert!(!loaded.provenance.unwrap().validated);
        Ok(())
    }

    /// C2-M2: a plaintext payload is kept in the input's allocation (no
    /// second copy of up to 512 MiB), and a tiny stream that declares a huge
    /// expansion is refused before anything is expanded or reserved.
    #[test]
    fn in_memory_loads_do_not_copy_or_expand_beyond_their_budget() -> Result<()> {
        let payload = iboot_plaintext();
        let file = im4p(b"ibot", &payload, &[]);
        let input_buffer = file.as_ptr();
        let LoadOutcome::Loaded(loaded) = load(file, None)? else {
            anyhow::bail!("expected a plaintext payload");
        };
        assert_eq!(loaded.bytes, payload);
        assert!(loaded.provenance.is_none());
        assert_eq!(
            loaded.bytes.as_ptr(),
            input_buffer,
            "the payload was copied out of the input"
        );

        // 70 bytes of LZFSE that declare 100 MiB of output.
        let mut stream = b"bvx2".to_vec();
        stream.extend([0x5a; 66]);
        let mut value = der(0x16, b"IM4P");
        value.extend(der(0x16, b"krnl"));
        value.extend(der(0x16, b"test"));
        value.extend(der(0x04, &stream));
        value.extend(der(0x30, b"\x02\x01\x01\x02\x04\x06\x40\x00\x00"));
        let bomb = der(0x30, &value);
        assert!(100 << 20 > in_memory_output_limit(stream.len() as u64));
        let LoadOutcome::Unavailable(state) = load(bomb, None)? else {
            anyhow::bail!("a 100 MiB expansion of 70 bytes was attempted");
        };
        assert_eq!(state["status"], "refused", "{state}");
        assert_eq!(state["declared_expanded_length"], 100 << 20);

        // A real payload's budget: 16 MiB compressed may expand to 512 MiB.
        assert_eq!(in_memory_output_limit(16 << 20), MAX_FIRMWARE_BYTES);
        assert_eq!(in_memory_output_limit(1024), (64 << 20) + 32 * 1024);
        Ok(())
    }
}
