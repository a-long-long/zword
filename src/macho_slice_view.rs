use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;

use crate::artifact::{FatSlice, read_macho_slice};
use crate::image::{Image, ImageInfo};
use crate::{native_view, store};

const MAGIC: &[u8; 8] = b"ZWMSV001";
const VIEW_BYTES: usize = 80;
pub const MAX_SLICE_PAGE_BYTES: usize = 65_536;

/// A stable identity for one architecture slice of a verified universal binary.
#[derive(Debug, Serialize)]
pub struct MachoSliceView {
    pub parent_binary_id: String,
    pub index: usize,
}

#[derive(Serialize)]
pub struct MachoSliceSelection {
    pub view: MachoSliceView,
    pub slice: FatSlice,
    pub image: ImageInfo,
}

#[derive(Serialize)]
pub struct MachoSliceBytes {
    pub offset: u64,
    pub file_offset: u64,
    pub slice_size: u64,
    pub next_offset: Option<u64>,
    pub data_base64: String,
}

pub fn has_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

pub fn read(path: &Path) -> Result<Option<MachoSliceView>> {
    let mut file = File::open(path)?;
    if native_view::read_prefix(&mut file)?.is_some_and(|prefix| has_magic(&prefix)) {
        return read_body(&mut file).map(Some);
    }
    Ok(None)
}

pub(crate) fn read_body(file: &mut File) -> Result<MachoSliceView> {
    ensure!(
        file.metadata()?.len() == VIEW_BYTES as u64,
        "invalid Mach-O slice view size"
    );
    let mut encoded = [0; VIEW_BYTES - MAGIC.len()];
    file.read_exact(&mut encoded)?;
    let parent_binary_id = std::str::from_utf8(&encoded[..64])?;
    store::validate_binary_id(parent_binary_id)?;
    ensure!(
        !parent_binary_id
            .bytes()
            .any(|byte| byte.is_ascii_uppercase()),
        "noncanonical Mach-O slice view digest"
    );
    let index = u64::from_le_bytes(encoded[64..].try_into().unwrap());
    Ok(MachoSliceView {
        parent_binary_id: parent_binary_id.to_owned(),
        index: usize::try_from(index).context("Mach-O slice index exceeds platform range")?,
    })
}

/// Publish a descriptor after validating the selected image in a verified parent.
pub fn select(
    root: &Path,
    parent: &Path,
    parent_binary_id: &str,
    index: usize,
) -> Result<(store::Snapshot, MachoSliceSelection)> {
    store::validate_binary_id(parent_binary_id)?;
    let (image, slice) = Image::open_macho_slice(parent, index)?;
    let (snapshot, view) = publish_slice(root, parent_binary_id, index)?;
    Ok((
        snapshot,
        MachoSliceSelection {
            view,
            slice,
            image: image.info,
        },
    ))
}

fn publish_slice(
    root: &Path,
    parent_binary_id: &str,
    index: usize,
) -> Result<(store::Snapshot, MachoSliceView)> {
    let view = MachoSliceView {
        parent_binary_id: parent_binary_id.to_ascii_lowercase(),
        index,
    };
    let snapshot = native_view::publish(root, &view.encode()?)?;
    Ok((snapshot, view))
}

impl MachoSliceView {
    /// The bytes whose digest identifies this slice, including when the
    /// descriptor is absent and only the verified parent is available.
    pub(crate) fn encode(&self) -> Result<[u8; VIEW_BYTES]> {
        store::validate_binary_id(&self.parent_binary_id)?;
        let mut encoded = [0; VIEW_BYTES];
        encoded[..8].copy_from_slice(MAGIC);
        encoded[8..72].copy_from_slice(self.parent_binary_id.as_bytes());
        encoded[72..].copy_from_slice(&u64::try_from(self.index)?.to_le_bytes());
        Ok(encoded)
    }
}

/// Read an original slice-relative byte range from a verified parent snapshot.
pub fn read_bytes(
    parent: &Path,
    index: usize,
    offset: u64,
    limit: usize,
) -> Result<MachoSliceBytes> {
    ensure!(
        (1..=MAX_SLICE_PAGE_BYTES).contains(&limit),
        "Mach-O slice byte limit must be 1..={MAX_SLICE_PAGE_BYTES}"
    );
    let mut file = File::open(parent)?;
    let slice = read_macho_slice(&mut file, index)?;
    ensure!(
        offset <= slice.size,
        "Mach-O slice byte offset out of range"
    );
    let file_offset = slice.offset + offset;
    let length = (slice.size - offset).min(limit as u64);
    let mut bytes = vec![0; length as usize];
    file.seek(SeekFrom::Start(file_offset))?;
    file.read_exact(&mut bytes)?;
    let end = offset + length;
    Ok(MachoSliceBytes {
        offset,
        file_offset,
        slice_size: slice.size,
        next_offset: (end < slice.size).then_some(end),
        data_base64: STANDARD.encode(bytes),
    })
}

/// The architecture name of a Mach-O CPU type and subtype, as `lipo`
/// prints it (`<mach/machine.h>`). The high byte of the subtype holds
/// capability flags, separate from the subtype ID.
pub fn architecture_name(cpu_type: u32, cpu_subtype: u32) -> Option<&'static str> {
    Some(match (cpu_type, cpu_subtype & 0x00ff_ffff) {
        // CPU_SUBTYPE_X86_64_H (8): Haswell, which lipo names x86_64h.
        (0x0100_0007, 8) => "x86_64h",
        (0x0100_0007, _) => "x86_64",
        (7, _) => "i386",
        (0x0100_000c, 2) => "arm64e",
        (0x0100_000c, crate::image::CPU_SUBTYPE_ARM64E_X1_ID) => "arm64e.x1",
        (0x0100_000c, _) => "arm64",
        (0x0200_000c, _) => "arm64_32",
        (12, _) => "arm",
        _ => return None,
    })
}

/// The order a slice is chosen in when none is named: arm64e, arm64,
/// x86_64, x86_64h, then every other slice in table order. The order is
/// the same on every host, so one file selects the same slice (and the
/// same binary ID and results) on every machine.
pub const DEFAULT_SLICE_ORDER: &[&str] = &["arm64e", "arm64", "x86_64", "x86_64h"];

/// Slices listed in a selection record; a larger table is counted.
const MAX_LISTED_SLICES: usize = 32;

/// One slice of a universal binary as a selection record lists it.
#[derive(Debug, Clone, Serialize)]
pub struct SliceEntry {
    pub index: usize,
    pub architecture: String,
    pub cpu_type: String,
    pub cpu_subtype: String,
    /// `yes` (opened as a thin image), `no` (with `reason`), or
    /// `not_checked` (a slice after the selected one in the order).
    pub analyzable: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Which slice of a universal Mach-O a command analyzes, and why.
#[derive(Debug, Clone, Serialize)]
pub struct UniversalSelection {
    pub container: &'static str,
    pub container_binary_id: String,
    /// `default` when no slice was named, `request` otherwise.
    pub selected_by: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested: Option<String>,
    pub slice_index: usize,
    pub architecture: String,
    /// The binary ID of the slice view that is analyzed.
    pub binary_id: String,
    pub slice_count: usize,
    pub slices: Vec<SliceEntry>,
    pub rule: &'static str,
    pub choose_another: String,
}

const DEFAULT_RULE: &str = "with no slice named, the first slice that opens as a thin image in \
     the order arm64e, arm64, x86_64, x86_64h, then the others in table order (the same on every \
     host); a slice that cannot be analyzed is skipped and listed with its reason";

fn slice_name(slice: &FatSlice) -> String {
    architecture_name(slice.cpu_type, slice.cpu_subtype)
        .map(str::to_owned)
        .unwrap_or_else(|| {
            format!(
                "cpu_type {:#x} subtype {:#x}",
                slice.cpu_type, slice.cpu_subtype
            )
        })
}

fn choose_another(container_binary_id: &str) -> String {
    format!(
        "To analyze another slice, add --image <architecture or index> to a one-call command \
         (decompile, function-at, find-function, ...; MCP: image), or run zword \
         macho-slice-select {container_binary_id} <index> (MCP: select_macho_slice) and pass the \
         returned binary_id to sweep and navigation commands"
    )
}

/// Whether a stored snapshot is a universal Mach-O.
pub fn is_universal(snapshot: &Path) -> Result<bool> {
    Ok(
        crate::artifact::kind(snapshot)? == crate::artifact::ArtifactKind::MachO
            && crate::artifact::is_universal_macho(snapshot)?,
    )
}

/// The index of the slice `request` names: a decimal index, or an
/// architecture name (case-insensitive) exactly one slice has.
fn requested_index(slices: &[FatSlice], request: &str) -> Result<usize> {
    let listed = || {
        slices
            .iter()
            .take(MAX_LISTED_SLICES)
            .map(|slice| format!("{}: {}", slice.index, slice_name(slice)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if let Ok(index) = request.parse::<usize>() {
        ensure!(
            index < slices.len(),
            "the universal binary has {} slices; image {index} is not one (slices are {})",
            slices.len(),
            listed()
        );
        return Ok(index);
    }
    let found: Vec<usize> = slices
        .iter()
        .filter(|slice| slice_name(slice).eq_ignore_ascii_case(request))
        .map(|slice| slice.index)
        .collect();
    match found.as_slice() {
        [index] => Ok(*index),
        [] => anyhow::bail!(
            "no slice of this universal binary is {request:?}; slices are {}",
            listed()
        ),
        _ => anyhow::bail!(
            "more than one slice is {request:?}; name one by index: {}",
            listed()
        ),
    }
}

fn entry(slice: &FatSlice, analyzable: &'static str, reason: Option<String>) -> SliceEntry {
    SliceEntry {
        index: slice.index,
        architecture: slice_name(slice),
        cpu_type: format!("{:#x}", slice.cpu_type),
        cpu_subtype: format!("{:#x}", slice.cpu_subtype),
        analyzable,
        reason,
    }
}

/// Select the slice of the verified universal binary `parent` that a
/// command analyzes: the slice `request` names, or with none the first in
/// [`DEFAULT_SLICE_ORDER`] that opens as a thin image. The slice view is
/// published as [`select`] publishes it. A named slice zword does not
/// analyze is an [`crate::image::UnsupportedMachoArchitecture`] error that
/// names it, its reason and the slices that can be analyzed instead.
pub fn select_for_analysis(
    root: &Path,
    parent: &Path,
    parent_binary_id: &str,
    request: Option<&str>,
) -> Result<(store::Snapshot, UniversalSelection)> {
    store::validate_binary_id(parent_binary_id)?;
    let slices = crate::artifact::read_macho_slices(&mut File::open(parent)?)?;
    ensure!(!slices.is_empty(), "the universal binary has no slices");
    let mut entries: Vec<Option<SliceEntry>> = vec![None; slices.len()];
    let record = |entries: Vec<Option<SliceEntry>>,
                  snapshot: store::Snapshot,
                  slice: &FatSlice|
     -> (store::Snapshot, UniversalSelection) {
        let listed = slices
            .iter()
            .zip(entries)
            .take(MAX_LISTED_SLICES)
            .map(|(slice, entry_found)| {
                // A subtype zword never analyzes is reported as such
                // without opening the slice.
                entry_found.unwrap_or_else(|| {
                    match crate::image::unsupported_macho_subtype(slice.cpu_type, slice.cpu_subtype)
                    {
                        Some(reason) => entry(slice, "no", Some(reason)),
                        None => entry(slice, "not_checked", None),
                    }
                })
            })
            .collect();
        let universal = UniversalSelection {
            container: "universal_macho",
            container_binary_id: parent_binary_id.to_ascii_lowercase(),
            selected_by: if request.is_some() {
                "request"
            } else {
                "default"
            },
            requested: request.map(str::to_owned),
            slice_index: slice.index,
            architecture: slice_name(slice),
            binary_id: snapshot.binary_id.clone(),
            slice_count: slices.len(),
            slices: listed,
            rule: DEFAULT_RULE,
            choose_another: choose_another(&parent_binary_id.to_ascii_lowercase()),
        };
        (snapshot, universal)
    };
    if let Some(request) = request {
        let index = requested_index(&slices, request)?;
        let slice = &slices[index];
        if let Some(reason) =
            crate::image::unsupported_macho_subtype(slice.cpu_type, slice.cpu_subtype)
        {
            let others = slices
                .iter()
                .filter(|other| {
                    crate::image::unsupported_macho_subtype(other.cpu_type, other.cpu_subtype)
                        .is_none()
                })
                .take(MAX_LISTED_SLICES)
                .map(|other| format!("{}: {}", other.index, slice_name(other)))
                .collect::<Vec<_>>();
            let instead = if others.is_empty() {
                String::new()
            } else {
                format!(
                    " Slices that may be analyzed instead: {}.",
                    others.join(", ")
                )
            };
            return Err(crate::image::UnsupportedMachoArchitecture(format!(
                "universal slice {index} ({}) is unsupported: {reason}.{instead}",
                slice_name(slice)
            ))
            .into());
        }
        let (snapshot, _) = select(root, parent, parent_binary_id, index)?;
        entries[index] = Some(entry(slice, "yes", None));
        return Ok(record(entries, snapshot, slice));
    }
    let rank = |slice: &FatSlice| {
        let name = slice_name(slice);
        DEFAULT_SLICE_ORDER
            .iter()
            .position(|preferred| *preferred == name)
            .unwrap_or(DEFAULT_SLICE_ORDER.len())
    };
    let mut order: Vec<&FatSlice> = slices.iter().collect();
    order.sort_by_key(|slice| (rank(slice), slice.index));
    let mut last_error = None;
    for slice in order {
        if let Some(reason) =
            crate::image::unsupported_macho_subtype(slice.cpu_type, slice.cpu_subtype)
        {
            entries[slice.index] = Some(entry(slice, "no", Some(reason)));
            continue;
        }
        // The slice is opened before anything is published, so a failure
        // here is a property of the slice; publishing failures propagate.
        match Image::open_macho_slice(parent, slice.index) {
            Ok(_) => {
                let (snapshot, _) = publish_slice(root, parent_binary_id, slice.index)?;
                entries[slice.index] = Some(entry(slice, "yes", None));
                return Ok(record(entries, snapshot, slice));
            }
            Err(error) => {
                let reason: String = format!("{error:#}").chars().take(512).collect();
                entries[slice.index] = Some(entry(slice, "no", Some(reason)));
                last_error = Some(error);
            }
        }
    }
    let reasons = slices
        .iter()
        .zip(&entries)
        .take(MAX_LISTED_SLICES)
        .map(|(slice, found)| {
            format!(
                "{}: {} ({})",
                slice.index,
                slice_name(slice),
                found
                    .as_ref()
                    .and_then(|entry| entry.reason.as_deref())
                    .unwrap_or("not checked")
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    let message = format!("no slice of this universal binary can be analyzed: {reasons}");
    match last_error {
        Some(error) if !crate::image::unsupported_native_layout(&error) => {
            Err(error.context(message))
        }
        _ => Err(crate::image::UnsupportedMachoArchitecture(message).into()),
    }
}
