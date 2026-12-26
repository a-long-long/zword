//! Read-only metadata inspection for Apple's dyld shared cache files.
//!
//! Layouts follow Apple's [dyld cache format] and [cache reader].
//!
//! [dyld cache format]: https://github.com/apple-oss-distributions/dyld/blob/main/include/mach-o/dyld_cache_format.h
//! [cache reader]: https://github.com/apple-oss-distributions/dyld/blob/main/common/DyldSharedCache.cpp
//! Embedded Mach-O layouts follow Apple's [loader header].
//!
//! [loader header]: https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h

use std::{
    fmt::Write as _,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use object::macho;
use serde::Serialize;

use crate::image::input::ImageInput;

mod tpro;
pub(crate) use tpro::CONST_TPRO_DATA;
pub use tpro::{DyldTproBacking, DyldTproMappings, DyldTproRegion};

const MAPPING_WIDTH: u64 = 32;
const SLIDE_MAPPING_WIDTH: u64 = 56;
const IMAGE_WIDTH: u64 = 32;
const MAX_HEADER_BYTES: usize = 552;
// iOS 24C69 and macOS 26A428, both the main cache and the split files.
// At 552 and 556 the extended header repeats the embedded Mach-O CPU pair.
pub(crate) const X1_HEADER_BYTES: usize = 568;
pub(crate) const X1_MAGIC: &[u8; 16] = b"dyld_v1arm64ex1\0";
const MAX_MAPPINGS: u64 = 64;
const MAX_SUBCACHES: u64 = 128;
pub(crate) const MAX_IMAGES: u64 = 1_000_000;
const MAX_IMAGE_PAGE: usize = 64;
const MAX_PATH_BYTES: usize = 1024;
const MAX_IMAGE_COMMAND_BYTES: usize = 256 * 1024;
const MAX_IMAGE_COMMANDS: usize = 128;
const MAX_IMAGE_SECTIONS: usize = 128;
// Companion files one image open may verify. Version 1 view descriptors keep
// their own limit of 16 (see dyld_view); split caches can have more.
pub const MAX_IMAGE_COMPANIONS: usize = 128;

// Field offsets from Apple's dyld_cache_format.h. The mapping table offset
// delimits which header fields are present in historical cache layouts.
const MAPPING_WITH_SLIDE_OFFSET: usize = 312;
const SUBCACHE_ARRAY_OFFSET: usize = 392;
const SYMBOL_FILE_UUID_OFFSET: usize = 400;
const MODERN_IMAGES_OFFSET: usize = 448;
const CACHE_SUBTYPE_OFFSET: usize = 456;
pub(crate) const TPRO_MAPPINGS_COUNT_OFFSET: usize = 516;
pub(crate) const KNOWN_SLIDE_MAPPING_FLAGS: u64 = 0x7f;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DyldCacheStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Serialize)]
pub struct DyldCacheInspection {
    pub status: DyldCacheStatus,
    pub file_size: u64,
    pub magic: String,
    pub architecture: Option<String>,
    pub header: Option<DyldCacheHeader>,
    pub mappings: Vec<DyldCacheMapping>,
    pub mappings_with_slide: Vec<DyldCacheMappingWithSlide>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tpro_mappings: Option<Box<DyldTproMappings>>,
    pub subcaches: Vec<DyldCacheSubcache>,
    pub image_offset: u64,
    pub image_limit: usize,
    pub images: Vec<DyldCacheImage>,
    pub next_image_offset: Option<u64>,
    pub issues: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct DyldCacheHeader {
    pub uuid: Option<String>,
    pub cache_type: Option<u64>,
    pub platform: Option<u32>,
    pub format_version: Option<u8>,
    pub shared_region_start: Option<u64>,
    pub shared_region_size: Option<u64>,
    pub mapping_offset: u32,
    pub mapping_count: u32,
    pub mapping_with_slide_offset: Option<u32>,
    pub mapping_with_slide_count: Option<u32>,
    pub image_table_offset: u32,
    pub image_count: u32,
    pub subcache_array_offset: Option<u32>,
    pub subcache_count: Option<u32>,
    pub symbol_file_uuid: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DyldCacheMapping {
    pub address: u64,
    pub size: u64,
    pub file_offset: u64,
    pub max_protection: u32,
    pub initial_protection: u32,
    pub file_range_valid: bool,
}

#[derive(Debug, Serialize)]
pub struct DyldCacheMappingWithSlide {
    pub mapping: DyldCacheMapping,
    pub slide_info_file_offset: u64,
    pub slide_info_file_size: u64,
    pub flags: u64,
    /// The slide info header, when the mapping has slide info that lies in
    /// this file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slide_info: Option<DyldSlideInfo>,
}

#[derive(Debug, Serialize)]
pub struct DyldCacheSubcache {
    pub uuid: String,
    pub cache_vm_offset: u64,
    pub file_suffix: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DyldCacheImage {
    pub index: u64,
    pub address: u64,
    pub path_file_offset: u32,
    pub path: Option<String>,
    /// Derived from an unambiguous mapping backed by this input file.
    pub derived_file_offset: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct DyldCacheImageInspection {
    pub status: DyldCacheStatus,
    pub image_index: u64,
    pub image: Option<DyldCacheImage>,
    pub companions: Vec<DyldCacheCompanion>,
    pub header_source_index: Option<u32>,
    pub header_file_offset: Option<u64>,
    pub header: Option<DyldCacheMachHeader>,
    pub load_commands: Vec<DyldCacheLoadCommand>,
    pub segments: Vec<DyldCacheSegment>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DyldCacheCompanion {
    /// The one-based position in the main cache's subcache table.
    pub source_index: u32,
    /// Position in the caller's explicitly supplied input list.
    pub input_index: usize,
    pub uuid: String,
    pub cache_vm_offset: u64,
    pub file_size: u64,
}

#[derive(Debug, Serialize)]
pub struct DyldCacheMachHeader {
    pub magic: u32,
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub file_type: u32,
    pub command_count: u32,
    pub command_bytes: u32,
    pub flags: u32,
    pub reserved: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct DyldCacheLoadCommand {
    pub index: u32,
    pub command: u32,
    pub size: u32,
    /// Offset in the file identified by the inspection's `header_source_index`.
    pub cache_file_offset: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DyldCacheBacking {
    Local {
        file_offset: u64,
    },
    OffsetMismatch {
        derived_file_offset: u64,
    },
    Companion {
        source_index: u32,
        file_offset: u64,
    },
    CompanionOffsetMismatch {
        source_index: u32,
        derived_file_offset: u64,
    },
    NoFileBytes,
    Missing,
    Ambiguous,
    Discontinuous,
    Invalid,
}

#[derive(Debug, Serialize)]
pub struct DyldCacheSegment {
    pub command_index: u32,
    pub name: String,
    pub address: u64,
    pub vm_size: u64,
    pub declared_file_offset: u64,
    pub file_size: u64,
    pub max_protection: u32,
    pub initial_protection: u32,
    pub flags: u32,
    pub backing: DyldCacheBacking,
    pub section_count: u32,
    pub sections: Vec<DyldCacheSection>,
    #[serde(skip)]
    pub(crate) executable_cache_backing: bool,
}

#[derive(Debug, Serialize)]
pub struct DyldCacheSection {
    pub name: String,
    pub segment_name: String,
    pub address: u64,
    pub size: u64,
    pub declared_file_offset: u32,
    pub alignment: u32,
    pub flags: u32,
    pub backing: DyldCacheBacking,
}

/// Identify a dyld cache signature, including unsupported versions.
pub fn has_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"dyld_v")
}

/// The architecture name of the arm64e.x1 cache family, as `lipo` names
/// the matching Mach-O slices (`CPU_SUBTYPE` 0x8000000c).
pub const ARM64E_X1: &str = "arm64e.x1";

/// Refusal for an x1 spelling or header layout we have not observed.
pub const ARM64E_X1_UNSUPPORTED: &str = "arm64e.x1 dyld cache (macOS 27 / iOS 27 \
     pointer-authentication ABI): not supported yet for this signature or header layout";

pub(crate) fn x1_cpu(cpu_type: u32, cpu_subtype: u32) -> bool {
    cpu_type == macho::CPU_TYPE_ARM64.0 && cpu_subtype == 0x8000_000c
}

/// Whether the architecture field of a `dyld_v1` signature names the
/// arm64e.x1 family. The 16-byte signature holds 15 characters and a NUL,
/// right-aligned like `dyld_v1arm64_32`, so a nine-character name cannot
/// fit: the observed signature is `dyld_v1arm64ex1`. The dotted and
/// underscored spellings are recognized for diagnostics only.
pub fn is_arm64e_x1_architecture(architecture: &str) -> bool {
    matches!(architecture, "arm64ex1" | "arm64e.x1" | "arm64e_x1")
}

/// Inspect a single cache file. All reported file offsets are relative to this file.
/// A zero image limit returns metadata without visiting image records.
pub fn inspect(path: &Path, image_offset: u64, image_limit: usize) -> Result<DyldCacheInspection> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    inspect_open_file(&mut file, image_offset, image_limit)
}

pub(crate) fn inspect_open_file(
    file: &mut File,
    image_offset: u64,
    image_limit: usize,
) -> Result<DyldCacheInspection> {
    let file_size = file.metadata()?.len();
    inspect_reader(file, file_size, image_offset, image_limit)
}

/// Inspect one inventory index using only the supplied file. Complete means the
/// selected metadata and corresponding local byte ranges were inspected.
/// Non-segment load commands are reported by their observed headers.
pub fn inspect_image(path: &Path, image_index: u64) -> Result<DyldCacheImageInspection> {
    inspect_image_with_subcaches(path, image_index, &[])
}

/// Inspect one main-cache image using explicitly supplied companion snapshots.
/// The cache metadata establishes file roles independently of names and input order.
pub fn inspect_image_with_subcaches(
    path: &Path,
    image_index: u64,
    companions: &[PathBuf],
) -> Result<DyldCacheImageInspection> {
    Ok(open_image(path, image_index, companions)?.inspection)
}

pub(crate) struct OpenDyldImage {
    pub(crate) inspection: DyldCacheImageInspection,
    pub(crate) primary: ImageInput,
    pub(crate) companions: Vec<ImageInput>,
}

/// Retain the same open handles that establish the cache roles and ranges.
pub(crate) fn open_image(
    path: &Path,
    image_index: u64,
    companions: &[PathBuf],
) -> Result<OpenDyldImage> {
    ensure!(
        companions.len() <= MAX_IMAGE_COMPANIONS,
        "too many dyld cache companions"
    );
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut inputs = Vec::with_capacity(companions.len());
    for (index, path) in companions.iter().enumerate() {
        let file = File::open(path)
            .with_context(|| format!("opening dyld cache companion {}", index + 1))?;
        inputs.push(file);
    }
    open_image_files(file, image_index, inputs)
}

/// Inspect and retain the supplied handles; no pathname is reopened.
pub(crate) fn open_image_files(
    file: File,
    image_index: u64,
    companions: Vec<File>,
) -> Result<OpenDyldImage> {
    open_image_inputs(
        ImageInput::from(file),
        image_index,
        companions.into_iter().map(ImageInput::from).collect(),
    )
}

/// Inspect and retain either complete files or verified sparse source ranges.
pub(crate) fn open_image_inputs(
    mut file: ImageInput,
    image_index: u64,
    companions: Vec<ImageInput>,
) -> Result<OpenDyldImage> {
    ensure!(
        companions.len() <= MAX_IMAGE_COMPANIONS,
        "too many dyld cache companions"
    );
    let file_size = file.len()?;
    let mut inputs = companions
        .into_iter()
        .map(|input| Ok((input.len()?, input)))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .map(|(size, input)| (input, size))
        .collect::<Vec<_>>();
    let inspection = inspect_image_reader(&mut file, file_size, image_index, &mut inputs)?;
    Ok(OpenDyldImage {
        inspection,
        primary: file,
        companions: inputs.into_iter().map(|(file, _)| file).collect(),
    })
}

pub(crate) fn inspect_input(
    source: &mut ImageInput,
    image_offset: u64,
    image_limit: usize,
) -> Result<DyldCacheInspection> {
    let file_size = source.len()?;
    inspect_reader(source, file_size, image_offset, image_limit)
}

fn inspect_reader<R: Read + Seek>(
    source: &mut R,
    file_size: u64,
    image_offset: u64,
    image_limit: usize,
) -> Result<DyldCacheInspection> {
    let mut inspection = DyldCacheInspection {
        status: DyldCacheStatus::Complete,
        file_size,
        magic: String::new(),
        architecture: None,
        header: None,
        mappings: Vec::new(),
        mappings_with_slide: Vec::new(),
        tpro_mappings: None,
        subcaches: Vec::new(),
        image_offset,
        image_limit: image_limit.min(MAX_IMAGE_PAGE),
        images: Vec::new(),
        next_image_offset: None,
        issues: Vec::new(),
    };

    let mut header_bytes = [0; X1_HEADER_BYTES];
    let prefix = file_size.min(32) as usize;
    read_at(source, file_size, 0, &mut header_bytes[..prefix])?;
    if !has_magic(&header_bytes[..prefix]) || prefix < 16 {
        inspection.issue(
            DyldCacheStatus::Failed,
            "missing or truncated dyld cache signature",
        );
        return Ok(inspection);
    }
    let magic = &header_bytes[..16];
    inspection.magic = String::from_utf8_lossy(magic)
        .trim_end_matches('\0')
        .to_owned();
    let version = &magic[..7];
    // The 16-byte arm64_32 signature has no space before the architecture.
    let architecture = inspection.magic.get(7..).map(str::trim).unwrap_or_default();
    if version != b"dyld_v1" {
        inspection.issue(
            DyldCacheStatus::Unsupported,
            "unsupported dyld cache signature version",
        );
        return Ok(inspection);
    }
    let x1 = is_arm64e_x1_architecture(architecture);
    if x1 {
        inspection.architecture = Some(ARM64E_X1.to_owned());
        if magic != X1_MAGIC || prefix < 32 || u32_at(&header_bytes, 16) != X1_HEADER_BYTES as u32 {
            inspection.issue(DyldCacheStatus::Unsupported, ARM64E_X1_UNSUPPORTED);
            return Ok(inspection);
        }
    } else if !matches!(
        architecture,
        "arm64"
            | "arm64e"
            | "arm64_32"
            | "armv5"
            | "armv6"
            | "armv7"
            | "armv7f"
            | "armv7k"
            | "armv7s"
            | "i386"
            | "x86_64"
            | "x86_64h"
    ) {
        inspection.issue(
            DyldCacheStatus::Unsupported,
            "unsupported dyld cache architecture",
        );
        return Ok(inspection);
    } else {
        inspection.architecture = Some(architecture.to_owned());
    }
    if prefix < 32 {
        inspection.issue(DyldCacheStatus::Failed, "truncated dyld cache header");
        return Ok(inspection);
    }
    let mapping_offset = u32_at(&header_bytes, 16);
    if mapping_offset < 32 || u64::from(mapping_offset) > file_size {
        inspection.issue(DyldCacheStatus::Failed, "invalid dyld cache header extent");
        return Ok(inspection);
    }
    let supported = if x1 {
        X1_HEADER_BYTES
    } else {
        MAX_HEADER_BYTES
    };
    if mapping_offset as usize > supported {
        inspection.issue(
            DyldCacheStatus::Partial,
            "header extends beyond the supported fields",
        );
    }
    let header_len = (mapping_offset as usize).min(supported);
    read_at(source, file_size, 32, &mut header_bytes[32..header_len])?;
    let header = parse_header(&header_bytes[..header_len], mapping_offset);
    if x1
        && (!x1_cpu(u32_at(&header_bytes, 552), u32_at(&header_bytes, 556))
            || header.cache_type != Some(2)
            || header.mapping_count == 0
            || u64::from(header.mapping_count) > MAX_MAPPINGS
            || header.mapping_with_slide_count != Some(header.mapping_count))
    {
        inspection.issue(DyldCacheStatus::Unsupported, ARM64E_X1_UNSUPPORTED);
        return Ok(inspection);
    }
    if header.cache_type.is_some_and(|cache_type| cache_type > 2) {
        inspection.issue(DyldCacheStatus::Partial, "unrecognized dyld cache type");
    }
    let tpro_count =
        optional_u32(&header_bytes[..header_len], TPRO_MAPPINGS_COUNT_OFFSET).unwrap_or(0);
    if !x1 && tpro_count != 0 {
        inspection.issue(
            DyldCacheStatus::Partial,
            "TPRO mapping metadata is unsupported",
        );
    }
    inspection.read_mappings(source, &header)?;
    if x1
        && inspection.mappings_with_slide.iter().any(|mapping| {
            mapping.slide_info_file_size != 0
                && mapping
                    .slide_info
                    .as_ref()
                    .is_none_or(|info| !info.supports_x1(mapping.mapping.size))
        })
    {
        inspection.issue(
            DyldCacheStatus::Unsupported,
            "unsupported arm64e.x1 slide info layout",
        );
        return Ok(inspection);
    }
    inspection.read_images(source, &header)?;
    inspection.read_subcaches(source, &header)?;
    if x1 && tpro_count != 0 && inspection.status != DyldCacheStatus::Failed {
        let mut table =
            DyldTproMappings::read(source, &inspection, &header, &header_bytes, tpro_count);
        if let Some(issue) = table.coverage_issue() {
            inspection.issue(DyldCacheStatus::Partial, issue);
        }
        inspection.tpro_mappings = Some(Box::new(table));
    } else if x1
        && tpro_count == 0
        && inspection
            .mappings_with_slide
            .iter()
            .any(|m| m.flags & CONST_TPRO_DATA != 0)
    {
        inspection.issue(
            DyldCacheStatus::Partial,
            "TPRO mapping requires a main cache table",
        );
    }
    inspection.header = Some(header);
    Ok(inspection)
}

fn parse_header(bytes: &[u8], mapping_offset: u32) -> DyldCacheHeader {
    let has_modern_images = bytes.len() >= MODERN_IMAGES_OFFSET + 8;
    let images_field = if has_modern_images {
        MODERN_IMAGES_OFFSET
    } else {
        24
    };
    let symbol_file_uuid = bytes
        .get(SYMBOL_FILE_UUID_OFFSET..SYMBOL_FILE_UUID_OFFSET + 16)
        .filter(|uuid| uuid.iter().any(|byte| *byte != 0))
        .map(format_uuid);
    DyldCacheHeader {
        uuid: bytes.get(88..104).map(format_uuid),
        cache_type: optional_u64(bytes, 104),
        platform: optional_u32(bytes, 216),
        format_version: bytes.get(220).copied(),
        shared_region_start: optional_u64(bytes, 224),
        shared_region_size: optional_u64(bytes, 232),
        mapping_offset,
        mapping_count: u32_at(bytes, 20),
        mapping_with_slide_offset: optional_u32(bytes, MAPPING_WITH_SLIDE_OFFSET),
        mapping_with_slide_count: optional_u32(bytes, MAPPING_WITH_SLIDE_OFFSET + 4),
        image_table_offset: u32_at(bytes, images_field),
        image_count: u32_at(bytes, images_field + 4),
        subcache_array_offset: optional_u32(bytes, SUBCACHE_ARRAY_OFFSET),
        subcache_count: optional_u32(bytes, SUBCACHE_ARRAY_OFFSET + 4),
        symbol_file_uuid,
    }
}

impl DyldCacheInspection {
    fn issue(&mut self, status: DyldCacheStatus, message: impl Into<String>) {
        self.status = match (self.status, status) {
            (DyldCacheStatus::Failed, _) | (_, DyldCacheStatus::Failed) => DyldCacheStatus::Failed,
            (DyldCacheStatus::Unsupported, _) | (_, DyldCacheStatus::Unsupported) => {
                DyldCacheStatus::Unsupported
            }
            _ => DyldCacheStatus::Partial,
        };
        self.issues.push(message.into());
    }

    fn table(
        &mut self,
        name: &str,
        header: &DyldCacheHeader,
        offset: u32,
        count: u32,
        width: u64,
        max_count: u64,
    ) -> bool {
        let offset = u64::from(offset);
        let count = u64::from(count);
        if count == 0 {
            return false;
        }
        if offset < u64::from(header.mapping_offset)
            || count
                .checked_mul(width)
                .is_none_or(|length| !fits(self.file_size, offset, length))
        {
            self.issue(
                DyldCacheStatus::Failed,
                format!("{name} table lies outside the cache file or overlaps the header"),
            );
            return false;
        }
        if count > max_count {
            self.issue(
                DyldCacheStatus::Partial,
                format!("{name} table count exceeds the inspection limit"),
            );
            return false;
        }
        true
    }

    fn read_mappings<R: Read + Seek>(
        &mut self,
        source: &mut R,
        header: &DyldCacheHeader,
    ) -> Result<()> {
        let mut invalid_ranges = false;
        if self.table(
            "mapping",
            header,
            header.mapping_offset,
            header.mapping_count,
            MAPPING_WIDTH,
            MAX_MAPPINGS,
        ) {
            for index in 0..u64::from(header.mapping_count) {
                let mut entry = [0; MAPPING_WIDTH as usize];
                read_at(
                    source,
                    self.file_size,
                    u64::from(header.mapping_offset) + index * MAPPING_WIDTH,
                    &mut entry,
                )?;
                let mapping = parse_mapping(&entry, 24, self.file_size);
                invalid_ranges |= !mapping.file_range_valid;
                self.mappings.push(mapping);
            }
        }
        if let (Some(offset), Some(count)) = (
            header.mapping_with_slide_offset,
            header.mapping_with_slide_count,
        ) && self.table(
            "mapping with slide",
            header,
            offset,
            count,
            SLIDE_MAPPING_WIDTH,
            MAX_MAPPINGS,
        ) {
            let mut unknown_flags = false;
            for index in 0..u64::from(count) {
                let mut entry = [0; SLIDE_MAPPING_WIDTH as usize];
                read_at(
                    source,
                    self.file_size,
                    u64::from(offset) + index * SLIDE_MAPPING_WIDTH,
                    &mut entry,
                )?;
                let mapping = parse_mapping(&entry, 48, self.file_size);
                let slide_info_file_offset = u64_at(&entry, 24);
                let slide_info_file_size = u64_at(&entry, 32);
                let flags = u64_at(&entry, 40);
                unknown_flags |= flags & !KNOWN_SLIDE_MAPPING_FLAGS != 0;
                invalid_ranges |= !mapping.file_range_valid
                    || (slide_info_file_size != 0
                        && (slide_info_file_offset == 0
                            || !fits(
                                self.file_size,
                                slide_info_file_offset,
                                slide_info_file_size,
                            )));
                let slide_info = if slide_info_file_size >= 8
                    && slide_info_file_offset != 0
                    && fits(self.file_size, slide_info_file_offset, slide_info_file_size)
                {
                    let mut bytes =
                        vec![0; SLIDE_INFO_HEADER_BYTES.min(slide_info_file_size) as usize];
                    read_at(source, self.file_size, slide_info_file_offset, &mut bytes)?;
                    Some(parse_slide_info_header(&bytes, slide_info_file_size))
                } else {
                    None
                };
                self.mappings_with_slide.push(DyldCacheMappingWithSlide {
                    mapping,
                    slide_info_file_offset,
                    slide_info_file_size,
                    flags,
                    slide_info,
                });
            }
            if unknown_flags {
                self.issue(
                    DyldCacheStatus::Partial,
                    "unrecognized mapping-with-slide flags",
                );
            }
            if header.mapping_count != count
                || self
                    .mappings
                    .iter()
                    .zip(&self.mappings_with_slide)
                    .any(|(mapping, slide)| {
                        mapping.address != slide.mapping.address
                            || mapping.size != slide.mapping.size
                            || mapping.file_offset != slide.mapping.file_offset
                    })
            {
                self.issue(
                    DyldCacheStatus::Failed,
                    "inconsistent mapping and mapping-with-slide tables",
                );
            }
        }
        if invalid_ranges {
            self.issue(
                DyldCacheStatus::Failed,
                "a mapping or slide-info range exceeds the cache file or address space",
            );
        }
        Ok(())
    }

    fn read_subcaches<R: Read + Seek>(
        &mut self,
        source: &mut R,
        header: &DyldCacheHeader,
    ) -> Result<()> {
        if header.symbol_file_uuid.is_some() {
            self.issue(
                DyldCacheStatus::Partial,
                "separate symbol cache referenced by UUID",
            );
        }
        let (Some(offset), Some(count)) = (header.subcache_array_offset, header.subcache_count)
        else {
            return Ok(());
        };
        if count == 0 {
            return Ok(());
        }
        self.issue(
            DyldCacheStatus::Partial,
            "split cache metadata covers the supplied file only",
        );
        let has_suffix = header.mapping_offset as usize > CACHE_SUBTYPE_OFFSET;
        let width = if has_suffix { 56 } else { 24 };
        if !self.table("subcache", header, offset, count, width, MAX_SUBCACHES) {
            return Ok(());
        }
        let mut invalid_references = false;
        for index in 0..u64::from(count) {
            let mut entry = [0; 56];
            read_at(
                source,
                self.file_size,
                u64::from(offset) + index * width,
                &mut entry[..width as usize],
            )?;
            let uuid = &entry[..16];
            let cache_vm_offset = u64_at(&entry, 16);
            let file_suffix = if has_suffix {
                nul_string(&entry[24..]).filter(|suffix| {
                    suffix.starts_with('.')
                        && suffix.len() > 1
                        && suffix
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
                })
            } else {
                None
            };
            if uuid.iter().all(|byte| *byte == 0)
                || cache_vm_offset == 0
                || header
                    .shared_region_size
                    .is_some_and(|size| size != 0 && cache_vm_offset >= size)
                || (has_suffix && file_suffix.is_none())
            {
                invalid_references = true;
                continue;
            }
            self.subcaches.push(DyldCacheSubcache {
                uuid: format_uuid(uuid),
                cache_vm_offset,
                file_suffix: file_suffix.map(str::to_owned),
            });
        }
        if invalid_references {
            self.issue(DyldCacheStatus::Failed, "invalid subcache reference fields");
        }
        Ok(())
    }

    fn read_images<R: Read + Seek>(
        &mut self,
        source: &mut R,
        header: &DyldCacheHeader,
    ) -> Result<()> {
        if header.image_count == 0 {
            self.issue(
                DyldCacheStatus::Partial,
                "no image inventory in this cache file",
            );
            return Ok(());
        }
        if !self.table(
            "image",
            header,
            header.image_table_offset,
            header.image_count,
            IMAGE_WIDTH,
            MAX_IMAGES,
        ) {
            return Ok(());
        }
        if self.image_limit == 0 {
            return Ok(());
        }
        let count = u64::from(header.image_count);
        let end = self
            .image_offset
            .saturating_add(self.image_limit as u64)
            .min(count);
        let mut unavailable_paths = false;
        let mut unavailable_offsets = false;
        // Only derive offsets when the mapping metadata passed validation.
        let derive_offsets = self.status != DyldCacheStatus::Failed
            && self.mappings.len() == header.mapping_count as usize;
        for index in self.image_offset..end {
            let mut entry = [0; IMAGE_WIDTH as usize];
            read_at(
                source,
                self.file_size,
                u64::from(header.image_table_offset) + index * IMAGE_WIDTH,
                &mut entry,
            )?;
            let address = u64_at(&entry, 0);
            let path_file_offset = u32_at(&entry, 24);
            let path = image_path(source, self.file_size, u64::from(path_file_offset))?;
            let derived_file_offset = derive_offsets
                .then(|| self.image_file_offset(address))
                .flatten();
            unavailable_paths |= path.is_none();
            unavailable_offsets |= derived_file_offset.is_none();
            self.images.push(DyldCacheImage {
                index,
                address,
                path_file_offset,
                path,
                derived_file_offset,
            });
        }
        if unavailable_paths {
            self.issue(
                DyldCacheStatus::Partial,
                "a path on this image page is invalid or exceeds the path limit",
            );
        }
        if unavailable_offsets {
            self.issue(
                DyldCacheStatus::Partial,
                "an image on this page has no unambiguous backing offset in the supplied file",
            );
        }
        self.next_image_offset = (end < count).then_some(end);
        Ok(())
    }

    fn image_file_offset(&self, address: u64) -> Option<u64> {
        let mut candidates = self.mappings.iter().filter_map(|mapping| {
            let relative = address.checked_sub(mapping.address)?;
            (mapping.file_range_valid && relative < mapping.size)
                .then(|| mapping.file_offset + relative)
        });
        let offset = candidates.next()?;
        candidates.next().is_none().then_some(offset)
    }
}

fn parse_mapping(bytes: &[u8], protection_offset: usize, file_size: u64) -> DyldCacheMapping {
    let address = u64_at(bytes, 0);
    let size = u64_at(bytes, 8);
    let file_offset = u64_at(bytes, 16);
    DyldCacheMapping {
        address,
        size,
        file_offset,
        max_protection: u32_at(bytes, protection_offset),
        initial_protection: u32_at(bytes, protection_offset + 4),
        file_range_valid: size != 0
            && address.checked_add(size).is_some()
            && fits(file_size, file_offset, size),
    }
}

fn fits(file_size: u64, offset: u64, length: u64) -> bool {
    offset
        .checked_add(length)
        .is_some_and(|end| end <= file_size)
}

fn read_at<R: Read + Seek>(
    source: &mut R,
    file_size: u64,
    offset: u64,
    bytes: &mut [u8],
) -> Result<()> {
    ensure!(
        fits(file_size, offset, bytes.len() as u64),
        "dyld cache read exceeds file extent"
    );
    source.seek(SeekFrom::Start(offset))?;
    source.read_exact(bytes)?;
    Ok(())
}

fn image_path<R: Read + Seek>(
    source: &mut R,
    file_size: u64,
    offset: u64,
) -> Result<Option<String>> {
    if offset == 0 || offset >= file_size {
        return Ok(None);
    }
    let mut bytes = [0; MAX_PATH_BYTES];
    let length = (file_size - offset).min(MAX_PATH_BYTES as u64) as usize;
    read_at(source, file_size, offset, &mut bytes[..length])?;
    Ok(nul_string(&bytes[..length])
        .filter(|path| !path.is_empty())
        .map(str::to_owned))
}

fn nul_string(bytes: &[u8]) -> Option<&str> {
    let end = bytes.iter().position(|byte| *byte == 0)?;
    std::str::from_utf8(&bytes[..end]).ok()
}

fn format_uuid(bytes: &[u8]) -> String {
    let mut uuid = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            uuid.push('-');
        }
        write!(&mut uuid, "{byte:02x}").expect("writing to a string is infallible");
    }
    uuid
}

fn optional_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let field = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes(field.try_into().unwrap()))
}

fn optional_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let field = bytes.get(offset..offset + 8)?;
    Some(u64::from_le_bytes(field.try_into().unwrap()))
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    optional_u32(bytes, offset).expect("validated dyld cache field")
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    optional_u64(bytes, offset).expect("validated dyld cache field")
}

fn inspect_image_reader<R: Read + Seek>(
    source: &mut R,
    file_size: u64,
    image_index: u64,
    inputs: &mut [(R, u64)],
) -> Result<DyldCacheImageInspection> {
    let mut cache = inspect_reader(source, file_size, image_index, 1)?;
    let mut report = DyldCacheImageInspection {
        status: DyldCacheStatus::Complete,
        image_index,
        image: cache.images.pop(),
        companions: Vec::new(),
        header_source_index: None,
        header_file_offset: None,
        header: None,
        load_commands: Vec::new(),
        segments: Vec::new(),
        issues: Vec::new(),
    };
    if matches!(
        cache.status,
        DyldCacheStatus::Failed | DyldCacheStatus::Unsupported
    ) {
        report.status = cache.status;
        report.issues = cache.issues;
        return Ok(report);
    }
    let Some(image) = &report.image else {
        let (status, reason) = match &cache.header {
            Some(header)
                if header.image_count != 0 && image_index >= u64::from(header.image_count) =>
            {
                (
                    DyldCacheStatus::Failed,
                    "image index is outside the inventory",
                )
            }
            _ => (
                DyldCacheStatus::Partial,
                "selected image inventory record is unavailable",
            ),
        };
        report.issue(status, reason);
        report.issues.extend(cache.issues);
        return Ok(report);
    };
    let address = image.address;
    if image.path.is_none() {
        report.issue(
            DyldCacheStatus::Partial,
            "selected image path is unavailable",
        );
    }
    let split_cache = cache
        .header
        .as_ref()
        .and_then(|header| header.subcache_count)
        .unwrap_or(0)
        != 0;
    let mut mappings = ImageMappings::default();
    mappings.add(0, &cache);
    let mut input_indices = Vec::with_capacity(inputs.len());
    let mut companions = Vec::with_capacity(inputs.len());
    for (position, (file, size)) in inputs.iter_mut().enumerate() {
        let candidate = inspect_reader(file, *size, 0, 0)?;
        let verification = verify_companion(&cache, &candidate, position).and_then(|identity| {
            if input_indices.contains(&identity.source_index) {
                return Err("duplicate companion for the same main-cache reference");
            }
            Ok(identity)
        });
        let identity = match verification {
            Ok(identity) => identity,
            Err(reason) => {
                report.issue(
                    DyldCacheStatus::Failed,
                    &format!("supplied companion {}: {reason}", position + 1),
                );
                return Ok(report);
            }
        };
        mappings.add(identity.source_index, &candidate);
        input_indices.push(identity.source_index);
        companions.push(identity);
    }
    mappings.regions.sort_unstable();
    if !companions.is_empty()
        && mappings
            .regions
            .windows(2)
            .any(|pair| pair[0].1 > pair[1].0)
    {
        report.issue(
            DyldCacheStatus::Failed,
            "supplied cache files have overlapping VM mappings",
        );
        return Ok(report);
    }
    companions.sort_unstable_by_key(|identity| identity.source_index);
    report.companions = companions;
    let mut read_source = |index, offset, bytes: &mut [u8]| {
        if index == 0 {
            read_at(source, file_size, offset, bytes)
        } else {
            let position = input_indices
                .iter()
                .position(|entry| *entry == index)
                .context("validated cache mapping has no supplied file")?;
            let (file, size) = &mut inputs[position];
            read_at(file, *size, offset, bytes)
        }
    };
    let mut bytes = [0; 32];
    let Some((index, offset)) = report.read_header_extent(&mappings, address, 4, split_cache)
    else {
        return Ok(report);
    };
    read_source(index, offset, &mut bytes[..4])?;
    let magic = u32_at(&bytes, 0);
    let header_size = match magic {
        0xfeed_face => 28,
        0xfeed_facf => 32,
        0xcefa_edfe | 0xcffa_edfe => {
            report.issue(DyldCacheStatus::Unsupported, "big-endian embedded Mach-O");
            return Ok(report);
        }
        _ => {
            report.issue(
                DyldCacheStatus::Failed,
                "mapped image has no Mach-O signature",
            );
            return Ok(report);
        }
    };
    let Some((index, offset)) =
        report.read_header_extent(&mappings, address, header_size, split_cache)
    else {
        return Ok(report);
    };
    read_source(index, offset, &mut bytes[..header_size as usize])?;
    report.header_source_index = Some(index);
    report.header_file_offset = Some(offset);
    let header = DyldCacheMachHeader {
        magic,
        cpu_type: u32_at(&bytes, 4),
        cpu_subtype: u32_at(&bytes, 8),
        file_type: u32_at(&bytes, 12),
        command_count: u32_at(&bytes, 16),
        command_bytes: u32_at(&bytes, 20),
        flags: u32_at(&bytes, 24),
        reserved: (header_size == 32).then(|| u32_at(&bytes, 28)),
    };
    let command_count = header.command_count as usize;
    let command_bytes = header.command_bytes as usize;
    let alignment = if header_size == 32 { 8 } else { 4 };
    let expected_cpu = match cache.architecture.as_deref() {
        Some("arm64" | "arm64e" | ARM64E_X1) => 0x0100_000c,
        Some("arm64_32") => 0x0200_000c,
        Some("x86_64" | "x86_64h") => 0x0100_0007,
        Some("i386") => 7,
        _ => 12,
    };
    let architecture_matches = header.cpu_type == expected_cpu
        && (expected_cpu & 0x0100_0000 != 0) == (header_size == 32)
        && (cache.architecture.as_deref() != Some(ARM64E_X1)
            || x1_cpu(header.cpu_type, header.cpu_subtype));
    report.header = Some(header);
    if !architecture_matches {
        report.issue(
            DyldCacheStatus::Failed,
            "Mach-O architecture disagrees with the cache signature",
        );
        return Ok(report);
    }
    if command_count > command_bytes / 8 || command_bytes % alignment != 0 {
        report.issue(
            DyldCacheStatus::Failed,
            "invalid Mach-O load command count or extent",
        );
        return Ok(report);
    }
    let full_size = header_size + command_bytes as u64;
    let Some((index, offset)) =
        report.read_header_extent(&mappings, address, full_size, split_cache)
    else {
        return Ok(report);
    };
    if command_count > MAX_IMAGE_COMMANDS || command_bytes > MAX_IMAGE_COMMAND_BYTES {
        report.issue(
            DyldCacheStatus::Partial,
            "Mach-O load command inspection limit exceeded",
        );
        return Ok(report);
    }
    let commands_offset = offset + header_size;
    let mut commands = vec![0; command_bytes];
    read_source(index, commands_offset, &mut commands)?;
    report.read_commands(
        &mappings,
        &commands,
        commands_offset,
        command_count,
        alignment,
    );
    if report.status != DyldCacheStatus::Failed {
        report.check_segments(address, full_size, split_cache);
    }
    Ok(report)
}

fn verify_companion(
    primary: &DyldCacheInspection,
    candidate: &DyldCacheInspection,
    input_index: usize,
) -> std::result::Result<DyldCacheCompanion, &'static str> {
    if matches!(
        candidate.status,
        DyldCacheStatus::Failed | DyldCacheStatus::Unsupported
    ) || candidate.magic != primary.magic
    {
        return Err("invalid cache metadata or cache signature differs from the main cache");
    }
    let main_header = primary
        .header
        .as_ref()
        .ok_or("main cache header is unavailable")?;
    let header = candidate
        .header
        .as_ref()
        .ok_or("companion cache header is unavailable")?;
    if candidate.mappings_with_slide.len() != header.mapping_with_slide_count.unwrap_or(0) as usize
    {
        return Err("companion cache mapping-with-slide records are incomplete");
    }
    let uuid = header.uuid.as_ref().ok_or("companion cache has no UUID")?;
    if primary.subcaches.len() != main_header.subcache_count.unwrap_or(0) as usize {
        return Err("main cache subcache references are incomplete");
    }
    if main_header.uuid.as_ref() == Some(uuid)
        || main_header.symbol_file_uuid.as_ref() == Some(uuid)
    {
        return Err("companion UUID identifies the main cache or its symbols file");
    }
    let mut references = primary
        .subcaches
        .iter()
        .enumerate()
        .filter(|(_, reference)| &reference.uuid == uuid);
    let (index, reference) = references
        .next()
        .ok_or("companion UUID is absent from the main-cache subcache table")?;
    if references.next().is_some()
        || primary
            .subcaches
            .iter()
            .enumerate()
            .any(|(position, other)| {
                position != index && other.cache_vm_offset == reference.cache_vm_offset
            })
    {
        return Err("main cache has ambiguous UUID or VM offset references");
    }
    if header.subcache_count.unwrap_or(0) != 0 {
        return Err("companion declares its own subcaches");
    }
    let base = mapped_cache_base(primary, main_header)
        .ok_or("main cache header has no file-backed base mapping")?;
    let expected = base
        .checked_add(reference.cache_vm_offset)
        .ok_or("companion VM base overflows")?;
    if main_header
        .shared_region_start
        .is_some_and(|start| start != 0 && start != base)
        || mapped_cache_base(candidate, header) != Some(expected)
    {
        return Err("companion base mapping disagrees with the main cache VM reference");
    }
    if let Some(size) = main_header.shared_region_size.filter(|size| *size != 0) {
        let end = base
            .checked_add(size)
            .ok_or("main cache shared region overflows")?;
        if candidate
            .mappings
            .iter()
            .any(|mapping| mapping.address < expected || mapping.address + mapping.size > end)
        {
            return Err("companion mapping falls outside the referenced shared region");
        }
    } else if candidate
        .mappings
        .iter()
        .any(|mapping| mapping.address < expected)
    {
        return Err("companion mapping starts below its referenced VM base");
    }
    // A file can have disjoint VM mappings. Check known neighboring cache
    // bases without assuming the table partitions the entire shared region.
    for (position, other) in primary.subcaches.iter().enumerate() {
        if position == index {
            continue;
        }
        let other_base = base
            .checked_add(other.cache_vm_offset)
            .ok_or("another companion VM base overflows")?;
        if candidate
            .mappings
            .iter()
            .any(|mapping| range_contains(mapping.address, mapping.size, other_base, 1))
        {
            return Err("companion mapping covers another referenced cache's VM base");
        }
    }
    Ok(DyldCacheCompanion {
        source_index: index as u32 + 1,
        input_index,
        uuid: uuid.clone(),
        cache_vm_offset: reference.cache_vm_offset,
        file_size: candidate.file_size,
    })
}

fn mapped_cache_base(cache: &DyldCacheInspection, header: &DyldCacheHeader) -> Option<u64> {
    let first = cache.mappings.first()?;
    let table_end =
        u64::from(header.mapping_offset) + u64::from(header.mapping_count) * MAPPING_WIDTH;
    (first.file_range_valid && first.file_offset == 0 && first.size >= table_end)
        .then_some(first.address)
}

impl DyldCacheImageInspection {
    fn issue(&mut self, status: DyldCacheStatus, message: &str) {
        if self.status != DyldCacheStatus::Failed {
            self.status = status;
        }
        self.issues.push(message.to_owned());
    }

    fn read_header_extent(
        &mut self,
        mappings: &ImageMappings,
        address: u64,
        size: u64,
        split_cache: bool,
    ) -> Option<(u32, u64)> {
        let (status, reason) = match mappings.vm_backing(address, size) {
            DyldCacheBacking::Local { file_offset } => return Some((0, file_offset)),
            DyldCacheBacking::Companion {
                source_index,
                file_offset,
            } => return Some((source_index, file_offset)),
            DyldCacheBacking::Missing if split_cache => (
                DyldCacheStatus::Unsupported,
                "embedded Mach-O header or load commands need an unavailable region of the split cache",
            ),
            DyldCacheBacking::Discontinuous => (
                DyldCacheStatus::Unsupported,
                "embedded Mach-O header or load commands span discontiguous cache file ranges",
            ),
            DyldCacheBacking::Ambiguous => (
                DyldCacheStatus::Failed,
                "embedded Mach-O header or load commands intersect overlapping VM mappings",
            ),
            _ => (
                DyldCacheStatus::Failed,
                "embedded Mach-O header or load commands exceed locally mapped bytes",
            ),
        };
        self.issue(status, reason);
        None
    }

    fn read_commands(
        &mut self,
        mappings: &ImageMappings,
        bytes: &[u8],
        commands_offset: u64,
        count: usize,
        alignment: usize,
    ) {
        let mut offset = 0;
        let mut sections_left = MAX_IMAGE_SECTIONS;
        for index in 0..count as u32 {
            let Some(prefix) = bytes.get(offset..offset + 8) else {
                self.issue(DyldCacheStatus::Failed, "truncated Mach-O load command");
                return;
            };
            let command = u32_at(prefix, 0);
            let size = u32_at(prefix, 4);
            let length = size as usize;
            if length < 8 || length % alignment != 0 || length > bytes.len() - offset {
                self.issue(DyldCacheStatus::Failed, "invalid Mach-O load command size");
                return;
            }
            self.load_commands.push(DyldCacheLoadCommand {
                index,
                command,
                size,
                cache_file_offset: commands_offset + offset as u64,
            });
            if matches!(command, 0x1 | 0x19) {
                let is_64 = command == 0x19;
                if is_64 != (alignment == 8) {
                    self.issue(
                        DyldCacheStatus::Failed,
                        "Mach-O segment command width disagrees with the header",
                    );
                    return;
                }
                let segment = parse_segment(
                    mappings,
                    &bytes[offset..offset + length],
                    index,
                    is_64,
                    &mut sections_left,
                );
                let Some(segment) = segment else {
                    self.issue(
                        DyldCacheStatus::Failed,
                        "invalid Mach-O segment command layout",
                    );
                    return;
                };
                self.segments.push(segment);
            }
            offset += length;
        }
        if offset != bytes.len() {
            self.issue(
                DyldCacheStatus::Failed,
                "load commands do not consume the declared extent",
            );
        }
    }

    fn check_segments(&mut self, address: u64, full_size: u64, split_cache: bool) {
        let mut header_segments = 0;
        let mut missing = false;
        let mut ambiguous = false;
        let mut discontinuous = false;
        let mut invalid = false;
        let mut offset_mismatch = false;
        let mut limited = false;
        for segment in &self.segments {
            header_segments += usize::from(
                segment.name == "__TEXT"
                    && segment.address == address
                    && segment.flags & 1 == 0
                    && segment.file_size >= full_size
                    && segment.backing != DyldCacheBacking::Invalid,
            );
            limited |= segment.sections.len() < segment.section_count as usize;
            for backing in std::iter::once(segment.backing)
                .chain(segment.sections.iter().map(|section| section.backing))
            {
                match backing {
                    DyldCacheBacking::Missing => missing = true,
                    DyldCacheBacking::Ambiguous => ambiguous = true,
                    DyldCacheBacking::Discontinuous => discontinuous = true,
                    DyldCacheBacking::Invalid => invalid = true,
                    DyldCacheBacking::OffsetMismatch { .. }
                    | DyldCacheBacking::CompanionOffsetMismatch { .. } => offset_mismatch = true,
                    DyldCacheBacking::Local { .. }
                    | DyldCacheBacking::Companion { .. }
                    | DyldCacheBacking::NoFileBytes => {}
                }
            }
        }
        if limited {
            self.issue(
                DyldCacheStatus::Partial,
                "Mach-O section inspection limit exceeded",
            );
        }
        if missing {
            self.issue(
                if split_cache {
                    DyldCacheStatus::Partial
                } else {
                    DyldCacheStatus::Failed
                },
                "a segment or section has bytes outside the supplied cache mappings",
            );
        }
        if discontinuous {
            self.issue(
                DyldCacheStatus::Partial,
                "a segment or section spans discontiguous cache file ranges",
            );
        }
        if offset_mismatch {
            self.issue(
                DyldCacheStatus::Partial,
                "a declared Mach-O file offset disagrees with its VM-derived cache file offset",
            );
        }
        if ambiguous {
            self.issue(
                DyldCacheStatus::Failed,
                "a segment or section intersects overlapping VM mappings",
            );
        }
        if invalid {
            self.issue(
                DyldCacheStatus::Failed,
                "a segment or section has an invalid extent",
            );
        }
        if header_segments != 1 {
            self.issue(DyldCacheStatus::Failed, "Mach-O header and commands need exactly one containing __TEXT segment at the image address");
        }
    }
}

#[derive(Default)]
struct ImageMappings {
    // VM start, exclusive VM end, file offset, source index, and protection.
    regions: Vec<(u64, u64, u64, u32, u32)>,
}

impl ImageMappings {
    fn add(&mut self, source_index: u32, cache: &DyldCacheInspection) {
        self.regions.extend(
            cache
                .mappings
                .iter()
                .filter(|mapping| mapping.file_range_valid)
                .map(|mapping| {
                    (
                        mapping.address,
                        mapping.address + mapping.size,
                        mapping.file_offset,
                        source_index,
                        mapping.initial_protection,
                    )
                }),
        );
    }

    fn vm_backing(&self, address: u64, size: u64) -> DyldCacheBacking {
        let Some(end) = address.checked_add(size) else {
            return DyldCacheBacking::Invalid;
        };
        if size == 0 {
            return DyldCacheBacking::NoFileBytes;
        }
        let mappings = self
            .regions
            .iter()
            .filter_map(|&(vm_start, vm_end, file_offset, source_index, _)| {
                let start = address.max(vm_start);
                let stop = end.min(vm_end);
                (start < stop)
                    .then(|| (start, stop, file_offset + (start - vm_start), source_index))
            })
            .collect::<Vec<_>>();
        if mappings.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return DyldCacheBacking::Ambiguous;
        }
        let Some(first) = mappings.first() else {
            return DyldCacheBacking::Missing;
        };
        if first.0 != address
            || mappings.last().is_none_or(|last| last.1 != end)
            || mappings.windows(2).any(|pair| pair[0].1 != pair[1].0)
        {
            return DyldCacheBacking::Missing;
        }
        if mappings
            .windows(2)
            .any(|pair| pair[0].3 != pair[1].3 || pair[0].2 + (pair[0].1 - pair[0].0) != pair[1].2)
        {
            return DyldCacheBacking::Discontinuous;
        }
        match first.3 {
            0 => DyldCacheBacking::Local {
                file_offset: first.2,
            },
            source_index => DyldCacheBacking::Companion {
                source_index,
                file_offset: first.2,
            },
        }
    }

    fn permits_execution(&self, address: u64, size: u64) -> bool {
        let Some(end) = address.checked_add(size) else {
            return false;
        };
        self.regions.iter().all(|&(start, stop, _, _, protection)| {
            start >= end || stop <= address || protection & macho::VM_PROT_EXECUTE.0 != 0
        })
    }

    fn reconcile_backing(&self, address: u64, size: u64, declared: u64) -> DyldCacheBacking {
        match self.vm_backing(address, size) {
            DyldCacheBacking::Local { file_offset } if file_offset != declared => {
                DyldCacheBacking::OffsetMismatch {
                    derived_file_offset: file_offset,
                }
            }
            DyldCacheBacking::Companion {
                source_index,
                file_offset,
            } if file_offset != declared => DyldCacheBacking::CompanionOffsetMismatch {
                source_index,
                derived_file_offset: file_offset,
            },
            backing => backing,
        }
    }
}

fn parse_segment(
    mappings: &ImageMappings,
    bytes: &[u8],
    command_index: u32,
    is_64: bool,
    sections_left: &mut usize,
) -> Option<DyldCacheSegment> {
    let (fixed_size, section_size, word_size) = if is_64 { (72, 80, 8) } else { (56, 68, 4) };
    let fields_offset = 24 + 4 * word_size;
    let section_count = optional_u32(bytes, fields_offset + 8)?;
    if bytes.len().checked_sub(fixed_size)? != (section_count as usize).checked_mul(section_size)? {
        return None;
    }
    let address = macho_word(bytes, 24, is_64);
    let vm_size = macho_word(bytes, 24 + word_size, is_64);
    let declared_file_offset = macho_word(bytes, 24 + 2 * word_size, is_64);
    let file_size = macho_word(bytes, 24 + 3 * word_size, is_64);
    let flags = u32_at(bytes, fields_offset + 12);
    let file_vm_start = if file_size > vm_size || address.checked_add(vm_size).is_none() {
        None
    } else if flags & 1 != 0 {
        Some(address + (vm_size - file_size))
    } else {
        Some(address)
    };
    let backing = if declared_file_offset.checked_add(file_size).is_none() {
        DyldCacheBacking::Invalid
    } else {
        file_vm_start.map_or(DyldCacheBacking::Invalid, |start| {
            mappings.reconcile_backing(start, file_size, declared_file_offset)
        })
    };
    let name = macho_name(&bytes[8..24]);
    let sections = bytes[fixed_size..]
        .chunks_exact(section_size)
        .take(*sections_left)
        .map(|section| {
            let section_addr = macho_word(section, 32, is_64);
            let size = macho_word(section, 32 + word_size, is_64);
            let fields_offset = 32 + 2 * word_size;
            let declared_offset = u32_at(section, fields_offset);
            let flags = u32_at(section, fields_offset + 16);
            let segment_name = macho_name(&section[16..32]);
            let backing =
                if segment_name != name || !range_contains(address, vm_size, section_addr, size) {
                    DyldCacheBacking::Invalid
                } else if matches!(flags & 0xff, 0x1 | 0xc | 0x12) || size == 0 {
                    DyldCacheBacking::NoFileBytes
                } else if file_vm_start
                    .is_none_or(|start| !range_contains(start, file_size, section_addr, size))
                {
                    DyldCacheBacking::Invalid
                } else {
                    mappings.reconcile_backing(section_addr, size, u64::from(declared_offset))
                };
            DyldCacheSection {
                name: macho_name(&section[..16]),
                segment_name,
                address: section_addr,
                size,
                declared_file_offset: declared_offset,
                alignment: u32_at(section, fields_offset + 4),
                flags,
                backing,
            }
        })
        .collect::<Vec<_>>();
    *sections_left -= sections.len();
    let executable_cache_backing =
        file_vm_start.is_some_and(|start| mappings.permits_execution(start, file_size));
    Some(DyldCacheSegment {
        command_index,
        name,
        address,
        vm_size,
        declared_file_offset,
        file_size,
        max_protection: u32_at(bytes, fields_offset),
        initial_protection: u32_at(bytes, fields_offset + 4),
        flags,
        backing,
        section_count,
        sections,
        executable_cache_backing,
    })
}

fn range_contains(address: u64, size: u64, inner: u64, inner_size: u64) -> bool {
    address.checked_add(size).is_some()
        && inner
            .checked_sub(address)
            .is_some_and(|relative| fits(size, relative, inner_size))
}

fn macho_word(bytes: &[u8], offset: usize, is_64: bool) -> u64 {
    if is_64 {
        u64_at(bytes, offset)
    } else {
        u64::from(u32_at(bytes, offset))
    }
}

fn macho_name(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Bytes of a slide info header read for inspection.
const SLIDE_INFO_HEADER_BYTES: u64 = 40;
/// Pages one slide info may declare.
const MAX_SLIDE_PAGES: u32 = 1 << 22;

/// The header of one mapping's slide info: how dyld rebases the mapping's
/// pointers when the cache slides. Layouts are `dyld_cache_slide_info2`
/// to `dyld_cache_slide_info5` of `dyld_cache_format.h`. Versions 3 and 5
/// are arm64e: their pointers can be signed, with the key and
/// discriminator in the pointer bits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DyldSlideInfo {
    pub version: u32,
    /// `complete` when this reader decodes the version and the header is
    /// consistent; otherwise why not in `issue`.
    pub status: DyldCacheStatus,
    pub page_size: u32,
    pub page_starts_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_extras_count: Option<u32>,
    /// v2 and v4: the bits that hold the distance to the next pointer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_mask: Option<u64>,
    /// v2, v4, v5 `value_add`; v3 `auth_value_add` (the cache base the
    /// signed pointers' offsets are relative to).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_add: Option<u64>,
    /// Whether the pointers can be arm64e signed pointers (v3, v5).
    pub authenticated_pointers: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue: Option<String>,
}

impl DyldSlideInfo {
    /// Version 5 with one start per 16 KiB mapping page was observed in
    /// every slide table of iOS 24C69's .25.dylddata. Do not interpret
    /// unverified x1 layouts as another architecture's pointer format.
    pub(crate) fn supports_x1(&self, mapping_size: u64) -> bool {
        self.status == DyldCacheStatus::Complete
            && self.version == 5
            && self.page_size == 16384
            && u64::from(self.page_starts_count) * u64::from(self.page_size) == mapping_size
    }
}

/// Parse a slide info header from its first bytes (at least 8; 40 hold
/// every version's fixed fields). `size` is the declared slide info size,
/// against which the page tables are checked.
pub fn parse_slide_info_header(bytes: &[u8], size: u64) -> DyldSlideInfo {
    let mut info = DyldSlideInfo {
        version: optional_u32(bytes, 0).unwrap_or(0),
        status: DyldCacheStatus::Complete,
        page_size: optional_u32(bytes, 4).unwrap_or(0),
        page_starts_count: 0,
        page_extras_count: None,
        delta_mask: None,
        value_add: None,
        authenticated_pointers: false,
        issue: None,
    };
    let fail = |info: &mut DyldSlideInfo, status, issue: String| {
        info.status = status;
        info.issue = Some(issue);
    };
    let tables = match info.version {
        2 | 4 => {
            let (Some(starts), Some(count), Some(extras), Some(extra_count), Some(mask), Some(add)) = (
                optional_u32(bytes, 8),
                optional_u32(bytes, 12),
                optional_u32(bytes, 16),
                optional_u32(bytes, 20),
                optional_u64(bytes, 24),
                optional_u64(bytes, 32),
            ) else {
                fail(
                    &mut info,
                    DyldCacheStatus::Failed,
                    "truncated slide info header".into(),
                );
                return info;
            };
            info.page_starts_count = count;
            info.page_extras_count = Some(extra_count);
            info.delta_mask = Some(mask);
            info.value_add = Some(add);
            if mask == 0 || mask.trailing_zeros() < 2 {
                fail(
                    &mut info,
                    DyldCacheStatus::Failed,
                    format!("slide info delta_mask 0x{mask:x} cannot hold a 4-byte delta"),
                );
            }
            vec![(starts, count, 2_u64), (extras, extra_count, 2)]
        }
        3 | 5 => {
            let (Some(count), Some(add)) = (optional_u32(bytes, 8), optional_u64(bytes, 16)) else {
                fail(
                    &mut info,
                    DyldCacheStatus::Failed,
                    "truncated slide info header".into(),
                );
                return info;
            };
            info.page_starts_count = count;
            info.value_add = Some(add);
            info.authenticated_pointers = true;
            vec![(24, count, 2)]
        }
        1 => {
            fail(
                &mut info,
                DyldCacheStatus::Unsupported,
                "slide info version 1 (table of contents and entry bitmaps) is unsupported".into(),
            );
            return info;
        }
        other => {
            fail(
                &mut info,
                DyldCacheStatus::Unsupported,
                format!("slide info version {other} is not defined"),
            );
            return info;
        }
    };
    if info.status == DyldCacheStatus::Complete {
        if info.page_size == 0 || info.page_size > 1 << 16 {
            let issue = format!("slide info page_size {} is invalid", info.page_size);
            fail(&mut info, DyldCacheStatus::Failed, issue);
        } else if info.page_starts_count > MAX_SLIDE_PAGES {
            fail(
                &mut info,
                DyldCacheStatus::Partial,
                "slide info page count exceeds the reader bound".into(),
            );
        } else if tables.iter().any(|&(offset, count, width)| {
            u64::from(offset)
                .checked_add(u64::from(count) * width)
                .is_none_or(|end| end > size)
        }) {
            fail(
                &mut info,
                DyldCacheStatus::Failed,
                "slide info page tables extend beyond the slide info".into(),
            );
        }
    }
    info
}

/// Decode the rebased pointers of pages `pages` of one mapping that starts
/// at unslid address `mapping_address`. `slide` is the whole slide info;
/// `read` reads mapping bytes at an offset from the mapping start. At most
/// `limit` fixups are kept. Returns the fixups (locations are unslid
/// addresses, rebase targets unslid addresses) and the problems met; a
/// problem leaves the page it names undecoded from that point.
pub fn decode_slide_pages(
    slide: &[u8],
    mapping_address: u64,
    pages: std::ops::Range<u32>,
    read: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
    limit: usize,
) -> (Vec<crate::macho_fixups::Fixup>, Vec<String>) {
    use crate::macho_fixups::{Fixup, FixupTarget, PacKey, PointerAuth};
    let info = parse_slide_info_header(slide, slide.len() as u64);
    let mut fixups = Vec::new();
    let mut problems = Vec::new();
    if info.status != DyldCacheStatus::Complete {
        note(
            &mut problems,
            info.issue
                .unwrap_or_else(|| "slide info is not decodable".into()),
        );
        return (fixups, problems);
    }
    let page_size = u64::from(info.page_size);
    let entry = |offset: u64, index: u64| -> Option<u16> {
        let at = usize::try_from(offset.checked_add(index * 2)?).ok()?;
        Some(u16::from_le_bytes(slide.get(at..at + 2)?.try_into().ok()?))
    };
    let (starts_offset, extras_offset) = match info.version {
        2 | 4 => (
            u64::from(optional_u32(slide, 8).unwrap_or(0)),
            u64::from(optional_u32(slide, 16).unwrap_or(0)),
        ),
        _ => (24, 0),
    };
    let extras_count = u64::from(info.page_extras_count.unwrap_or(0));
    let value_add = info.value_add.unwrap_or(0);
    let delta_mask = info.delta_mask.unwrap_or(0);
    let end = pages.end.min(info.page_starts_count);
    let mut steps = 0_usize;
    let mut read_bytes = 0_u64;
    'pages: for page in pages.start..end {
        let Some(start) = entry(starts_offset, u64::from(page)) else {
            break;
        };
        // Byte offsets of the chain starts on this page.
        let mut starts = Vec::new();
        match info.version {
            2 | 4 => {
                let (none, extra, index_mask, end_bit) = if info.version == 2 {
                    (0x4000, 0x8000, 0x3fff, 0x8000)
                } else {
                    (0xffff, 0x8000, 0x7fff, 0x8000)
                };
                let no_rebase = if info.version == 2 {
                    start & none != 0
                } else {
                    start == none
                };
                if no_rebase {
                    continue;
                }
                if start & extra != 0 {
                    let mut index = u64::from(start & index_mask);
                    loop {
                        steps += 1;
                        if steps > MAX_SLIDE_STEPS {
                            note(&mut problems, "slide decode step budget exhausted".into());
                            return (fixups, problems);
                        }
                        let Some(value) = (index < extras_count)
                            .then(|| entry(extras_offset, index))
                            .flatten()
                        else {
                            note(
                                &mut problems,
                                format!("page {page}: page extra {index} is outside the table"),
                            );
                            continue 'pages;
                        };
                        // Distinct chains start at distinct 4-byte
                        // offsets of the page.
                        if starts.len() as u64 >= page_size / 4 {
                            note(
                                &mut problems,
                                format!("page {page}: more chain starts than the page holds"),
                            );
                            continue 'pages;
                        }
                        starts.push(u64::from(value & index_mask) * 4);
                        if value & end_bit != 0 {
                            break;
                        }
                        index += 1;
                    }
                } else {
                    starts.push(u64::from(start) * 4);
                }
            }
            _ => {
                if start == 0xffff {
                    continue;
                }
                starts.push(u64::from(start));
            }
        }
        let page_offset = u64::from(page) * page_size;
        read_bytes += page_size;
        if read_bytes > MAX_SLIDE_READ_BYTES {
            note(&mut problems, "slide page read budget exhausted".into());
            return (fixups, problems);
        }
        let mut bytes = vec![0; page_size as usize];
        if let Err(error) = read(page_offset, &mut bytes) {
            note(&mut problems, format!("page {page}: {error:#}"));
            continue;
        }
        let width: u64 = if info.version == 4 { 4 } else { 8 };
        for mut offset in starts {
            loop {
                // Every start and element counts, whether or not it
                // decodes, so failing chains cannot spin unbounded.
                steps += 1;
                if steps > MAX_SLIDE_STEPS {
                    note(&mut problems, "slide decode step budget exhausted".into());
                    return (fixups, problems);
                }
                // Checked: a delta mask covering the high bits gives deltas
                // near 2^64, and a wrapped offset would index the page.
                if offset.checked_add(width).is_none_or(|end| end > page_size) {
                    note(
                        &mut problems,
                        format!("page {page}: a pointer chain leaves the page"),
                    );
                    break;
                }
                if fixups.len() == limit {
                    note(&mut problems, "slide fixup limit reached".into());
                    return (fixups, problems);
                }
                let at = offset as usize;
                let raw = if width == 8 {
                    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
                } else {
                    u64::from(u32::from_le_bytes(
                        bytes[at..at + 4].try_into().expect("four bytes"),
                    ))
                };
                let location = mapping_address
                    .wrapping_add(page_offset)
                    .wrapping_add(offset);
                let (target, auth, delta) = match info.version {
                    2 | 4 => {
                        let delta = (raw & delta_mask)
                            >> delta_mask.trailing_zeros().saturating_sub(2).min(63);
                        let value = raw & !delta_mask;
                        let target = if info.version == 2 {
                            if value == 0 {
                                FixupTarget::NonPointer { value: 0 }
                            } else {
                                FixupTarget::Rebase {
                                    target: value.wrapping_add(value_add),
                                    high8: 0,
                                }
                            }
                        } else if value & 0xffff_8000 == 0 {
                            // A small positive integer, not a pointer.
                            FixupTarget::NonPointer { value }
                        } else if value & 0x3fff_8000 == 0x3fff_8000 {
                            // A small negative integer, sign-extended.
                            FixupTarget::NonPointer {
                                value: value | 0xc000_0000,
                            }
                        } else {
                            FixupTarget::Rebase {
                                target: value.wrapping_add(value_add) & 0xffff_ffff,
                                high8: 0,
                            }
                        };
                        (target, None, delta)
                    }
                    3 => {
                        let next = (raw >> 51) & 0x7ff;
                        if raw >> 63 == 1 {
                            let auth = PointerAuth {
                                diversity: (raw >> 32) as u16,
                                address_diversity: (raw >> 48) & 1 == 1,
                                key: match (raw >> 49) & 3 {
                                    0 => PacKey::Ia,
                                    1 => PacKey::Ib,
                                    2 => PacKey::Da,
                                    _ => PacKey::Db,
                                },
                            };
                            (
                                FixupTarget::Rebase {
                                    target: (raw & 0xffff_ffff).wrapping_add(value_add),
                                    high8: 0,
                                },
                                Some(auth),
                                next * 8,
                            )
                        } else {
                            // The 51-bit value keeps the top byte in bits 43..51.
                            let value = raw & ((1 << 51) - 1);
                            (
                                FixupTarget::Rebase {
                                    target: value & 0x0000_07ff_ffff_ffff,
                                    high8: (value >> 43) as u8,
                                },
                                None,
                                next * 8,
                            )
                        }
                    }
                    _ => match crate::macho_fixups::decode_shared_cache_pointer(raw, value_add) {
                        Ok((target, auth, next)) => (target, auth, next * 8),
                        Err(error) => {
                            note(&mut problems, format!("page {page}: {error:#}"));
                            break;
                        }
                    },
                };
                fixups.push(Fixup {
                    location,
                    width: width as u8,
                    format: if info.version == 5 {
                        crate::macho_fixups::format::ARM64E_SHARED_CACHE
                    } else {
                        0
                    },
                    target,
                    auth,
                });
                if delta == 0 {
                    break;
                }
                offset = offset.saturating_add(delta);
            }
        }
    }
    (fixups, problems)
}

#[cfg(test)]
mod slide_chain_bound_tests {
    /// P1-L1: a v2 delta near u64::MAX must end the chain with a problem,
    /// not wrap `offset + width` and index the page out of bounds.
    #[test]
    fn slide_v2_wrapping_delta_is_a_problem_not_a_panic() {
        let mut slide = Vec::new();
        for value in [2_u32, 0x1000, 40, 1, 42, 0] {
            slide.extend_from_slice(&value.to_le_bytes());
        }
        slide.extend_from_slice(&0xffff_ffff_ffff_fffc_u64.to_le_bytes());
        slide.extend_from_slice(&0_u64.to_le_bytes());
        slide.extend_from_slice(&0_u16.to_le_bytes());
        let mut page = vec![0_u8; 0x1000];
        page[0..8].copy_from_slice(&0xffff_ffff_ffff_fff8_u64.to_le_bytes());
        let mut read = |offset: u64, buffer: &mut [u8]| -> anyhow::Result<()> {
            let at = offset as usize;
            anyhow::ensure!(at + buffer.len() <= page.len(), "outside");
            buffer.copy_from_slice(&page[at..at + buffer.len()]);
            Ok(())
        };
        let (fixups, problems) = super::decode_slide_pages(&slide, 0, 0..1, &mut read, 16);
        assert_eq!(fixups.len(), 1);
        assert!(
            problems.iter().any(|p| p.contains("leaves the page")),
            "{problems:?}"
        );
    }
}

/// Problems kept by [`decode_slide_pages`]; one more says others were dropped.
const MAX_SLIDE_PROBLEMS: usize = 32;
/// Chain starts and elements one [`decode_slide_pages`] call visits.
const MAX_SLIDE_STEPS: usize = 1 << 24;
/// Page bytes one [`decode_slide_pages`] call reads.
const MAX_SLIDE_READ_BYTES: u64 = 256 << 20;

fn note(problems: &mut Vec<String>, problem: String) {
    if problems.len() < MAX_SLIDE_PROBLEMS {
        problems.push(problem);
    } else if problems.len() == MAX_SLIDE_PROBLEMS {
        problems.push("further problems were not recorded".into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dyld_sparse::{
        MAGIC, RangeRecord, SourceRole, SparseManifest, SparseReadError, SparseSource, VERSION,
    };
    use crate::image::Image;
    use crate::store;
    use sha2::{Digest, Sha256};
    use std::io::Cursor;
    use std::sync::Arc;

    const BASE_ADDRESS: u64 = 0x180000000;

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn fixture(mapping_offset: usize, legacy_image_fields: bool) -> Vec<u8> {
        let mut bytes = vec![0; 4096];
        bytes[..16].copy_from_slice(b"dyld_v1   arm64\0");
        put_u32(&mut bytes, 16, mapping_offset as u32);
        put_u32(&mut bytes, 20, 1);
        put_u64(&mut bytes, mapping_offset, BASE_ADDRESS);
        put_u64(&mut bytes, mapping_offset + 8, 4096);
        put_u32(&mut bytes, mapping_offset + 24, 5);
        put_u32(&mut bytes, mapping_offset + 28, 5);
        let image_field = if legacy_image_fields {
            24
        } else {
            MODERN_IMAGES_OFFSET
        };
        put_u32(&mut bytes, image_field, 1024);
        put_u32(&mut bytes, image_field + 4, 2);
        put_image(
            &mut bytes,
            1024,
            BASE_ADDRESS + 0x700,
            2000,
            b"/usr/lib/A.dylib\0",
        );
        put_image(
            &mut bytes,
            1056,
            BASE_ADDRESS + 0x800,
            2032,
            b"/usr/lib/B.dylib\0",
        );
        bytes
    }

    fn put_image(bytes: &mut [u8], entry: usize, address: u64, path: usize, name: &[u8]) {
        put_u64(bytes, entry, address);
        put_u32(bytes, entry + 24, path as u32);
        bytes[path..path + name.len()].copy_from_slice(name);
    }

    fn parse(bytes: Vec<u8>, offset: u64, limit: usize) -> DyldCacheInspection {
        let len = bytes.len() as u64;
        inspect_reader(&mut Cursor::new(bytes), len, offset, limit).unwrap()
    }

    fn embedded_fixture() -> Vec<u8> {
        let mut bytes = fixture(MAX_HEADER_BYTES, false);
        let header = 0x700;
        put_u32(&mut bytes, header, 0xfeed_facf);
        put_u32(&mut bytes, header + 4, 0x0100_000c);
        put_u32(&mut bytes, header + 12, 6);
        put_u32(&mut bytes, header + 16, 2);
        put_u32(&mut bytes, header + 20, 160);
        put_u32(&mut bytes, header + 24, 0x8000_0000);
        let text = header + 32;
        put_u32(&mut bytes, text, 0x19);
        put_u32(&mut bytes, text + 4, 152);
        bytes[text + 8..text + 14].copy_from_slice(b"__TEXT");
        put_u64(&mut bytes, text + 24, BASE_ADDRESS + 0x700);
        put_u64(&mut bytes, text + 32, 0x100);
        put_u64(&mut bytes, text + 40, 0x700);
        put_u64(&mut bytes, text + 48, 0x100);
        put_u32(&mut bytes, text + 64, 1);
        let section = text + 72;
        bytes[section..section + 6].copy_from_slice(b"__text");
        bytes[section + 16..section + 22].copy_from_slice(b"__TEXT");
        put_u64(&mut bytes, section + 32, BASE_ADDRESS + 0x7c0);
        put_u64(&mut bytes, section + 40, 32);
        put_u32(&mut bytes, section + 48, 0x7c0);
        put_u32(&mut bytes, text + 152, 0x2c);
        put_u32(&mut bytes, text + 156, 8);
        // Keep the install name out of the embedded image's commands.
        put_u32(&mut bytes, 1024 + 24, 2304);
        bytes[2304..2321].copy_from_slice(b"/usr/lib/A.dylib\0");
        bytes
    }

    fn parse_image(bytes: Vec<u8>, image_index: u64) -> DyldCacheImageInspection {
        let len = bytes.len() as u64;
        inspect_image_reader(&mut Cursor::new(bytes), len, image_index, &mut []).unwrap()
    }

    fn split_image_fixture() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut primary = fixture(MAX_HEADER_BYTES, false);
        put_u64(&mut primary, 1024, BASE_ADDRESS + 0x4700);
        put_u32(&mut primary, SUBCACHE_ARRAY_OFFSET, 1152);
        put_u32(&mut primary, SUBCACHE_ARRAY_OFFSET + 4, 2);
        for (slot, offset) in [0x4000, 0x8000].into_iter().enumerate() {
            let reference = 1152 + slot * 56;
            primary[reference..reference + 16].fill(slot as u8 + 1);
            put_u64(&mut primary, reference + 16, offset);
            primary[reference + 24..reference + 26].copy_from_slice(b".a");
        }

        let mut text = embedded_fixture();
        text[88..104].fill(1);
        put_u64(&mut text, MAX_HEADER_BYTES, BASE_ADDRESS + 0x4000);
        put_u64(&mut text, 0x720 + 24, BASE_ADDRESS + 0x4700);
        put_u64(&mut text, 0x720 + 72 + 32, BASE_ADDRESS + 0x47c0);
        put_u64(&mut text, 0x720 + 32, 0x180);
        put_u64(&mut text, 0x720 + 48, 0x180);
        put_u32(&mut text, 0x700 + 20, 152 + 72);
        let data_command = 0x720 + 152;
        text[data_command..data_command + 72].fill(0);
        put_u32(&mut text, data_command, 0x19);
        put_u32(&mut text, data_command + 4, 72);
        text[data_command + 8..data_command + 14].copy_from_slice(b"__DATA");
        put_u64(&mut text, data_command + 24, BASE_ADDRESS + 0x8800);
        put_u64(&mut text, data_command + 32, 0x100);
        put_u64(&mut text, data_command + 40, 0x800);
        put_u64(&mut text, data_command + 48, 0x100);

        let mut data = fixture(MAX_HEADER_BYTES, false);
        data[88..104].fill(2);
        put_u64(&mut data, MAX_HEADER_BYTES, BASE_ADDRESS + 0x8000);
        (primary, text, data)
    }

    fn parse_split_image(primary: Vec<u8>, companions: &[&[u8]]) -> DyldCacheImageInspection {
        let len = primary.len() as u64;
        let mut inputs = companions
            .iter()
            .map(|data| (Cursor::new(data.to_vec()), data.len() as u64))
            .collect::<Vec<_>>();
        inspect_image_reader(&mut Cursor::new(primary), len, 0, &mut inputs).unwrap()
    }

    #[test]
    fn input_adapter_retains_companion_roles_and_bytes() {
        let (primary, text, data) = split_image_fixture();
        let opened = open_image_inputs(
            ImageInput::from_bytes(primary.into()),
            0,
            vec![
                ImageInput::from_bytes(data.into()),
                ImageInput::from_bytes(text.into()),
            ],
        )
        .unwrap();
        assert_eq!(opened.inspection.status, DyldCacheStatus::Complete);
        assert_eq!(opened.inspection.header_source_index, Some(1));
        assert_eq!(opened.inspection.companions[0].input_index, 1);
        let mut header_source = opened.companions.into_iter().nth(1).unwrap();
        let mut bytes = [0; 4];
        header_source.read_exact_at(0x700, &mut bytes).unwrap();
        assert_eq!(u32::from_le_bytes(bytes), 0xfeed_facf);
    }

    #[test]
    fn sparse_image_reads_verified_code_and_reports_a_missing_code_range() {
        let root = std::env::temp_dir().join(format!(
            "zword-sparse-dyld-image-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        std::fs::create_dir_all(&root).unwrap();
        let store_root = root.join("store");
        let make_source = |name: &str,
                           bytes: &[u8],
                           index: u32,
                           role: SourceRole,
                           gap: Option<(usize, usize)>| {
            let path = root.join(name);
            std::fs::write(&path, bytes).unwrap();
            let stored = store::snapshot_input(&path, &store_root, 4096).unwrap();
            let ranges = match gap {
                Some((start, end)) => vec![(0, start), (end, bytes.len())],
                None => vec![(0, bytes.len())],
            }
            .into_iter()
            .map(|(start, end)| RangeRecord {
                source_offset: start as u64,
                length: (end - start) as u64,
                pack_sha256: stored.binary_id.clone(),
                pack_offset: start as u64,
            })
            .collect();
            Arc::new(
                SparseSource::open(
                    &store_root,
                    SparseManifest {
                        magic: MAGIC.to_owned(),
                        version: VERSION,
                        source_index: index,
                        source_role: role,
                        source_uuid: None,
                        source_size: bytes.len() as u64,
                        source_sha256: format!("{:x}", Sha256::digest(bytes)),
                        ranges,
                    },
                )
                .unwrap(),
            )
        };
        let (primary, mut text, data) = split_image_fixture();
        put_u32(&mut text, 0x720 + 60, 5);
        let main = make_source("main", &primary, 0, SourceRole::Main, None);
        let text_complete = make_source("text", &text, 1, SourceRole::Subcache, None);
        let data = make_source("data", &data, 2, SourceRole::Subcache, None);
        let view = root.join("logical-view");
        let (image, _) = Image::open_dyld_image_with_sparse_sources(
            &view,
            0,
            Arc::clone(&main),
            vec![Arc::clone(&data), text_complete],
        )
        .unwrap();
        let mapped = image.read_mapped_bytes(BASE_ADDRESS + 0x47c0, 4).unwrap();
        assert_eq!(mapped.source_index, 1);
        assert_eq!(mapped.file_offset, 0x7c0);
        assert_eq!(mapped.bytes, text[0x7c0..0x7c4]);

        let text_with_gap =
            make_source("text", &text, 1, SourceRole::Subcache, Some((0x820, 0x824)));
        let (image, _) =
            Image::open_dyld_image_with_sparse_sources(&view, 0, main, vec![data, text_with_gap])
                .unwrap();
        let error = image
            .read_mapped_bytes(BASE_ADDRESS + 0x4820, 4)
            .unwrap_err();
        let sparse_error = error.chain().find_map(|cause| {
            cause.downcast_ref::<SparseReadError>().or_else(|| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .and_then(std::io::Error::get_ref)
                    .and_then(|inner| inner.downcast_ref::<SparseReadError>())
            })
        });
        assert!(
            matches!(
                sparse_error,
                Some(SparseReadError::UnavailableRange {
                    source_index: 1,
                    offset: 0x820,
                    length: 4,
                })
            ),
            "{error:#}"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn resolves_verified_companion_header_and_segments_by_main_table_index() {
        let (primary, text, data) = split_image_fixture();
        let report = parse_split_image(primary.clone(), &[&data, &text]);
        assert_eq!(
            report.status,
            DyldCacheStatus::Complete,
            "{:?}",
            report.issues
        );
        assert_eq!(report.header_source_index, Some(1));
        assert_eq!(report.header_file_offset, Some(0x700));
        assert_eq!(report.load_commands[0].cache_file_offset, 0x720);
        assert_eq!(report.companions[0].source_index, 1);
        assert_eq!(report.companions[0].input_index, 1);
        assert_eq!(report.companions[1].source_index, 2);
        assert_eq!(report.companions[1].input_index, 0);
        assert_eq!(report.image.unwrap().derived_file_offset, None);
        assert_eq!(
            report.segments[0].sections[0].backing,
            DyldCacheBacking::Companion {
                source_index: 1,
                file_offset: 0x7c0,
            }
        );
        assert_eq!(
            report.segments[1].backing,
            DyldCacheBacking::Companion {
                source_index: 2,
                file_offset: 0x800,
            }
        );
        let partial = parse_split_image(primary, &[&text]);
        assert_eq!(partial.status, DyldCacheStatus::Partial);
        assert_eq!(partial.segments[1].backing, DyldCacheBacking::Missing);
    }

    #[test]
    fn rejects_mismatched_or_duplicate_companion_inputs() {
        let (primary, text, _) = split_image_fixture();
        let mut wrong_base = text.clone();
        put_u64(&mut wrong_base, MAX_HEADER_BYTES, BASE_ADDRESS + 0x5000);
        let mut wrong_uuid = text.clone();
        wrong_uuid[88..104].fill(3);
        let mut truncated = text.clone();
        truncated.truncate(2048);
        let mut covers_other_base = text.clone();
        covers_other_base.resize(0x5000, 0);
        put_u64(&mut covers_other_base, MAX_HEADER_BYTES + 8, 0x5000);
        for (inputs, reason) in [
            (vec![&wrong_base[..]], "VM reference"),
            (vec![&wrong_uuid[..]], "UUID is absent"),
            (vec![&truncated[..]], "invalid cache metadata"),
            (vec![&covers_other_base[..]], "another referenced cache"),
            (vec![&text[..], &text[..]], "duplicate companion"),
        ] {
            let report = parse_split_image(primary.clone(), &inputs);
            assert_eq!(report.status, DyldCacheStatus::Failed);
            assert!(
                report.issues.iter().any(|issue| issue.contains(reason)),
                "{:?}",
                report.issues
            );
            assert!(report.header.is_none());
            assert!(report.companions.is_empty());
        }
    }

    #[test]
    fn inspects_embedded_image_and_reconciles_section_offsets() {
        let bytes = embedded_fixture();
        let report = parse_image(bytes.clone(), 0);
        assert_eq!(
            report.status,
            DyldCacheStatus::Complete,
            "{:?}",
            report.issues
        );
        assert_eq!(report.load_commands.len(), 2);
        assert_eq!(report.load_commands[0].cache_file_offset, 0x720);
        let section = &report.segments[0].sections[0];
        assert_eq!(
            section.backing,
            DyldCacheBacking::Local { file_offset: 0x7c0 }
        );
        let mut bytes = bytes;
        put_u32(&mut bytes, 0x720 + 72 + 48, 0x25);
        let report = parse_image(bytes, 0);
        assert_eq!(report.status, DyldCacheStatus::Partial);
        assert_eq!(
            report.segments[0].sections[0].backing,
            DyldCacheBacking::OffsetMismatch {
                derived_file_offset: 0x7c0
            }
        );
    }

    #[test]
    fn rejects_ambiguous_or_unmapped_embedded_header_extents() {
        let mut bytes = embedded_fixture();
        put_u32(&mut bytes, 20, 2);
        put_u64(&mut bytes, MAX_HEADER_BYTES + 32, BASE_ADDRESS + 0x740);
        put_u64(&mut bytes, MAX_HEADER_BYTES + 40, 0x100);
        let report = parse_image(bytes, 0);
        assert_eq!(report.status, DyldCacheStatus::Failed);
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.contains("overlapping"))
        );
        assert!(report.load_commands.is_empty());

        let mut bytes = embedded_fixture();
        put_u64(&mut bytes, MAX_HEADER_BYTES + 8, 0x740);
        let report = parse_image(bytes, 0);
        assert_eq!(report.status, DyldCacheStatus::Failed);
        assert!(report.load_commands.is_empty());
    }

    #[test]
    fn reports_split_cache_image_and_segment_availability() {
        let mut bytes = embedded_fixture();
        put_u32(&mut bytes, SUBCACHE_ARRAY_OFFSET, 1152);
        put_u32(&mut bytes, SUBCACHE_ARRAY_OFFSET + 4, 1);
        bytes[1152..1168].fill(1);
        put_u64(&mut bytes, 1168, 0x4000);
        bytes[1176..1178].copy_from_slice(b".1");
        put_u64(&mut bytes, 1056, BASE_ADDRESS + 0x4100);
        assert_eq!(
            parse_image(bytes.clone(), 0).status,
            DyldCacheStatus::Complete
        );
        let report = parse_image(bytes.clone(), 1);
        assert_eq!(report.status, DyldCacheStatus::Unsupported);
        assert!(report.header.is_none());

        let data = 0x720 + 152;
        bytes[data..data + 72].fill(0);
        put_u32(&mut bytes, 0x700 + 20, 224);
        put_u32(&mut bytes, data, 0x19);
        put_u32(&mut bytes, data + 4, 72);
        bytes[data + 8..data + 14].copy_from_slice(b"__DATA");
        put_u64(&mut bytes, data + 24, BASE_ADDRESS + 0x4200);
        put_u64(&mut bytes, data + 32, 0x40);
        put_u64(&mut bytes, data + 40, 0x200);
        put_u64(&mut bytes, data + 48, 0x40);
        let report = parse_image(bytes, 0);
        assert_eq!(
            report.status,
            DyldCacheStatus::Partial,
            "{:?}",
            report.issues
        );
        assert_eq!(report.segments[1].backing, DyldCacheBacking::Missing);
    }

    #[test]
    fn bounds_embedded_command_and_section_counts() {
        let mut bytes = embedded_fixture();
        put_u32(&mut bytes, 0x720 + 64, u32::MAX);
        let report = parse_image(bytes, 0);
        assert_eq!(report.status, DyldCacheStatus::Failed);
        assert!(report.segments.is_empty());

        let mut bytes = embedded_fixture();
        put_u32(&mut bytes, 0x700 + 16, (MAX_IMAGE_COMMANDS + 1) as u32);
        put_u32(&mut bytes, 0x700 + 20, 1200);
        let report = parse_image(bytes, 0);
        assert_eq!(report.status, DyldCacheStatus::Partial);
        assert!(report.load_commands.is_empty());
    }

    /// A legacy header relabeled as x1 or an unobserved spelling is refused.
    #[test]
    fn arm64e_x1_unverified_layout_is_named_and_unsupported() {
        for signature in [
            &b"dyld_v1arm64ex1\0"[..],
            b"dyld_v1arm64e.x1",
            b"dyld_v1arm64e_x1",
        ] {
            // An otherwise valid arm64 cache: only the signature differs,
            // so nothing but the signature decides the answer.
            let mut bytes = fixture(112, true);
            bytes[..16].copy_from_slice(signature);
            let len = bytes.len() as u64;
            let inspection = inspect_reader(&mut Cursor::new(bytes), len, 0, 8).unwrap();
            let shown = String::from_utf8_lossy(signature);
            assert_eq!(inspection.status, DyldCacheStatus::Unsupported, "{shown}");
            assert_eq!(inspection.architecture.as_deref(), Some(ARM64E_X1));
            assert_eq!(inspection.issues, [ARM64E_X1_UNSUPPORTED], "{shown}");
            assert!(inspection.header.is_none() && inspection.images.is_empty());
            assert!(inspection.mappings.is_empty());
        }
        assert!(ARM64E_X1_UNSUPPORTED.starts_with(
            "arm64e.x1 dyld cache (macOS 27 / iOS 27 pointer-authentication ABI): not \
                 supported yet"
        ));
        // The signatures the generic architecture check accepts are unchanged.
        let mut arm64e = fixture(112, true);
        arm64e[..16].copy_from_slice(b"dyld_v1  arm64e\0");
        let len = arm64e.len() as u64;
        let inspection = inspect_reader(&mut Cursor::new(arm64e), len, 0, 8).unwrap();
        assert_eq!(inspection.architecture.as_deref(), Some("arm64e"));
        assert_ne!(inspection.status, DyldCacheStatus::Unsupported);
    }

    /// The reader the dyld-cache commands open refuses a relabeled cache as an
    /// unsupported state (status unsupported in the CLI), not a failed read.
    #[test]
    fn opening_an_unverified_arm64e_x1_cache_is_an_unsupported_error() {
        let mut bytes = fixture(112, true);
        bytes[..16].copy_from_slice(b"dyld_v1arm64ex1\0");
        let path = std::env::temp_dir().join(format!(
            "zword-dyld-x1-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, &bytes).unwrap();
        let error = crate::dyld_reader::DyldFiles::open_explicit(&path, &[], None)
            .err()
            .expect("an arm64e.x1 cache is refused");
        std::fs::remove_file(&path).unwrap();
        let io = error
            .downcast_ref::<std::io::Error>()
            .expect("an io::Error of kind Unsupported");
        assert_eq!(io.kind(), std::io::ErrorKind::Unsupported);
        let message = format!("{error:#}");
        assert!(message.contains(ARM64E_X1_UNSUPPORTED), "{message}");
    }

    #[test]
    fn inspects_arm64_32_cache_with_32_bit_mach_header() {
        let mut bytes = fixture(112, true);
        bytes[..16].copy_from_slice(b"dyld_v1arm64_32\0");
        let base = 0x2000_0000;
        put_u64(&mut bytes, 112, base);
        put_u64(&mut bytes, 1024, base + 0x700);
        put_u32(&mut bytes, 0x700, 0xfeed_face);
        put_u32(&mut bytes, 0x704, 0x0200_000c);
        put_u32(&mut bytes, 0x70c, 6);
        put_u32(&mut bytes, 0x710, 1);
        put_u32(&mut bytes, 0x714, 56);
        let text = 0x700 + 28;
        put_u32(&mut bytes, text, 1);
        put_u32(&mut bytes, text + 4, 56);
        bytes[text + 8..text + 14].copy_from_slice(b"__TEXT");
        put_u32(&mut bytes, text + 24, (base + 0x700) as u32);
        put_u32(&mut bytes, text + 28, 0x100);
        put_u32(&mut bytes, text + 32, 0x700);
        put_u32(&mut bytes, text + 36, 0x100);
        let report = parse_image(bytes, 0);
        assert_eq!(
            report.status,
            DyldCacheStatus::Complete,
            "{:?}",
            report.issues
        );
        assert_eq!(report.header.unwrap().reserved, None);
        assert_eq!(
            report.segments[0].backing,
            DyldCacheBacking::Local { file_offset: 0x700 }
        );
    }

    #[test]
    fn resolves_adjacent_vm_mappings_only_when_backed_by_adjacent_file_bytes() {
        let mut bytes = embedded_fixture();
        put_u32(&mut bytes, 20, 2);
        put_u64(&mut bytes, MAX_HEADER_BYTES + 8, 0x740);
        let second = MAX_HEADER_BYTES + 32;
        put_u64(&mut bytes, second, BASE_ADDRESS + 0x740);
        put_u64(&mut bytes, second + 8, 0x100);
        put_u64(&mut bytes, second + 16, 0x740);
        assert_eq!(
            parse_image(bytes.clone(), 0).status,
            DyldCacheStatus::Complete
        );
        put_u64(&mut bytes, second + 16, 0x900);
        let report = parse_image(bytes, 0);
        assert_eq!(report.status, DyldCacheStatus::Unsupported);
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.contains("discontiguous"))
        );
        assert!(report.load_commands.is_empty());
    }

    #[test]
    fn legacy_pages_backed_images() {
        let bytes = fixture(112, true);
        let first = parse(bytes.clone(), 0, 1);
        assert_eq!(first.status, DyldCacheStatus::Complete);
        assert_eq!(first.architecture.as_deref(), Some("arm64"));
        assert_eq!(first.images[0].derived_file_offset, Some(0x700));
        assert_eq!(first.images[0].path.as_deref(), Some("/usr/lib/A.dylib"));
        let second = parse(bytes.clone(), first.next_image_offset.unwrap(), 1);
        assert_eq!(second.images[0].index, 1);
        assert_eq!(second.images[0].derived_file_offset, Some(0x800));
        assert_eq!(second.next_image_offset, None);
        let empty = parse(bytes, u64::MAX, usize::MAX);
        assert!(empty.images.is_empty());
        assert_eq!(empty.image_limit, MAX_IMAGE_PAGE);
        assert_eq!(empty.next_image_offset, None);
        let metadata = parse(fixture(112, true), 0, 0);
        assert!(metadata.images.is_empty());
        assert_eq!(metadata.next_image_offset, None);
    }

    #[test]
    fn split_modern_cache_reports_only_local_backing() {
        let mut bytes = fixture(MAX_HEADER_BYTES, false);
        put_u32(&mut bytes, MAPPING_WITH_SLIDE_OFFSET, 608);
        put_u32(&mut bytes, MAPPING_WITH_SLIDE_OFFSET + 4, 1);
        put_u64(&mut bytes, 608, BASE_ADDRESS);
        put_u64(&mut bytes, 616, 4096);
        put_u64(&mut bytes, 632, 3900);
        put_u64(&mut bytes, 640, 100);
        put_u32(&mut bytes, 656, 5);
        put_u32(&mut bytes, 660, 5);
        put_u32(&mut bytes, SUBCACHE_ARRAY_OFFSET, 1152);
        put_u32(&mut bytes, SUBCACHE_ARRAY_OFFSET + 4, 1);
        bytes[1152..1168].fill(1);
        put_u64(&mut bytes, 1168, 0x4000);
        bytes[1176..1183].copy_from_slice(b".1.data");
        put_u64(&mut bytes, 1056, BASE_ADDRESS + 0x4800);
        let report = parse(bytes, 0, 2);
        assert_eq!(report.status, DyldCacheStatus::Partial);
        assert_eq!(report.mappings_with_slide[0].slide_info_file_offset, 3900);
        assert_eq!(report.subcaches[0].file_suffix.as_deref(), Some(".1.data"));
        assert_eq!(report.images[0].derived_file_offset, Some(0x700));
        assert_eq!(report.images[1].derived_file_offset, None);
    }

    #[test]
    fn old_subcache_reference_has_no_stored_suffix() {
        let mut bytes = fixture(MODERN_IMAGES_OFFSET, true);
        put_u32(&mut bytes, SUBCACHE_ARRAY_OFFSET, 1152);
        put_u32(&mut bytes, SUBCACHE_ARRAY_OFFSET + 4, 1);
        bytes[1152..1168].fill(2);
        put_u64(&mut bytes, 1168, 0x4000);
        let report = parse(bytes, 0, 1);
        assert_eq!(report.status, DyldCacheStatus::Partial);
        assert_eq!(report.subcaches[0].cache_vm_offset, 0x4000);
        assert_eq!(report.subcaches[0].file_suffix, None);
    }

    #[test]
    fn bad_ranges_and_unterminated_paths_are_bounded() {
        let mut bytes = fixture(112, true);
        put_u64(&mut bytes, 112 + 16, u64::MAX);
        put_u32(&mut bytes, 1024 + 24, 2048);
        bytes[2048..].fill(b'a');
        let report = parse(bytes, 0, 2);
        assert_eq!(report.status, DyldCacheStatus::Failed);
        assert_eq!(report.images[0].path, None);
        assert_eq!(report.images[0].derived_file_offset, None);
        assert!(!report.mappings[0].file_range_valid);

        let mut bytes = fixture(112, true);
        put_u32(&mut bytes, 28, u32::MAX);
        let report = parse(bytes, 0, 2);
        assert_eq!(report.status, DyldCacheStatus::Failed);
        assert!(report.images.is_empty());
    }

    #[test]
    fn overlapping_vm_mappings_do_not_establish_a_backing_offset() {
        let mut bytes = fixture(112, true);
        put_u32(&mut bytes, 20, 2);
        put_u64(&mut bytes, 144, BASE_ADDRESS);
        put_u64(&mut bytes, 152, 0x1000);
        let report = parse(bytes, 0, 2);
        assert_eq!(report.status, DyldCacheStatus::Partial);
        assert!(
            report
                .images
                .iter()
                .all(|image| image.derived_file_offset.is_none())
        );
    }

    #[test]
    fn unknown_magic_and_truncated_headers_have_explicit_states() {
        let mut bytes = fixture(112, true);
        bytes[6] = b'9';
        assert_eq!(parse(bytes, 0, 1).status, DyldCacheStatus::Unsupported);
        let mut bytes = fixture(112, true);
        bytes.truncate(24);
        assert_eq!(parse(bytes, 0, 1).status, DyldCacheStatus::Failed);
    }
}
