//! dyld shared cache slide info: every `dyld_cache_slide_info` version.
//!
//! The cache stores data pointers in an encoded form that dyld rewrites when
//! it maps the cache at a random slide. This module decodes those pointers
//! for static analysis at slide zero: a decoded target is the unslid VM
//! address the pointer refers to. Each decoded value carries its provenance
//! (slide info version, mapping, page) and, for arm64e, its pointer
//! authentication fields, so callers can tell observed encodings from the
//! value they imply.
//!
//! Layouts follow Apple's [dyld cache format] and the walkers in
//! [dyld's cache builder](https://github.com/apple-oss-distributions/dyld/blob/main/cache-builder/SharedCacheBuilder.cpp):
//!
//! - v1: a per-page table of contents into bitmaps of 4-byte words.
//! - v2: per-page start offsets and chains whose delta is `raw & delta_mask`.
//! - v3: arm64e chains of plain (51-bit with high8) and authenticated pointers.
//! - v4: v2-style chains of 32-bit pointers with small-value exceptions.
//! - v5: arm64e chains with a `value_add`, 34-bit runtime offsets, and high8.
//!
//! [dyld cache format]: https://github.com/apple-oss-distributions/dyld/blob/main/include/mach-o/dyld_cache_format.h

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use crate::dyld_reader::{DyldFiles, le_u32, le_u64};

/// Largest slide info blob read for one mapping.
pub const MAX_SLIDE_INFO_BYTES: u64 = 64 << 20;
/// Largest page size a slide info header may declare.
const MAX_PAGE_SIZE: u32 = 64 * 1024;
/// Decoded pages kept in memory per cache before the cache is cleared.
const MAX_CACHED_PAGES: usize = 4096;

const V2_PAGE_ATTR_EXTRA: u16 = 0x8000;
const V2_PAGE_ATTR_NO_REBASE: u16 = 0x4000;
const V2_PAGE_ATTR_END: u16 = 0x8000;
const V2_PAGE_VALUE_MASK: u16 = 0x3fff;
const V3_PAGE_NO_REBASE: u16 = 0xffff;
const V4_PAGE_NO_REBASE: u16 = 0xffff;
const V4_PAGE_INDEX: u16 = 0x7fff;
const V4_PAGE_USE_EXTRA: u16 = 0x8000;
const V4_PAGE_EXTRA_END: u16 = 0x8000;
const V5_PAGE_NO_REBASE: u16 = 0xffff;

/// The arm64e pointer authentication key names, by key number.
pub const PAC_KEYS: [&str; 4] = ["ia", "ib", "da", "db"];

/// How a decoded pointer was encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "encoding", rename_all = "snake_case")]
pub enum PointerKind {
    /// A v1, v2, or v4 rebase: the stored value plus the slide.
    Rebase,
    /// An arm64e unauthenticated pointer with its top byte.
    Plain { high8: u8 },
    /// An arm64e signed pointer: key, 16-bit discriminator, address diversity.
    Auth {
        key: &'static str,
        diversity: u16,
        address_diversity: bool,
    },
}

/// One decoded slide fixup location.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Fixup {
    /// Offset of the pointer within its page.
    pub page_offset: u32,
    /// The raw stored value (zero-extended for 32-bit pointers).
    pub raw: u64,
    /// The unslid target (slide zero).
    pub target: u64,
    pub kind: PointerKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SlideStatus {
    Complete,
    Partial,
    Failed,
}

/// The fixups of one page, and whether the walk finished.
#[derive(Debug, Clone, Serialize)]
pub struct PageFixups {
    pub status: SlideStatus,
    pub fixups: Vec<Fixup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue: Option<String>,
}

/// Parsed slide info for one mapping.
#[derive(Debug, Clone)]
pub enum SlideInfo {
    V1 {
        toc: Vec<u16>,
        entries: Vec<u8>,
        entry_size: usize,
    },
    V2 {
        page_size: u32,
        starts: Vec<u16>,
        extras: Vec<u16>,
        delta_mask: u64,
        value_add: u64,
    },
    V3 {
        page_size: u32,
        starts: Vec<u16>,
        auth_value_add: u64,
    },
    V4 {
        page_size: u32,
        starts: Vec<u16>,
        extras: Vec<u16>,
        delta_mask: u64,
        value_add: u64,
    },
    V5 {
        page_size: u32,
        starts: Vec<u16>,
        value_add: u64,
    },
}

fn u16_array(bytes: &[u8], offset: u64, count: u64, what: &str) -> Result<Vec<u16>> {
    let length = count
        .checked_mul(2)
        .with_context(|| format!("{what} count overflows"))?;
    let end = offset
        .checked_add(length)
        .filter(|end| *end <= bytes.len() as u64)
        .with_context(|| format!("{what} lies outside the slide info"))?;
    Ok(bytes[offset as usize..end as usize]
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect())
}

fn check_page_size(page_size: u32) -> Result<()> {
    ensure!(
        page_size >= 4096 && page_size <= MAX_PAGE_SIZE && page_size.is_power_of_two(),
        "slide info page size {page_size} is not a supported power of two"
    );
    Ok(())
}

fn check_delta_mask(delta_mask: u64) -> Result<()> {
    ensure!(
        delta_mask != 0 && delta_mask.trailing_zeros() >= 2,
        "slide info delta mask 0x{delta_mask:x} cannot encode 4-byte deltas"
    );
    Ok(())
}

impl SlideInfo {
    /// Parse a slide info blob. `pointer_size` selects the v1 word width.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let version = le_u32(bytes, 0).context("truncated slide info header")?;
        let field = |offset: usize| le_u32(bytes, offset).context("truncated slide info header");
        let field64 = |offset: usize| le_u64(bytes, offset).context("truncated slide info header");
        match version {
            1 => {
                let toc_offset = u64::from(field(4)?);
                let toc_count = u64::from(field(8)?);
                let entries_offset = u64::from(field(12)?);
                let entries_count = u64::from(field(16)?);
                let entry_size = field(20)? as usize;
                ensure!(
                    entry_size != 0 && entry_size <= 4096 / 4 / 8,
                    "slide info v1 entry size {entry_size} exceeds one 4 KiB page bitmap"
                );
                let toc = u16_array(bytes, toc_offset, toc_count, "slide info v1 toc")?;
                let length = entries_count
                    .checked_mul(entry_size as u64)
                    .context("slide info v1 entries overflow")?;
                let end = entries_offset
                    .checked_add(length)
                    .filter(|end| *end <= bytes.len() as u64)
                    .context("slide info v1 entries lie outside the slide info")?;
                let entries = bytes[entries_offset as usize..end as usize].to_vec();
                // A toc entry naming a missing bitmap fails only its page.
                Ok(Self::V1 {
                    toc,
                    entries,
                    entry_size,
                })
            }
            2 | 4 => {
                let page_size = field(4)?;
                check_page_size(page_size)?;
                let starts = u16_array(
                    bytes,
                    u64::from(field(8)?),
                    u64::from(field(12)?),
                    "slide info page starts",
                )?;
                let extras = u16_array(
                    bytes,
                    u64::from(field(16)?),
                    u64::from(field(20)?),
                    "slide info page extras",
                )?;
                let delta_mask = field64(24)?;
                let value_add = field64(32)?;
                check_delta_mask(delta_mask)?;
                if version == 2 {
                    Ok(Self::V2 {
                        page_size,
                        starts,
                        extras,
                        delta_mask,
                        value_add,
                    })
                } else {
                    ensure!(
                        delta_mask >> 32 == 0,
                        "slide info v4 delta mask exceeds 32 bits"
                    );
                    Ok(Self::V4 {
                        page_size,
                        starts,
                        extras,
                        delta_mask,
                        value_add,
                    })
                }
            }
            3 => {
                let page_size = field(4)?;
                check_page_size(page_size)?;
                let count = u64::from(field(8)?);
                let auth_value_add = field64(16)?;
                let starts = u16_array(bytes, 24, count, "slide info v3 page starts")?;
                Ok(Self::V3 {
                    page_size,
                    starts,
                    auth_value_add,
                })
            }
            5 => {
                let page_size = field(4)?;
                check_page_size(page_size)?;
                let count = u64::from(field(8)?);
                let value_add = field64(16)?;
                let starts = u16_array(bytes, 24, count, "slide info v5 page starts")?;
                Ok(Self::V5 {
                    page_size,
                    starts,
                    value_add,
                })
            }
            other => bail!("unsupported slide info version {other}"),
        }
    }

    pub fn version(&self) -> u32 {
        match self {
            Self::V1 { .. } => 1,
            Self::V2 { .. } => 2,
            Self::V3 { .. } => 3,
            Self::V4 { .. } => 4,
            Self::V5 { .. } => 5,
        }
    }

    pub fn page_size(&self) -> u32 {
        match self {
            Self::V1 { .. } => 4096,
            Self::V2 { page_size, .. }
            | Self::V3 { page_size, .. }
            | Self::V4 { page_size, .. }
            | Self::V5 { page_size, .. } => *page_size,
        }
    }

    pub fn page_count(&self) -> usize {
        match self {
            Self::V1 { toc, .. } => toc.len(),
            Self::V2 { starts, .. }
            | Self::V3 { starts, .. }
            | Self::V4 { starts, .. }
            | Self::V5 { starts, .. } => starts.len(),
        }
    }

    /// Decode the fixups of one page. `page` holds the page's raw bytes (it
    /// may be shorter than the page size at the end of a mapping);
    /// `pointer_size` is 4 or 8 and only matters for v1.
    pub fn decode_page(&self, index: usize, page: &[u8], pointer_size: usize) -> PageFixups {
        let mut out = PageFixups {
            status: SlideStatus::Complete,
            fixups: Vec::new(),
            issue: None,
        };
        if index >= self.page_count() {
            return out;
        }
        let result = match self {
            Self::V1 {
                toc,
                entries,
                entry_size,
            } => {
                let start = usize::from(toc[index]) * entry_size;
                match entries.get(start..start + entry_size) {
                    Some(bitmap) => {
                        for (byte_index, byte) in bitmap.iter().enumerate() {
                            for bit in 0..8 {
                                if byte & (1 << bit) == 0 {
                                    continue;
                                }
                                let offset = (byte_index * 8 + bit) * 4;
                                let raw = match pointer_size {
                                    8 => le_u64(page, offset),
                                    _ => le_u32(page, offset).map(u64::from),
                                };
                                let Some(raw) = raw else {
                                    out.status = SlideStatus::Partial;
                                    out.issue =
                                        Some("v1 bitmap marks a word beyond the page".to_owned());
                                    continue;
                                };
                                out.fixups.push(Fixup {
                                    page_offset: offset as u32,
                                    raw,
                                    target: raw,
                                    kind: PointerKind::Rebase,
                                });
                            }
                        }
                        Ok(())
                    }
                    None => Err("v1 toc names a missing bitmap".to_owned()),
                }
            }
            Self::V2 {
                starts,
                extras,
                delta_mask,
                value_add,
                ..
            } => {
                let start = starts[index];
                if start == V2_PAGE_ATTR_NO_REBASE {
                    Ok(())
                } else if start & V2_PAGE_ATTR_EXTRA != 0 {
                    let mut extra = usize::from(start & V2_PAGE_VALUE_MASK);
                    let mut result = Ok(());
                    loop {
                        let Some(&value) = extras.get(extra) else {
                            result = Err("v2 page extras run past the extras table".to_owned());
                            break;
                        };
                        let offset = usize::from(value & V2_PAGE_VALUE_MASK) * 4;
                        if let Err(error) =
                            chain_v2(page, offset, *delta_mask, *value_add, &mut out)
                        {
                            result = Err(error);
                            break;
                        }
                        if out.fixups.len() > max_page_fixups(page) {
                            result = Err(EXTRAS_OVERLAP.to_owned());
                            break;
                        }
                        if value & V2_PAGE_ATTR_END != 0 {
                            break;
                        }
                        extra += 1;
                        if extra > extras.len() {
                            result = Err("v2 page extras do not end".to_owned());
                            break;
                        }
                    }
                    result
                } else {
                    let offset = usize::from(start & V2_PAGE_VALUE_MASK) * 4;
                    chain_v2(page, offset, *delta_mask, *value_add, &mut out)
                }
            }
            Self::V4 {
                starts,
                extras,
                delta_mask,
                value_add,
                ..
            } => {
                let start = starts[index];
                if start == V4_PAGE_NO_REBASE {
                    Ok(())
                } else if start & V4_PAGE_USE_EXTRA != 0 {
                    let mut extra = usize::from(start & V4_PAGE_INDEX);
                    let mut result = Ok(());
                    loop {
                        let Some(&value) = extras.get(extra) else {
                            result = Err("v4 page extras run past the extras table".to_owned());
                            break;
                        };
                        let offset = usize::from(value & V4_PAGE_INDEX) * 4;
                        if let Err(error) =
                            chain_v4(page, offset, *delta_mask, *value_add, &mut out)
                        {
                            result = Err(error);
                            break;
                        }
                        if out.fixups.len() > max_page_fixups(page) {
                            result = Err(EXTRAS_OVERLAP.to_owned());
                            break;
                        }
                        if value & V4_PAGE_EXTRA_END != 0 {
                            break;
                        }
                        extra += 1;
                        if extra > extras.len() {
                            result = Err("v4 page extras do not end".to_owned());
                            break;
                        }
                    }
                    result
                } else {
                    let offset = usize::from(start & V4_PAGE_INDEX) * 4;
                    chain_v4(page, offset, *delta_mask, *value_add, &mut out)
                }
            }
            Self::V3 {
                starts,
                auth_value_add,
                ..
            } => {
                let start = starts[index];
                if start == V3_PAGE_NO_REBASE {
                    Ok(())
                } else {
                    chain_arm64e(page, usize::from(start), &mut out, |raw| {
                        decode_v3(raw, *auth_value_add)
                    })
                }
            }
            Self::V5 {
                starts, value_add, ..
            } => {
                let start = starts[index];
                if start == V5_PAGE_NO_REBASE {
                    Ok(())
                } else {
                    chain_arm64e(page, usize::from(start), &mut out, |raw| {
                        decode_v5(raw, *value_add)
                    })
                }
            }
        };
        if let Err(issue) = result {
            out.status = SlideStatus::Failed;
            out.issue = Some(issue);
        }
        out.fixups.sort_unstable_by_key(|fixup| fixup.page_offset);
        out.fixups.dedup_by_key(|fixup| fixup.page_offset);
        out
    }
}

/// Fixups one page can hold: one per 4-byte slot.
///
/// The chains an extras list starts are disjoint in a real table, so all of
/// them together fit this. An extras table of zeros (no end bit) over a
/// page whose slots form a chain started that whole chain again for every
/// entry: 2^25 entries x a page of fixups, collected before the duplicates
/// were dropped. More than a page of fixups means the chains overlap, and
/// the page is failed there.
fn max_page_fixups(page: &[u8]) -> usize {
    page.len() / 4
}

const EXTRAS_OVERLAP: &str =
    "page extras start chains that overlap: more fixups than the page has slots";

/// Walk one v2 chain: 64-bit values, delta in `delta_mask` scaled by 4.
fn chain_v2(
    page: &[u8],
    mut offset: usize,
    delta_mask: u64,
    value_add: u64,
    out: &mut PageFixups,
) -> Result<(), String> {
    let shift = delta_mask.trailing_zeros() - 2;
    for _ in 0..=page.len() / 4 {
        let raw = le_u64(page, offset).ok_or("v2 chain leaves the page")?;
        let delta = ((raw & delta_mask) >> shift) as usize;
        let mut value = raw & !delta_mask;
        if value != 0 {
            value = value.wrapping_add(value_add);
        }
        out.fixups.push(Fixup {
            page_offset: offset as u32,
            raw,
            target: value,
            kind: PointerKind::Rebase,
        });
        if delta == 0 {
            return Ok(());
        }
        offset += delta;
    }
    Err("v2 chain does not end within its page".to_owned())
}

/// Walk one v4 chain: 32-bit values with small positive and negative
/// constants stored unslid.
fn chain_v4(
    page: &[u8],
    mut offset: usize,
    delta_mask: u64,
    value_add: u64,
    out: &mut PageFixups,
) -> Result<(), String> {
    let shift = delta_mask.trailing_zeros() - 2;
    let delta_mask = delta_mask as u32;
    for _ in 0..=page.len() / 4 {
        let raw = le_u32(page, offset).ok_or("v4 chain leaves the page")?;
        let delta = ((raw & delta_mask) >> shift) as usize;
        let mut value = raw & !delta_mask;
        if value & 0xffff_8000 == 0 {
            // A small positive constant is stored as is.
        } else if value & 0x3fff_8000 == 0x3fff_8000 {
            // A small negative constant: restore the top bits.
            value |= 0xc000_0000;
        } else {
            value = value.wrapping_add(value_add as u32);
        }
        out.fixups.push(Fixup {
            page_offset: offset as u32,
            raw: u64::from(raw),
            target: u64::from(value),
            kind: PointerKind::Rebase,
        });
        if delta == 0 {
            return Ok(());
        }
        offset += delta;
    }
    Err("v4 chain does not end within its page".to_owned())
}

/// Walk one arm64e chain whose next field is an 11-bit count of 8-byte
/// strides. The page start is a byte offset that dyld divides by 8
/// (`delta = delta/sizeof(uint64_t)`), so its low three bits are ignored.
fn chain_arm64e(
    page: &[u8],
    offset: usize,
    out: &mut PageFixups,
    decode: impl Fn(u64) -> (u64, PointerKind, usize),
) -> Result<(), String> {
    let mut offset = offset & !7;
    for _ in 0..=page.len() / 8 {
        let raw = le_u64(page, offset).ok_or("arm64e chain leaves the page")?;
        let (target, kind, next) = decode(raw);
        out.fixups.push(Fixup {
            page_offset: offset as u32,
            raw,
            target,
            kind,
        });
        if next == 0 {
            return Ok(());
        }
        offset += next * 8;
    }
    Err("arm64e chain does not end within its page".to_owned())
}

/// `dyld_cache_slide_pointer3`.
pub fn decode_v3(raw: u64, auth_value_add: u64) -> (u64, PointerKind, usize) {
    let next = ((raw >> 51) & 0x7ff) as usize;
    if raw >> 63 != 0 {
        let offset = raw & 0xffff_ffff;
        let diversity = ((raw >> 32) & 0xffff) as u16;
        let address_diversity = (raw >> 48) & 1 != 0;
        let key = ((raw >> 49) & 3) as usize;
        (
            offset.wrapping_add(auth_value_add),
            PointerKind::Auth {
                key: PAC_KEYS[key],
                diversity,
                address_diversity,
            },
            next,
        )
    } else {
        let value = raw & ((1 << 51) - 1);
        let top8 = value & 0x0007_f800_0000_0000;
        let bottom43 = value & 0x0000_07ff_ffff_ffff;
        let target = (top8 << 13) | bottom43;
        (
            target,
            PointerKind::Plain {
                high8: (target >> 56) as u8,
            },
            next,
        )
    }
}

/// `dyld_cache_slide_pointer5`.
pub fn decode_v5(raw: u64, value_add: u64) -> (u64, PointerKind, usize) {
    let runtime_offset = raw & 0x3_ffff_ffff;
    let next = ((raw >> 52) & 0x7ff) as usize;
    if raw >> 63 != 0 {
        let diversity = ((raw >> 34) & 0xffff) as u16;
        let address_diversity = (raw >> 50) & 1 != 0;
        let key_is_data = (raw >> 51) & 1 != 0;
        (
            value_add.wrapping_add(runtime_offset),
            PointerKind::Auth {
                key: if key_is_data { "da" } else { "ia" },
                diversity,
                address_diversity,
            },
            next,
        )
    } else {
        let high8 = ((raw >> 34) & 0xff) as u8;
        (
            value_add.wrapping_add(runtime_offset) | (u64::from(high8) << 56),
            PointerKind::Plain { high8 },
            next,
        )
    }
}

/// Lazily parsed slide info and decoded pages for one opened cache.
#[derive(Default)]
pub struct SlideCache {
    infos: Mutex<HashMap<usize, Arc<OnceLock<Result<Arc<SlideInfo>, String>>>>>,
    pages: Mutex<HashMap<(usize, u64), Arc<PageFixups>>>,
}

/// A pointer-sized value read at a VM address, decoded through slide info.
#[derive(Debug, Clone, Serialize)]
pub struct PointerRead {
    pub address: u64,
    /// The stored bytes, as a little-endian integer.
    pub raw: u64,
    /// The unslid target when slide info covers this location.
    pub target: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<PointerKind>,
    /// `slide_info_v1` .. `slide_info_v5`, `no_slide_info`, or `not_a_fixup`.
    pub provenance: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue: Option<String>,
}

impl DyldFiles {
    fn slide_info(&self, mapping: usize) -> Result<Option<Arc<SlideInfo>>> {
        let entry = &self.mappings[mapping];
        if entry.slide_info_size == 0 {
            return Ok(None);
        }
        let cell = {
            let mut infos = self
                .slide
                .infos
                .lock()
                .map_err(|_| anyhow::anyhow!("slide cache lock poisoned"))?;
            infos.entry(mapping).or_default().clone()
        };
        let parsed = cell.get_or_init(|| {
            (|| {
                ensure!(
                    entry.slide_info_size <= MAX_SLIDE_INFO_BYTES,
                    "slide info of {} bytes exceeds the {MAX_SLIDE_INFO_BYTES} byte limit",
                    entry.slide_info_size
                );
                let mut bytes = vec![0; entry.slide_info_size as usize];
                self.read_file(entry.file, entry.slide_info_offset, &mut bytes)?;
                // The file may have changed since the inspection read only
                // the header. Check the actual bytes passed to the decoder.
                if self.architecture == crate::dyld_cache::ARM64E_X1 {
                    ensure!(
                        crate::dyld_cache::parse_slide_info_header(&bytes, entry.slide_info_size)
                            .supports_x1(entry.size),
                        "unsupported arm64e.x1 slide info layout"
                    );
                }
                let info = SlideInfo::parse(&bytes)?;
                let pages = info.page_count() as u64;
                let covered = pages.saturating_mul(u64::from(info.page_size()));
                ensure!(
                    covered <= entry.size.saturating_add(u64::from(info.page_size())),
                    "slide info declares {pages} pages, more than its mapping holds"
                );
                Ok(Arc::new(info))
            })()
            .map_err(|error: anyhow::Error| format!("{error:#}"))
        });
        match parsed {
            Ok(info) => Ok(Some(info.clone())),
            Err(error) => bail!("{error}"),
        }
    }

    /// Slide info versions by mapping, for reports.
    pub fn slide_versions(&self) -> Vec<(u64, Result<Option<u32>, String>)> {
        (0..self.mappings.len())
            .map(|index| {
                (
                    self.mappings[index].address,
                    self.slide_info(index)
                        .map(|info| info.map(|info| info.version()))
                        .map_err(|error| format!("{error:#}")),
                )
            })
            .collect()
    }

    /// The decoded fixups of the slide page containing `address`, with the
    /// page's VM address and the slide info version.
    pub fn page_fixups(&self, address: u64) -> Result<Option<(u64, u32, Arc<PageFixups>)>> {
        let (index, mapping) = self
            .mapping(address)
            .with_context(|| format!("0x{address:x} is not mapped"))?;
        let Some(info) = self.slide_info(index)? else {
            return Ok(None);
        };
        let page_size = u64::from(info.page_size());
        let page = (address - mapping.address) / page_size;
        let page_address = mapping.address + page * page_size;
        let key = (index, page);
        if let Some(cached) = self
            .slide
            .pages
            .lock()
            .map_err(|_| anyhow::anyhow!("slide cache lock poisoned"))?
            .get(&key)
        {
            return Ok(Some((page_address, info.version(), cached.clone())));
        }
        let length = page_size.min(mapping.address + mapping.size - page_address) as usize;
        let mut bytes = vec![0; length];
        self.read_file(
            mapping.file,
            mapping.file_offset + (page_address - mapping.address),
            &mut bytes,
        )?;
        let decoded = Arc::new(info.decode_page(page as usize, &bytes, self.pointer_size()));
        let mut pages = self
            .slide
            .pages
            .lock()
            .map_err(|_| anyhow::anyhow!("slide cache lock poisoned"))?;
        if pages.len() >= MAX_CACHED_PAGES {
            pages.clear();
        }
        pages.insert(key, decoded.clone());
        Ok(Some((page_address, info.version(), decoded)))
    }

    /// Read a pointer-sized value and decode it through slide info.
    pub fn pointer_at(&self, address: u64) -> Result<PointerRead> {
        let size = self.pointer_size();
        let mut bytes = [0; 8];
        self.read_vm(address, &mut bytes[..size])?;
        let raw = u64::from_le_bytes(bytes);
        let mut read = PointerRead {
            address,
            raw,
            target: None,
            kind: None,
            provenance: "no_slide_info".to_owned(),
            issue: None,
        };
        let Some((page_address, version, page)) = self.page_fixups(address)? else {
            return Ok(read);
        };
        let offset = (address - page_address) as u32;
        if let Ok(position) = page
            .fixups
            .binary_search_by_key(&offset, |fixup| fixup.page_offset)
        {
            let fixup = page.fixups[position];
            read.target = Some(fixup.target);
            read.kind = Some(fixup.kind);
            read.provenance = format!("slide_info_v{version}");
        } else {
            read.provenance = "not_a_fixup".to_owned();
        }
        if page.status != SlideStatus::Complete {
            read.issue = page.issue.clone();
        }
        Ok(read)
    }

    /// The pointer value analysis should use at `address`: the decoded
    /// target of a fixup, or the stored value where slide info says the
    /// location is not a pointer or the mapping has no slide info.
    pub fn resolved_pointer(&self, address: u64) -> Result<u64> {
        let read = self.pointer_at(address)?;
        Ok(read.target.unwrap_or(read.raw))
    }

    /// Read bytes and replace every complete fixup inside the range by its
    /// decoded target. Returns how many pointers were replaced and whether
    /// any covering page's walk failed.
    pub fn read_vm_fixed(&self, address: u64, bytes: &mut [u8]) -> Result<(usize, bool)> {
        self.read_vm(address, bytes)?;
        self.apply_fixups(address, bytes)
    }

    /// Replace decoded fixups in bytes already read from `address`.
    pub fn apply_fixups(&self, address: u64, bytes: &mut [u8]) -> Result<(usize, bool)> {
        let size = self.pointer_size();
        let end = address
            .checked_add(bytes.len() as u64)
            .context("fixup range overflows")?;
        let mut cursor = address;
        let mut replaced = 0;
        let mut failed = false;
        while cursor < end {
            let Some((_, mapping)) = self.mapping(cursor) else {
                break;
            };
            let Some((page_address, _, page)) = self.page_fixups(cursor)? else {
                // No slide info: skip to the end of this mapping.
                cursor = (mapping.address + mapping.size).min(end);
                continue;
            };
            failed |= page.status == SlideStatus::Failed;
            let page_end = (page_address + page_len(self, cursor)?).min(end);
            for fixup in &page.fixups {
                let location = page_address + u64::from(fixup.page_offset);
                if location < address || location + size as u64 > end {
                    continue;
                }
                let start = (location - address) as usize;
                bytes[start..start + size].copy_from_slice(&fixup.target.to_le_bytes()[..size]);
                replaced += 1;
            }
            cursor = page_end.max(cursor + 1);
        }
        Ok((replaced, failed))
    }
}

fn page_len(files: &DyldFiles, address: u64) -> Result<u64> {
    let (index, _) = files.mapping(address).context("unmapped")?;
    Ok(files
        .slide_info(index)?
        .map_or(u64::MAX / 4, |info| u64::from(info.page_size())))
}

/// Encode a v3 plain pointer as the cache builder would, for tests.
#[cfg(test)]
fn encode_v3_plain(target: u64, next: u64) -> u64 {
    let high8 = target >> 56;
    let bottom43 = target & 0x0000_07ff_ffff_ffff;
    (high8 << 43) | bottom43 | (next << 51)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v3_plain_and_auth_follow_the_bitfield_layout() {
        // Plain: target 0x1_8000_4000 with high8 0xab.
        let raw = encode_v3_plain(0xab00_0001_8000_4000, 3);
        let (target, kind, next) = decode_v3(raw, 0);
        assert_eq!(target, 0xab00_0001_8000_4000);
        assert_eq!(kind, PointerKind::Plain { high8: 0xab });
        assert_eq!(next, 3);
        // Auth: offset 0x1234, diversity 0xbeef, addrDiv, key DA (2), next 1.
        let raw = (1 << 63) | (1 << 51) | (2 << 49) | (1 << 48) | (0xbeef << 32) | 0x1234;
        let (target, kind, next) = decode_v3(raw, 0x1_8000_0000);
        assert_eq!(target, 0x1_8000_1234);
        assert_eq!(
            kind,
            PointerKind::Auth {
                key: "da",
                diversity: 0xbeef,
                address_diversity: true
            }
        );
        assert_eq!(next, 1);
    }

    #[test]
    fn v5_regular_and_auth_add_value_add() {
        let raw = (2_u64 << 52) | (0x7f << 34) | 0x4000;
        let (target, kind, next) = decode_v5(raw, 0x1_8000_0000);
        assert_eq!(target, 0x7f00_0001_8000_4000);
        assert_eq!(kind, PointerKind::Plain { high8: 0x7f });
        assert_eq!(next, 2);
        let raw = (1 << 63) | (1 << 51) | (0x1234 << 34) | 0x10;
        let (target, kind, _) = decode_v5(raw, 0x1_8000_0000);
        assert_eq!(target, 0x1_8000_0010);
        assert_eq!(
            kind,
            PointerKind::Auth {
                key: "da",
                diversity: 0x1234,
                address_diversity: false
            }
        );
    }

    #[test]
    fn arm64e_page_starts_are_divided_into_8_byte_strides_as_dyld_does() {
        // dyld_cache_slide_info3/5 page starts are byte offsets that dyld
        // turns into a uint64_t index; a start of 0x0c means index 1.
        let mut page = vec![0_u8; 0x4000];
        let raw = (2_u64 << 52) | 0x40;
        page[8..16].copy_from_slice(&raw.to_le_bytes());
        let tail = 0x80_u64;
        page[24..32].copy_from_slice(&tail.to_le_bytes());
        let info = SlideInfo::V5 {
            page_size: 0x4000,
            starts: vec![0x0c],
            value_add: 0x1_8000_0000,
        };
        let decoded = info.decode_page(0, &page, 8);
        assert_eq!(decoded.status, SlideStatus::Complete);
        let found: Vec<_> = decoded
            .fixups
            .iter()
            .map(|f| (f.page_offset, f.target))
            .collect();
        assert_eq!(found, [(8, 0x1_8000_0040), (24, 0x1_8000_0080)]);
    }

    #[test]
    fn v2_chain_with_cycle_guard_fails_explicitly() {
        // A delta that never reaches zero and jumps back is impossible
        // (deltas are positive), but one that leaves the page must fail.
        let mut page = vec![0_u8; 4096];
        let mask = 0x00ff_ff00_0000_0000_u64;
        let shift = mask.trailing_zeros() - 2;
        // Delta of 4096 bytes from offset 0 leaves the page.
        let raw = (4096_u64 >> 2) << (shift + 2) & mask | 0x1000;
        page[..8].copy_from_slice(&raw.to_le_bytes());
        let info = SlideInfo::V2 {
            page_size: 4096,
            starts: vec![0],
            extras: vec![],
            delta_mask: mask,
            value_add: 0,
        };
        let decoded = info.decode_page(0, &page, 8);
        assert_eq!(decoded.status, SlideStatus::Failed);
        assert_eq!(decoded.fixups.len(), 1);
    }
}
