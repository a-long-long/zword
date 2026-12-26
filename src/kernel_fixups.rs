//! Chained fixups of kernel collections and kernelcaches, decoded statically
//! (slide 0).
//!
//! The general loader-fixup decoder (`macho_fixups`, arm64e-fixups track)
//! materializes one row per slot. A kernel collection has about a million
//! slots, so this module keeps its own compact index (4 bytes per slot) and
//! decodes values on demand, for the kernel formats of Apple's
//! `mach-o/fixup-chains.h`; `tests/kernelcache.rs` checks that both decoders
//! agree on every slot, and `AuthInfo` converts from `macho_fixups::PointerAuth`:
//!
//! * `DYLD_CHAINED_PTR_ARM64E_KERNEL` (7): arm64e rebase/auth-rebase layout,
//!   stride 4, targets are offsets from the image base;
//! * `DYLD_CHAINED_PTR_64_KERNEL_CACHE` (8), stride 4, and
//!   `DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE` (11), stride 1:
//!   `target:30 cacheLevel:2 diversity:16 addrDiv:1 key:2 next:12 isAuth:1`,
//!   targets are offsets from the base of collection `cacheLevel`.
//!
//! Other formats are reported as unsupported rather than guessed.

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

pub use crate::thread_starts::AuthInfo;

pub const DYLD_CHAINED_PTR_ARM64E_KERNEL: u16 = 7;
pub const DYLD_CHAINED_PTR_64_KERNEL_CACHE: u16 = 8;
pub const DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE: u16 = 11;
const START_NONE: u16 = 0xffff;
const START_MULTI: u16 = 0x8000;
const START_LAST: u16 = 0x8000;
pub(crate) const MAX_SEGMENTS: usize = 1024;
const MAX_WARNINGS: usize = 64;
const MAX_PAGES: usize = 4 * 1024 * 1024;
const MAX_STARTS_PER_PAGE: usize = 4096;

/// One decoded pointer slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct KernelPointer {
    /// Unslid target address, when the collection level is this one.
    pub target: Option<u64>,
    /// Raw collection-relative target for another collection level.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external: Option<(u8, u64)>,
    pub auth: Option<AuthInfo>,
    /// Bytes to the next slot, 0 at the end of the chain.
    pub next_delta: u64,
}

pub fn stride(format: u16) -> Option<u64> {
    match format {
        DYLD_CHAINED_PTR_ARM64E_KERNEL | DYLD_CHAINED_PTR_64_KERNEL_CACHE => Some(4),
        DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE => Some(1),
        _ => None,
    }
}

pub fn format_name(format: u16) -> &'static str {
    match format {
        1 => "arm64e",
        2 => "64",
        3 => "32",
        4 => "32_cache",
        5 => "32_firmware",
        6 => "64_offset",
        7 => "arm64e_kernel",
        8 => "64_kernel_cache",
        9 => "arm64e_userland",
        10 => "arm64e_firmware",
        11 => "x86_64_kernel_cache",
        12 => "arm64e_userland24",
        13 => "arm64e_shared_cache",
        14 => "arm64e_segmented",
        _ => "unknown",
    }
}

/// Decode a raw slot. `base` is this collection's base address.
pub fn decode(format: u16, raw: u64, base: u64) -> Option<KernelPointer> {
    decode_in_collection(format, raw, base, None)
}

/// XNU's PE_set_kc_header records the lowest segment address as the
/// collection target base. This can precede the chain starts' header
/// base on Intel. An unknown level leaves every target unresolved.
#[derive(Clone, Copy)]
pub(crate) struct IntelCollection {
    pub base: u64,
    pub level: Option<u8>,
}

pub(crate) fn decode_in_collection(
    format: u16,
    raw: u64,
    base: u64,
    intel: Option<IntelCollection>,
) -> Option<KernelPointer> {
    let stride = stride(format)?;
    match format {
        DYLD_CHAINED_PTR_64_KERNEL_CACHE | DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE => {
            let offset = raw & 0x3fff_ffff;
            let level = ((raw >> 30) & 3) as u8;
            let auth = (raw >> 63) & 1 != 0;
            let (target, external) = match (format, intel) {
                (DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE, Some(collection))
                    if collection.level == Some(level) =>
                {
                    (Some(collection.base.checked_add(offset)?), None)
                }
                (DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE, Some(_)) => (None, Some((level, offset))),
                _ if level == 0 => (Some(base.wrapping_add(offset)), None),
                _ => (None, Some((level, offset))),
            };
            Some(KernelPointer {
                target,
                external,
                auth: auth.then(|| AuthInfo {
                    key: ((raw >> 49) & 3) as u8,
                    diversity: ((raw >> 32) & 0xffff) as u16,
                    address_diversity: (raw >> 48) & 1 != 0,
                }),
                next_delta: ((raw >> 51) & 0xfff) * stride,
            })
        }
        DYLD_CHAINED_PTR_ARM64E_KERNEL => {
            let auth = (raw >> 63) & 1 != 0;
            let bind = (raw >> 62) & 1 != 0;
            if bind {
                return None;
            }
            let next_delta = ((raw >> 51) & 0x7ff) * stride;
            if auth {
                Some(KernelPointer {
                    target: Some(base.wrapping_add(raw & 0xffff_ffff)),
                    external: None,
                    auth: Some(AuthInfo {
                        key: ((raw >> 49) & 3) as u8,
                        diversity: ((raw >> 32) & 0xffff) as u16,
                        address_diversity: (raw >> 48) & 1 != 0,
                    }),
                    next_delta,
                })
            } else {
                let high8 = (raw >> 43) & 0xff;
                let target = base.wrapping_add(raw & 0x7ff_ffff_ffff) | (high8 << 56);
                Some(KernelPointer {
                    target: Some(target),
                    external: None,
                    auth: None,
                    next_delta,
                })
            }
        }
        _ => None,
    }
}

/// Chain starts for one segment.
#[derive(Debug, Clone, Serialize)]
pub struct SegmentStarts {
    pub segment_index: usize,
    pub page_size: u16,
    pub pointer_format: u16,
    pub segment_offset: u64,
    pub page_count: usize,
    #[serde(skip)]
    page_starts: Vec<u16>,
}

impl SegmentStarts {
    /// Offsets within page `page` where chains begin. A malformed list
    /// yields no offsets. Use the walk's cut count to assess completeness.
    pub fn chain_starts(&self, page: usize) -> Vec<u16> {
        self.start_words(page)
            .unwrap_or_default()
            .iter()
            .map(|word| word & !START_LAST)
            .collect()
    }

    /// Check the entire overflow list before using any prefix. On error,
    /// charge the words examined (at least one) to the chain-start budget.
    fn start_words(&self, page: usize) -> Result<&[u16], usize> {
        let pages = self.page_starts.get(..self.page_count).ok_or(1usize)?;
        let start = pages.get(page).ok_or(1usize)?;
        if *start == START_NONE {
            return Ok(&[]);
        }
        if start & START_MULTI == 0 {
            return Ok(std::slice::from_ref(start));
        }
        let index = usize::from(start & !START_MULTI);
        if index < self.page_count {
            return Err(1);
        }
        let overflow = self.page_starts.get(index..).ok_or(1usize)?;
        for (i, &word) in overflow.iter().take(MAX_STARTS_PER_PAGE).enumerate() {
            // A multi-start page cannot use the single-chain page tail.
            if (word & !START_LAST) + 8 > self.page_size {
                return Err(i + 1);
            }
            if word & START_LAST != 0 {
                return Ok(&overflow[..=i]);
            }
        }
        Err(overflow.len().clamp(1, MAX_STARTS_PER_PAGE))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainedStarts {
    pub fixups_version: u32,
    pub imports_count: u32,
    pub segments: Vec<SegmentStarts>,
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .context("chained fixups truncated")?
            .try_into()?,
    ))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("chained fixups truncated")?
            .try_into()?,
    ))
}

/// Parse the `LC_DYLD_CHAINED_FIXUPS` payload.
pub fn parse(blob: &[u8]) -> Result<ChainedStarts> {
    parse_with_budget(blob, &mut 0, None)
}

pub(crate) fn parse_arm_fileset(blob: &[u8], segments: usize) -> Result<ChainedStarts> {
    parse_starts(blob, &mut 0, Some(segments), true)
}

/// Charge page starts, including overflow entries, across all tables.
/// A nested fileset supplies its Mach-O segment count for strict checks.
pub(crate) fn parse_with_budget(
    blob: &[u8],
    pages: &mut usize,
    image_segments: Option<usize>,
) -> Result<ChainedStarts> {
    parse_starts(blob, pages, image_segments, image_segments.is_none())
}

fn parse_starts(
    blob: &[u8],
    pages: &mut usize,
    image_segments: Option<usize>,
    allow_multi: bool,
) -> Result<ChainedStarts> {
    let version = u32_at(blob, 0)?;
    ensure!(version == 0, "unsupported chained fixups version {version}");
    let starts_offset = u32_at(blob, 4)? as usize;
    let imports_count = u32_at(blob, 16)?;
    let segment_count = u32_at(blob, starts_offset)? as usize;
    ensure!(
        segment_count <= MAX_SEGMENTS,
        "chained fixups declare {segment_count} segments"
    );
    let mut segments = Vec::new();
    if let Some(count) = image_segments {
        ensure!(
            starts_offset >= 28 && segment_count <= count,
            "invalid fileset starts header"
        );
    }
    for index in 0..segment_count {
        let info = u32_at(blob, starts_offset + 4 + index * 4)? as usize;
        if info == 0 {
            continue;
        }
        if image_segments.is_some() {
            ensure!(
                info >= 4 + segment_count * 4,
                "fileset starts overlap the segment directory"
            );
        }
        let at = starts_offset
            .checked_add(info)
            .context("segment starts offset overflow")?;
        let size = u32_at(blob, at)? as usize;
        let page_size = u16_at(blob, at + 4)?;
        let pointer_format = u16_at(blob, at + 6)?;
        let segment_offset = u64::from_le_bytes(
            blob.get(at + 8..at + 16)
                .context("chained fixups truncated")?
                .try_into()?,
        );
        let page_count = usize::from(u16_at(blob, at + 20)?);
        ensure!(size >= 22, "segment starts record is too small");
        ensure!(page_size != 0, "segment starts page size is zero");
        let entries = (size - 22) / 2;
        ensure!(entries >= page_count, "segment page starts are truncated");
        if image_segments.is_some() {
            ensure!(
                size.is_multiple_of(2) && size <= blob.len() - at,
                "invalid fileset starts length"
            );
        }
        *pages = pages.saturating_add(entries);
        ensure!(*pages <= MAX_PAGES, "chained fixups declare too many pages");
        let mut page_starts = Vec::with_capacity(entries);
        for entry in 0..entries {
            page_starts.push(u16_at(blob, at + 22 + entry * 2)?);
        }
        if !allow_multi {
            ensure!(
                page_starts[..page_count]
                    .iter()
                    .all(|&start| start == START_NONE || start < page_size),
                "unsupported multi-start or invalid fileset page offset"
            );
        }
        segments.push(SegmentStarts {
            segment_index: index,
            page_size,
            pointer_format,
            segment_offset,
            page_count,
            page_starts,
        });
    }
    Ok(ChainedStarts {
        fixups_version: version,
        imports_count,
        segments,
    })
}

/// Summary of a full walk.
#[derive(Debug, Default, Serialize)]
pub struct ChainedWalk {
    /// Slot offsets from the collection base, sorted and unique.
    #[serde(skip)]
    pub locations: Vec<u32>,
    /// `(first slot offset, pointer format)` per segment, sorted.
    #[serde(skip)]
    pub formats: Vec<(u32, u16)>,
    pub slot_count: usize,
    pub auth_count: usize,
    pub external_count: usize,
    pub unsupported_formats: Vec<u16>,
    pub chains_cut: usize,
    pub warnings: Vec<String>,
}

impl ChainedWalk {
    /// Some standalone arm64 kernels with empty prelink reservations have
    /// a plain format-7 terminal split evenly across two 4 KiB pages.
    /// Keep the strict walk intact unless every cut is explained by a
    /// distinct, disjoint terminal between two retained links.
    pub(crate) fn check_reserved_tails(
        &mut self,
        starts: &ChainedStarts,
        blob: &[u8],
        base: u64,
        max_slots: usize,
        cache: &crate::kernelcache::Kernelcache,
    ) {
        if self.chains_cut > max_slots.saturating_sub(self.slot_count)
            || self.locations.is_empty()
            || !self.unsupported_formats.is_empty()
        {
            return;
        }
        let Some(tails) = self.reserved_tails(starts, blob, base, cache) else {
            return;
        };
        if tails.len() == self.chains_cut {
            self.locations.extend(tails);
            self.locations.sort_unstable();
            self.slot_count = self.locations.len();
            self.chains_cut = 0;
            self.warnings.clear();
        }
    }

    fn reserved_tails(
        &self,
        starts: &ChainedStarts,
        blob: &[u8],
        base: u64,
        cache: &crate::kernelcache::Kernelcache,
    ) -> Option<Vec<u32>> {
        // The generic parser also accepts less structured directories.
        // Require disjoint records after the directory and an exact match
        // to the named mappings before trusting the compact index here.
        let directory = u32_at(blob, 4).ok()? as usize;
        let count = u32_at(blob, directory).ok()? as usize;
        if starts.imports_count != 0 || directory < 28 || !directory.is_multiple_of(4) {
            return None;
        }
        // Standalone kernels may omit the final link-edit segment. A
        // shorter directory cannot establish that all chains were seen.
        match cache.top.segments.get(count..)? {
            [] => {}
            [last] if last.name == "__LINKEDIT" && !last.executable() => {}
            _ => return None,
        }
        let mut end = directory + 4 + 4 * count;
        let mut tails = Vec::new();
        for record in &starts.segments {
            let offset = u32_at(blob, directory + 4 + 4 * record.segment_index).ok()?;
            let at = directory.checked_add(offset as usize)?;
            let size = u32_at(blob, at).ok()? as usize;
            if at < end
                || !at.is_multiple_of(2)
                || !size.is_multiple_of(2)
                || at.checked_add(size)? > blob.len()
            {
                return None;
            }
            end = at + size;
            let segment = cache.reserved_fixup_segment(record, base)?;
            let pages = &record.page_starts[..record.page_count];
            if record.pointer_format != DYLD_CHAINED_PTR_ARM64E_KERNEL
                || record.page_size != 4096
                || pages
                    .iter()
                    .any(|&start| start != START_NONE && (start > 4088 || !start.is_multiple_of(4)))
            {
                return None;
            }
            // A final page may be only partly file-backed. No other table
            // may contribute a slot from an unbacked part of these pages.
            let span = record.page_count as u64 * 4096;
            segment.vmaddr.checked_add(span)?;
            let limit = record.segment_offset.checked_add(span)?;
            let past = self
                .locations
                .partition_point(|&slot| u64::from(slot) < limit);
            if past != 0
                && u64::from(self.locations[past - 1]) + 8
                    > record.segment_offset.checked_add(segment.file_size)?
            {
                return None;
            }
            if segment.executable() {
                continue;
            }
            for (page, pair) in pages.windows(2).enumerate() {
                if pair[0] == START_NONE || pair[1] == START_NONE || pair[1] < 4 {
                    continue;
                }
                let page_offset = page as u64 * 4096;
                let next = page_offset + 4096 + u64::from(pair[1]);
                if next + 8 > segment.file_size {
                    return None;
                }
                let first = u32::try_from(record.segment_offset.checked_add(page_offset)?).ok()?;
                let following = u32::try_from(record.segment_offset.checked_add(next)?).ok()?;
                let slot = first.checked_add(4092)?;
                // The next page has exactly one start. Its immediate
                // predecessor must still be on this page and lead to the
                // missing slot, leaving room for all eight bytes.
                let index = self.locations.binary_search(&following).ok()?;
                let previous = self.locations[index.checked_sub(1)?];
                if previous < first + u32::from(pair[0]) || previous > slot - 8 {
                    continue;
                }
                let raw = cache.u64_va(base.checked_add(u64::from(previous))?)?;
                let link = decode(DYLD_CHAINED_PTR_ARM64E_KERNEL, raw, base)?;
                if link.next_delta != u64::from(slot - previous) {
                    continue;
                }
                let raw = cache.u64_va(base.checked_add(u64::from(slot))?)?;
                // No authentication, bind or next link. Check the addition
                // before the decoder applies the high eight target bits.
                if raw >> 51 != 0 || base.checked_add(raw & 0x7ff_ffff_ffff).is_none() {
                    return None;
                }
                tails.push(slot);
            }
        }
        Some(tails)
    }
}

pub(crate) fn fileset_tail_format(cpu_type: u32) -> Option<u16> {
    match cpu_type {
        crate::kernelcache::CPU_TYPE_ARM64 => Some(DYLD_CHAINED_PTR_64_KERNEL_CACHE),
        crate::kernelcache::CPU_TYPE_X86_64 => Some(DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE),
        _ => None,
    }
}

/// How many bytes of a terminal slot may extend into the next page.
/// Arm64 fixups have four-byte strides, Intel fixups have byte strides.
/// Reject multi-start pages and require room for a preceding link here.
/// The walker also checks both slots' backing and the terminal next field.
pub(crate) fn page_tail_bytes(
    format: u16,
    page_size: u64,
    start: u16,
    next_start: Option<u16>,
) -> u64 {
    let stride = match (format, page_size) {
        (DYLD_CHAINED_PTR_64_KERNEL_CACHE, 0x4000) => 4,
        (DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE, 0x1000) => 1,
        _ => return 0,
    };
    let start = u64::from(start);
    let next = u64::from(next_start.unwrap_or(0));
    if start + 8 + stride > page_size
        || !start.is_multiple_of(stride)
        || (next != u64::from(START_NONE) && (next + 8 > page_size || !next.is_multiple_of(stride)))
    {
        return 0;
    }
    // The slot starts on this page. The following page's first chain,
    // if present, must start after all eight bytes of the slot.
    next.min(8 - stride)
}

/// Visit every slot. `read_u64` reads the slot at a virtual address.
/// Without a fileset's load commands each slot must fit its page.
pub fn walk(
    starts: &ChainedStarts,
    base: u64,
    max_slots: usize,
    read_u64: impl FnMut(u64) -> Option<u64>,
) -> Result<ChainedWalk> {
    walk_with_fileset_check(starts, base, max_slots, read_u64, |_, _| false)
}

pub(crate) fn walk_with_fileset_check(
    starts: &ChainedStarts,
    base: u64,
    max_slots: usize,
    mut read_u64: impl FnMut(u64) -> Option<u64>,
    backed_by_fileset_segment: impl Fn(&SegmentStarts, u64) -> bool,
) -> Result<ChainedWalk> {
    walk_collection(
        starts,
        base,
        None,
        max_slots,
        |_, address| read_u64(address),
        backed_by_fileset_segment,
    )
}

pub(crate) fn walk_collection(
    starts: &ChainedStarts,
    base: u64,
    intel: Option<IntelCollection>,
    max_slots: usize,
    mut read_u64: impl FnMut(&SegmentStarts, u64) -> Option<u64>,
    backed_by_fileset_segment: impl Fn(&SegmentStarts, u64) -> bool,
) -> Result<ChainedWalk> {
    let mut walk = ChainedWalk::default();
    // Chain starts tried, whether or not they gave a slot. A chain that is
    // cut at its first read counted for nothing, so 4 million pages that
    // all name one 4,096-entry start list were 2^34 starts under a slot
    // limit that never moved. Every chain of a real table holds at least
    // one slot, so starts are bounded by the same number as slots.
    let mut chain_starts = 0usize;
    let mut charge_starts = |count: usize| -> Result<()> {
        ensure!(
            count <= max_slots - chain_starts,
            "chained fixups exceed {max_slots} chain starts"
        );
        chain_starts += count;
        Ok(())
    };
    // Even a decoded address outside the compact index consumes work.
    let mut slots_seen = 0usize;
    for segment in &starts.segments {
        if stride(segment.pointer_format).is_none() {
            if !walk.unsupported_formats.contains(&segment.pointer_format) {
                walk.unsupported_formats.push(segment.pointer_format);
            }
            continue;
        }
        let prior_slots = walk.locations.len();
        for page in 0..segment.page_count {
            let page_address = base
                .wrapping_add(segment.segment_offset)
                .wrapping_add(page as u64 * u64::from(segment.page_size));
            let words = match segment.start_words(page) {
                Ok(words) => words,
                Err(examined) => {
                    charge_starts(examined)?;
                    walk.chains_cut += 1;
                    if walk.warnings.len() < MAX_WARNINGS {
                        walk.warnings.push(format!(
                            "invalid or incomplete multi-start list in segment {} page {page}",
                            segment.segment_index
                        ));
                    }
                    continue;
                }
            };
            for &word in words {
                charge_starts(1)?;
                let mut offset = u64::from(word & !START_LAST);
                let mut steps = 0usize;
                loop {
                    if slots_seen >= max_slots {
                        bail!("chained fixups exceed {max_slots} slots");
                    }
                    let address = page_address.wrapping_add(offset);
                    let spill = (offset + 8).saturating_sub(u64::from(segment.page_size));
                    let fits = spill == 0
                        || (page + 1 < segment.page_count
                            && spill
                                <= page_tail_bytes(
                                    segment.pointer_format,
                                    u64::from(segment.page_size),
                                    segment.page_starts[page],
                                    segment.page_starts.get(page + 1).copied(),
                                )
                            && walk.locations.last().is_some_and(|&previous| {
                                base.checked_add(u64::from(previous) + 8)
                                    .is_some_and(|end| end <= address)
                            })
                            && backed_by_fileset_segment(segment, address));
                    if !fits || steps > 65_536 {
                        walk.chains_cut += 1;
                        if walk.warnings.len() < MAX_WARNINGS {
                            walk.warnings
                                .push(format!("chain leaves page at 0x{address:x}"));
                        }
                        break;
                    }
                    let Some(raw) = read_u64(segment, address) else {
                        walk.chains_cut += 1;
                        break;
                    };
                    let Some(pointer) =
                        decode_in_collection(segment.pointer_format, raw, base, intel)
                    else {
                        walk.chains_cut += 1;
                        break;
                    };
                    if spill != 0
                        && (pointer.next_delta != 0 || pointer.target.is_some_and(|t| t < base))
                    {
                        walk.chains_cut += 1;
                        if walk.warnings.len() < MAX_WARNINGS {
                            walk.warnings
                                .push(format!("invalid page-ending slot at 0x{address:x}"));
                        }
                        break;
                    }
                    slots_seen += 1;
                    let Some(slot) = address
                        .checked_sub(base)
                        .and_then(|slot| u32::try_from(slot).ok())
                    else {
                        walk.chains_cut += 1;
                        if walk.warnings.len() < MAX_WARNINGS {
                            walk.warnings.push(format!(
                                "fixup at 0x{address:x} is outside the compact index"
                            ));
                        }
                        break;
                    };
                    walk.auth_count += usize::from(pointer.auth.is_some());
                    walk.external_count += usize::from(pointer.external.is_some());
                    walk.locations.push(slot);
                    if pointer.next_delta == 0 {
                        break;
                    }
                    offset += pointer.next_delta;
                    steps += 1;
                }
            }
        }
        // A segment without retained slots cannot establish a format
        // boundary inside another mapping, even if its displacement fits.
        if walk.locations.len() > prior_slots
            && let Ok(first) = u32::try_from(segment.segment_offset)
        {
            walk.formats.push((first, segment.pointer_format));
        }
    }
    walk.locations.sort_unstable();
    // A stride can be smaller than a slot. Check every interval, including
    // duplicate starts and links from different segments, before accepting
    // the index. Offsets alone cannot reconstruct which chains, formats or
    // authentication counts to retain without another walk. Keep a partial
    // chained result with no trusted slots instead of treating bytes as raw.
    if let Some(pair) = walk.locations.windows(2).find(|pair| pair[1] - pair[0] < 8) {
        walk.warnings.truncate(MAX_WARNINGS - 1);
        walk.warnings.push(format!(
            "overlapping chained fixups at offsets 0x{:x} and 0x{:x}, no slots retained",
            pair[0], pair[1]
        ));
        return Ok(ChainedWalk {
            chains_cut: chain_starts,
            unsupported_formats: walk.unsupported_formats,
            warnings: walk.warnings,
            ..ChainedWalk::default()
        });
    }
    walk.slot_count = walk.locations.len();
    walk.formats.sort_unstable();
    Ok(walk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fileset_tables_share_the_page_start_budget() {
        // One segment, one page, one start at byte zero.
        let mut blob = [0u8; 60];
        blob[4..8].copy_from_slice(&28u32.to_le_bytes());
        blob[28..32].copy_from_slice(&1u32.to_le_bytes());
        blob[32..36].copy_from_slice(&8u32.to_le_bytes());
        blob[36..40].copy_from_slice(&24u32.to_le_bytes());
        blob[40..42].copy_from_slice(&4096u16.to_le_bytes());
        blob[42..44].copy_from_slice(&DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE.to_le_bytes());
        blob[56..58].copy_from_slice(&1u16.to_le_bytes());
        let mut pages = MAX_PAGES - 1;
        parse_with_budget(&blob, &mut pages, Some(1)).unwrap();
        assert_eq!(pages, MAX_PAGES);
        let error = parse_with_budget(&blob, &mut pages, Some(1)).unwrap_err();
        assert!(error.to_string().contains("too many pages"));
    }

    #[test]
    fn kernel_cache_rebase_fields_by_hand() {
        // isAuth, next 3, key IA, addrDiv, diversity 0xbeef, level 0, offset 0x1230.
        let raw = (1u64 << 63) | (3 << 51) | (1 << 48) | (0xbeef << 32) | 0x1230;
        let pointer = decode(8, raw, 0xffff_fe00_0700_4000).unwrap();
        assert_eq!(pointer.target, Some(0xffff_fe00_0700_5230));
        assert_eq!(pointer.next_delta, 12);
        let auth = pointer.auth.unwrap();
        assert_eq!(
            (auth.key, auth.diversity, auth.address_diversity),
            (0, 0xbeef, true)
        );
        // level 1, x86: stride 1.
        let raw = (5u64 << 51) | (1 << 30) | 0x40;
        let pointer = decode(11, raw, 0).unwrap();
        assert_eq!(pointer.target, None);
        assert_eq!(pointer.external, Some((1, 0x40)));
        assert_eq!(pointer.next_delta, 5);
        assert!(decode(2, 0, 0).is_none());
    }

    #[test]
    fn only_a_disjoint_final_kernel_slot_can_span_two_pages() {
        let starts = |first, second| ChainedStarts {
            fixups_version: 0,
            imports_count: 0,
            segments: vec![SegmentStarts {
                segment_index: 0,
                page_size: 0x4000,
                pointer_format: DYLD_CHAINED_PTR_64_KERNEL_CACHE,
                segment_offset: 0,
                page_count: 2,
                page_starts: vec![first, second],
            }],
        };
        let read = |at| match at {
            0x3ff0 => Some(3 << 51),
            0x3ff8 => Some(1 << 51),
            0x3ffc => Some(0x123),
            _ => None,
        };
        // The standalone walker cannot prove the extra four bytes belong to
        // the segment. The fileset walker charges the slot to the same cap.
        let good = starts(0x3ff0, START_NONE);
        assert_eq!(walk(&good, 0, 2, read).unwrap().chains_cut, 1);
        assert!(walk_with_fileset_check(&good, 0, 1, read, |_, _| true).is_err());
        let full = walk_with_fileset_check(&good, 0, 2, read, |_, _| true).unwrap();
        assert_eq!(full.locations, [0x3ff0, 0x3ffc]);
        for damaged in [
            starts(0x3ff8, START_NONE), // overlap with preceding slot
            starts(0x3ffc, START_NONE), // no preceding link
            starts(0x3ff0, 2),          // overlap with following slot
            starts(0x3ff0, START_MULTI | 2),
        ] {
            let result = walk_with_fileset_check(&damaged, 0, 4, read, |_, _| true).unwrap();
            assert!(result.chains_cut > 0);
            assert!(!result.locations.contains(&0x3ffc));
        }
        assert_eq!(page_tail_bytes(8, 0x4000, 0, None), 0);
        assert_eq!(page_tail_bytes(7, 0x4000, 0, Some(4)), 0);
        assert_eq!(page_tail_bytes(11, 0x4000, 0, Some(4)), 0);
        assert_eq!(page_tail_bytes(8, 0x1000, 0, Some(4)), 0);
        assert_eq!(page_tail_bytes(11, 0x1000, 0, Some(0)), 0);
        assert_eq!(page_tail_bytes(11, 0x1000, 0, Some(0x1000)), 0);
        assert_eq!(page_tail_bytes(11, 0x1000, 8, Some(16)), 7);
        assert_eq!(page_tail_bytes(11, 0x1000, 8, Some(3)), 3);
    }

    #[test]
    fn duplicate_starts_and_overlaps_across_segments_invalidate_the_compact_index() {
        let segment = |segment_index, segment_offset, page_starts| SegmentStarts {
            segment_index,
            segment_offset,
            page_starts,
            page_size: 0x4000,
            pointer_format: DYLD_CHAINED_PTR_64_KERNEL_CACHE,
            page_count: 1,
        };
        for segments in [
            vec![segment(0, 0, vec![START_MULTI | 1, 0, START_LAST])],
            vec![segment(0, 0, vec![8]), segment(1, 4, vec![0])],
        ] {
            let starts = ChainedStarts {
                fixups_version: 0,
                imports_count: 0,
                segments,
            };
            let mut reads = 0;
            let result = walk(&starts, 0, 2, |_| {
                reads += 1;
                Some((1 << 63) | (1 << 30))
            })
            .unwrap();
            assert_eq!(reads, 2);
            assert_eq!(result.chains_cut, 2);
            assert!(result.locations.is_empty());
            assert_eq!(
                (result.slot_count, result.auth_count, result.external_count),
                (0, 0, 0)
            );
            assert!(result.warnings[0].contains("overlapping"));
        }
    }

    #[test]
    fn empty_segments_do_not_override_a_verified_slots_format() {
        let segment = |segment_index, pointer_format, segment_offset, start| SegmentStarts {
            segment_index,
            pointer_format,
            segment_offset,
            page_starts: vec![start],
            page_size: 0x4000,
            page_count: 1,
        };
        let starts = ChainedStarts {
            fixups_version: 0,
            imports_count: 0,
            segments: vec![
                segment(0, DYLD_CHAINED_PTR_64_KERNEL_CACHE, 0, 24),
                segment(1, DYLD_CHAINED_PTR_ARM64E_KERNEL, 8, START_NONE),
            ],
        };
        let walked = walk(&starts, 0, 1, |_| Some(0x1000)).unwrap();
        assert_eq!(walked.locations, [24]);
        assert_eq!(walked.formats, [(0, DYLD_CHAINED_PTR_64_KERNEL_CACHE)]);
    }

    #[test]
    fn unretained_fixups_consume_the_budget_without_inflating_slot_counts() {
        let starts = ChainedStarts {
            fixups_version: 0,
            imports_count: 0,
            segments: vec![SegmentStarts {
                segment_index: 0,
                page_size: 0x4000,
                pointer_format: DYLD_CHAINED_PTR_64_KERNEL_CACHE,
                segment_offset: u64::from(u32::MAX) - 3,
                page_count: 2,
                page_starts: vec![0, 0],
            }],
        };
        let read = |address| {
            if address <= u64::from(u32::MAX) {
                Some(2 << 51) // Eight bytes forward, past the compact index.
            } else {
                Some((1 << 63) | (1 << 30))
            }
        };
        let result = walk(&starts, 0, 3, read).unwrap();
        assert_eq!(result.locations, [u32::MAX - 3]);
        assert_eq!(result.chains_cut, 2);
        assert_eq!(result.slot_count, 1);
        assert_eq!((result.auth_count, result.external_count), (0, 0));
        assert!(result.warnings[0].contains("outside the compact index"));
        let mut reads = 0;
        let error = walk(&starts, 0, 2, |address| {
            reads += 1;
            read(address)
        })
        .unwrap_err();
        assert!(error.to_string().contains("exceed 2 slots"));
        assert_eq!(reads, 2);
    }

    fn repeated_multi_start_list() -> ChainedStarts {
        let pages = 200usize;
        let mut page_starts = vec![START_MULTI | pages as u16; pages];
        page_starts.extend(vec![0u16; 4096]);
        ChainedStarts {
            fixups_version: 0,
            imports_count: 0,
            segments: vec![SegmentStarts {
                segment_index: 0,
                page_size: 0x4000,
                pointer_format: DYLD_CHAINED_PTR_64_KERNEL_CACHE,
                segment_offset: 0,
                page_count: pages,
                page_starts,
            }],
        }
    }

    #[test]
    fn incomplete_multi_start_lists_consume_work_without_reading_any_slots() {
        let mut starts = repeated_multi_start_list();
        for beyond_limit in [false, true] {
            if beyond_limit {
                starts.segments[0].page_starts.push(START_LAST);
            }
            let read = |_| -> Option<u64> { panic!("read a slot from an incomplete list") };
            let error = walk(&starts, 0, 200 * 4096 - 1, read).unwrap_err();
            assert!(error.to_string().contains("chain starts"));
            let walked = walk(&starts, 0, 200 * 4096, read).unwrap();
            assert_eq!(walked.chains_cut, 200);
            assert_eq!(walked.warnings.len(), MAX_WARNINGS);
            assert!(walked.locations.is_empty());
            assert!(starts.segments[0].chain_starts(0).is_empty());
        }
    }

    // ---- security review 2026-12-02 ----

    /// Security review M9: a chain cut at its first read gave no slot, so
    /// it never counted toward `max_slots`. 200 pages that all name one
    /// 4,096-entry start list, none of whose slots can be read: 819,200
    /// starts under a limit of 10,000 (the review's case: 4 million pages).
    #[test]
    fn chain_starts_that_give_no_slot_count_toward_the_limit() {
        let mut starts = repeated_multi_start_list();
        *starts.segments[0].page_starts.last_mut().unwrap() = START_LAST;
        assert_eq!(starts.segments[0].chain_starts(0).len(), 4096);
        let mut reads = 0usize;
        let result = walk(&starts, 0x1000, 10_000, |_| {
            reads += 1;
            None
        });
        let error = result.map(|walk| walk.chains_cut).unwrap_err();
        assert!(error.to_string().contains("chain starts"), "{error}");
        assert_eq!(reads, 10_000);

        // Inside the limit the cut chains are counted, not refused.
        let walked = walk(&starts, 0x1000, 1 << 20, |_| None).unwrap();
        assert_eq!(walked.chains_cut, 200 * 4096);
        assert_eq!(walked.slot_count, 0);
    }
}
