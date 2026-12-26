//! dyld_cache_tpro_mapping_info describes unslid VM ranges. The table lives
//! in the main header mapping. Its data can belong to distant subcaches.
//! Matching the metadata says nothing about runtime memory protections.

use super::*;
use crate::dyld_sparse::SparseSource;

const TABLE_OFFSET: usize = 512;
const ENTRY_SIZE: u64 = 16;
// Bound both the table read (1 KiB) and the unpaged metadata response.
const MAX_REGIONS: u32 = 64;
pub(crate) const CONST_TPRO_DATA: u64 = 1 << 6;
const CONST_DATA: u64 = 1 << 2;
const PAGE_SIZE: u64 = 0x4000;

#[derive(Debug, Serialize)]
pub struct DyldTproMappings {
    pub table_file_offset: u32,
    pub count: u32,
    pub status: DyldCacheStatus,
    pub regions: Vec<DyldTproRegion>,
    #[serde(skip)]
    invalid: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct DyldTproRegion {
    pub unslid_address: u64,
    pub size: u64,
    /// Derived only from an exact, unambiguous mapping in an admitted file.
    pub backing: Option<DyldTproBacking>,
}

#[derive(Debug, Serialize)]
pub struct DyldTproBacking {
    pub source_index: u32,
    pub file_offset: u64,
    pub flags: u64,
}

// The x1 header mapping contains both mapping tables. Neither table
// may double as the TPRO table or as the data identified by a row.
fn mapping_tables_end(header: &DyldCacheHeader) -> Option<u64> {
    let count = u64::from(header.mapping_count);
    let end = u64::from(header.mapping_offset) + count * MAPPING_WIDTH;
    let slides = u64::from(header.mapping_with_slide_offset?);
    (slides >= end).then_some(slides + count * SLIDE_MAPPING_WIDTH)
}

fn intersects(start: u64, length: u64, other: u64, size: u64) -> bool {
    size != 0 && start < other.saturating_add(size) && other < start.saturating_add(length)
}

// Both the table and each backing range must be separate from the
// declaring file's metadata, including slide data outside the header.
fn overlaps_metadata(
    cache: &DyldCacheInspection,
    header: &DyldCacheHeader,
    raw: &[u8],
    offset: u64,
    length: u64,
) -> bool {
    let overlaps = |start, size| intersects(offset, length, start, size);
    let signature = u64_at(raw, 40);
    let signature_size = match u64_at(raw, 48) {
        0 if signature != 0 => cache.file_size.saturating_sub(signature),
        size => size,
    };
    mapping_tables_end(header).is_none_or(|end| end > offset)
        || overlaps(
            u64::from(header.image_table_offset),
            u64::from(header.image_count) * IMAGE_WIDTH,
        )
        || overlaps(
            u64::from(header.subcache_array_offset.unwrap_or(0)),
            u64::from(header.subcache_count.unwrap_or(0)) * 56,
        )
        // Branch pool addresses, image text, signature, local symbols,
        // and prewarming metadata all advertise file-relative offsets.
        || overlaps(u64::from(u32_at(raw, 112)), u64::from(u32_at(raw, 116)) * 8)
        || overlaps(u64_at(raw, 136), u64_at(raw, 144).saturating_mul(32))
        || overlaps(signature, signature_size)
        || overlaps(u64_at(raw, 72), u64_at(raw, 80))
        || overlaps(u64_at(raw, 536), u64_at(raw, 544))
        || cache
            .mappings_with_slide
            .iter()
            .any(|m| overlaps(m.slide_info_file_offset, m.slide_info_file_size))
}

// The cache-wide fields below come from the main file. Test these in VM
// coordinates even when the bytes themselves are in a different file.
fn overlaps_vm_metadata(
    cache: &DyldCacheInspection,
    raw: &[u8],
    base: u64,
    offset: u64,
    length: u64,
) -> bool {
    let Some(address) = base.checked_add(offset) else {
        return true;
    };
    // Relative offsets for Swift and Objective-C optimizations, the cache
    // atlas and dynamic data. Other tables store absolute unslid addresses.
    cache.subcaches.iter().any(|entry| {
        intersects(
            offset,
            length,
            entry.cache_vm_offset,
            X1_HEADER_BYTES as u64,
        )
    }) || [376, 464, 480, 496]
        .into_iter()
        .any(|at| intersects(offset, length, u64_at(raw, at), u64_at(raw, at + 8)))
        || [152, 184, 200, 248, 264, 280, 296, 336, 520]
            .into_iter()
            .any(|at| intersects(address, length, u64_at(raw, at), u64_at(raw, at + 8)))
        || intersects(
            address,
            length,
            u64_at(raw, 352),
            u64::from(u32_at(raw, 360)),
        )
}

impl DyldTproMappings {
    pub(super) fn read<R: Read + Seek>(
        source: &mut R,
        cache: &DyldCacheInspection,
        header: &DyldCacheHeader,
        raw: &[u8],
        count: u32,
    ) -> Self {
        let mut table = Self {
            table_file_offset: u32_at(raw, TABLE_OFFSET),
            count,
            status: DyldCacheStatus::Partial,
            regions: Vec::new(),
            invalid: None,
        };
        if let Err(issue) = table.read_regions(source, cache, header, raw) {
            table.invalid = Some(issue);
        } else {
            table.match_source(cache, header, raw, 0);
        }
        table
    }

    fn read_regions<R: Read + Seek>(
        &mut self,
        source: &mut R,
        cache: &DyldCacheInspection,
        header: &DyldCacheHeader,
        raw: &[u8],
    ) -> Result<(), &'static str> {
        if self.count > MAX_REGIONS {
            return Err("TPRO mapping count exceeds the inspection limit");
        }
        // Both operands are bounded u32 fields, widened before arithmetic.
        let offset = u64::from(self.table_file_offset);
        let length = u64::from(self.count) * ENTRY_SIZE;
        let base = mapped_cache_base(cache, header).ok_or("invalid TPRO header mapping")?;
        if header.subcache_count.unwrap_or(0) as usize != cache.subcaches.len() {
            return Err("TPRO subcache references are incomplete");
        }
        if !offset.is_multiple_of(8)
            || !fits(cache.mappings[0].size, offset, length)
            || overlaps_metadata(cache, header, raw, offset, length)
            || overlaps_vm_metadata(cache, raw, base, offset, length)
        {
            return Err("invalid or overlapping TPRO mapping table extent");
        }
        if header.shared_region_start != Some(base) {
            return Err("TPRO shared region disagrees with the header mapping");
        }
        let mut bytes = vec![0; length as usize];
        read_at(source, cache.file_size, offset, &mut bytes)
            .map_err(|_| "TPRO mapping table bytes are unavailable")?;
        for row in bytes.chunks_exact(ENTRY_SIZE as usize) {
            self.regions.push(DyldTproRegion {
                unslid_address: u64_at(row, 0),
                size: u64_at(row, 8),
                backing: None,
            });
        }
        for (i, row) in self.regions.iter().enumerate() {
            let address = row.unslid_address;
            if row.size == 0
                || !address.is_multiple_of(PAGE_SIZE)
                || !row.size.is_multiple_of(PAGE_SIZE)
                || !range_contains(
                    base,
                    header.shared_region_size.unwrap_or(0),
                    address,
                    row.size,
                )
                || overlaps_vm_metadata(cache, raw, base, address - base, row.size)
                || self.regions[..i]
                    .iter()
                    .any(|other| intersects(address, row.size, other.unslid_address, other.size))
            {
                return Err("invalid or overlapping TPRO VM ranges");
            }
        }
        Ok(())
    }

    fn match_source(
        &mut self,
        cache: &DyldCacheInspection,
        header: &DyldCacheHeader,
        raw: &[u8],
        source_index: u32,
    ) {
        if self.invalid.is_some() {
            return;
        }
        for (index, slide) in cache.mappings_with_slide.iter().enumerate() {
            if slide.flags & CONST_TPRO_DATA == 0 {
                continue;
            }
            let mapping = &slide.mapping;
            // In 26B131 and 24B156 each range exactly covers one constant
            // TPRO mapping. No assumptions about subcache contiguity.
            let Some(row) = self
                .regions
                .iter_mut()
                .find(|row| row.unslid_address == mapping.address && row.size == mapping.size)
            else {
                self.invalid = Some("TPRO mapping has no matching table entry");
                return;
            };
            if slide.flags != (CONST_TPRO_DATA | CONST_DATA)
                || mapping.file_offset == 0
                || !mapping.file_offset.is_multiple_of(PAGE_SIZE)
                || overlaps_metadata(cache, header, raw, mapping.file_offset, mapping.size)
                || mapping.max_protection != cache.mappings[index].max_protection
                || mapping.initial_protection != cache.mappings[index].initial_protection
                || mapping.max_protection != 3
                || mapping.initial_protection != 1
                || row.backing.is_some()
                || cache.mappings.iter().enumerate().any(|(i, other)| {
                    i != index
                        && (intersects(mapping.address, mapping.size, other.address, other.size)
                            || intersects(
                                mapping.file_offset,
                                mapping.size,
                                other.file_offset,
                                other.size,
                            ))
                })
            {
                self.invalid = Some("ambiguous or unsupported TPRO backing mapping");
                return;
            }
            row.backing = Some(DyldTproBacking {
                source_index,
                file_offset: mapping.file_offset,
                flags: slide.flags,
            });
        }
    }

    // Mappings use original file coordinates. A V3 pack may contain only
    // the header and slide data of a perfectly valid mapping.
    pub(crate) fn check_sparse_backing(&mut self, source: &SparseSource) {
        let manifest = source.manifest();
        for row in &mut self.regions {
            let Some(backing) = &row.backing else {
                continue;
            };
            if backing.source_index != manifest.source_index {
                continue;
            }
            let mut cursor = backing.file_offset;
            for range in &manifest.ranges {
                if range.source_offset > cursor || cursor >= backing.file_offset + row.size {
                    break;
                }
                cursor = cursor.max(range.source_offset + range.length);
            }
            if cursor < backing.file_offset + row.size {
                row.backing = None;
            }
        }
    }

    pub(crate) fn coverage_issue(&mut self) -> Option<&'static str> {
        if self.invalid.is_some() {
            for row in &mut self.regions {
                row.backing = None;
            }
        }
        let issue = self.invalid.or_else(|| {
            self.regions
                .iter()
                .any(|row| row.backing.is_none())
                .then_some(
                    "TPRO range lacks an exact file-backed TPRO mapping in the supplied files",
                )
        });
        self.status = if issue.is_some() {
            DyldCacheStatus::Partial
        } else {
            DyldCacheStatus::Complete
        };
        issue
    }
}

impl DyldCacheInspection {
    pub(crate) fn match_tpro_subcache(&mut self, candidate: &Self, raw: &[u8], source_index: u32) {
        if self.tpro_mappings.is_none()
            || !candidate
                .mappings_with_slide
                .iter()
                .any(|m| m.flags & CONST_TPRO_DATA != 0)
        {
            return;
        }
        let identity = verify_companion(self, candidate, 0);
        if let Some(table) = &mut self.tpro_mappings {
            if let Some(header) = &candidate.header
                && identity.is_ok_and(|id| id.source_index == source_index)
                && candidate.tpro_mappings.is_none()
                && mapping_tables_end(header).is_some_and(|end| end <= candidate.mappings[0].size)
            {
                table.match_source(candidate, header, raw, source_index);
            } else {
                table.invalid = Some("TPRO mapping source has inconsistent subcache metadata");
            }
        }
    }
}
