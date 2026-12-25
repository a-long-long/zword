//! Original-byte reads for an x64 PE dispatch with a byte selector map.

use crate::image::Image;

const MAX_SELECTORS: u64 = 512;
const ROW_BYTES: usize = 4;

pub(crate) struct Remap {
    pub remap_file_offset: u64,
    pub remap_bytes: Vec<u8>,
    pub target_file_offset: u64,
    pub target_rows: Vec<u8>,
}

impl Remap {
    pub(crate) fn target_row(&self, case_index: usize) -> Option<(u8, [u8; ROW_BYTES])> {
        let slot = *self.remap_bytes.get(case_index)?;
        let offset = usize::from(slot) * ROW_BYTES;
        let row = self.target_rows.get(offset..offset + ROW_BYTES)?;
        Some((slot, row.try_into().ok()?))
    }
}

/// Read both maps as unchanged loader-backed bytes. Each original selector
/// contributes one byte slot. Several selectors may use the same slot.
pub(super) fn read(
    image: &Image,
    map_address: u64,
    selector_count: u64,
    table_address: u64,
) -> Option<Remap> {
    if image.info.format != "pe" || image.info.architecture != "x86_64" {
        return None;
    }
    read_mapped(map_address, selector_count, table_address, |start, len| {
        image.read_static_dispatch_table(start, len).ok()
    })
}

fn read_mapped(
    map_address: u64,
    selector_count: u64,
    table_address: u64,
    read_static: impl Fn(u64, usize) -> Option<(u64, Vec<u8>)>,
) -> Option<Remap> {
    if !table_address.is_multiple_of(ROW_BYTES as u64) {
        return None;
    }
    rows(map_address, selector_count, table_address, read_static)
}

/// Both maps as `read_static` gives their bytes, the byte map first. Neither
/// overlaps the other, and every byte is an index into the second.
pub(crate) fn rows(
    map_address: u64,
    selector_count: u64,
    table_address: u64,
    mut read_static: impl FnMut(u64, usize) -> Option<(u64, Vec<u8>)>,
) -> Option<Remap> {
    if !(1..=MAX_SELECTORS).contains(&selector_count) {
        return None;
    }
    let map_end = map_address.checked_add(selector_count)?;
    let (remap_file_offset, remap_bytes) = read_static(map_address, selector_count as usize)?;
    if remap_bytes.len() != selector_count as usize {
        return None;
    }

    let target_count = usize::from(*remap_bytes.iter().max()?) + 1;
    let target_len = target_count * ROW_BYTES;
    let table_end = table_address.checked_add(target_len as u64)?;
    if map_address < table_end && table_address < map_end {
        return None;
    }
    let (target_file_offset, target_rows) = read_static(table_address, target_len)?;
    if target_rows.len() != target_len {
        return None;
    }
    let map_file_end = remap_file_offset.checked_add(selector_count)?;
    let target_file_end = target_file_offset.checked_add(target_len as u64)?;
    if remap_file_offset < target_file_end && target_file_offset < map_file_end {
        return None;
    }

    Some(Remap {
        remap_file_offset,
        remap_bytes,
        target_file_offset,
        target_rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_duplicate_slots_and_original_target_bytes() {
        let remap = read_mapped(0x1000, 4, 0x2000, |address, size| match (address, size) {
            (0x1000, 4) => Some((0x20, vec![2, 0, 2, 1])),
            (0x2000, 12) => Some((0x24, (0..12).collect())),
            _ => None,
        })
        .unwrap();

        assert_eq!(remap.remap_file_offset, 0x20);
        assert_eq!(remap.target_file_offset, 0x24);
        assert_eq!(remap.remap_bytes, [2, 0, 2, 1]);
        assert_eq!(remap.target_row(0), Some((2, [8, 9, 10, 11])));
        assert_eq!(remap.target_row(1), Some((0, [0, 1, 2, 3])));
        assert_eq!(remap.target_row(2), remap.target_row(0));
        assert_eq!(remap.target_row(3), Some((1, [4, 5, 6, 7])));
        assert_eq!(remap.target_row(4), None);
    }

    #[test]
    fn derives_only_the_needed_target_span_and_supports_all_byte_values() {
        let remap = read_mapped(0x1000, MAX_SELECTORS, 0x2000, |address, size| {
            match (address, size) {
                (0x1000, 512) => Some((0, vec![255; 512])),
                (0x2000, 1024) => Some((512, (0..=255).cycle().take(1024).collect())),
                _ => None,
            }
        })
        .unwrap();
        assert_eq!(remap.target_row(511), Some((255, [252, 253, 254, 255])));

        for count in [0, MAX_SELECTORS + 1, u64::MAX] {
            assert!(read_mapped(0x1000, count, 0x2000, |_, _| unreachable!()).is_none());
        }
        assert!(read_mapped(u64::MAX, 1, 0x2000, |_, _| unreachable!()).is_none());
        assert!(read_mapped(0x1000, 1, 0x2001, |_, _| unreachable!()).is_none());
    }

    #[test]
    fn rejects_missing_spans_and_overlap_in_either_address_space() {
        let map = |start, len| (start == 0x1000 && len == 1).then(|| (0x20, vec![1]));
        assert!(read_mapped(0x1000, 1, 0x1000, map).is_none());
        assert!(read_mapped(0x1000, 1, 0x2000, map).is_none());

        for (file_offset, len) in [(0x1f, 8), (0x21, 7), (u64::MAX, 8)] {
            assert!(
                read_mapped(0x1000, 1, 0x2000, |start, size| {
                    map(start, size).or_else(|| Some((file_offset, vec![0; len])))
                })
                .is_none()
            );
        }
        assert!(read_mapped(0x1000, 1, u64::MAX - 3, map).is_none());
    }
}
