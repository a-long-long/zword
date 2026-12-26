//! Reuse the ordered instruction bytes of pinned compact sweep graphs.
//!
//! Built one page at a time by a search, never by a sweep. Each cache hit
//! requires both the installation MAC on the page and the same compact
//! bytes from this call's ordinary pinned lookup. A missing, corrupt, or
//! replaced graph therefore can't be hidden by the index. No hit rows,
//! names, match decisions, counts or cursor positions are cached.
//!
//! Each page starts with a little-endian u32 byte offset per candidate
//! (zero if absent). Each record is a 32-byte source digest, a u32 length
//! and that many bytes of instructions. The page ends in a 32-byte MAC.
//! A page can be sparse when a call stops early or starts at a cursor.

use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    time::Instant,
};

use crate::{
    store::{self, trust},
    sweep,
};

use super::scan::{GRAPH_MAX_INSTRUCTIONS, MAX_GRAPHS};

const DOMAIN: &str = concat!("zword.search.graph-stream.v1.", identity_version!());
const SLOTS: usize = sweep::MAX_SWEEP_PAGE_ENTRIES;
const TABLE: usize = SLOTS * 4;
// At most 2,048 files and 256 MiB per sweep. A graph past either cap is
// still searched, just not indexed.
const MAX_BYTES: usize = 128 * 1024;
const MAC_BYTES: usize = 32;
const MAX_BODY: usize = MAX_BYTES - MAC_BYTES;

type Instructions = Vec<(u64, Vec<u8>)>;

pub(super) struct Page {
    dir: PathBuf,
    name: String,
    data: Vec<u8>,
    dirty: bool,
    deadline: Option<Instant>,
}

fn expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|end| Instant::now() >= end)
}

impl Page {
    pub(super) fn open(
        root: &Path,
        binary_id: &str,
        sweep_id: &str,
        offset: usize,
        deadline: Option<Instant>,
    ) -> Option<Self> {
        if expired(deadline)
            || offset as u64 >= MAX_GRAPHS
            || !trust::origin(root).authenticated()
            || trust::key_unavailable().is_some()
        {
            return None;
        }
        store::validate_binary_id(binary_id).ok()?;
        store::validate_binary_id(sweep_id).ok()?;
        if expired(deadline) {
            return None;
        }
        let dir = store::store_directory(
            root,
            &[
                "objects",
                &binary_id[..2],
                binary_id,
                "search-graphs-v1",
                sweep_id,
            ],
            true,
        )
        .ok()?;
        if expired(deadline) {
            return None;
        }
        let name = format!("{offset}.zgs");
        let data =
            Self::read(root, &dir.join(&name), sweep_id, &name).unwrap_or_else(|| vec![0; TABLE]);
        Some(Self {
            dir,
            name,
            data,
            dirty: false,
            deadline,
        })
    }

    fn read(root: &Path, path: &Path, sweep_id: &str, name: &str) -> Option<Vec<u8>> {
        let metadata = fs::symlink_metadata(path).ok()?;
        if !metadata.is_file() || store::is_redirect(&metadata) {
            return None;
        }
        let mut file = File::open(path).ok()?;
        trust::admit_local_cached_file(root, path, &file).ok()?;
        let size = usize::try_from(file.metadata().ok()?.len()).ok()?;
        if !(TABLE + MAC_BYTES..=MAX_BYTES).contains(&size) {
            return None;
        }
        let mut data = vec![0; size];
        file.read_exact(&mut data).ok()?;
        let (body, tag) = data.split_at(size - MAC_BYTES);
        if !trust::mac_matches(DOMAIN, &[sweep_id.as_bytes(), name.as_bytes(), body], tag) {
            return None;
        }
        data.truncate(size - MAC_BYTES);
        Some(data)
    }

    pub(super) fn get(&self, candidate: usize, digest: &[u8; 32]) -> Option<Instructions> {
        let slot = (candidate % SLOTS) * 4;
        let offset = u32::from_le_bytes(self.data[slot..slot + 4].try_into().ok()?) as usize;
        if offset < TABLE {
            return None;
        }
        let record = self.data.get(offset..)?;
        if record.get(..32)? != digest {
            return None;
        }
        let length = u32::from_le_bytes(record.get(32..36)?.try_into().ok()?) as usize;
        let mut bytes = record.get(36..)?.get(..length)?;
        let mut address = 0u64;
        let mut insns = Vec::new();
        while let Some((&tag, rest)) = bytes.split_first() {
            bytes = rest;
            if tag & 0x80 != 0 {
                address = u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?);
                bytes = &bytes[8..];
            }
            let len = usize::from(tag & 0x7f);
            if len > 32 || insns.len() >= GRAPH_MAX_INSTRUCTIONS {
                return None;
            }
            insns.push((address, bytes.get(..len)?.to_vec()));
            bytes = &bytes[len..];
            address = address.wrapping_add(len as u64);
        }
        Some(insns)
    }

    pub(super) fn put(&mut self, candidate: usize, digest: &[u8; 32], insns: &Instructions) {
        let start = self.data.len();
        if start + 36 > MAX_BODY || expired(self.deadline) {
            return;
        }
        self.data.extend_from_slice(digest);
        self.data.extend_from_slice(&[0; 4]);
        let mut next = 0u64;
        for (address, bytes) in insns {
            let gap = *address != next;
            if bytes.len() > 32
                || self.data.len() + 1 + 8 * usize::from(gap) + bytes.len() > MAX_BODY
            {
                self.data.truncate(start);
                return;
            }
            // The high bit marks a gap, followed by an absolute address.
            self.data
                .push(bytes.len() as u8 | if gap { 0x80 } else { 0 });
            if gap {
                self.data.extend_from_slice(&address.to_le_bytes());
            }
            self.data.extend_from_slice(bytes);
            next = address.wrapping_add(bytes.len() as u64);
        }
        let len = (self.data.len() - start - 36) as u32;
        self.data[start + 32..start + 36].copy_from_slice(&len.to_le_bytes());
        let slot = (candidate % SLOTS) * 4;
        self.data[slot..slot + 4].copy_from_slice(&(start as u32).to_le_bytes());
        self.dirty = true;
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        if self.dirty
            && !std::thread::panicking()
            && !expired(self.deadline)
            && let Some(sweep_id) = self.dir.file_name().and_then(|name| name.to_str())
            && let Some(tag) = trust::mac(
                DOMAIN,
                &[sweep_id.as_bytes(), self.name.as_bytes(), &self.data],
            )
        {
            self.data.extend_from_slice(&tag);
            // Concurrent publishers can lose a page of cached work. The
            // winning file is always whole, and failure costs only reuse.
            if !expired(self.deadline) {
                let _ = store::replace_record_file(&self.dir, &self.name, &self.data);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_records_are_bound_to_their_slot_and_source() {
        let mut page = Page {
            dir: PathBuf::new(),
            name: String::new(),
            data: vec![0; TABLE],
            dirty: false,
            deadline: None,
        };
        let instructions = vec![
            (0x1000, vec![1, 2]),
            (0x1002, vec![3]),
            (0x2020, vec![4; 32]),
            (u64::MAX, vec![5]),
        ];
        page.put(3, &[1; 32], &instructions);
        assert_eq!(page.get(3, &[1; 32]), Some(instructions.clone()));
        assert!(page.get(2, &[1; 32]).is_none());
        assert!(page.get(3, &[2; 32]).is_none());
        let len = page.data.len();
        let too_large = vec![(0, vec![0; 32]); MAX_BYTES / 32];
        page.put(1, &[1; 32], &too_large);
        assert_eq!(page.data.len(), len);
        assert!(page.get(1, &[1; 32]).is_none());
        assert_eq!(page.get(3, &[1; 32]), Some(instructions));
        page.data.pop();
        assert!(page.get(3, &[1; 32]).is_none());
    }
}
