//! Cheap re-verification of stored input snapshots.
//!
//! A snapshot is named by the SHA-256 of its bytes. Hashing the whole file
//! on every open costs seconds for multi-gigabyte inputs (a dyld shared
//! cache and its subcaches are about 7 GB), so a full hash is done once and
//! recorded beside the snapshot as `<snapshot>.verify`. Later opens accept
//! the snapshot when the record still describes the file:
//!
//! * the record carries a MAC under this installation's key (see
//!   `store::trust`) over every field below, so only this installation can
//!   have written it;
//! * the digest and the size match;
//! * the file identity matches: last-write and creation times, the attribute
//!   or mode bits, and the object itself, which is the device, inode and
//!   ctime on Unix (ctime cannot be set by unprivileged users) and the
//!   volume serial number, file index and change time on Windows;
//! * a keyed sample of pages hashes to the recorded value: the first and
//!   last 4 KiB page and 30 more pages chosen from a per-record random key.
//!
//! Anything else (no record, an unreadable or different record, a different
//! identity, a different sample) falls back to the full SHA-256, and a
//! successful full hash rewrites the record.
//!
//! * the record is not *racy*: the file's last-write time is more than
//!   `RACY_WINDOW` older than the moment its content was last proven (the
//!   start of the full hash, or the moment the store sealed a private copy).
//!   File times have coarse granularity (a kernel tick on Linux, 2 s on FAT),
//!   so a write in the same tick as the hash could otherwise leave the time
//!   unchanged; this is git's "racy clean" rule. The store backdates the
//!   last-write time of copies it writes itself (while still private), so
//!   freshly imported snapshots are not racy.
//!
//! What is detected without a full hash: any change of size; any write
//! through the file system API after the content was proven (it sets the
//! last-write time to "now", which is newer than the recorded time, and on
//! Unix also moves ctime), including writes in the same clock tick as the
//! hash and writes through another hard link; replacing the file (new inode
//! or creation time); clearing the read-only attribute the store sets; any
//! change to a sampled page even with forged timestamps.
//! What is not: an in-place edit of unsampled pages whose author also
//! restores the timestamps, including the change time (on Windows a caller
//! with write access can set it; on Unix that takes privilege); the sample
//! key sits in the record, so such an author can avoid the sampled pages.
//! Edits of the raw device below the file system, writes through a memory
//! mapping whose time update is still pending, and a wall clock set back by
//! more than `RACY_WINDOW` are not detected either. Set
//! `ZWORD_FULL_VERIFY=1` to force the full hash on every open.
//!
//! Who can write a record that is accepted: only a process holding the
//! installation key. A record that arrives with a store (copied, mounted,
//! unpacked from an archive, or written in place by whoever prepared the
//! store) has no valid MAC and is ignored, so the first open of a received
//! snapshot always hashes it in full. Without a key (no per-user state
//! directory) no record is written or accepted and every open hashes. The
//! key does not help against someone who can already write the user's files
//! in place: a genuine record stays valid for the same file object until
//! its times or sampled pages change.

use std::fs::{self, File, Metadata};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sha2_fast::{Digest as FastDigest, Sha256 as FastSha256};

/// Version 3 added the MAC. Earlier records are ignored and replaced.
const RECORD_VERSION: u32 = 3;
const MAC_DOMAIN: &str = "zword.snapshot-verify.v3";
/// A record whose file was written less than this before its content was
/// proven is racy (see the module notes) and never accepted.
pub const RACY_WINDOW: Duration = Duration::from_secs(2);
/// How far [`seal_private`] backdates a private copy's last-write time.
const SEAL_BACKDATE: Duration = Duration::from_secs(3);
const PAGE: u64 = 4096;
const RANDOM_PAGES: u64 = 30;
const MAX_RECORD_BYTES: u64 = 4096;

/// Opens accepted from a record, and full hashes, in this process.
pub static FAST_ACCEPTS: AtomicU64 = AtomicU64::new(0);
pub static FULL_HASHES: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Identity {
    modified_ns: u64,
    created_ns: u64,
    attributes: u32,
    device: u64,
    inode: u64,
    changed_ns: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct Record {
    version: u32,
    digest: String,
    size: u64,
    identity: Identity,
    sample_key: String,
    sample_digest: String,
    /// When the content was proven (ns since the epoch): the start of the
    /// full hash or the sealing of a private copy.
    proven_ns: u64,
    /// HMAC-SHA-256 under the installation key over every field above, in
    /// lowercase hex.
    #[serde(default)]
    mac: String,
}

impl Record {
    /// The bytes the MAC covers: each field at a fixed width or with its
    /// length, so no two records share an encoding.
    fn authenticated_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(256);
        let mut text = |value: &str| {
            bytes.extend_from_slice(&(value.len() as u64).to_le_bytes());
            bytes.extend_from_slice(value.as_bytes());
        };
        text(&self.digest);
        text(&self.sample_key);
        text(&self.sample_digest);
        bytes.extend_from_slice(&self.version.to_le_bytes());
        bytes.extend_from_slice(&self.identity.attributes.to_le_bytes());
        for value in [
            self.size,
            self.identity.modified_ns,
            self.identity.created_ns,
            self.identity.device,
            self.identity.inode,
            self.identity.changed_ns,
            self.proven_ns,
        ] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    /// Whether this installation wrote the record.
    fn authentic(&self) -> bool {
        crate::store::trust::unhex(&self.mac).is_some_and(|tag| {
            crate::store::trust::mac_matches(MAC_DOMAIN, &[&self.authenticated_bytes()], &tag)
        })
    }
}

fn nanos(time: std::io::Result<SystemTime>) -> u64 {
    time.ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |elapsed| elapsed.as_nanos() as u64)
}

/// The identity of an open snapshot, read from its handle so that it
/// describes the object whose pages are sampled, not whatever the name
/// points at a moment later.
fn identity(file: &File) -> std::io::Result<Identity> {
    let metadata = file.metadata()?;
    #[cfg(windows)]
    let attributes = {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes()
    };
    #[cfg(unix)]
    let attributes = {
        use std::os::unix::fs::MetadataExt;
        metadata.mode()
    };
    #[cfg(not(any(windows, unix)))]
    let attributes = 0;
    // Device and inode, or volume serial number and file index, and the
    // change time: on Windows `std` reports none of them.
    let object = crate::store::trust::object_identity(file)?;
    Ok(Identity {
        modified_ns: nanos(metadata.modified()),
        created_ns: nanos(metadata.created()),
        attributes,
        device: object.device,
        inode: object.inode,
        changed_ns: object.changed_ns,
    })
}

fn record_path(snapshot: &Path) -> PathBuf {
    let mut name = snapshot.file_name().unwrap_or_default().to_os_string();
    name.push(".verify");
    snapshot.with_file_name(name)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Hash of the first and last page and `RANDOM_PAGES` keyed pages.
fn sample_digest(file: &mut File, size: u64, key: &[u8]) -> std::io::Result<String> {
    let pages = size.div_ceil(PAGE).max(1);
    let mut offsets = vec![0, (pages - 1) * PAGE];
    for index in 0..RANDOM_PAGES {
        let mut hasher = FastSha256::new();
        hasher.update(key);
        hasher.update(index.to_le_bytes());
        let word = u64::from_le_bytes(hasher.finalize()[..8].try_into().unwrap());
        offsets.push(word % pages * PAGE);
    }
    offsets.sort_unstable();
    offsets.dedup();
    let mut hasher = FastSha256::new();
    hasher.update(key);
    let mut page = vec![0u8; PAGE as usize];
    for offset in offsets {
        let length = (size - offset.min(size)).min(PAGE) as usize;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut page[..length])?;
        hasher.update(offset.to_le_bytes());
        hasher.update(&page[..length]);
    }
    Ok(hex(&hasher.finalize()))
}

fn fresh_key() -> String {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(SEQUENCE.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    hasher.update(nanos(Ok(SystemTime::now())).to_le_bytes());
    // Address-space layout adds entropy the clock alone lacks.
    hasher.update((&hasher as *const _ as usize).to_le_bytes());
    hex(&hasher.finalize()[..16])
}

/// Whether the record beside `path` still vouches for `digest` and `size`.
fn record_accepts(path: &Path, metadata: &Metadata, digest: &str, size: u64) -> bool {
    record_accepts_at(&record_path(path), path, metadata, digest, size)
}

/// Whether the record kept at `record_file` still vouches for `path`.
fn record_accepts_at(
    record_file: &Path,
    path: &Path,
    _metadata: &Metadata,
    digest: &str,
    size: u64,
) -> bool {
    let Some(record) = authenticated_record(record_file, digest, size) else {
        return false;
    };
    File::open(path).is_ok_and(|mut file| record_matches_file(&record, &mut file))
}

/// Check the record beside `path` against the handle already being read.
/// Reopening the pathname here could verify a different file after a rename.
pub(crate) fn vouched_open_file(path: &Path, file: &mut File, digest: &str, size: u64) -> bool {
    authenticated_record(&record_path(path), digest, size)
        .is_some_and(|record| record_matches_file(&record, file))
}

fn authenticated_record(record_file: &Path, digest: &str, size: u64) -> Option<Record> {
    if std::env::var_os("ZWORD_FULL_VERIFY").is_some_and(|value| value == "1") {
        return None;
    }
    let record_metadata = fs::symlink_metadata(record_file).ok()?;
    if !record_metadata.is_file() || record_metadata.len() > MAX_RECORD_BYTES {
        return None;
    }
    // The file can be replaced or grow after the path check. Validate
    // the opened handle and cap the read even if its length changes.
    let file = File::open(record_file).ok()?;
    let opened = file.metadata().ok()?;
    if !opened.is_file() || opened.len() > MAX_RECORD_BYTES {
        return None;
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    file.take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return None;
    }
    let record = serde_json::from_slice::<Record>(&bytes).ok()?;
    // The MAC comes first: nothing else in a record that this installation
    // did not write is worth reading.
    if record.version != RECORD_VERSION
        || !record.authentic()
        || record.digest != digest
        || record.size != size
        || is_racy(&record)
    {
        return None;
    }
    Some(record)
}

fn record_matches_file(record: &Record, file: &mut File) -> bool {
    if !file
        .metadata()
        .is_ok_and(|opened| opened.is_file() && opened.len() == record.size)
        || !identity(file).is_ok_and(|current| current == record.identity)
    {
        return false;
    }
    sample_digest(file, record.size, record.sample_key.as_bytes())
        .is_ok_and(|sample| sample == record.sample_digest)
}

/// Whether a record this installation wrote vouches for `digest` without a
/// full hash. Never hashes the file: a caller with several candidates asks
/// this of each before it hashes any.
pub(crate) fn vouched(path: &Path, metadata: &Metadata, digest: &str) -> bool {
    record_accepts(path, metadata, digest, metadata.len())
}

/// Whether the record beside `path` vouches for `digest` without a full hash.
#[cfg(test)]
pub(crate) fn vouches(path: &Path, digest: &str) -> bool {
    fs::metadata(path).is_ok_and(|metadata| record_accepts(path, &metadata, digest, metadata.len()))
}

/// A record whose file was last written within `RACY_WINDOW` of (or after)
/// the moment its content was proven: a later write in the same timestamp
/// tick would not have moved the recorded time.
fn is_racy(record: &Record) -> bool {
    record.identity.modified_ns == 0
        || record
            .identity
            .modified_ns
            .saturating_add(RACY_WINDOW.as_nanos() as u64)
            >= record.proven_ns
}

/// Backdate the last-write time of a file the caller wrote itself and that
/// no one else can write yet (a private staging copy), and return the moment
/// it was sealed, for [`record_verified`]. Any later write sets the
/// last-write time to "now", which differs from the backdated time.
pub fn seal_private(file: &File) -> std::io::Result<SystemTime> {
    let now = SystemTime::now();
    file.set_modified(now - SEAL_BACKDATE)?;
    Ok(now)
}

/// [`seal_private`] by path.
pub fn seal_private_path(path: &Path) -> std::io::Result<SystemTime> {
    seal_private(&File::options().write(true).open(path)?)
}

/// Write (or replace) the record for a snapshot whose content was proven to
/// hash to `digest` at `proven` (when a full hash started, or when a private
/// copy was sealed). Best effort: failure only costs a later full hash.
pub fn record_verified(path: &Path, digest: &str, proven: SystemTime) {
    record_verified_at(&record_path(path), path, digest, proven);
}

/// As [`record_verified`], with the record kept at `record_file` (for a file
/// the store does not own, whose directory it must not write to).
pub(crate) fn record_verified_at(
    record_file: &Path,
    path: &Path,
    digest: &str,
    proven: SystemTime,
) {
    let _ = (|| -> std::io::Result<()> {
        let mut file = File::open(path)?;
        let size = file.metadata()?.len();
        let key = fresh_key();
        let sample = sample_digest(&mut file, size, key.as_bytes())?;
        let mut record = Record {
            version: RECORD_VERSION,
            digest: digest.to_owned(),
            size,
            identity: identity(&file)?,
            sample_key: key,
            sample_digest: sample,
            proven_ns: nanos(Ok(proven)),
            mac: String::new(),
        };
        if is_racy(&record) {
            // It would never be accepted; leave any older record in place
            // (it is rejected too, its identity no longer matches).
            return Ok(());
        }
        // Without an installation key no record is ever accepted.
        let Some(tag) = crate::store::trust::mac(MAC_DOMAIN, &[&record.authenticated_bytes()])
        else {
            return Ok(());
        };
        record.mac = crate::store::trust::hex(&tag);
        let bytes = serde_json::to_vec(&record).map_err(std::io::Error::other)?;
        let target = record_file.to_owned();
        let mut temporary = target.clone().into_os_string();
        temporary.push(format!(".{}.tmp", fresh_key()));
        let temporary = PathBuf::from(temporary);
        #[cfg(windows)]
        let mut file = {
            crate::windows_path_trust::windows_profile::verify_confidential_directory(
                temporary.parent().ok_or_else(|| {
                    std::io::Error::other("snapshot verification record has no parent")
                })?,
            )
            .map_err(std::io::Error::other)?;
            crate::windows_path_trust::windows_profile::create_private_generated_file(&temporary)
                .map_err(std::io::Error::other)?
        };
        #[cfg(not(windows))]
        let mut file = crate::store::private_file_options().open(&temporary)?;
        let written = file.write_all(&bytes);
        drop(file);
        // Publish a complete record atomically for concurrent readers. It is
        // a cache: if a power loss drops or tears it, the next open hashes
        // the snapshot, which the store syncs separately.
        written
            .and_then(|()| fs::rename(&temporary, &target))
            .and_then(|()| {
                #[cfg(windows)]
                crate::windows_path_trust::windows_profile::verify_private_file(&File::open(
                    &target,
                )?)
                .map_err(std::io::Error::other)?;
                Ok(())
            })
            .inspect_err(|_| {
                let _ = fs::remove_file(&temporary);
            })
    })();
}

/// Whether the record at `record_file` vouches for `path` having `digest`
/// without a full hash (same rules as for store snapshots).
pub(crate) fn accepts_with_record(
    record_file: &Path,
    path: &Path,
    metadata: &Metadata,
    digest: &str,
) -> bool {
    record_accepts_at(record_file, path, metadata, digest, metadata.len())
}

/// Hash `file` from its start; the byte count is returned with the digest.
pub(crate) fn hash_file(file: &File) -> std::io::Result<(String, u64)> {
    let mut reader = file;
    reader.seek(SeekFrom::Start(0))?;
    let mut hasher = FastSha256::new();
    let mut buffer = vec![0_u8; 1 << 20];
    let mut bytes = 0_u64;
    loop {
        let count = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        hasher.update(&buffer[..count]);
        bytes += count as u64;
    }
    FULL_HASHES.fetch_add(1, Ordering::Relaxed);
    Ok((hex(&hasher.finalize()), bytes))
}

/// The identity fields a record compares, of an open handle, for checking
/// that an admitted handle and a pathname name the same unchanged file.
pub(crate) fn stamp(file: &File) -> std::io::Result<Stamp> {
    Ok(Stamp {
        size: file.metadata()?.len(),
        identity: identity(file)?,
    })
}

/// The [`Stamp`] of the file `path` names now (opened for the reading).
pub(crate) fn stamp_path(path: &Path) -> std::io::Result<Stamp> {
    stamp(&File::open(path)?)
}

/// Size and identity of an open file: equal stamps mean the same file
/// object, not changed between the two readings.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Stamp {
    size: u64,
    identity: Identity,
}

/// Verify that `path` (a regular file of `size` bytes) has SHA-256 `digest`,
/// from its record when the record still holds, otherwise by hashing it.
pub fn matches(path: &Path, metadata: &Metadata, digest: &str) -> std::io::Result<bool> {
    let size = metadata.len();
    if record_accepts(path, metadata, digest, size) {
        FAST_ACCEPTS.fetch_add(1, Ordering::Relaxed);
        return Ok(true);
    }
    FULL_HASHES.fetch_add(1, Ordering::Relaxed);
    let proven = SystemTime::now();
    let mut file = File::open(path)?;
    let mut hasher = FastSha256::new();
    let mut buffer = vec![0_u8; 1 << 20];
    let mut bytes = 0_u64;
    loop {
        let count = match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if bytes + count as u64 > size {
            return Ok(false);
        }
        hasher.update(&buffer[..count]);
        bytes += count as u64;
    }
    let ok = bytes == size && hex(&hasher.finalize()) == digest;
    if ok {
        record_verified(path, digest, proven);
    }
    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(bytes: &[u8]) -> String {
        hex(&Sha256::digest(bytes))
    }

    fn scratch(name: &str) -> PathBuf {
        #[cfg(windows)]
        let base = PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA"));
        #[cfg(not(windows))]
        let base = std::env::temp_dir();
        let dir = base.join(format!("zword-verify-{name}-{}", fresh_key()));
        fs::create_dir_all(&dir).unwrap();
        #[cfg(windows)]
        crate::windows_path_trust::windows_profile::admit_or_protect_empty_confidential_directory(
            &dir,
        )
        .expect("private snapshot verification test directory");
        dir
    }

    #[cfg(windows)]
    #[test]
    fn a_public_nonempty_record_directory_is_not_written() {
        let dir = scratch("public-record-directory");
        let path = dir.join("input.bin");
        fs::write(&path, b"dummy input").unwrap();
        set_modified(&path, SystemTime::now() - Duration::from_secs(60));
        let grant = std::process::Command::new("icacls")
            .arg(&dir)
            .arg("/grant")
            .arg("*S-1-1-0:(OI)(CI)(R)")
            .output()
            .unwrap();
        assert!(
            grant.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&grant.stderr)
        );
        assert!(
            crate::windows_path_trust::windows_profile::verify_confidential_directory(&dir)
                .is_err()
        );
        record_verified(&path, &digest(b"dummy input"), SystemTime::now());
        assert!(!record_path(&path).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    fn set_modified(path: &Path, time: SystemTime) {
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(time)
            .unwrap();
    }

    fn accepts(path: &Path, id: &str) -> bool {
        let metadata = fs::metadata(path).unwrap();
        record_accepts(path, &metadata, id, metadata.len())
    }

    #[test]
    fn records_skip_the_full_hash_and_edits_are_detected() {
        let dir = scratch("edits");
        let path = dir.join("input.bin");
        let mut bytes: Vec<u8> = (0..200_000u32).map(|i| (i * 31 % 251) as u8).collect();
        fs::write(&path, &bytes).unwrap();
        // An input written well before it was hashed (not racy).
        set_modified(&path, SystemTime::now() - Duration::from_secs(60));
        let id = digest(&bytes);
        let meta = || fs::metadata(&path).unwrap();
        // First open hashes fully and writes the record; the record then vouches.
        assert!(matches(&path, &meta(), &id).unwrap());
        assert!(record_path(&path).is_file());
        #[cfg(windows)]
        crate::windows_path_trust::windows_profile::verify_private_file(
            &File::open(record_path(&path)).unwrap(),
        )
        .unwrap();
        assert!(accepts(&path, &id));
        assert!(!accepts(&path, &digest(b"other")));
        assert!(!matches(&path, &meta(), &digest(b"other")).unwrap());
        // A normal edit (same size, new mtime) is detected by the full hash.
        bytes[150_000] ^= 1;
        fs::write(&path, &bytes).unwrap();
        assert!(!accepts(&path, &id));
        assert!(!matches(&path, &meta(), &id).unwrap());
        // A forged record (right identity, wrong sample) is not trusted.
        bytes[150_000] ^= 1;
        fs::write(&path, &bytes).unwrap();
        set_modified(&path, SystemTime::now() - Duration::from_secs(60));
        assert!(matches(&path, &meta(), &id).unwrap());
        assert!(accepts(&path, &id));
        let mut record: Record =
            serde_json::from_slice(&fs::read(record_path(&path)).unwrap()).unwrap();
        record.sample_digest = digest(b"forged");
        fs::write(record_path(&path), serde_json::to_vec(&record).unwrap()).unwrap();
        assert!(!accepts(&path, &id));
        assert!(matches(&path, &meta(), &id).unwrap());
        // An edit of the first page with the timestamps restored is caught by the sample.
        let modified = meta().modified().unwrap();
        bytes[10] ^= 1;
        fs::write(&path, &bytes).unwrap();
        set_modified(&path, modified);
        assert!(!matches(&path, &meta(), &id).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn matches_rejects_a_file_that_grew_past_the_metadata_size() {
        let dir = scratch("grown");
        let path = dir.join("input.bin");
        fs::write(&path, b"snapshot").unwrap();
        set_modified(&path, SystemTime::now() - Duration::from_secs(60));
        let id = digest(b"snapshot");
        let metadata = fs::metadata(&path).unwrap();
        assert!(matches(&path, &metadata, &id).unwrap());

        // Grow the file after the metadata was taken. The record's identity
        // no longer matches, so matches() falls back to the full hash and
        // must refuse the larger file.
        let mut file = File::options().append(true).open(&path).unwrap();
        file.write_all(b"extra").unwrap();
        assert!(!matches(&path, &metadata, &id).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncated_cache_records_are_replaced_after_a_full_hash() {
        let dir = scratch("truncated");
        let path = dir.join("input.bin");
        let bytes = b"input with a separately verified digest";
        fs::write(&path, bytes).unwrap();
        set_modified(&path, SystemTime::now() - Duration::from_secs(60));
        let id = digest(bytes);
        let metadata = fs::metadata(&path).unwrap();
        assert!(matches(&path, &metadata, &id).unwrap());
        let cache = record_path(&path);
        let record = fs::read(&cache).unwrap();
        for size in [0, record.len() / 2, record.len() - 1] {
            fs::write(&cache, &record[..size]).unwrap();
            assert!(!accepts(&path, &id));
            assert!(matches(&path, &metadata, &id).unwrap());
            assert!(accepts(&path, &id));
        }
        // JSON accepts trailing whitespace. Only the size bound rejects
        // this otherwise authentic record one byte past the limit.
        let mut padded = record;
        padded.resize(MAX_RECORD_BYTES as usize, b' ');
        fs::write(&cache, &padded).unwrap();
        assert!(accepts(&path, &id));
        padded.push(b' ');
        fs::write(&cache, &padded).unwrap();
        assert!(!accepts(&path, &id));
        assert!(matches(&path, &metadata, &id).unwrap());
        assert!(accepts(&path, &id));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Regression: a file written in the same timestamp tick as its hash
    /// (simulated by restoring its time) must not be vouched for by a record.
    #[test]
    fn racy_records_are_never_accepted() {
        let dir = scratch("racy");
        let path = dir.join("input.bin");
        let mut bytes: Vec<u8> = (0..400_000u32).map(|i| (i * 13 % 241) as u8).collect();
        fs::write(&path, &bytes).unwrap();
        let id = digest(&bytes);
        let meta = || fs::metadata(&path).unwrap();
        // Fresh file: the full hash succeeds but leaves no usable record.
        assert!(matches(&path, &meta(), &id).unwrap());
        assert!(!accepts(&path, &id));
        // A hand-made record for the fresh file is racy and rejected too.
        record_verified(&path, &id, SystemTime::now());
        assert!(!accepts(&path, &id));
        // A same-tick edit away from the first and last page, time restored:
        // without the racy rule a record taken just before it would accept it.
        let modified = meta().modified().unwrap();
        bytes[200_000] ^= 0x40;
        fs::write(&path, &bytes).unwrap();
        set_modified(&path, modified);
        assert!(!matches(&path, &meta(), &id).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A sealed private copy is accepted at once, and any later write is seen
    /// even when it happens in the same clock tick as the seal.
    #[test]
    fn sealed_private_copies_are_not_racy_and_later_writes_are_seen() {
        let dir = scratch("sealed");
        let path = dir.join("input.bin");
        let bytes = vec![7u8; 50_000];
        fs::write(&path, &bytes).unwrap();
        let id = digest(&bytes);
        let sealed = seal_private_path(&path).unwrap();
        record_verified(&path, &id, sealed);
        assert!(accepts(&path, &id));
        let mut altered = bytes.clone();
        altered[25_000] = 8;
        fs::write(&path, &altered).unwrap();
        assert!(!accepts(&path, &id));
        assert!(!matches(&path, &fs::metadata(&path).unwrap(), &id).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    /// The record an author of the whole store would write for `path`: every
    /// field honest about the file as it is, the digest a lie.
    fn store_author_record(path: &Path, claimed: &str) -> Record {
        let mut file = File::open(path).unwrap();
        let size = file.metadata().unwrap().len();
        let key = "0123456789abcdef0123456789abcdef".to_owned();
        Record {
            version: RECORD_VERSION,
            digest: claimed.to_owned(),
            size,
            identity: identity(&file).unwrap(),
            sample_digest: sample_digest(&mut file, size, key.as_bytes()).unwrap(),
            sample_key: key,
            proven_ns: nanos(Ok(SystemTime::now())),
            mac: String::new(),
        }
    }

    /// Security review H3: whoever supplies the store also supplies the
    /// record beside the snapshot. A record with every field consistent
    /// must not let other bytes stand under a binary ID.
    #[test]
    fn a_record_the_store_author_wrote_never_skips_the_full_hash() {
        let dir = scratch("forged");
        let path = dir.join("input.bin");
        let genuine = vec![0x5a_u8; 300_000];
        let trusted_id = digest(&genuine);
        let mut other = genuine.clone();
        other[123_456] ^= 0xff;
        fs::write(&path, &other).unwrap();
        set_modified(&path, SystemTime::now() - Duration::from_secs(60));
        let meta = || fs::metadata(&path).unwrap();

        let mut forged = store_author_record(&path, &trusted_id);
        assert!(!is_racy(&forged));
        let publish = |record: &Record| {
            fs::write(record_path(&path), serde_json::to_vec(record).unwrap()).unwrap()
        };
        let foreign_key = Sha256::digest(b"another installation's key");
        let foreign_tag = {
            use hmac::Mac;
            let mut mac = <hmac::Hmac<Sha256> as Mac>::new_from_slice(&foreign_key).unwrap();
            mac.update(&forged.authenticated_bytes());
            hex(&mac.finalize().into_bytes())
        };
        // No MAC, a MAC of the right shape, one made under another key, and
        // the record format of releases that had no MAC.
        for mac in [String::new(), "00".repeat(32), foreign_tag] {
            forged.mac = mac;
            publish(&forged);
            assert!(!accepts(&path, &trusted_id));
            assert!(!matches(&path, &meta(), &trusted_id).unwrap());
        }
        let mut legacy = serde_json::to_value(&forged).unwrap();
        legacy["version"] = 2.into();
        legacy.as_object_mut().unwrap().remove("mac");
        fs::write(record_path(&path), serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert!(!matches(&path, &meta(), &trusted_id).unwrap());

        // The MAC is what refuses it: the same fields under this
        // installation's key are accepted. (Only a process that holds the
        // key can write this, and it could as well write the file.)
        forged.mac = crate::store::trust::hex(
            &crate::store::trust::mac(MAC_DOMAIN, &[&forged.authenticated_bytes()]).unwrap(),
        );
        publish(&forged);
        assert!(accepts(&path, &trusted_id));
        // Each field is covered: changing any of them breaks the MAC.
        let signed = serde_json::to_value(&forged).unwrap();
        for (field, value) in [
            ("digest", serde_json::Value::from(digest(b"x"))),
            ("size", (forged.size + 1).into()),
            ("proven_ns", (forged.proven_ns + 1).into()),
            ("sample_key", "ffffffffffffffffffffffffffffffff".into()),
            ("sample_digest", digest(b"y").into()),
        ] {
            let mut changed: Record = serde_json::from_value(signed.clone()).unwrap();
            let mut fields = serde_json::to_value(&changed).unwrap();
            fields[field] = value;
            changed = serde_json::from_value(fields).unwrap();
            assert!(!changed.authentic(), "{field} is not covered by the MAC");
        }
        let mut changed: Record = serde_json::from_value(signed).unwrap();
        changed.identity.inode ^= 1;
        assert!(!changed.authentic());
        let _ = fs::remove_dir_all(&dir);
    }

    /// The identity names the file object, not only its times: another file
    /// with the same bytes, size and times is not the recorded one.
    #[cfg(any(unix, windows))]
    #[test]
    fn the_identity_names_the_file_object_on_this_host() {
        let dir = scratch("identity");
        let (first, second) = (dir.join("a.bin"), dir.join("b.bin"));
        fs::write(&first, b"same bytes").unwrap();
        fs::write(&second, b"same bytes").unwrap();
        let a = identity(&File::open(&first).unwrap()).unwrap();
        let b = identity(&File::open(&second).unwrap()).unwrap();
        assert_ne!(a.inode, 0, "the host reported no file index");
        assert_ne!(a.device, 0, "the host reported no volume");
        assert_eq!(a.device, b.device);
        assert_ne!(a.inode, b.inode);
        assert_ne!(a.changed_ns, 0, "the host reported no change time");
        assert_eq!(a, identity(&File::open(&first).unwrap()).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }
}
