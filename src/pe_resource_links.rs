//! The `.mui` files a stored PE image is linked to, kept in the store.
//!
//! Analysis reads only stored snapshots, never the path an input came from.
//! A base image's language resource files live beside that path
//! (`<dir>\<language>\<name>.mui`), so they are found when the image is
//! imported from a path ([`record`]): each candidate is itself stored as a
//! snapshot, and a link record in the image's object directory names them
//! by binary ID. The decompiler's resource index ([`index`]) then reads the
//! image and the linked files from the store, each checked against its
//! binary ID.
//!
//! The record is written once, the first time the image is imported from a
//! path, and is not changed afterwards: what a decompilation of the image
//! says about its resources (recorded with each saved output) then does
//! not depend on later imports. An image without an MUI configuration of
//! a language-neutral main file gets a record with no files, so later
//! imports do not look again.
//!
//! The operator selects a language with `ZWORD_RESOURCE_LANG` (a language
//! folder name such as `en-US`) when the record is written; without it,
//! the first folder in name order is used.

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::decompile::resource_calls::{CompanionFile, ResourceIndex};
use crate::pe_resources::{Limits, ResourceReader};

/// The link record in an image's object directory.
pub const LINK_FILE: &str = "pe-resource-links.json";
const LINK_VERSION: u32 = 1;
/// The environment variable that selects a language folder.
pub const LANGUAGE_VARIABLE: &str = "ZWORD_RESOURCE_LANG";
/// `.mui` files linked to one image at most.
const MAX_COMPANIONS: usize = 32;
/// Bytes of one linked `.mui` file at most.
const MAX_COMPANION_BYTES: u64 = 64 << 20;
/// Bytes of an image the resource index reads at most.
const MAX_IMAGE_BYTES: u64 = 512 << 20;
/// Bytes of a link record at most.
const MAX_LINK_BYTES: u64 = 64 * 1024;
/// `MUI_FILETYPE` of a language-neutral main file.
const LANGUAGE_NEUTRAL_MAIN: u32 = 0x11;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Companion {
    /// The language folder the file was found in.
    pub folder: String,
    pub file_name: String,
    pub binary_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkRecord {
    pub version: u32,
    /// The image's own file name, as imported.
    pub file_name: Option<String>,
    /// The language the operator selected (`ZWORD_RESOURCE_LANG`).
    pub language: Option<String>,
    pub companions: Vec<Companion>,
}

/// Find and store the `.mui` files of the PE image `binary_id`, imported
/// from `source`. Best effort: a failure leaves the image without links.
pub fn record(root: &Path, binary_id: &str, source: &Path) {
    let language = std::env::var(LANGUAGE_VARIABLE)
        .ok()
        .filter(|language| valid_folder(language));
    let _ = record_with_language(root, binary_id, source, language.as_deref());
}

/// A language folder name: `en-US`, `zh-Hans-CN`, `de`.
fn valid_folder(name: &str) -> bool {
    (1..=16).contains(&name.len())
        && name.starts_with(|first: char| first.is_ascii_alphabetic())
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
}

pub(crate) fn record_with_language(
    root: &Path,
    binary_id: &str,
    source: &Path,
    language: Option<&str>,
) -> Result<()> {
    let directory = crate::store::object_directory(root, binary_id, false)?;
    let path = directory.join(LINK_FILE);
    if fs::symlink_metadata(&path).is_ok() {
        return Ok(());
    }
    // The gate reads the stored snapshot, not the source.
    let snapshot = crate::store::open_snapshot(root, binary_id)?;
    let limits = Limits {
        max_section_bytes: 64 << 20,
        ..Limits::default()
    };
    let mut reader = ResourceReader::open(&snapshot, limits)?;
    if reader.tree.image.is_none() {
        // Not a PE image: nothing to record.
        return Ok(());
    }
    let neutral = matches!(
        reader.mui_config(),
        Some((_, Ok(config))) if config.file_type == LANGUAGE_NEUTRAL_MAIN
    );
    drop(reader);
    let mut companions = Vec::new();
    if neutral {
        for candidate in crate::pe_resources::mui_candidates(source, language)
            .into_iter()
            .take(MAX_COMPANIONS)
        {
            let (Some(folder), Some(file_name)) = (
                candidate
                    .parent()
                    .and_then(Path::file_name)
                    .map(|name| name.to_string_lossy().into_owned()),
                candidate
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned()),
            ) else {
                continue;
            };
            // Neither the folder nor the file may redirect elsewhere.
            let redirects = |path: &Path| {
                fs::symlink_metadata(path)
                    .map_or(true, |metadata| crate::store::is_redirect(&metadata))
            };
            if redirects(candidate.parent().unwrap_or(&candidate)) || redirects(&candidate) {
                continue;
            }
            let Ok(stored) = crate::store::snapshot_input_reusing_verified(
                &candidate,
                root,
                MAX_COMPANION_BYTES,
            ) else {
                continue;
            };
            companions.push(Companion {
                folder,
                file_name,
                binary_id: stored.binary_id,
            });
        }
    }
    let record = LinkRecord {
        version: LINK_VERSION,
        file_name: source
            .file_name()
            .map(|name| name.to_string_lossy().into_owned()),
        language: language.map(str::to_owned),
        companions,
    };
    crate::store::ensure_store_directory(root, &directory)?;
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let temporary = directory.join(format!(
        "{LINK_FILE}.{}-{nanos}-{}.tmp",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    #[cfg(windows)]
    let mut staged =
        crate::windows_path_trust::windows_profile::create_private_generated_file(&temporary)?;
    #[cfg(not(windows))]
    let mut staged = crate::store::private_file_options().open(&temporary)?;
    let result = (|| -> Result<()> {
        staged.write_all(&serde_json::to_vec(&record)?)?;
        staged.sync_all()?;
        #[cfg(windows)]
        crate::windows_path_trust::windows_profile::verify_private_file(&staged)?;
        match crate::store::publish_new(&temporary, &path) {
            Ok(()) => {
                #[cfg(windows)]
                crate::windows_path_trust::windows_profile::verify_private_file(&File::open(
                    &path,
                )?)?;
                crate::store::sync_directory(&directory)?;
                Ok(())
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
            Err(error) => Err(error.into()),
        }
    })();
    drop(staged);
    let _ = fs::remove_file(&temporary);
    result
}

/// The link record of a stored image, when one was written.
pub fn load(root: &Path, binary_id: &str) -> Result<Option<LinkRecord>> {
    let directory = match crate::store::object_directory(root, binary_id, false) {
        Ok(directory) => directory,
        Err(_) => return Ok(None),
    };
    crate::store::trust::admit_local_cached_directory(root, &directory)?;
    let path = directory.join(LINK_FILE);
    let file = match File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    crate::store::trust::admit_local_cached_file(root, &path, &file)?;
    let path_metadata = fs::symlink_metadata(&path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || crate::store::is_redirect(&path_metadata)
        || metadata.len() > MAX_LINK_BYTES
    {
        return Ok(None);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_LINK_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_LINK_BYTES,
        "resource link record grew"
    );
    let record: LinkRecord = serde_json::from_slice(&bytes)?;
    Ok(
        (record.version == LINK_VERSION && record.companions.len() <= MAX_COMPANIONS)
            .then_some(record),
    )
}

/// The bytes of a stored snapshot, checked against its binary ID.
fn verified_bytes(root: &Path, binary_id: &str, max_bytes: u64) -> Result<Vec<u8>> {
    let path = crate::store::open_snapshot(root, binary_id)?;
    let file = fs::File::open(&path).with_context(|| format!("opening {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= max_bytes,
        "the snapshot exceeds {max_bytes} bytes"
    );
    let digest = format!("{:x}", Sha256::digest(&bytes));
    ensure!(
        digest == binary_id,
        "the snapshot's SHA-256 is not its binary ID"
    );
    Ok(bytes)
}

/// The resource index of a stored PE image and its linked `.mui` file.
/// `None` when the image cannot be read or is not a PE file; a linked file
/// that cannot be read is left out.
pub(crate) fn index(root: &Path, binary_id: &str) -> Option<ResourceIndex> {
    let image = verified_bytes(root, binary_id, MAX_IMAGE_BYTES).ok()?;
    let record = match load(root, binary_id) {
        Ok(record) => record,
        Err(error) if error.is::<crate::store::trust::UnsafeLocalCache>() => return None,
        Err(_) => None,
    };
    // Only the file the index uses is read: the operator's language, else
    // the first folder in name order.
    let chosen = record.as_ref().and_then(|record| {
        let mut companions: Vec<&Companion> = record
            .companions
            .iter()
            .filter(|companion| valid_folder(&companion.folder))
            .collect();
        companions.sort_by(|left, right| left.folder.cmp(&right.folder));
        record
            .language
            .as_deref()
            .and_then(|language| {
                companions
                    .iter()
                    .find(|companion| companion.folder.eq_ignore_ascii_case(language))
            })
            .or(companions.first())
            .copied()
    });
    let companions = chosen
        .and_then(|companion| {
            Some(CompanionFile {
                folder: companion.folder.clone(),
                file_name: companion.file_name.clone(),
                bytes: verified_bytes(root, &companion.binary_id, MAX_COMPANION_BYTES).ok()?,
            })
        })
        .into_iter()
        .collect();
    ResourceIndex::build(
        &image,
        record
            .as_ref()
            .and_then(|record| record.file_name.as_deref()),
        companions,
        record
            .as_ref()
            .and_then(|record| record.language.as_deref()),
    )
}

#[cfg(all(test, windows))]
mod windows_acl_tests {
    use super::*;
    use crate::store::trust::{self, Origin, UnsafeLocalCache};

    #[test]
    fn local_resource_link_requires_private_leaf_and_parent() -> Result<()> {
        let root = trust::tests::scratch("windows-pe-resource-links");
        let binary_id = "c".repeat(64);
        let directory =
            crate::store::store_directory(&root, &["objects", &binary_id[..2], &binary_id], true)?;
        let record = LinkRecord {
            version: LINK_VERSION,
            file_name: Some("authored.exe".to_owned()),
            language: None,
            companions: Vec::new(),
        };
        let path = directory.join(LINK_FILE);
        let mut file =
            crate::windows_path_trust::windows_profile::create_private_generated_file(&path)?;
        file.write_all(&serde_json::to_vec(&record)?)?;
        file.sync_all()?;
        drop(file);
        assert_eq!(load(&root, &binary_id)?, Some(record.clone()));
        let grant = std::process::Command::new("icacls")
            .arg(&path)
            .arg("/grant")
            .arg("*S-1-1-0:(M)")
            .output()?;
        ensure!(grant.status.success(), "icacls failed");
        let error = load(&root, &binary_id).unwrap_err();
        assert!(error.is::<UnsafeLocalCache>(), "{error:#}");
        trust::declare_scratch(&root, Origin::Received);
        assert_eq!(load(&root, &binary_id)?, Some(record));
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn public_object_directory_does_not_look_like_no_links() -> Result<()> {
        let root = trust::tests::scratch("windows-pe-resource-absence");
        let binary_id = "d".repeat(64);
        let directory =
            crate::store::store_directory(&root, &["objects", &binary_id[..2], &binary_id], true)?;
        let grant = std::process::Command::new("icacls")
            .arg(&directory)
            .arg("/grant")
            .arg("*S-1-1-0:(OI)(CI)(M)")
            .output()?;
        ensure!(grant.status.success(), "icacls failed");
        let error = load(&root, &binary_id).unwrap_err();
        assert!(error.is::<UnsafeLocalCache>(), "{error:#}");
        fs::remove_dir_all(root)?;
        Ok(())
    }
}
