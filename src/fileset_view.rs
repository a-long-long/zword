use std::fs::File;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{image::Image, native_view, store};

pub use crate::native_view::ImageSource;

const MAGIC: &[u8; 8] = b"ZWFSV001";
/// Same parent and ordinal, distinct analysis identity. V1 readers keep
/// decoding each member by its own subtype, including under an x1 parent.
const MAGIC_X1: &[u8; 8] = b"ZWFSV002";
const VIEW_BYTES: usize = 80;

/// A stable identity for one embedded image, retaining its original collection.
#[derive(Debug, Serialize)]
pub struct FilesetView {
    pub parent_binary_id: String,
    pub ordinal: usize,
}

pub fn has_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC) || is_x1_view(bytes)
}

/// Whether the prefix is the V2 descriptor magic. Opening the image still
/// checks both headers before using the fileset's x1 decoder.
pub fn is_x1_view(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC_X1)
}

/// Read the parent and ordinal shared by both descriptor versions. To open
/// a stored member with its original decoder, use [`ImageSource::resolve_in_store`]
/// followed by [`ImageSource::open`].
pub fn read(path: &Path) -> Result<Option<FilesetView>> {
    let mut file = File::open(path)?;
    if native_view::read_prefix(&mut file)?.is_some_and(|prefix| has_magic(&prefix)) {
        return read_body(&mut file).map(Some);
    }
    Ok(None)
}

pub(crate) fn read_body(file: &mut File) -> Result<FilesetView> {
    ensure!(
        file.metadata()?.len() == VIEW_BYTES as u64,
        "invalid fileset view size"
    );
    let mut encoded = [0; VIEW_BYTES - MAGIC.len()];
    file.read_exact(&mut encoded)?;
    let parent_binary_id = std::str::from_utf8(&encoded[..64])?;
    store::validate_binary_id(parent_binary_id)?;
    ensure!(
        parent_binary_id
            .bytes()
            .all(|byte| !byte.is_ascii_uppercase()),
        "noncanonical fileset view digest"
    );
    let ordinal = u64::from_le_bytes(encoded[64..].try_into().unwrap());
    Ok(FilesetView {
        parent_binary_id: parent_binary_id.to_owned(),
        ordinal: usize::try_from(ordinal).context("fileset ordinal exceeds platform range")?,
    })
}

fn encode(parent_binary_id: &str, ordinal: usize, x1: bool) -> Result<[u8; VIEW_BYTES]> {
    store::validate_binary_id(parent_binary_id)?;
    let mut encoded = [0; VIEW_BYTES];
    encoded[..8].copy_from_slice(if x1 { MAGIC_X1 } else { MAGIC });
    encoded[8..72].copy_from_slice(parent_binary_id.as_bytes());
    encoded[72..].copy_from_slice(&u64::try_from(ordinal)?.to_le_bytes());
    Ok(encoded)
}

pub(crate) fn view_id(parent_binary_id: &str, ordinal: usize, x1: bool) -> Result<String> {
    let bytes = encode(parent_binary_id, ordinal, x1)?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

/// Publish the view descriptor after validating the image in a verified parent.
pub fn select(
    root: &Path,
    parent: &Path,
    parent_binary_id: &str,
    ordinal: usize,
) -> Result<(store::Snapshot, FilesetView)> {
    store::validate_binary_id(parent_binary_id)?;
    let image = Image::open_fileset(parent, ordinal, true)?;
    let x1 = image.is_fileset_x1_view();
    let encoded = encode(parent_binary_id, ordinal, x1)?;
    // Bind either decoder policy to the handle on which both headers were
    // observed. Otherwise an unrelated ordinary parent could select V1 for
    // a member whose actual collection requires V2.
    image.verify_fileset_view(&format!("{:x}", Sha256::digest(encoded)))?;
    drop(image);
    let view = FilesetView {
        parent_binary_id: parent_binary_id.to_owned(),
        ordinal,
    };
    let snapshot = native_view::publish(root, &encoded)?;
    Ok((snapshot, view))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strings::{fixtures::Scratch, import_fixture};

    #[test]
    fn x1_selection_rejects_crossed_parents_and_keeps_v1_aliases() -> Result<()> {
        let scratch = Scratch::new("fileset-crossed-parents");
        let root = &scratch.0;
        let mut bytes = crate::image::fileset_starts::tests::kernel();
        let ordinary = import_fixture(root, &bytes);
        let first = store::open_snapshot(root, &ordinary)?;
        let alias = root.join("ordinary-alias");
        std::fs::copy(&first, &alias)?;
        bytes[8..12].copy_from_slice(&0xc000_000cu32.to_le_bytes());
        let mixed = import_fixture(root, &bytes);
        let second = store::open_snapshot(root, &mixed)?;

        for (path, wrong_id, x1) in [
            (&first, &mixed, false),
            (&alias, &mixed, false),
            (&second, &ordinary, true),
        ] {
            let error = select(root, path, wrong_id, 0).unwrap_err();
            assert!(error.to_string().contains("does not match its binary ID"));
            assert!(store::open_snapshot(root, &view_id(wrong_id, 0, x1)?).is_err());
        }

        let (old, _) = select(root, &first, &ordinary, 0)?;
        let (same, _) = select(root, &alias, &ordinary, 0)?;
        assert_eq!(old.binary_id, same.binary_id);
        assert_eq!(old.binary_id, view_id(&ordinary, 0, false)?);
        assert!(std::fs::read(&same.path)?.starts_with(b"ZWFSV001"));
        let image = ImageSource::resolve_in_store(root, &same.path)?.open()?;
        assert!(image.is_fileset_view() && !image.is_fileset_x1_view());
        image.verify_fileset_view(&same.binary_id)?;
        Ok(())
    }

    #[test]
    fn fileset_verification_rejects_stale_headers_on_the_same_handle() -> Result<()> {
        use std::time::{Duration, UNIX_EPOCH};

        let scratch = Scratch::new("fileset-stamp");
        for x1 in [false, true] {
            let mut bytes = crate::image::fileset_starts::tests::kernel();
            if x1 {
                bytes[8..12].copy_from_slice(&0xc000_000cu32.to_le_bytes());
            }
            let path = scratch.0.join("collection");
            std::fs::write(&path, &bytes)?;
            let stale = Image::open_fileset(&path, 0, true)?;
            assert_eq!(stale.is_fileset_x1_view(), x1);
            // Keep length and decoder eligibility constant. Force a different
            // timestamp even on a filesystem with coarse write times.
            bytes[0x1008..0x100c].copy_from_slice(&0xc300_0002u32.to_le_bytes());
            std::fs::write(&path, &bytes)?;
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)?
                .set_modified(UNIX_EPOCH + Duration::from_secs(1_600_000_000))?;
            let digest = format!("{:x}", Sha256::digest(&bytes));
            let wanted = view_id(&digest, 0, x1)?;
            let error = stale.verify_fileset_view(&wanted).unwrap_err();
            assert!(error.to_string().contains("fileset parent changed"));
            let fresh = Image::open_fileset(&path, 0, true)?;
            fresh.verify_fileset_view(&wanted)?;
            assert_eq!(
                fresh.info.architecture_variant.unwrap().cpu_subtype,
                0xc300_0002
            );
        }
        Ok(())
    }

    #[test]
    fn x1_selection_binds_the_open_parent_and_member_ordinal() -> Result<()> {
        let scratch = Scratch::new("x1-fileset-view");
        let root = &scratch.0;
        let mut bytes = crate::image::fileset_starts::tests::kernel();
        bytes[8..12].copy_from_slice(&0xc000_000cu32.to_le_bytes());
        bytes[0x2008..0x200c].copy_from_slice(&0xc300_0002u32.to_le_bytes());
        let id = import_fixture(root, &bytes);
        let parent = store::open_snapshot(root, &id)?;
        let alias = root.join("matching-collection");
        std::fs::copy(&parent, &alias)?;

        // Both parents have matching header pairs but different bytes.
        bytes[0x7fff] ^= 1;
        let other = import_fixture(root, &bytes);
        for path in [&parent, &alias] {
            let error = select(root, path, &other, 0).unwrap_err();
            assert!(error.to_string().contains("does not match its binary ID"));
        }
        assert!(store::open_snapshot(root, &view_id(&other, 0, true)?).is_err());

        let (first, _) = select(root, &parent, &id, 0)?;
        let (same, _) = select(root, &alias, &id, 0)?;
        let (second, _) = select(root, &alias, &id, 1)?;
        assert_eq!(first.binary_id, same.binary_id);
        assert_ne!(first.binary_id, second.binary_id);
        let image = ImageSource::resolve_in_store(root, &second.path)?.open()?;
        image.verify_fileset_x1_view(&second.binary_id)?;
        assert!(image.verify_fileset_x1_view(&first.binary_id).is_err());
        assert!(image.verify_fileset_view(&view_id(&id, 1, false)?).is_err());
        let variant = image.info.architecture_variant.unwrap();
        assert_eq!(variant.name, "arm64e");
        assert_eq!(variant.cpu_subtype, 0xc300_0002);
        assert!(variant.kernel_abi);
        assert_eq!(variant.ptrauth_abi_version, Some(3));
        Ok(())
    }
}
