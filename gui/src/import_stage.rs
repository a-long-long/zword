// theme-lint: 0
//! One application-owned import root per open file, and the files staged
//! beside an open file for one engine call (a PDB, an IDA script).
//!
//! The engine reads only files under its import root. [`StagedImport`]
//! creates that root for the binary a tab opens; [`StagedBeside`] copies a
//! further input (File > Load Debug Info…, Import from IDA/Ghidra…) into the
//! root of the engine already running, under a fresh name, for as long as
//! the call needs it. [`read_input`] reads a small input whole (an
//! annotations export) with the same checks: a regular file, not a link,
//! unchanged while it was read.

use std::ffi::OsStr;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tempfile::Builder;

const COPY_BUFFER_BYTES: usize = 128 * 1024;
const STAGE: &str = "zword-gui-import-";
const OWNER: &str = ".zword-gui-owner-";
/// How long the removal of a copy is tried again in all while another program
/// (a virus scanner, an indexer) has a file of it open, and the pause between.
const REMOVE_LIMIT: Duration = Duration::from_millis(500);
const REMOVE_PAUSE: Duration = Duration::from_millis(50);

pub(crate) struct StagedImport {
    directory: PathBuf,
    name: String,
    cleanup: bool,
    lease: Option<Lease>,
    digest: [u8; 32],
}

impl StagedImport {
    pub(crate) fn new(source: &Path, current: impl Fn() -> bool) -> io::Result<Self> {
        Self::copy_into(source, &staging_parent()?, current)
    }

    fn copy_into(source: &Path, parent: &Path, current: impl Fn() -> bool) -> io::Result<Self> {
        check_current(&current)?;
        let (mut input, before) = open_regular(source)?;

        let mut builder = Builder::new();
        builder.prefix(STAGE).rand_bytes(12).disable_cleanup(true);
        #[cfg(unix)]
        let create = |path: &Path| {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(path)
        };
        #[cfg(windows)]
        let create = crate::mcp::session::create_staging_dir;
        let mut stage = Self {
            directory: builder.make_in(parent, create)?.path().to_owned(),
            name: staged_name(source),
            cleanup: true,
            lease: None,
            digest: [0; 32],
        };
        #[cfg(windows)]
        crate::mcp::session::verify_staging_dir(stage.root())?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let copy = stage.root().join(stage.name());
        let mut output = options.open(&copy)?;
        stage.lease = Some(Lease::acquire(stage.root(), stage.name(), &output)?);

        stage.digest = copy_unchanged(&mut input, &before, &mut output, &current)?;
        Ok(stage)
    }

    pub(crate) fn root(&self) -> &Path {
        &self.directory
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        self.digest
    }

    pub(crate) fn preserve(mut self) {
        self.cleanup = false;
        // A concurrent fork can keep a copy of the marker descriptor until
        // exec. End our Unix lock here so that copy cannot delay reclamation.
        #[cfg(unix)]
        if let Some(lease) = &self.lease {
            let _ = lease.file.unlock();
        }
    }
}

impl Drop for StagedImport {
    fn drop(&mut self) {
        // Own only this copy and the directory created for it. Leave any
        // unexpected contents alone, including a replacement link.
        if self.cleanup
            && fs::symlink_metadata(self.root())
                .is_ok_and(|metadata| metadata.is_dir() && !is_reparse_point(&metadata))
        {
            if let Some(lease) = self.lease.take() {
                lease.remove_owned(self.root(), self.name());
            } else {
                let _ = fs::remove_dir(self.root());
            }
        }
    }
}

/// A further input copied into a running engine's import root, under a
/// fresh name, for the calls that read it. Removed on drop, and the root
/// with it once nothing else is left there (its engine has exited and
/// removed its own copy).
pub(crate) struct StagedBeside {
    root: PathBuf,
    name: String,
    lease: Option<Lease>,
}

impl StagedBeside {
    /// Copy `source` into `root` (an engine's import root, as its tab
    /// reported it). The copy is checked as [`StagedImport`] checks its
    /// own: a regular file, not a link, unchanged while it was copied.
    pub(crate) fn new(root: &Path, source: &Path, current: impl Fn() -> bool) -> io::Result<Self> {
        check_current(&current)?;
        let metadata = fs::symlink_metadata(root)?;
        if !metadata.is_dir() || is_reparse_point(&metadata) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the engine's import folder is not a folder",
            ));
        }
        #[cfg(windows)]
        if is_stage(root) {
            crate::mcp::session::verify_staging_dir(root)?;
        }
        let (mut input, before) = open_regular(source)?;
        let suffix = extension(source)
            .map(|extension| format!(".{extension}"))
            .unwrap_or_default();
        let mut builder = Builder::new();
        builder
            .prefix(BESIDE_PREFIX)
            .suffix(&suffix)
            .rand_bytes(12)
            .disable_cleanup(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o600));
        }
        let mut output = builder.tempfile_in(root)?;
        let name = output
            .path()
            .file_name()
            .and_then(OsStr::to_str)
            .map(str::to_owned)
            .ok_or_else(|| io::Error::other("the staged copy has no name"))?;
        let stage = Self {
            root: root.to_path_buf(),
            lease: Some(Lease::acquire(root, &name, output.as_file())?),
            name,
        };
        copy_unchanged(&mut input, &before, output.as_file_mut(), &current)?;
        Ok(stage)
    }

    /// The copy's name in the import root: what the engine call names.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for StagedBeside {
    fn drop(&mut self) {
        if let Some(lease) = self.lease.take() {
            lease.remove_owned(&self.root, &self.name);
        }
    }
}

/// The private sidecar is outside the engine's import root. Its lock lasts
/// as long as this copy is in use, including while a child is being reaped.
/// Another GUI can reclaim a crashed process's copy only by matching both
/// file identities, never by trusting a file name or a path from the record.
struct Lease {
    marker: PathBuf,
    file: File,
}

impl Lease {
    fn acquire(root: &Path, name: &str, output: &File) -> io::Result<Self> {
        let directory = root
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or_else(|| io::Error::other("Missing import folder name."))?;
        let marker = root.with_file_name(format!("{OWNER}{directory}-{name}"));
        let mut lease = Self {
            file: File::create_new(&marker)?,
            marker,
        };
        lease.file.try_lock()?;
        let proof = lease.proof(output)?;
        lease.file.write_all(proof.as_bytes())?;
        lease.file.flush()?;
        Ok(lease)
    }

    fn proof(&self, output: &File) -> io::Result<String> {
        Ok(format!(
            "zword-import-v1 {} {}",
            identity(&self.file)?,
            identity(output)?
        ))
    }

    /// Remove the copy, the marker and the folder. On a thread that may wait:
    /// it takes up to [`REMOVE_LIMIT`] when a file stays in use.
    fn remove_owned(mut self, root: &Path, name: &str) {
        let copy = root.join(name);
        let until = Instant::now() + REMOVE_LIMIT;
        // A copy that stays in use keeps its marker, so that the next start
        // reclaims it.
        if retry_in_use(until, || self.remove_copy(root, &copy)).is_err() {
            return;
        }
        let _ = retry_in_use(until, || fs::remove_file(&self.marker));
        // Never recurse: another staged file or unrelated data stays.
        let _ = retry_in_use(until, || fs::remove_dir(root));
    }

    /// Remove the copy if it is the file this lease was made for. Each try
    /// checks all of that again: a file put in its place meanwhile stays.
    fn remove_copy(&mut self, root: &Path, copy: &Path) -> io::Result<()> {
        let foreign = || io::Error::other("not the copy this lease was made for");
        #[cfg(windows)]
        crate::mcp::session::check_staging_path(root)?;
        let folder = fs::symlink_metadata(root)?;
        if !folder.is_dir() || is_reparse_point(&folder) {
            return Err(foreign());
        }
        let (input, _) = open_regular(copy)?;
        let (marker, _) = open_regular(&self.marker)?;
        let proof = self.proof(&input)?;
        let mut stored = Vec::new();
        self.file.rewind()?;
        Read::by_ref(&mut self.file)
            .take(512)
            .read_to_end(&mut stored)?;
        if identity(&marker)? != identity(&self.file)? || stored != proof.as_bytes() {
            return Err(foreign());
        }
        fs::remove_file(copy)
    }
}

/// Run `step`, again until `until` while another program has the file open.
fn retry_in_use(until: Instant, mut step: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    loop {
        match step() {
            Err(error) if in_use(&error) && Instant::now() < until => {
                std::thread::sleep(REMOVE_PAUSE);
            }
            done => return done,
        }
    }
}

/// Whether a file could not be opened or removed because it is open
/// elsewhere. Only Windows refuses that.
#[cfg(windows)]
fn in_use(error: &io::Error) -> bool {
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_DELETE_PENDING, ERROR_SHARING_VIOLATION,
    };
    matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(ERROR_ACCESS_DENIED | ERROR_DELETE_PENDING | ERROR_SHARING_VIOLATION)
    )
}

#[cfg(not(windows))]
fn in_use(_error: &io::Error) -> bool {
    false
}

#[cfg(windows)]
fn identity(file: &File) -> io::Result<String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(format!(
        "{}:{}:{}:{}:{}",
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
        info.ftCreationTime.dwHighDateTime,
        info.ftCreationTime.dwLowDateTime
    ))
}

#[cfg(unix)]
fn identity(file: &File) -> io::Result<String> {
    use std::os::unix::fs::MetadataExt;
    let info = file.metadata()?;
    Ok(format!(
        "{}:{}:{:?}",
        info.dev(),
        info.ino(),
        info.created().ok()
    ))
}

fn nonce(value: &str) -> bool {
    value.len() == 12 && value.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

#[cfg(windows)]
fn is_stage(path: &Path) -> bool {
    path.file_name()
        .and_then(OsStr::to_str)
        .and_then(|s| s.strip_prefix(STAGE))
        .is_some_and(nonce)
}

fn owned_name(name: &str) -> bool {
    let base = match name.split_once('.') {
        Some((base, ext)) if extension(Path::new(name)) == Some(ext) => base,
        Some(_) => return false,
        None => name,
    };
    base == "input" || base.strip_prefix(BESIDE_PREFIX).is_some_and(nonce)
}

pub(crate) fn reclaim_inactive(parent: &Path) {
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let filename = entry.file_name();
        let Some((suffix, name)) = filename
            .to_str()
            .and_then(|s| s.strip_prefix(OWNER))
            .and_then(|s| s.strip_prefix(STAGE))
            .and_then(|s| s.split_once('-'))
        else {
            continue;
        };
        if !nonce(suffix) || !owned_name(name) {
            continue;
        }
        let root = parent.join(format!("{STAGE}{suffix}"));
        #[cfg(windows)]
        if crate::mcp::session::verify_staging_dir(&root).is_err() {
            continue;
        }
        let marker = entry.path();
        let Ok((file, _)) = open_regular(&marker) else {
            continue;
        };
        if file.try_lock().is_ok() {
            Lease { marker, file }.remove_owned(&root, name);
        }
    }
}

/// Names of the copies [`StagedBeside`] makes start with this.
const BESIDE_PREFIX: &str = "import-";

/// Read the whole of a small input (at most `limit` bytes), checked as a
/// staged copy is: a regular file, not a link, unchanged while read.
pub(crate) fn read_input(source: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let (mut input, before) = open_regular(source)?;
    if before.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "the file is {}, larger than the {} this reads",
                crate::views::file_summary::size_label(before.len()),
                crate::views::file_summary::size_label(limit)
            ),
        ));
    }
    let mut bytes = Vec::with_capacity(before.len() as usize);
    copy_unchanged(&mut input, &before, &mut bytes, || true)?;
    Ok(bytes)
}

fn staging_parent() -> io::Result<PathBuf> {
    crate::paths::staging_parent()
}

/// Open `source` for reading if it is a regular file and not a link, with
/// its metadata as opened.
fn open_regular(source: &Path) -> io::Result<(File, Metadata)> {
    let refuse = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the selected input must be a regular file",
        )
    };
    if !regular_file(&fs::symlink_metadata(source)?) {
        return Err(refuse());
    }
    let input = open_input(source)?;
    let before = input.metadata()?;
    if !regular_file(&before) {
        return Err(refuse());
    }
    Ok((input, before))
}

/// Copy the `before.len()` bytes of `input` to `output` and return their
/// SHA-256; an error if the file changed while it was read or `current`
/// turned false.
fn copy_unchanged(
    input: &mut File,
    before: &Metadata,
    output: &mut impl Write,
    current: impl Fn() -> bool,
) -> io::Result<[u8; 32]> {
    let mut buffer = vec![0; COPY_BUFFER_BYTES];
    let mut remaining = before.len();
    let mut digest = Sha256::new();
    while remaining != 0 {
        check_current(&current)?;
        let count = remaining.min(buffer.len() as u64) as usize;
        input.read_exact(&mut buffer[..count])?;
        output.write_all(&buffer[..count])?;
        digest.update(&buffer[..count]);
        remaining -= count as u64;
    }
    let after = input.metadata()?;
    if input.read(&mut [0; 1])? != 0
        || after.len() != before.len()
        || before.modified().ok() != after.modified().ok()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the selected file changed during import",
        ));
    }
    output.flush()?;
    check_current(&current)?;
    Ok(digest.finalize().into())
}

fn open_input(source: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options.open(source)
}

fn regular_file(metadata: &Metadata) -> bool {
    metadata.is_file() && !is_reparse_point(metadata)
}

fn is_reparse_point(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

/// The extension a staged copy keeps: short and plain, or none.
fn extension(source: &Path) -> Option<&str> {
    source.extension().and_then(OsStr::to_str).filter(|ext| {
        !ext.is_empty() && ext.len() <= 32 && ext.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

fn staged_name(source: &Path) -> String {
    match extension(source) {
        Some(extension) => format!("input.{extension}"),
        None => "input".to_owned(),
    }
}

fn check_current(current: impl Fn() -> bool) -> io::Result<()> {
    if current() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "import superseded",
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn restart_reclaims_abandoned_copies_and_keeps_live_sessions() {
        const CHILD: &str = "ZWORD_GUI_TEST_ABRUPT_EXIT";
        if let Some(parent) = std::env::var_os(CHILD) {
            let parent = PathBuf::from(parent);
            let source = parent.join("fixture.bin");
            let abandoned = StagedImport::copy_into(&source, &parent, || true).unwrap();
            let _beside = StagedBeside::new(abandoned.root(), &source, || true).unwrap();
            fs::write(
                parent.join("abandoned"),
                abandoned.root().file_name().unwrap().as_encoded_bytes(),
            )
            .unwrap();
            std::process::exit(76); // skip both destructors
        }
        let scratch = tempfile::tempdir().unwrap();
        let parent = scratch.path().join("imports");
        crate::paths::ensure_private_dir(&parent).unwrap();
        let source = parent.join("fixture.bin");
        fs::write(&source, b"benign fixture").unwrap();
        let active = StagedImport::copy_into(&source, &parent, || true).unwrap();
        let active_copy = active.root().join(active.name());
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "import_stage::tests::restart_reclaims_abandoned_copies_and_keeps_live_sessions",
            ])
            .env(CHILD, &parent)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(76));
        let orphan = parent.join(fs::read_to_string(parent.join("abandoned")).unwrap());
        assert_eq!(fs::read_dir(&orphan).unwrap().count(), 2);
        reclaim_inactive(&parent);
        assert!(!orphan.exists());
        assert_eq!(fs::read(&active_copy).unwrap(), b"benign fixture");
        drop(active);
        assert!(!active_copy.exists());
        assert!(source.exists());
    }

    /// Open `path` as another program does that shares only `share` with
    /// others: never the right to remove the file.
    #[cfg(windows)]
    fn hold(path: &Path, share: u32) -> File {
        use std::os::windows::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .share_mode(share)
            .open(path)
            .unwrap()
    }
    #[cfg(windows)]
    const SHARE_NOTHING: u32 = 0;
    #[cfg(windows)]
    const SHARE_READ_WRITE: u32 = 3;

    #[cfg(windows)]
    #[test]
    fn a_copy_in_use_for_a_moment_is_removed_all_the_same() {
        let scratch = tempfile::tempdir().unwrap();
        let parent = scratch.path().join("imports");
        crate::paths::ensure_private_dir(&parent).unwrap();
        let source = scratch.path().join("fixture.bin");
        fs::write(&source, b"fixture").unwrap();
        for share in [SHARE_READ_WRITE, SHARE_NOTHING] {
            let stage = StagedImport::copy_into(&source, &parent, || true).unwrap();
            let held = hold(&stage.root().join(stage.name()), share);
            let release = std::thread::spawn(move || {
                std::thread::sleep(REMOVE_PAUSE * 2);
                drop(held);
            });
            drop(stage);
            release.join().unwrap();
            assert_eq!(fs::read_dir(&parent).unwrap().count(), 0, "share {share}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_copy_that_stays_in_use_is_left_for_the_next_start() {
        let scratch = tempfile::tempdir().unwrap();
        let parent = scratch.path().join("imports");
        crate::paths::ensure_private_dir(&parent).unwrap();
        let source = scratch.path().join("fixture.bin");
        fs::write(&source, b"fixture").unwrap();
        let stage = StagedImport::copy_into(&source, &parent, || true).unwrap();
        let copy = stage.root().join(stage.name());
        let held = hold(&copy, SHARE_READ_WRITE);
        drop(stage);
        assert_eq!(fs::read(&copy).unwrap(), b"fixture");
        drop(held);
        reclaim_inactive(&parent);
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
    }

    #[test]
    fn cleanup_refuses_replacements_unmarked_files_and_forged_records() {
        let scratch = tempfile::tempdir().unwrap();
        let parent = scratch.path();
        let source = parent.join("fixture.bin");
        fs::write(&source, b"fixture").unwrap();
        for stale in [false, true] {
            let stage = StagedImport::copy_into(&source, parent, || true).unwrap();
            let copy = stage.root().join(stage.name());
            fs::rename(&copy, stage.root().join("moved")).unwrap();
            fs::write(&copy, b"replacement").unwrap();
            if stale {
                stage.preserve()
            } else {
                drop(stage)
            }
            reclaim_inactive(parent);
            assert_eq!(fs::read(copy).unwrap(), b"replacement");
        }
        let stage = StagedImport::copy_into(&source, parent, || true).unwrap();
        let unrelated = stage.root().join("unrelated");
        let copy = stage.root().join(stage.name());
        let marker = stage.lease.as_ref().unwrap().marker.clone();
        fs::write(&unrelated, b"user data").unwrap();
        stage.preserve();
        fs::write(marker, b"untrusted record").unwrap();
        reclaim_inactive(parent);
        assert!(copy.exists());
        assert_eq!(fs::read(unrelated).unwrap(), b"user data");
        let stage = StagedImport::copy_into(&source, parent, || true).unwrap();
        let keep = stage.root().join("my-file");
        fs::write(&keep, b"user data").unwrap();
        let remove = stage.root().join(stage.name());
        stage.preserve();
        reclaim_inactive(parent);
        assert!(!remove.exists());
        assert_eq!(fs::read(keep).unwrap(), b"user data");
    }

    #[cfg(unix)]
    #[test]
    fn an_inherited_marker_descriptor_does_not_extend_a_finished_lease() {
        let scratch = tempfile::tempdir().unwrap();
        let parent = scratch.path();
        let source = parent.join("fixture.bin");
        fs::write(&source, b"fixture").unwrap();
        let stage = StagedImport::copy_into(&source, parent, || true).unwrap();
        let copy = stage.root().join(stage.name());
        // Like a child between fork and exec, hold the same open file description.
        let inherited = stage.lease.as_ref().unwrap().file.try_clone().unwrap();
        reclaim_inactive(parent);
        assert_eq!(fs::read(&copy).unwrap(), b"fixture");
        stage.preserve();
        reclaim_inactive(parent);
        assert!(!copy.exists());
        drop(inherited);
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_does_not_follow_replacement_links() {
        let scratch = tempfile::tempdir().unwrap();
        let source = scratch.path().join("fixture");
        fs::write(&source, b"fixture").unwrap();
        let stage = StagedImport::copy_into(&source, scratch.path(), || true).unwrap();
        let root = stage.root().to_owned();
        let moved = scratch.path().join("moved");
        fs::rename(&root, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &root).unwrap();
        let target = moved.join(stage.name());
        stage.preserve();
        reclaim_inactive(scratch.path());
        assert!(target.exists());
        assert!(root.is_symlink());
    }

    #[cfg(windows)]
    #[test]
    fn windows_stage_is_private_even_under_a_parent_with_inherited_permissions() {
        use crate::mcp::session::{check_staging_path, verify_staging_dir};
        let scratch = tempfile::tempdir().unwrap();
        let sample = scratch.path().join("sample.bin");
        fs::write(&sample, b"fixture").unwrap();
        let stage = StagedImport::copy_into(&sample, scratch.path(), || true).unwrap();
        verify_staging_dir(stage.root()).unwrap();
        assert!(check_staging_path(Path::new(r"\\host\share\stage")).is_err());
        assert!(check_staging_path(&scratch.path().join("..")).is_err());
    }

    #[test]
    fn stages_only_one_independent_copy_and_cleans_it_up() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("sample.exe");
        let sibling = fixture.path().join("sibling.dll");
        let bytes = [0x4d, 0x5a, 0x00, 0xff];
        fs::write(&path, bytes).unwrap();
        fs::write(&sibling, b"outside").unwrap();

        let stage = StagedImport::copy_into(&path, fixture.path(), || true).unwrap();
        let root = stage.root().to_path_buf();
        let copied = root.join(stage.name());
        assert_ne!(root, fixture.path());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        assert_eq!(copied.extension(), Some(OsStr::new("exe")));
        assert_eq!(fs::read(&copied).unwrap(), bytes);
        assert!(!root.join("sibling.dll").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&root).unwrap().permissions().mode() & 0o077, 0);
            assert_eq!(
                fs::metadata(&copied).unwrap().permissions().mode() & 0o177,
                0
            );
        }

        fs::write(&path, b"changed").unwrap();
        assert_eq!(fs::read(&copied).unwrap(), bytes);
        drop(stage);
        assert!(!root.exists());
        assert_eq!(fs::read(path).unwrap(), b"changed");
        assert_eq!(fs::read(sibling).unwrap(), b"outside");
    }

    #[test]
    fn cancels_partial_copies_and_refuses_non_files() {
        let sources = tempfile::tempdir().unwrap();
        let stages = tempfile::tempdir().unwrap();
        let source = sources.path().join("large");
        fs::write(&source, vec![0x43; COPY_BUFFER_BYTES * 2]).unwrap();
        let checks = Cell::new(0);
        let result = StagedImport::copy_into(&source, stages.path(), || {
            checks.set(checks.get() + 1);
            checks.get() < 3
        });
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Interrupted));
        assert_eq!(fs::read_dir(stages.path()).unwrap().count(), 0);

        let directory = StagedImport::copy_into(sources.path(), stages.path(), || true);
        assert!(matches!(directory, Err(error) if error.kind() == io::ErrorKind::InvalidInput));
        assert!(StagedImport::copy_into(&source, &source, || true).is_err());
        assert_eq!(fs::read_dir(stages.path()).unwrap().count(), 0);
        assert_eq!(
            fs::metadata(source).unwrap().len(),
            (COPY_BUFFER_BYTES * 2) as u64
        );
    }

    #[test]
    fn stages_a_further_input_beside_the_binary_and_removes_only_it() {
        let sources = tempfile::tempdir().unwrap();
        let pdb = sources.path().join("t64.pdb");
        fs::write(&pdb, b"Microsoft C/C++ MSF 7.00").unwrap();
        // An engine's root as StagedImport makes it: the binary's copy in it.
        let stage = StagedImport::copy_into(&pdb, sources.path(), || true).unwrap();
        let root = stage.root().to_path_buf();
        let beside = StagedBeside::new(&root, &pdb, || true).unwrap();
        let name = beside.name().to_owned();
        assert!(
            name.starts_with(BESIDE_PREFIX) && name.ends_with(".pdb"),
            "{name}"
        );
        assert!(!name.contains('/'));
        let copy = root.join(&name);
        assert_eq!(fs::read(&copy).unwrap(), b"Microsoft C/C++ MSF 7.00");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&copy).unwrap().permissions().mode() & 0o177, 0);
        }
        // Two at once do not collide.
        let other = StagedBeside::new(&root, &pdb, || true).unwrap();
        assert_ne!(other.name(), name);
        drop(other);
        // Dropped: the copy goes, the binary's copy and the root stay.
        drop(beside);
        assert!(!copy.exists());
        assert!(root.join(stage.name()).exists());
        assert_eq!(fs::read(&pdb).unwrap(), b"Microsoft C/C++ MSF 7.00");
        // The engine exited first (its stage could not remove the root
        // while the further copy was there): the last copy takes the root.
        let late = StagedBeside::new(&root, &pdb, || true).unwrap();
        drop(stage);
        assert!(root.exists());
        drop(late);
        assert!(!root.exists());
        assert!(pdb.exists());
    }

    #[test]
    fn a_further_input_needs_a_real_root_and_a_regular_file() {
        let fixture = tempfile::tempdir().unwrap();
        let file = fixture.path().join("names.idc");
        fs::write(&file, b"set_name(0x10, \"f\");").unwrap();
        let root = fixture.path().join("root");
        fs::create_dir(&root).unwrap();
        // Not a folder.
        assert!(StagedBeside::new(&file, &file, || true).is_err());
        assert!(StagedBeside::new(&fixture.path().join("missing"), &file, || true).is_err());
        // A folder, not a file.
        let refused = StagedBeside::new(&root, fixture.path(), || true);
        assert!(matches!(refused, Err(error) if error.kind() == io::ErrorKind::InvalidInput));
        // Superseded before it started.
        let superseded = StagedBeside::new(&root, &file, || false);
        assert!(matches!(superseded, Err(error) if error.kind() == io::ErrorKind::Interrupted));
        #[cfg(unix)]
        {
            let link = fixture.path().join("link.idc");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(StagedBeside::new(&root, &link, || true).is_err());
            let root_link = fixture.path().join("root-link");
            std::os::unix::fs::symlink(&root, &root_link).unwrap();
            assert!(StagedBeside::new(&root_link, &file, || true).is_err());
        }
        // Nothing was left behind by the refusals.
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    }

    #[test]
    fn small_inputs_are_read_whole_within_their_limit() {
        let fixture = tempfile::tempdir().unwrap();
        let file = fixture.path().join("ls.annotations.json");
        fs::write(&file, b"{\"entries\": []}").unwrap();
        assert_eq!(read_input(&file, 64).unwrap(), b"{\"entries\": []}");
        let large = read_input(&file, 4).unwrap_err();
        assert_eq!(large.kind(), io::ErrorKind::InvalidInput);
        assert!(large.to_string().contains("larger than"), "{large}");
        assert!(read_input(fixture.path(), 64).is_err());
        #[cfg(unix)]
        {
            let link = fixture.path().join("link.json");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(read_input(&link, 64).is_err());
        }
    }

    #[test]
    fn failed_process_start_drops_stage_and_cleanup_leaves_other_files() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("sample.bin");
        fs::write(&path, b"fixture").unwrap();
        let stage = StagedImport::copy_into(&path, fixture.path(), || true).unwrap();
        let root = stage.root().to_path_buf();
        assert!(
            crate::mcp::McpClient::start_staged(
                fixture.path().join("missing-server"),
                fixture.path().join("store"),
                None,
                stage,
                &|| true,
            )
            .is_err()
        );
        assert!(!root.exists());

        let stage = StagedImport::copy_into(&path, fixture.path(), || true).unwrap();
        let extra = stage.root().join("user-data");
        let copy = stage.root().join(stage.name());
        fs::write(&extra, b"leave alone").unwrap();
        drop(stage);
        assert!(!copy.exists());
        assert_eq!(fs::read(extra).unwrap(), b"leave alone");
        assert_eq!(fs::read(path).unwrap(), b"fixture");
    }
}
