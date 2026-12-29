use std::collections::BTreeMap;
use std::fs;
#[cfg(not(target_os = "macos"))]
use std::fs::OpenOptions;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use base64::{engine::general_purpose::STANDARD, write::EncoderWriter};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::{
    MAX_SWEEP_PAGE_ENTRIES, SEAL_BYTES, SweepResult, SweepResultStatus, inventory::InventoryIndex,
    open_sweep_page_manifest, read_plan_record, read_sweep_entries, sealed_body, sweep_results,
    sync_directory, temporary_path,
};
use crate::batch_pack::{ExportPackDigest, RetainedPack};
use crate::capsule::BoundedArchive;
use crate::decomp_store::SavedDecompilation;
use crate::decomp_store::visit_pseudocode_lines;
use crate::decompile::{Coverage, DecompilationStatus, SourceLine};
use crate::discovery::DiscoveryStatus;

#[cfg(target_os = "macos")]
struct MacExportParent {
    requested: PathBuf,
    path: PathBuf,
    directory: fs::File,
}

#[cfg(target_os = "macos")]
impl MacExportParent {
    #[allow(unsafe_code)]
    fn open(output: &Path) -> Result<Self> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        output
            .file_name()
            .context("export path requires a file name")?;
        let requested = output
            .parent()
            .context("export path requires a file name")?;
        let requested = if requested.as_os_str().is_empty() || requested == Path::new(".") {
            std::env::current_dir()?
        } else if requested.is_absolute() {
            requested.to_path_buf()
        } else {
            std::env::current_dir()?.join(requested)
        };
        crate::macos_path_trust::admit_original_path(
            &requested,
            crate::macos_path_trust::ObjectKind::ContainerForConfidentialFile,
            false,
        )
        .with_context(|| crate::macos_path_trust::refusal("sweep export directory", &requested))?;
        let path = fs::canonicalize(&requested)?;
        let directory = crate::macos_path_trust::admit_open_path(
            &path,
            crate::macos_path_trust::ObjectKind::ContainerForConfidentialFile,
        )
        .with_context(|| crate::macos_path_trust::refusal("sweep export directory", &path))?;
        let metadata = directory.metadata()?;
        ensure!(
            // SAFETY: geteuid takes no arguments and always succeeds.
            metadata.uid() == unsafe { libc::geteuid() }
                && metadata.permissions().mode() & 0o022 == 0,
            "export parent directory is not owner-controlled"
        );
        Ok(Self {
            requested,
            path,
            directory,
        })
    }

    fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            requested: self.requested.clone(),
            path: self.path.clone(),
            directory: self.directory.try_clone()?,
        })
    }

    #[allow(unsafe_code)]
    fn verify(&self) -> Result<()> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        crate::macos_path_trust::admit_original_path(
            &self.requested,
            crate::macos_path_trust::ObjectKind::ContainerForConfidentialFile,
            false,
        )
        .with_context(|| {
            crate::macos_path_trust::refusal("sweep export directory", &self.requested)
        })?;
        ensure!(
            fs::canonicalize(&self.requested)? == self.path,
            "export parent alias changed"
        );
        crate::macos_path_trust::admit_fd(
            self.directory.as_raw_fd(),
            crate::macos_path_trust::ObjectKind::ContainerForConfidentialFile,
        )
        .with_context(|| crate::macos_path_trust::refusal("sweep export directory", &self.path))?;
        let held = self.directory.metadata()?;
        let named = fs::symlink_metadata(&self.path)?;
        ensure!(
            held.is_dir()
                && named.is_dir()
                && !named.file_type().is_symlink()
                && (held.dev(), held.ino()) == (named.dev(), named.ino())
                // SAFETY: geteuid takes no arguments and always succeeds.
                && held.uid() == unsafe { libc::geteuid() }
                && held.permissions().mode() & 0o022 == 0,
            "export parent directory changed or is not owner-controlled"
        );
        Ok(())
    }

    fn name<'a>(&self, path: &'a Path) -> Result<&'a std::ffi::OsStr> {
        ensure!(
            path.parent() == Some(self.path.as_path()),
            "export path left its parent"
        );
        path.file_name().context("export path requires a file name")
    }

    #[allow(unsafe_code)]
    fn entry_id(&self, path: &Path) -> Result<Option<(u64, u64)>> {
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;

        let name = std::ffi::CString::new(self.name(path)?.as_bytes())?;
        let mut metadata = std::mem::MaybeUninit::<libc::stat>::zeroed();
        // SAFETY: `self` holds the directory open, `name` is a C string, and
        // `metadata` is writable for the one stat that the call fills.
        if unsafe {
            libc::fstatat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                metadata.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(error.into());
        }
        // SAFETY: fstatat succeeded, and what it may have left alone was
        // zeroed, which is valid for every field.
        let metadata = unsafe { metadata.assume_init() };
        ensure!(
            metadata.st_mode & libc::S_IFMT == libc::S_IFREG,
            "export entry is not a regular file"
        );
        Ok(Some((metadata.st_dev as u64, metadata.st_ino as u64)))
    }

    #[allow(unsafe_code)]
    fn create_private(&self, path: &Path) -> Result<fs::File> {
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        self.verify()?;
        let name = std::ffi::CString::new(self.name(path)?.as_bytes())?;
        // SAFETY: `self` holds the directory open, and `name` is a C string
        // that outlives the call. O_CREAT makes openat read a mode, which is
        // passed in the size that C gives a variadic `mode_t`.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("creating private export file");
        }
        // SAFETY: openat just created the file and returned this descriptor,
        // so nothing else owns it.
        let file = unsafe { fs::File::from_raw_fd(fd) };
        let admitted = (|| -> Result<()> {
            crate::macos_path_trust::admit_fd(
                file.as_raw_fd(),
                crate::macos_path_trust::ObjectKind::ConfidentialFile,
            )
            .with_context(|| crate::macos_path_trust::refusal("sweep export staging file", path))?;
            let metadata = file.metadata()?;
            ensure!(
                // SAFETY: geteuid takes no arguments and always succeeds.
                metadata.uid() == unsafe { libc::geteuid() }
                    && metadata.permissions().mode() & 0o077 == 0
                    && metadata.nlink() == 1,
                "private export file is not owner-only"
            );
            Ok(())
        })();
        if let Err(error) = admitted {
            let identity = Self::file_id(&file)?;
            drop(file);
            let _ = self.remove_if_identity(path, identity);
            return Err(error);
        }
        Ok(file)
    }

    fn file_id(file: &fs::File) -> Result<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        Ok((metadata.dev(), metadata.ino()))
    }

    #[allow(unsafe_code)]
    fn remove_if_identity(&self, path: &Path, identity: (u64, u64)) -> Result<()> {
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;

        if self.entry_id(path)? != Some(identity) {
            return Ok(());
        }
        let name = std::ffi::CString::new(self.name(path)?.as_bytes())?;
        // SAFETY: `self` holds the directory open, and `name` is a C string.
        if unsafe { libc::unlinkat(self.directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(error.into());
            }
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn publish(&self, temporary: &Path, output: &Path, file: &fs::File) -> Result<()> {
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;

        self.verify()?;
        crate::macos_path_trust::admit_fd(
            file.as_raw_fd(),
            crate::macos_path_trust::ObjectKind::ConfidentialFile,
        )
        .with_context(|| {
            crate::macos_path_trust::refusal("sweep export staging file", temporary)
        })?;
        let identity = Self::file_id(file)?;
        ensure!(
            self.entry_id(temporary)? == Some(identity),
            "private export name changed before publication"
        );
        let temporary_name = std::ffi::CString::new(self.name(temporary)?.as_bytes())?;
        let output_name = std::ffi::CString::new(self.name(output)?.as_bytes())?;
        // SAFETY: `self` holds the directory open, and both names are C
        // strings that outlive the call.
        if unsafe {
            libc::linkat(
                self.directory.as_raw_fd(),
                temporary_name.as_ptr(),
                self.directory.as_raw_fd(),
                output_name.as_ptr(),
                0,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error()).context("publishing private export");
        }
        ensure!(
            self.entry_id(output)? == Some(identity),
            "published export identity differs from private file"
        );
        Ok(())
    }
}

/// Export one row per finalized candidate from an immutable native sweep.
/// The original input and its captured snapshot are not needed.
/// Publish the completed archive with no replacement of an existing file.
pub fn export_pseudocode(
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    output: &Path,
) -> Result<usize> {
    export_pseudocode_with_progress(root, binary_id, sweep_id, output, &mut |_| {})
}

/// How far an export from the store is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportProgress {
    /// Rows written, of `candidate_count`.
    pub written: usize,
    pub candidate_count: usize,
}

/// [`export_pseudocode`], which reports after every page of rows.
pub fn export_pseudocode_with_progress(
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    output: &Path,
    on_progress: &mut dyn FnMut(ExportProgress),
) -> Result<usize> {
    let mut archive = ExportFile::open(output)?;
    let rows = write_sweep(archive.writer(), root, binary_id, sweep_id, on_progress)?;
    archive.publish(|| true)?;
    Ok(rows)
}

struct ExportFile {
    output: PathBuf,
    temporary: Option<PathBuf>,
    writer: Option<BufWriter<fs::File>>,
    sealed: bool,
    #[cfg(target_os = "macos")]
    parent: MacExportParent,
    #[cfg(target_os = "macos")]
    temporary_identity: (u64, u64),
    #[cfg(target_os = "macos")]
    sealed_file: Option<fs::File>,
}

impl ExportFile {
    fn open(output: &Path) -> Result<Self> {
        #[cfg(target_os = "macos")]
        let parent_guard = MacExportParent::open(output)?;
        #[cfg(target_os = "macos")]
        let parent = parent_guard.path.as_path();
        #[cfg(not(target_os = "macos"))]
        let parent = output
            .parent()
            .context("export path requires a file name")?;
        let temporary = temporary_path(parent)?;
        #[cfg(not(target_os = "macos"))]
        let mut options = OpenOptions::new();
        #[cfg(not(target_os = "macos"))]
        {
            options.write(true).create_new(true);
        }
        // Owner-only, as PendingSpool: the export holds the store's analysis
        // and is renamed into place with these permissions.
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(target_os = "macos")]
        let file = parent_guard.create_private(&temporary)?;
        #[cfg(not(target_os = "macos"))]
        let file = options
            .open(&temporary)
            .with_context(|| format!("creating an export beside {}", output.display()))?;
        #[cfg(target_os = "macos")]
        let temporary_identity = MacExportParent::file_id(&file)?;
        #[cfg(target_os = "macos")]
        let output = parent.join(
            output
                .file_name()
                .context("export path requires a file name")?,
        );
        #[cfg(not(target_os = "macos"))]
        let output = output.to_path_buf();
        Ok(Self {
            output,
            temporary: Some(temporary),
            writer: Some(BufWriter::new(file)),
            sealed: false,
            #[cfg(target_os = "macos")]
            parent: parent_guard,
            #[cfg(target_os = "macos")]
            temporary_identity,
            #[cfg(target_os = "macos")]
            sealed_file: None,
        })
    }

    fn writer(&mut self) -> &mut BufWriter<fs::File> {
        self.writer.as_mut().expect("private export has a writer")
    }

    fn finish_writing(&mut self) -> Result<fs::File> {
        self.writer
            .take()
            .context("private export has no writer")?
            .into_inner()
            .map_err(|error| error.into_error().into())
    }

    fn detach_for_sync(&mut self) -> Result<ExportSeal> {
        #[cfg(target_os = "macos")]
        let parent = self.parent.try_clone()?;
        let file = self.finish_writing()?;
        Ok(ExportSeal {
            file: Some(file),
            temporary: self.temporary.take(),
            #[cfg(target_os = "macos")]
            parent,
            #[cfg(target_os = "macos")]
            temporary_identity: self.temporary_identity,
        })
    }

    fn publish(mut self, validate: impl FnOnce() -> bool) -> Result<bool> {
        #[cfg(target_os = "macos")]
        let held_file = if self.sealed {
            self.sealed_file
                .take()
                .context("sealed export has no held file")?
        } else {
            let file = self.finish_writing()?;
            if !self
                .temporary
                .as_deref()
                .is_some_and(crate::capsule::omit_draft_sync)
            {
                file.sync_all()?;
            }
            file
        };
        #[cfg(not(target_os = "macos"))]
        if !self.sealed {
            let file = self.finish_writing()?;
            if !self
                .temporary
                .as_deref()
                .is_some_and(crate::capsule::omit_draft_sync)
            {
                file.sync_all()?;
            }
        }
        let temporary = self
            .temporary
            .as_deref()
            .context("private export has no path")?;
        if !validate() {
            return Ok(false);
        }
        #[cfg(target_os = "macos")]
        {
            self.parent
                .publish(temporary, &self.output, &held_file)
                .with_context(|| format!("publishing export {}", self.output.display()))?;
            self.parent
                .remove_if_identity(temporary, self.temporary_identity)?;
            self.temporary = None;
        }
        #[cfg(not(target_os = "macos"))]
        {
            crate::store::publish_new(temporary, &self.output)
                .with_context(|| format!("publishing export {}", self.output.display()))?;
            let _ = fs::remove_file(temporary);
        }
        sync_directory(self.output.parent().expect("output parent was checked"))?;
        Ok(true)
    }
}

impl Drop for ExportFile {
    fn drop(&mut self) {
        drop(self.writer.take());
        #[cfg(target_os = "macos")]
        {
            drop(self.sealed_file.take());
        }
        if let Some(temporary) = self.temporary.take() {
            #[cfg(target_os = "macos")]
            {
                let _ = self
                    .parent
                    .remove_if_identity(&temporary, self.temporary_identity);
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = fs::remove_file(temporary);
            }
        }
    }
}

/// Owns both cleanup and the original write handle until an early sync has
/// finished. A native result retry can discard the archive during this sync.
pub(super) struct ExportSeal {
    file: Option<fs::File>,
    temporary: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    parent: MacExportParent,
    #[cfg(target_os = "macos")]
    temporary_identity: (u64, u64),
}

impl ExportSeal {
    pub(super) fn sync(&self) -> Result<()> {
        let file = self
            .file
            .as_ref()
            .context("missing private export handle")?;
        if !self
            .temporary
            .as_deref()
            .is_some_and(crate::capsule::omit_draft_sync)
        {
            file.sync_all()?;
        }
        Ok(())
    }
}

impl Drop for ExportSeal {
    fn drop(&mut self) {
        drop(self.file.take());
        if let Some(temporary) = self.temporary.take() {
            #[cfg(target_os = "macos")]
            {
                let _ = self
                    .parent
                    .remove_if_identity(&temporary, self.temporary_identity);
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = fs::remove_file(temporary);
            }
        }
    }
}

pub(super) enum ExportTarget<'a> {
    File(&'a Path),
    Retained,
}

enum ExportSink {
    File(ExportFile),
    Retained(BoundedArchive),
}

impl ExportSink {
    fn write_row(&mut self, result: &SweepResult, text: &FreshText) -> Result<()> {
        match self {
            Self::File(file) => write_fresh_row(file.writer(), result, text),
            Self::Retained(archive) => write_fresh_row(archive, result, text),
        }
    }

    fn write_checked(&mut self, source: Option<(&Path, &str)>, result: &SweepResult) -> Result<()> {
        let (root, binary_id) = source.context("oversized export row is not committed")?;
        let Self::File(file) = self else {
            anyhow::bail!("retained export requires buffered text");
        };
        write_row(file.writer(), root, binary_id, result)
    }

    fn write_pending(&mut self, encoded: &[u8]) -> std::io::Result<()> {
        match self {
            Self::File(file) => file.writer().write_all(encoded),
            Self::Retained(archive) => archive.write_all(encoded),
        }
    }
}

struct ExportEvidence {
    root: PathBuf,
    sweep_directory: PathBuf,
    plan: ExportPlan,
    results: Vec<String>,
    pack_directory: PathBuf,
    function_directory: PathBuf,
    packs: Vec<ExportPackDigest>,
}

/// Such a function can be the one a row of the export stands for, so the rows
/// are read from the store, which chooses between the two.
const LOOSE_ARTIFACTS: &str =
    "the store holds functions of this file that were analyzed one by one";

impl ExportEvidence {
    fn verify(&self, rows: usize) -> Result<()> {
        self.plan.verify(&self.root, &self.sweep_directory)?;
        let (results, index) = self.result_index(rows)?;
        index.verify_export_batches(&results, &self.results)?;
        ensure!(path_absent(&self.function_directory), LOOSE_ARTIFACTS);
        ExportPackDigest::verify_set(&self.packs, &self.pack_directory)
    }

    fn result_index(&self, rows: usize) -> Result<(PathBuf, sweep_results::ResultIndex)> {
        let results = sweep_results::checked_directory(&self.sweep_directory, "results", false)?;
        let index = sweep_results::scan_for_store(&self.root, &results, rows)?;
        Ok((results, index))
    }
}

pub(crate) struct RetainedBulk {
    pub(crate) packs: Vec<RetainedPack>,
    pub(crate) batches: Vec<sweep_results::EncodedBatch>,
    pub(crate) statuses: Vec<SweepResultStatus>,
}

/// Producer evidence and the corresponding private TSV. The caller must
/// match the sealed plan and every bulk digest against the retained members.
pub(crate) struct RetainedExport {
    pub(crate) rows: usize,
    pub(crate) archive: Vec<u8>,
    pub(crate) plan_seal: [u8; SEAL_BYTES],
    pub(crate) packs: Vec<ExportPackDigest>,
    pub(crate) batches: Vec<(String, String)>,
    pub(crate) bulk: Option<RetainedBulk>,
}

enum PendingRow {
    Buffered(Vec<u8>),
    Checked(Box<SweepResult>),
    Spilled(SpilledRow),
}

struct SpilledRow {
    offset: u64,
    bytes: u64,
    sha256: [u8; 32],
}

/// One lazily opened scratch file for a run of out-of-order rows. A short
/// write, damaged row or bound discards the private tee, not the sweep.
struct PendingSpool {
    path: PathBuf,
    file: Option<fs::File>,
    bytes: u64,
    #[cfg(target_os = "macos")]
    parent: MacExportParent,
    #[cfg(target_os = "macos")]
    identity: (u64, u64),
}

impl PendingSpool {
    fn open(output: &Path) -> Result<Self> {
        #[cfg(target_os = "macos")]
        let parent = MacExportParent::open(output)?;
        #[cfg(target_os = "macos")]
        let path = temporary_path(&parent.path)?;
        #[cfg(not(target_os = "macos"))]
        let path = temporary_path(output.parent().context("missing export directory")?)?;
        #[cfg(not(target_os = "macos"))]
        let mut options = OpenOptions::new();
        #[cfg(not(target_os = "macos"))]
        {
            options.read(true).write(true).create_new(true);
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(target_os = "macos")]
        let file = parent.create_private(&path)?;
        #[cfg(not(target_os = "macos"))]
        let file = options.open(&path)?;
        #[cfg(target_os = "macos")]
        let identity = MacExportParent::file_id(&file)?;
        Ok(Self {
            path,
            file: Some(file),
            bytes: 0,
            #[cfg(target_os = "macos")]
            parent,
            #[cfg(target_os = "macos")]
            identity,
        })
    }

    fn append(&mut self, encoded: &[u8]) -> Result<SpilledRow> {
        const MAX_SPOOL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
        let bytes = encoded.len() as u64;
        let end = self
            .bytes
            .checked_add(bytes)
            .context("export spool size overflow")?;
        ensure!(end <= MAX_SPOOL_BYTES, "fresh export spool limit reached");
        let file = self.file.as_mut().expect("open export spool");
        file.seek(SeekFrom::Start(self.bytes))?;
        file.write_all(encoded)?;
        let row = SpilledRow {
            offset: self.bytes,
            bytes,
            sha256: Sha256::digest(encoded).into(),
        };
        self.bytes = end;
        Ok(row)
    }

    fn replay(&mut self, sink: &mut ExportSink, row: &SpilledRow) -> Result<()> {
        let file = self.file.as_mut().expect("open export spool");
        file.seek(SeekFrom::Start(row.offset))?;
        // Only the still-private archive receives bytes before this check
        // finishes. A mismatch discards it before it can be linked.
        let mut verified = Sha256::new();
        let mut buffer = [0; 16 * 1024];
        let mut remaining = row.bytes;
        while remaining != 0 {
            let len = remaining.min(buffer.len() as u64) as usize;
            let chunk = &mut buffer[..len];
            file.read_exact(chunk)?;
            verified.update(&*chunk);
            sink.write_pending(chunk)?;
            remaining -= len as u64;
        }
        let digest: [u8; 32] = verified.finalize().into();
        ensure!(
            digest == row.sha256,
            "fresh export spool row failed SHA-256 verification"
        );
        Ok(())
    }
}

impl Drop for PendingSpool {
    fn drop(&mut self) {
        drop(self.file.take());
        #[cfg(target_os = "macos")]
        {
            let _ = self.parent.remove_if_identity(&self.path, self.identity);
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Staged text may be discarded at any point before all the corresponding
/// results have been committed. Publication uses the regular export barrier.
pub struct StagedPseudocodeExport {
    sink: ExportSink,
    evidence: ExportEvidence,
    bulk: Option<RetainedBulk>,
    pending: BTreeMap<usize, PendingRow>,
    pending_bytes: usize,
    checked_pending: usize,
    spool: Option<PendingSpool>,
    pub(super) next_index: usize,
}

impl StagedPseudocodeExport {
    pub(super) fn open(
        target: ExportTarget<'_>,
        root: &Path,
        sweep_directory: PathBuf,
        plan: ExportPlan,
        pack_directory: PathBuf,
        function_directory: PathBuf,
    ) -> Result<Self> {
        ensure!(path_absent(&function_directory), LOOSE_ARTIFACTS);
        Ok(Self {
            sink: match target {
                ExportTarget::File(output) => ExportSink::File(ExportFile::open(output)?),
                ExportTarget::Retained => ExportSink::Retained(BoundedArchive::default()),
            },
            evidence: ExportEvidence {
                root: root.to_owned(),
                sweep_directory,
                plan,
                results: Vec::new(),
                pack_directory,
                function_directory,
                packs: Vec::new(),
            },
            bulk: None,
            pending: BTreeMap::new(),
            pending_bytes: 0,
            checked_pending: 0,
            spool: None,
            next_index: 0,
        })
    }

    pub(super) fn push(
        &mut self,
        index: usize,
        result: &SweepResult,
        text: FreshText,
        committed: Option<(&Path, &str)>,
    ) -> Result<()> {
        ensure!(
            index >= self.next_index
                && !self.pending.contains_key(&index)
                && matches!(
                    result.status,
                    SweepResultStatus::Complete | SweepResultStatus::Partial
                )
                && Some(text.artifact_id.as_str()) == result.decompilation_artifact_id.as_deref()
                && Some(text.graph_artifact_id.as_str()) == result.graph_artifact_id.as_deref()
                && Some(text.status) == result.decompilation_status
                && text.address == result.address,
            "fresh export row does not match a new pinned result"
        );
        let buffered = text.is_buffered();
        ensure!(
            buffered || committed.is_some() && matches!(&self.sink, ExportSink::File(_)),
            "unbuffered row requires a committed file export"
        );
        if index > self.next_index {
            // Other workers can finish later candidates before the row the
            // writer needs. Keep the existing memory budget for encoded rows.
            // Only a private file export can spill additional bodies.
            // A sweep that analyzes callees before their callers can keep most
            // rows of a large image back until an early one is done: about 60
            // bytes of memory for each, and its row in the scratch file.
            const MAX_PENDING_ROWS: usize = 256;
            const MAX_PENDING_BYTES: usize = 2 * 1024 * 1024;
            const MAX_SPOOLED_ROWS: usize = if cfg!(test) { 400 } else { 1 << 20 };
            const MAX_CHECKED_ROWS: usize = 1 << 14;
            let spill = committed.is_some() && matches!(&self.sink, ExportSink::File(_));
            let row_limit = if spill {
                MAX_SPOOLED_ROWS
            } else {
                MAX_PENDING_ROWS
            };
            ensure!(
                self.pending.len() < row_limit,
                "fresh export row limit reached"
            );
            let pending = if buffered {
                let mut encoded = Vec::new();
                write_fresh_row(&mut encoded, result, &text)?;
                let bytes = self.pending_bytes + encoded.capacity();
                if self.pending.len() < MAX_PENDING_ROWS && bytes <= MAX_PENDING_BYTES {
                    self.pending_bytes = bytes;
                    PendingRow::Buffered(encoded)
                } else {
                    ensure!(spill, "fresh export text limit reached");
                    let ExportSink::File(file) = &self.sink else {
                        unreachable!("only file exports can spill");
                    };
                    if self.spool.is_none() {
                        self.spool = Some(PendingSpool::open(&file.output)?);
                    }
                    let spool = self.spool.as_mut().expect("initialized export spool");
                    PendingRow::Spilled(spool.append(&encoded)?)
                }
            } else {
                // The committed pack owns the text. Bound these heap-backed
                // descriptors separately from the offset-only spool index.
                ensure!(
                    self.checked_pending
                        < if spill {
                            MAX_CHECKED_ROWS
                        } else {
                            MAX_PENDING_ROWS
                        },
                    "fresh export checked row limit reached"
                );
                self.checked_pending += 1;
                PendingRow::Checked(Box::new(result.clone()))
            };
            self.pending.insert(index, pending);
            return Ok(());
        }
        if buffered {
            self.sink.write_row(result, &text)?;
        } else {
            self.sink.write_checked(committed, result)?;
        }
        self.next_index += 1;
        while let Some(pending) = self.pending.remove(&self.next_index) {
            match pending {
                PendingRow::Buffered(encoded) => {
                    self.pending_bytes -= encoded.capacity();
                    self.sink.write_pending(&encoded)?;
                }
                PendingRow::Checked(result) => {
                    self.checked_pending -= 1;
                    self.sink.write_checked(committed, &result)?;
                }
                PendingRow::Spilled(row) => self
                    .spool
                    .as_mut()
                    .context("missing export spool")?
                    .replay(&mut self.sink, &row)?,
            }
            self.next_index += 1;
        }
        if self.pending.is_empty() {
            self.spool = None;
        }
        Ok(())
    }

    /// The final serial group can write its exact TSV rows before the native
    /// result barrier. The private path still cannot be linked until those
    /// results are durable and all stored evidence passes normal validation.
    pub(super) fn stage_final_group(
        archive: &mut Option<Self>,
        rows: &[(usize, SweepResult)],
        fresh: &mut [Option<FreshText>],
    ) -> Result<Option<ExportSeal>> {
        let Some(staged) = archive.as_mut() else {
            return Ok(None);
        };
        if !matches!(&staged.sink, ExportSink::File(_))
            || !staged.pending.is_empty()
            || rows.len() != fresh.len()
            || staged.next_index.checked_add(rows.len())
                != Some(staged.evidence.plan.inventory.candidate_count)
            || !rows
                .iter()
                .zip(fresh.iter())
                .enumerate()
                .all(|(offset, ((index, _), text))| {
                    *index == staged.next_index + offset
                        && text.as_ref().is_some_and(FreshText::is_buffered)
                })
        {
            return Ok(None);
        }
        for ((index, row), text) in rows.iter().zip(fresh) {
            staged.push(
                *index,
                row,
                text.take().context("missing final export row")?,
                None,
            )?;
        }
        let ExportSink::File(file) = &mut staged.sink else {
            unreachable!("early sync requires a private file")
        };
        file.detach_for_sync().map(Some)
    }

    pub(super) fn finish_early_sync(&mut self, mut seal: ExportSeal) {
        let ExportSink::File(file) = &mut self.sink else {
            unreachable!("early sync requires a private file")
        };
        file.temporary = seal.temporary.take();
        #[cfg(target_os = "macos")]
        {
            file.sealed_file = seal.file.take();
        }
        file.sealed = true;
    }

    #[cfg(test)]
    pub(super) fn sealed_privately(&self) -> bool {
        matches!(&self.sink, ExportSink::File(file) if file.sealed)
    }

    pub(super) fn wants_private_bulk(&self) -> bool {
        matches!(&self.sink, ExportSink::Retained(_))
    }

    pub(super) fn record_bulk(
        &mut self,
        packs: Vec<RetainedPack>,
        batches: Vec<sweep_results::EncodedBatch>,
        statuses: Vec<SweepResultStatus>,
    ) {
        debug_assert!(self.bulk.is_none());
        self.bulk = Some(RetainedBulk {
            packs,
            batches,
            statuses,
        });
    }

    pub(crate) fn has_private_bulk(&self) -> bool {
        self.bulk.is_some()
    }

    pub(super) fn record_pack(&mut self, pack: ExportPackDigest) -> Result<()> {
        const MAX_FRESH_PACKS: usize = 1 << 16;
        ensure!(
            self.evidence.packs.len() < MAX_FRESH_PACKS,
            "fresh export pack limit reached"
        );
        self.evidence.packs.push(pack);
        Ok(())
    }

    pub(super) fn record_batch(
        archive: &mut Option<Self>,
        batch: &sweep_results::StagedBatch,
    ) -> Result<()> {
        const MAX_FRESH_BATCHES: usize = 1 << 16;
        if let Some(staged) = archive {
            ensure!(
                staged.evidence.results.len() < MAX_FRESH_BATCHES,
                "fresh export batch limit reached"
            );
            staged.evidence.results.push(batch.name().to_owned());
        }
        Ok(())
    }

    /// Authenticate the sealed plan and the durable files that supply this
    /// archive. A failed check requests the ordinary checked export.
    pub fn publish(self) -> Result<Option<usize>> {
        Ok(self.publish_or_say()?.ok())
    }

    /// [`Self::publish`]: the rows written, or which check failed.
    pub fn publish_or_say(self) -> Result<std::result::Result<usize, String>> {
        let ExportSink::File(file) = self.sink else {
            anyhow::bail!("native export requires a private file");
        };
        let mut failed = String::new();
        let published = file.publish(|| {
            let checked = self.evidence.verify(self.next_index);
            checked
                .map_err(|error| failed = format!("{error:#}"))
                .is_ok()
        })?;
        Ok(if published {
            Ok(self.next_index)
        } else {
            Err(failed)
        })
    }

    /// Collect the same pinned filename and plan evidence used by the file
    /// tee. The capsule builder verifies the exact buffers it will encode.
    pub(crate) fn finish_retained(self) -> Option<RetainedExport> {
        let ExportSink::Retained(archive) = self.sink else {
            return None;
        };
        let batches = if self.bulk.is_some() {
            Vec::new()
        } else {
            let (_, index) = self.evidence.result_index(self.next_index).ok()?;
            index.retained_export_batches(&self.evidence.results).ok()?
        };
        Some(RetainedExport {
            rows: self.next_index,
            archive: archive.into_bytes(),
            plan_seal: self.evidence.plan.seal,
            packs: self.evidence.packs,
            batches,
            bulk: self.bulk,
        })
    }
}

fn path_absent(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

#[derive(Clone)]
pub(super) struct ExportPlan {
    seal: [u8; SEAL_BYTES],
    inventory: InventoryIndex,
}

impl ExportPlan {
    pub(super) fn new((seal, inventory): ([u8; SEAL_BYTES], InventoryIndex)) -> Self {
        Self { seal, inventory }
    }

    fn verify(&self, root: &Path, directory: &Path) -> Result<()> {
        let bytes = read_plan_record(root, &directory.join("manifest.json"))?;
        ensure!(
            bytes.starts_with(&self.seal) && sealed_body(&bytes)?.is_some(),
            "fresh export sweep plan has changed"
        );
        self.inventory.verify_export_candidates(root, directory)
    }
}

/// A newly produced row and its identifying summary. Only small bodies
/// are buffered. A larger body can be read from its committed semantic pin.
pub(super) struct FreshText {
    artifact_id: String,
    graph_artifact_id: String,
    address: u64,
    status: DecompilationStatus,
    coverage: Coverage,
    line_count: usize,
    body: Option<Vec<u8>>,
    library_types: Option<crate::decompile::library_types::TypeCounts>,
    return_value: Option<DroppedReturn>,
}

impl FreshText {
    pub(super) fn capture(artifact: &SavedDecompilation, lines: &[SourceLine]) -> Option<Self> {
        const MAX_FRESH_TEXT_BYTES: usize = 64 * 1024;
        let bytes = lines
            .iter()
            .try_fold(lines.len().saturating_sub(1), |total, line| {
                let total = total.checked_add(line.text.len())?;
                (total <= MAX_FRESH_TEXT_BYTES).then_some(total)
            });
        if lines.len() != artifact.line_count {
            return None;
        }
        let body = bytes.map(|bytes| {
            let mut body = Vec::with_capacity(bytes);
            for (index, line) in lines.iter().enumerate() {
                if index != 0 {
                    body.push(b'\n');
                }
                body.extend_from_slice(line.text.as_bytes());
            }
            body
        });
        Some(Self {
            artifact_id: artifact.artifact_id.clone(),
            graph_artifact_id: artifact.graph_artifact_id.clone(),
            address: artifact.address,
            status: artifact.status,
            coverage: artifact.coverage.clone(),
            line_count: artifact.line_count,
            body,
            library_types: artifact.library_types.as_ref().map(|types| types.counts),
            return_value: dropped_return(artifact.library_types.as_ref()),
        })
    }

    pub(super) fn is_buffered(&self) -> bool {
        self.body.is_some()
    }

    #[cfg(test)]
    pub(super) fn defer_text(&mut self) {
        self.body = None;
    }
}

fn write_sweep(
    writer: &mut impl Write,
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    on_progress: &mut dyn FnMut(ExportProgress),
) -> Result<usize> {
    // Each row's text is read from a batch container.
    let _containers = crate::batch_pack::HeldContainers::new(root, binary_id)?;
    let (directory, manifest) = open_sweep_page_manifest(root, binary_id, sweep_id)?;
    ensure!(
        matches!(
            manifest.discovery.status,
            DiscoveryStatus::Complete | DiscoveryStatus::Partial
        ),
        "cannot export sweep with {:?} discovery",
        manifest.discovery.status
    );
    let count = manifest.candidate_count();
    let results = directory.join("results");
    let index = manifest
        .has_batch_results()
        .then(|| sweep_results::scan_for_store(root, &results, count))
        .transpose()?;
    let mut previous = None;
    for offset in (0..count).step_by(MAX_SWEEP_PAGE_ENTRIES) {
        let end = (offset + MAX_SWEEP_PAGE_ENTRIES).min(count);
        let entries = read_sweep_entries(
            root,
            &directory,
            &manifest,
            &results,
            offset..end,
            index.as_ref(),
        )?;
        for entry in entries {
            let address = entry.candidate.address;
            ensure!(
                previous.is_none_or(|prior| prior < address),
                "sweep addresses are not unique and ordered at {address:#x}"
            );
            previous = Some(address);
            let result = entry
                .result
                .with_context(|| format!("sweep result at {address:#x} is still pending"))?;
            write_row(writer, root, binary_id, &result)
                .with_context(|| format!("exporting candidate {address:#x}"))?;
        }
        on_progress(ExportProgress {
            written: end,
            candidate_count: count,
        });
    }
    crate::io_stats::flush("sweep_export", count);
    Ok(count)
}

#[derive(Serialize)]
struct RowDetails<'a> {
    sweep_status: SweepResultStatus,
    graph_artifact_id: Option<&'a str>,
    #[serde(flatten)]
    text: Option<TextDetails<'a>>,
}

#[derive(Serialize)]
struct TextDetails<'a> {
    status: DecompilationStatus,
    // Match the coverage object exposed by MCP's JSON value serialization.
    coverage: serde_json::Value,
    line_count: usize,
    decompilation_artifact_id: &'a str,
    /// Counts of the library types the text prints (`decompile::library_types`).
    #[serde(skip_serializing_if = "Option::is_none")]
    library_types: Option<crate::decompile::library_types::TypeCounts>,
    /// The result the return-types layer dropped because every caller in the
    /// image ignores it (`return_uses`): the row says the value is missing
    /// from the text, and why.
    #[serde(skip_serializing_if = "Option::is_none")]
    return_value: Option<DroppedReturn>,
}

/// The return-types layer's `void`, with the call sites that ignore the
/// result.
#[derive(Clone, Serialize)]
struct DroppedReturn {
    #[serde(rename = "type")]
    ty: String,
    source: String,
    dropped: bool,
    via: Vec<String>,
    note: String,
}

fn dropped_return(
    types: Option<&crate::decompile::library_types::LibraryTypes>,
) -> Option<DroppedReturn> {
    let returns = types?.returns.as_ref()?;
    (returns.source == "callers").then(|| DroppedReturn {
        ty: returns.ty.clone(),
        source: returns.source.clone(),
        dropped: true,
        via: returns.via.clone(),
        note: "every call in the image overwrites the result registers before reading them"
            .to_owned(),
    })
}

fn write_row(
    writer: &mut impl Write,
    root: &Path,
    binary_id: &str,
    result: &SweepResult,
) -> Result<()> {
    write_verified_row(writer, result, |pin, visit| {
        visit_pseudocode_lines(
            root,
            binary_id,
            result.address,
            pin,
            result.graph_artifact_id.as_deref(),
            visit,
        )
    })
}

pub(crate) fn write_capsule_row(
    writer: &mut impl Write,
    binary_id: &str,
    result: &SweepResult,
    located: Option<&crate::batch_pack::Located>,
) -> Result<()> {
    write_verified_row(writer, result, |pin, visit| {
        crate::decomp_store::visit_capsule_lines(
            located.context("capsule is missing a pinned semantic pack")?,
            binary_id,
            result.address,
            pin,
            result.graph_artifact_id.as_deref(),
            visit,
        )
    })
}

fn write_verified_row<'a>(
    writer: &mut impl Write,
    result: &'a SweepResult,
    load: impl FnOnce(&'a str, &mut dyn FnMut(&str) -> Result<()>) -> Result<SavedDecompilation>,
) -> Result<()> {
    write_row_fields(writer, result, |writer, pin| {
        let mut encoded = EncoderWriter::new(writer, &STANDARD);
        let mut first = true;
        let artifact = load(pin, &mut |line| {
            if !first {
                encoded.write_all(b"\n")?;
            }
            first = false;
            encoded.write_all(line.as_bytes())?;
            Ok(())
        })?;
        encoded.finish()?;
        Ok(TextDetails {
            status: artifact.status,
            coverage: serde_json::to_value(&artifact.coverage)?,
            line_count: artifact.line_count,
            decompilation_artifact_id: pin,
            library_types: artifact.library_types.as_ref().map(|types| types.counts),
            return_value: dropped_return(artifact.library_types.as_ref()),
        })
    })
}

fn write_fresh_row(writer: &mut impl Write, result: &SweepResult, text: &FreshText) -> Result<()> {
    write_row_fields(writer, result, |writer, pin| {
        let mut encoded = EncoderWriter::new(writer, &STANDARD);
        encoded.write_all(
            text.body
                .as_deref()
                .context("missing buffered export text")?,
        )?;
        encoded.finish()?;
        Ok(TextDetails {
            status: text.status,
            coverage: serde_json::to_value(&text.coverage)?,
            line_count: text.line_count,
            decompilation_artifact_id: pin,
            library_types: text.library_types,
            return_value: text.return_value.clone(),
        })
    })
}

fn write_row_fields<'a, W: Write>(
    writer: &mut W,
    result: &'a SweepResult,
    render: impl FnOnce(&mut W, &'a str) -> Result<TextDetails<'a>>,
) -> Result<()> {
    let status = result.status.suffix();
    write!(writer, "{:#x}\t{status}\t", result.address)?;
    let text = result
        .decompilation_artifact_id
        .as_deref()
        .map(|pin| render(writer, pin))
        .transpose()?;
    writer.write_all(b"\t")?;
    serde_json::to_writer(
        &mut *writer,
        &RowDetails {
            sweep_status: result.status,
            graph_artifact_id: result.graph_artifact_id.as_deref(),
            text,
        },
    )?;
    writeln!(writer)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strings::fixtures::Scratch;

    #[test]
    fn fresh_text_capture_keeps_a_checked_pin_over_the_body_limit() {
        let artifact = SavedDecompilation {
            binary_id: "a".repeat(64),
            address: 0x1000,
            artifact_id: "b".repeat(64),
            graph_artifact_id: "c".repeat(64),
            store_version: 1,
            analyzer_version: String::new(),
            schema_version: 1,
            ir_schema_version: 1,
            ssa_schema_version: 1,
            status: DecompilationStatus::Complete,
            ir_status: crate::analysis::AnalysisStatus::Complete,
            ssa_status: crate::ssa::SsaStatus::Complete,
            boundary_confidence: crate::analysis::BoundaryConfidence::Verified,
            coverage: Coverage::default(),
            line_count: 2,
            unknown_count: 0,
            omitted_unknowns: 0,
            confidence: None,
            go_recovery_available: false,
            macho_cleanup_available: false,
            library_types: None,
        };
        let make_line = |text| SourceLine {
            text,
            source: None,
            call_sites: Vec::new(),
            stack_accesses: Vec::new(),
            tokens: Vec::new(),
        };
        let mut lines = [make_line("x".repeat(64 * 1024 - 2)), make_line("y".into())];
        let captured = FreshText::capture(&artifact, &lines).expect("body at the limit");
        let body = captured.body.expect("body at the limit stays buffered");
        assert_eq!(body.len(), 64 * 1024);
        assert_eq!(&body[body.len() - 2..], b"\ny");

        lines[1].text.push('z');
        let captured = FreshText::capture(&artifact, &lines).expect("oversized row keeps its pin");
        assert!(!captured.is_buffered());
        assert_eq!(captured.address, artifact.address);
        assert_eq!(captured.artifact_id, artifact.artifact_id);
        assert_eq!(captured.graph_artifact_id, artifact.graph_artifact_id);
        assert_eq!(captured.status, artifact.status);
        assert_eq!(captured.line_count, artifact.line_count);
    }

    #[test]
    fn spool_replays_rows_in_requested_order_and_cleans_up() -> Result<()> {
        let scratch = Scratch::new("export-spool-order");
        let output = scratch.0.join("export.tsv");
        let mut spool = PendingSpool::open(&output)?;
        let path = spool.path.clone();
        let second = spool.append(b"second\n")?;
        let first = spool.append(b"first\n")?;
        let mut sink = ExportSink::File(ExportFile::open(&output)?);
        spool.replay(&mut sink, &first)?;
        spool.replay(&mut sink, &second)?;
        drop(spool);
        assert!(!path.try_exists()?);
        assert!(!output.try_exists()?);
        let ExportSink::File(file) = sink else {
            unreachable!()
        };
        assert!(file.publish(|| true)?);
        assert_eq!(fs::read(output)?, b"first\nsecond\n");
        Ok(())
    }

    /// The export's temporary file, later renamed into place, is owner-only
    /// as the spool is.
    #[cfg(unix)]
    #[test]
    fn export_temporary_is_owner_only() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let scratch = Scratch::new("export-mode");
        let output = scratch.0.join("export.tsv");
        let file = ExportFile::open(&output)?;
        let temporary = file.temporary.clone().unwrap();
        let mode = fs::metadata(&temporary)?.permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
        Ok(())
    }

    #[test]
    fn spool_rejects_changed_row_bytes() -> Result<()> {
        let scratch = Scratch::new("export-spool-integrity");
        let output = scratch.0.join("export.tsv");
        let mut spool = PendingSpool::open(&output)?;
        let row = spool.append(b"row\n")?;
        let file = spool.file.as_mut().unwrap();
        file.seek(SeekFrom::Start(row.offset))?;
        file.write_all(b"new\n")?;
        let mut sink = ExportSink::File(ExportFile::open(&output)?);
        let error = spool.replay(&mut sink, &row).unwrap_err();
        assert!(error.to_string().contains("failed SHA-256 verification"));
        drop(sink);
        assert!(!output.try_exists()?);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn export_and_spool_reject_inherited_read_acl_before_writing() -> Result<()> {
        use std::process::Command;

        let scratch = Scratch::new("export-acl-inherit");
        let output = scratch.0.join("export.tsv");
        let changed = Command::new("chmod")
            .arg("+a")
            .arg("_www allow read,file_inherit")
            .arg(&scratch.0)
            .output()?;
        ensure!(
            changed.status.success(),
            "{}",
            String::from_utf8_lossy(&changed.stderr)
        );
        assert!(ExportFile::open(&output).is_err());
        assert!(PendingSpool::open(&output).is_err());
        assert_eq!(fs::read_dir(&scratch.0)?.count(), 0);
        Ok(())
    }

    #[test]
    fn a_dropped_return_reaches_the_sweep_row() {
        use crate::decompile::library_types::{LibraryTypes, TypedName};
        let returns = |source: &str| TypedName {
            name: "return".to_owned(),
            kind: "return".to_owned(),
            ty: "void".to_owned(),
            c_type: "void".to_owned(),
            source: source.to_owned(),
            via: vec!["0x1000".to_owned()],
            role: "test".to_owned(),
        };
        let types = LibraryTypes {
            basis: "inferred".to_owned(),
            returns: Some(returns("callers")),
            ..LibraryTypes::default()
        };
        let row = dropped_return(Some(&types)).expect("the dropped return");
        assert_eq!(row.ty, "void");
        assert_eq!(row.source, "callers");
        assert!(row.dropped);
        assert_eq!(row.via, ["0x1000"]);
        // A fresh sweep row carries it in the JSON details it writes.
        let result = SweepResult {
            address: 0x1000,
            status: SweepResultStatus::Partial,
            graph_status: None,
            graph_artifact_id: Some("c".repeat(64)),
            decompilation_status: Some(DecompilationStatus::Partial),
            decompilation_artifact_id: Some("b".repeat(64)),
            error: None,
            assumptions: None,
        };
        let text = FreshText {
            artifact_id: "b".repeat(64),
            graph_artifact_id: "c".repeat(64),
            address: 0x1000,
            status: DecompilationStatus::Partial,
            coverage: Coverage::default(),
            line_count: 1,
            body: Some(b"void sub_1000() {}".to_vec()),
            library_types: None,
            return_value: dropped_return(Some(&types)),
        };
        let mut written = Vec::new();
        write_fresh_row(&mut written, &result, &text).expect("the fresh row");
        let written = String::from_utf8(written).expect("UTF-8 row");
        assert!(written.contains("\"return_value\""), "{written}");
        assert!(written.contains("\"dropped\":true"), "{written}");
        assert!(written.contains("\"via\":[\"0x1000\"]"), "{written}");
        // A return type another layer printed is no dropped result.
        let types = LibraryTypes {
            basis: "inferred".to_owned(),
            returns: Some(returns("built_in_table")),
            ..LibraryTypes::default()
        };
        assert!(dropped_return(Some(&types)).is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn export_rejects_parent_rebinding_before_publication() -> Result<()> {
        let scratch = Scratch::new("export-parent-rebinding");
        let original = scratch.0.join("original");
        let moved = scratch.0.join("moved");
        fs::create_dir(&original)?;
        let output = original.join("export.tsv");
        let mut export = ExportFile::open(&output)?;
        export.writer().write_all(b"private analysis")?;
        fs::rename(&original, &moved)?;
        fs::create_dir(&original)?;
        assert!(export.publish(|| true).is_err());
        assert_eq!(fs::read_dir(&original)?.count(), 0);
        assert_eq!(fs::read_dir(&moved)?.count(), 0);
        Ok(())
    }
}
