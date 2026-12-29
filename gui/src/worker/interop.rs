// theme-lint: 0
//! Interop, debug info and signature calls on a tab's engine.
//!
//! [`write`] stages the chosen file beside the open binary (or reads it
//! inline when the engine is an attached session's), runs the write and
//! reads its reply into a [`Report`]. [`export`] pages an export and writes
//! it to the chosen file. Both run on a [`crate::remote::Remote`] thread.

use std::path::Path;

use super::{Worker, check_next_offset};
use crate::import_stage::{self, StagedBeside};
use crate::mcp::interop::{self, Export, ExportPage, Input, Report, Write};

/// Most pages one export reads (1 MiB each).
const MAX_EXPORT_PAGES: usize = 1024;

/// A write to run.
#[derive(Clone, Debug, PartialEq)]
pub struct WriteJob {
    pub write: Write,
    pub binary_id: String,
    /// The chosen file (none for library signatures).
    pub file: Option<std::path::PathBuf>,
    /// The engine's import root, when it is this window's own engine.
    pub import_root: Option<std::path::PathBuf>,
    /// Repeat a refused write with the engine's override.
    pub anyway: bool,
}

/// Run `job` on `worker`'s engine.
pub fn write(
    worker: &Worker,
    job: &WriteJob,
    current: &dyn Fn() -> bool,
) -> Result<Report, String> {
    let mut items = None;
    // Held until the call is over: the engine reads the copy.
    let mut staged: Option<StagedBeside> = None;
    let input = match (job.write, &job.file) {
        (Write::Signatures, _) => Input::Nothing,
        (_, None) => return Err("No file was chosen.".to_owned()),
        (Write::Annotations, Some(file)) => {
            let bytes = import_stage::read_input(file, interop::MAX_DOCUMENT)
                .map_err(|error| cannot_read(file, &error))?;
            let (document, entries) = interop::read_document(&bytes)?;
            items = Some(entries);
            Input::Document(document)
        }
        (write, Some(file)) => match &job.import_root {
            Some(root) => {
                let copy = StagedBeside::new(root, file, current)
                    .map_err(|error| cannot_read(file, &error))?;
                let name = copy.name().to_owned();
                staged = Some(copy);
                Input::Staged(name)
            }
            None if write == Write::Interop => {
                let bytes = import_stage::read_input(file, interop::MAX_INLINE_TEXT)
                    .map_err(|error| cannot_read(file, &error))?;
                Input::Text(
                    String::from_utf8(bytes)
                        .map_err(|_| "The file is not text (UTF-8).".to_owned())?,
                )
            }
            None => {
                return Err(
                    "An attached session's engine reads files only from its own import folder: \
                     open the binary in its own tab to load a debug file."
                        .to_owned(),
                );
            }
        },
    };
    let arguments = interop::arguments(job.write, &job.binary_id, &input, job.anyway);
    let worker = worker.for_write();
    let reply = worker.call(job.write.tool(), arguments, current);
    drop(staged);
    let mut report = Report::parse(job.write, &reply?, items);
    if job.write == Write::DebugInfo && report.outcome.wrote() {
        match debug_names(&worker, &job.binary_id, current) {
            Ok(names) => report.names = names,
            Err(message) => report.detail.push(format!(
                "The function names it declares were not read ({message})"
            )),
        }
    }
    Ok(report)
}

/// The function names the debug files loaded for `binary_id` declare.
fn debug_names(
    worker: &Worker,
    binary_id: &str,
    current: &dyn Fn() -> bool,
) -> Result<Vec<interop::DebugName>, String> {
    let mut names = Vec::new();
    let mut offset = 0;
    for _ in 0..MAX_EXPORT_PAGES {
        let reply = worker.call(
            "types",
            interop::signature_arguments(binary_id, offset),
            current,
        )?;
        let (page, next) = interop::debug_names(&reply);
        names.extend(page);
        match next {
            Some(next) if next > offset => offset = next,
            _ => return Ok(names),
        }
    }
    Ok(names)
}

/// Page `export` of `binary_id` and write it to `destination`. Returns the
/// line for the flash and the Log.
pub fn export(
    worker: &Worker,
    binary_id: &str,
    export: Export,
    destination: &Path,
    current: &dyn Fn() -> bool,
) -> Result<String, String> {
    let mut pages: Vec<ExportPage> = Vec::new();
    let worker = worker.for_write();
    let mut offset = 0;
    let mut revision = None;
    loop {
        if pages.len() >= MAX_EXPORT_PAGES {
            return Err(format!(
                "The export is longer than {MAX_EXPORT_PAGES} pages; nothing was written."
            ));
        }
        let reply = worker.call(
            export.tool(),
            export.arguments(binary_id, offset, revision),
            current,
        )?;
        let page = ExportPage::parse(export, &reply)?;
        revision = revision.or(page.revision);
        let next = page.next_offset;
        check_next_offset(offset, next)?;
        pages.push(page);
        match next {
            Some(next) => offset = next,
            None => break,
        }
    }
    let bytes = export.join(&pages)?;
    if !current() {
        return Err("Request superseded".to_owned());
    }
    write_file(destination, &bytes)
        .map_err(|error| format!("{} could not be written ({error}).", destination.display()))?;
    Ok(export.line(&pages, &file_name(destination)))
}

/// Write `bytes` to `destination` whole or not at all: a new file beside it,
/// then renamed over it.
fn write_file(destination: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_from(destination, &mut { bytes }, &|| true)
}

/// Write all of `from` to `destination` as [`write_file`] does, unless the
/// request was cancelled (`current` is false) before the file is in place.
pub(super) fn write_from(
    destination: &Path,
    from: &mut dyn std::io::Read,
    current: &dyn Fn() -> bool,
) -> std::io::Result<()> {
    let folder = destination
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut builder = tempfile::Builder::new();
    builder.prefix(".zword-export-").suffix(".tmp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Subject to the umask, as any new document is.
        builder.permissions(std::fs::Permissions::from_mode(0o666));
    }
    let mut file = builder.tempfile_in(folder)?;
    std::io::copy(from, &mut file)?;
    file.as_file().sync_all()?;
    if !current() {
        return Err(std::io::ErrorKind::Interrupted.into());
    }
    file.persist(destination).map_err(|error| error.error)?;
    Ok(())
}

/// The file's name, for notices.
pub fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

fn cannot_read(file: &Path, error: &std::io::Error) -> String {
    format!("{} could not be read ({error}).", file_name(file))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn exports_replace_the_file_whole() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("ls.py");
        fs::write(&path, b"old").unwrap();
        write_file(&path, b"new text").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new text");
        // Only the file itself: no temporary file is left beside it.
        assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o600, 0o600);
            assert_eq!(mode & 0o022, 0, "the umask applies");
        }
        assert!(write_file(&folder.path().join("missing/ls.py"), b"x").is_err());
    }

    #[test]
    fn writes_without_a_file_or_root_say_why() {
        let (worker, _events) = Worker::new(|| {});
        let job = WriteJob {
            write: Write::DebugInfo,
            binary_id: "a".repeat(64),
            file: None,
            import_root: None,
            anyway: false,
        };
        assert_eq!(
            write(&worker, &job, &|| true).unwrap_err(),
            "No file was chosen."
        );
        let folder = tempfile::tempdir().unwrap();
        let pdb = folder.path().join("t64.pdb");
        fs::write(&pdb, b"Microsoft C/C++ MSF 7.00").unwrap();
        let attached = WriteJob {
            file: Some(pdb),
            ..job.clone()
        };
        assert!(
            write(&worker, &attached, &|| true)
                .unwrap_err()
                .starts_with("An attached session's engine")
        );
        // No engine: the staged copy is made, the call fails, the copy goes.
        let root = folder.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("input"), b"binary").unwrap();
        let own = WriteJob {
            import_root: Some(root.clone()),
            ..attached
        };
        assert!(
            write(&worker, &own, &|| true)
                .unwrap_err()
                .contains("not running")
        );
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        // A document that is not JSON never reaches the engine.
        let json = folder.path().join("ls.json");
        fs::write(&json, b"{ not json").unwrap();
        let document = WriteJob {
            write: Write::Annotations,
            file: Some(json),
            import_root: None,
            ..own
        };
        assert!(
            write(&worker, &document, &|| true)
                .unwrap_err()
                .starts_with("The file is not JSON")
        );
    }
}
