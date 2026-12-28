//! Arguments and handlers of the CLI's annotation commands: `annotate`,
//! `annotations`, `annotations-export` and `annotations-import`. The target
//! (binary ID or path, store) is the CLI's one-call target.

use std::{fs, io::Read, path::PathBuf};

#[cfg(any(target_os = "macos", windows))]
use std::{
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(target_os = "macos")]
use std::{
    io::ErrorKind,
    os::fd::AsRawFd,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};

#[cfg(windows)]
use anyhow::bail;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

use super::{
    MAX_REVISION_BYTES, MAX_TREE_BYTES, Source,
    tools::{self, Listing, Writer},
};
use crate::onecall::{Detail, Session};
#[cfg(windows)]
use crate::windows_path_trust::windows_profile;
#[cfg(target_os = "macos")]
use crate::{
    macos_path_trust::{self, ObjectKind},
    store,
};

/// Who writes, shared by `annotate` and `annotations-import`.
#[derive(clap::Args, Debug, Clone)]
pub struct WriterArgs {
    /// user (default for the CLI) or agent: who states these annotations.
    #[arg(long, default_value = "user", value_parser = ["user", "agent"])]
    pub by: String,
    /// Optional label of the writer, kept with each entry.
    #[arg(long)]
    pub author: Option<String>,
    /// Apply only if the set is still at this revision.
    #[arg(long)]
    pub expected_revision: Option<u64>,
}

impl WriterArgs {
    /// Who writes, as the shared annotation tools take it.
    pub fn writer(&self) -> Result<Writer> {
        Ok(Writer {
            by: self.by.parse::<Source>()?,
            author: self.author.clone(),
            expected_revision: self.expected_revision,
        })
    }
}

/// One edit from flags, or a batch from `--edits`.
#[derive(clap::Args, Debug, Clone)]
pub struct AnnotateArgs {
    /// A JSON array of edits (or one edit object), or @FILE to read it from a
    /// file. Each edit: {"kind": ..., "address": ..., "variable": ...,
    /// "key": ..., "value": ..., "op": "set" | "remove"}.
    #[arg(long, conflicts_with_all = ["kind", "address", "variable", "key", "value", "remove"])]
    pub edits: Option<String>,
    /// function_name, function_comment, address_comment, global_name,
    /// variable_name, note, or tag.
    #[arg(long)]
    pub kind: Option<String>,
    /// The address (hex); for variable_name, the function.
    #[arg(long)]
    pub address: Option<String>,
    /// variable_name: the identifier the pseudocode prints, as v3.
    #[arg(long)]
    pub variable: Option<String>,
    /// note and tag: the key.
    #[arg(long)]
    pub key: Option<String>,
    /// The name or text.
    #[arg(long)]
    pub value: Option<String>,
    /// Remove the entry instead of setting it.
    #[arg(long)]
    pub remove: bool,
    #[command(flatten)]
    pub writer: WriterArgs,
}

fn read_bounded(path: &str) -> Result<Vec<u8>> {
    let file = fs::File::open(path).with_context(|| format!("opening {path}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_TREE_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_TREE_BYTES,
        "{path} exceeds {MAX_TREE_BYTES} bytes"
    );
    Ok(bytes)
}

/// Arguments for `auto-name`: offline naming suggestions plus an evidence
/// bundle for refining names with an agent, applied through `annotate`.
#[derive(clap::Args, Debug, Clone)]
pub struct AutoNameArgs {
    /// How many functions to examine (1 to 256).
    #[arg(long, default_value_t = super::auto_name::DEFAULT_FUNCTIONS)]
    pub limit: usize,
    /// Apply the resulting edits (offline suggestions, or --edits) with annotate.
    #[arg(long)]
    pub apply: bool,
    /// A JSON array of edits (or @FILE) from an agent refining the names,
    /// applied instead of the offline suggestions when --apply is set.
    #[arg(long)]
    pub edits: Option<String>,
    #[command(flatten)]
    pub writer: WriterArgs,
}

pub fn auto_name(session: &Session<'_>, args: &AutoNameArgs) -> Result<Value> {
    let edits = match &args.edits {
        Some(text) => {
            let bytes = match text.strip_prefix('@') {
                Some(path) => read_bounded(path)?,
                None => text.as_bytes().to_vec(),
            };
            match serde_json::from_slice::<Value>(&bytes).context("--edits is not JSON")? {
                Value::Array(items) => Some(items),
                item @ Value::Object(_) => Some(vec![item]),
                _ => anyhow::bail!("--edits is a JSON array of edit objects"),
            }
        }
        None => None,
    };
    let options = super::auto_name::Options {
        limit: args.limit,
        apply: args.apply,
        edits,
    };
    super::auto_name::run(session, &options, &args.writer.writer()?)
}

pub fn annotate(session: &Session<'_>, args: &AnnotateArgs) -> Result<Value> {
    let items = match &args.edits {
        Some(text) => {
            let bytes = match text.strip_prefix('@') {
                Some(path) => read_bounded(path)?,
                None => text.as_bytes().to_vec(),
            };
            match serde_json::from_slice::<Value>(&bytes).context("--edits is not JSON")? {
                Value::Array(items) => items,
                item @ Value::Object(_) => vec![item],
                _ => anyhow::bail!("--edits is a JSON array of edit objects"),
            }
        }
        None => {
            let mut item = json!({
                "op": if args.remove { "remove" } else { "set" },
                "kind": args.kind.clone().context("give --kind, or --edits")?,
            });
            for (name, value) in [
                ("address", &args.address),
                ("variable", &args.variable),
                ("key", &args.key),
                ("value", &args.value),
            ] {
                if let Some(value) = value {
                    item[name] = json!(value);
                }
            }
            vec![item]
        }
    };
    tools::annotate(session, &items, &args.writer.writer()?)
}

#[derive(clap::Args, Debug, Clone)]
pub struct ListArgs {
    /// Only this kind.
    #[arg(long)]
    pub kind: Option<String>,
    /// Text the key or value must contain, in any case.
    #[arg(long)]
    pub query: Option<String>,
    /// Only the entries of this address (hex).
    #[arg(long)]
    pub address: Option<String>,
    /// Only the entry with this key.
    #[arg(long)]
    pub key: Option<String>,
    /// Only entries whose key starts with this text (case-sensitive), such
    /// as `bookmark.`.
    #[arg(long)]
    pub key_prefix: Option<String>,
    /// The history of one entry (with --kind and --address or --key).
    #[arg(long)]
    pub history: bool,
    /// History: continue below this revision.
    #[arg(long)]
    pub before: Option<u64>,
    #[arg(long, default_value_t = 0)]
    pub offset: usize,
    /// Entries per page, from 1 to 256.
    #[arg(long, default_value_t = tools::DEFAULT_LIST)]
    pub limit: usize,
    /// Return long values whole.
    #[arg(long)]
    pub full: bool,
}

pub fn list(session: &Session<'_>, args: &ListArgs) -> Result<Value> {
    tools::list(
        session.root,
        session.binary_id,
        &Listing {
            kind: args.kind.clone(),
            query: args.query.clone(),
            address: args.address.clone(),
            key: args.key.clone(),
            key_prefix: args.key_prefix.clone(),
            history: args.history,
            before: args.before,
            offset: args.offset,
            limit: args.limit,
            detail: if args.full {
                Detail::Full
            } else {
                Detail::Brief
            },
        },
    )
}

#[derive(clap::Args, Debug, Clone)]
pub struct ExportArgs {
    /// Write the document to this file instead of printing it.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

pub fn export(session: &Session<'_>, args: &ExportArgs) -> Result<Value> {
    let Some(path) = &args.out else {
        return tools::export(session.root, session.binary_id, 0, usize::MAX, None);
    };
    #[cfg(target_os = "macos")]
    let (revision, entry_count, bytes) = export_private_macos(session, path)?;
    #[cfg(windows)]
    let (revision, entry_count, bytes) = export_private_windows(session, path)?;
    #[cfg(all(not(target_os = "macos"), not(windows)))]
    let (revision, entry_count, bytes) = {
        let file = fs::File::create(path).with_context(|| format!("writing {}", path.display()))?;
        tools::export_to(session.root, session.binary_id, file)
            .with_context(|| format!("writing {}", path.display()))?
    };
    Ok(json!({
        "status": "complete",
        "binary_id": session.binary_id,
        "revision": revision,
        "entry_count": entry_count,
        "path": path,
        "bytes": bytes,
    }))
}

#[cfg(windows)]
fn export_private_windows(session: &Session<'_>, path: &Path) -> Result<(u64, usize, u64)> {
    let file_name = path
        .file_name()
        .context("annotation export path names no file")?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() && parent != Path::new(".") => {
            parent.to_path_buf()
        }
        _ => std::env::current_dir()?,
    };
    let (original_parent, original_pin) = windows_profile::preflight_output_directory(&parent)
        .context("annotation export directory is not trusted before canonicalization")?;
    let canonical_parent = original_parent.canonicalize()?;
    let parent_pin = windows_profile::OutputDirectoryPin::new(&canonical_parent)
        .context("annotation export directory is not owner-controlled")?;
    let output = parent_pin.path().join(file_name);
    match fs::symlink_metadata(&output) {
        Ok(_) => bail!(
            "{} already exists; choose a new annotation export path",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspecting annotation export path"),
    }
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let staged = parent_pin.path().join(format!(
        ".zword-annotations-export-{}-{nanos}-{}.tmp",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    original_pin.verify()?;
    parent_pin.verify()?;
    let mut file = windows_profile::create_private_generated_file(&staged)
        .with_context(|| format!("staging annotation export {}", path.display()))?;
    let result = (|| -> Result<(u64, usize, u64)> {
        let exported = tools::export_to(session.root, session.binary_id, &mut file)?;
        file.sync_all()?;
        windows_profile::verify_private_file(&file)?;
        ensure!(
            file.metadata()?.len() == exported.2,
            "annotation export staging length changed"
        );
        original_pin.verify()?;
        parent_pin.verify()?;
        fs::hard_link(&staged, &output)?;
        original_pin.verify()?;
        parent_pin.verify()?;
        let published = fs::File::open(&output)?;
        windows_profile::verify_private_file(&published)?;
        ensure!(
            published.metadata()?.len() == exported.2,
            "published annotation export length changed"
        );
        Ok(exported)
    })();
    drop(file);
    let _ = fs::remove_file(&staged);
    result.with_context(|| format!("writing {}", path.display()))
}

#[cfg(target_os = "macos")]
fn export_private_macos(session: &Session<'_>, path: &Path) -> Result<(u64, usize, u64)> {
    macos_path_trust::admit_original_path(path, ObjectKind::ConfidentialFile, true)
        .with_context(|| macos_path_trust::refusal("annotation export file", path))?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    macos_path_trust::admit_original_path(parent, ObjectKind::ContainerForConfidentialFile, false)
        .with_context(|| macos_path_trust::refusal("annotation export directory", parent))?;
    let held = macos_path_trust::admit_open_path(parent, ObjectKind::ContainerForConfidentialFile)
        .with_context(|| macos_path_trust::refusal("annotation export directory", parent))?;
    let parent_metadata = held.metadata()?;
    ensure!(
        parent_metadata.uid() == super::annotation_euid() && parent_metadata.mode() & 0o022 == 0,
        "annotation export directory is writable by another user"
    );
    match macos_path_trust::admit_open_path(path, ObjectKind::ConfidentialFile) {
        Ok(existing) => super::private_annotation_file(&existing)?,
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error)
                .with_context(|| macos_path_trust::refusal("existing annotation export", path));
        }
    }
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let staged = parent.join(format!(
        ".zword-annotations-export-{}-{nanos}-{}.tmp",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = store::private_file_options();
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = options
        .open(&staged)
        .with_context(|| format!("staging annotation export {}", path.display()))?;
    let result = (|| -> Result<(u64, usize, u64)> {
        super::private_annotation_file(&file)?;
        let output = tools::export_to(session.root, session.binary_id, &mut file)?;
        file.sync_all()?;
        super::private_annotation_file(&file)?;
        let written = file.metadata()?;
        let named = fs::symlink_metadata(&staged)?;
        ensure!(
            named.is_file()
                && !named.file_type().is_symlink()
                && named.dev() == written.dev()
                && named.ino() == written.ino()
                && written.len() == output.2,
            "annotation export staging file changed"
        );
        macos_path_trust::admit_fd(held.as_raw_fd(), ObjectKind::ContainerForConfidentialFile)
            .with_context(|| macos_path_trust::refusal("annotation export directory", parent))?;
        let current_parent = fs::symlink_metadata(parent)?;
        ensure!(
            current_parent.is_dir()
                && !current_parent.file_type().is_symlink()
                && current_parent.dev() == parent_metadata.dev()
                && current_parent.ino() == parent_metadata.ino(),
            "annotation export directory changed before publication"
        );
        fs::rename(&staged, path)?;
        let published = macos_path_trust::admit_open_path(path, ObjectKind::ConfidentialFile)
            .with_context(|| macos_path_trust::refusal("published annotation export", path))?;
        super::private_annotation_file(&published)?;
        let final_metadata = published.metadata()?;
        ensure!(
            final_metadata.dev() == written.dev()
                && final_metadata.ino() == written.ino()
                && final_metadata.len() == output.2,
            "published annotation export is not the staged file"
        );
        store::sync_directory(parent)?;
        Ok(output)
    })();
    drop(file);
    let _ = fs::remove_file(&staged);
    result.with_context(|| format!("writing {}", path.display()))
}

#[cfg(all(test, windows))]
mod private_windows_export_tests {
    use super::*;
    use crate::strings::{fixtures, import_fixture};

    fn grant(path: &Path, rights: &str) -> Result<()> {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .arg("/grant")
            .arg(format!("*S-1-1-0:(OI)(CI)({rights})"))
            .output()?;
        ensure!(
            output.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[test]
    fn export_protects_file_before_payload_and_refuses_unsafe_parent() -> Result<()> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let parent = PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?).join(
            format!("zword-annotations-export-{}-{nanos}", std::process::id()),
        );
        fs::create_dir(&parent)?;
        grant(&parent, "R")?;
        let store = parent.join("store");
        fs::create_dir(&store)?;
        windows_profile::admit_or_protect_empty_confidential_directory(&store)?;
        let binary_id = import_fixture(&store, &fixtures::elf64());
        let open = || unreachable!();
        let session = Session::new(&store, &binary_id, &open);

        let output_dir = parent.join("output");
        fs::create_dir(&output_dir)?;
        let output = output_dir.join("annotations.json");
        let exported = export_private_windows(&session, &output)?;
        assert!(exported.2 > 0);
        {
            let written = fs::File::open(&output)?;
            windows_profile::verify_private_file(&written)?;
            assert_eq!(written.metadata()?.len(), exported.2);
        }
        assert!(export_private_windows(&session, &output).is_err());
        assert_eq!(fs::metadata(&output)?.len(), exported.2);

        let unsafe_dir = parent.join("unsafe-output");
        fs::create_dir(&unsafe_dir)?;
        grant(&unsafe_dir, "M")?;
        // Strict mode refuses a folder that others can change. The
        // default writes there, and the file is private all the same.
        let refused = unsafe_dir.join("annotations.json");
        assert!(
            crate::windows_path_trust::with_strict_path_trust(true, || {
                export_private_windows(&session, &refused)
            })
            .is_err()
        );
        assert!(!refused.exists());
        let shared = crate::windows_path_trust::with_strict_path_trust(false, || {
            export_private_windows(&session, &refused)
        })?;
        assert_eq!(shared.2, exported.2);
        windows_profile::verify_private_file(&fs::File::open(&refused)?)?;
        fs::remove_dir_all(parent)?;
        Ok(())
    }
}

#[derive(clap::Args, Debug, Clone)]
pub struct ImportArgs {
    /// The document written by annotations-export. For a PlayStation Vita
    /// module, also a NID database in the YAML form VitaSDK uses: the names
    /// it gives the module's imports and exports are saved. A folder of such
    /// files, one a module, is read as one database.
    pub file: PathBuf,
    /// Also remove the entries the document does not hold.
    #[arg(long)]
    pub replace: bool,
    /// Apply a document exported from another binary.
    #[arg(long)]
    pub allow_other_binary: bool,
    #[command(flatten)]
    pub writer: WriterArgs,
}

fn is_vita(session: &Session<'_>) -> Result<bool> {
    let snapshot = crate::store::open_snapshot(session.root, session.binary_id)?;
    Ok(crate::vita::probe_file(&snapshot)?.is_some())
}

pub fn import(session: &Session<'_>, args: &ImportArgs) -> Result<Value> {
    let path = args.file.to_string_lossy();
    if args.file.is_dir() {
        ensure!(is_vita(session)?, "{path} is a folder, not a document");
        return tools::import(
            session.root,
            session.binary_id,
            &Value::String(crate::vita::nid_db::read_directory(&args.file)?),
            args.replace,
            args.allow_other_binary,
            &args.writer.writer()?,
        );
    }
    // Read straight into the import's own form, without a JSON tree of the
    // whole document; any other JSON of a size that fits a tree falls back
    // to the general reader for its exact answer.
    let file = fs::File::open(&*path).with_context(|| format!("opening {path}"))?;
    let length = file.metadata()?.len();
    ensure!(
        length <= MAX_REVISION_BYTES,
        "{path} exceeds {MAX_REVISION_BYTES} bytes"
    );
    let reader = std::io::BufReader::with_capacity(1 << 16, file.take(MAX_REVISION_BYTES + 1));
    match serde_json::from_reader::<_, tools::ImportDocument>(reader) {
        Ok(document) => {
            return tools::import_document(
                session.root,
                session.binary_id,
                document,
                args.replace,
                args.allow_other_binary,
                &args.writer.writer()?,
            );
        }
        Err(error) if length > MAX_TREE_BYTES => {
            return Err(error).context("the file is not an annotation document");
        }
        Err(_) => {}
    }
    let bytes = read_bounded(&path)?;
    let document: Value = match serde_json::from_slice(&bytes) {
        Ok(document) => document,
        Err(_) if is_vita(session)? => {
            Value::String(String::from_utf8(bytes).context("the NID database is not UTF-8")?)
        }
        Err(error) => return Err(error).context("the file is not JSON"),
    };
    tools::import(
        session.root,
        session.binary_id,
        &document,
        args.replace,
        args.allow_other_binary,
        &args.writer.writer()?,
    )
}

#[cfg(all(test, target_os = "macos"))]
mod private_export_tests {
    use super::*;
    use crate::strings::{fixtures, import_fixture};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn export_keeps_private_file_and_rejects_shared_writable_parent() -> Result<()> {
        let scratch = fixtures::Scratch::new("annotation-private-export");
        let binary_id = import_fixture(&scratch.0, &fixtures::elf64());
        let open = || unreachable!();
        let session = Session::new(&scratch.0, &binary_id, &open);
        let output = scratch.0.join("annotations-export.json");
        let first = export_private_macos(&session, &output)?;
        let second = export_private_macos(&session, &output)?;
        assert_eq!(first, second);
        let file = fs::File::open(&output)?;
        super::super::private_annotation_file(&file)?;
        assert_eq!(file.metadata()?.mode() & 0o077, 0);
        let shared = scratch.0.join("shared-export");
        store::private_directory_builder(false).create(&shared)?;
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777))?;
        let refused = shared.join("annotations-export.json");
        assert!(export_private_macos(&session, &refused).is_err());
        assert!(!refused.exists());
        Ok(())
    }
}
