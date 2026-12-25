use crate::semantic_pack;
use crate::source_index::{self, SourceFile};
use crate::source_rust::{self, RustSite};
use crate::store::Materialization;
use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

pub use crate::source_rust::Role;

const FORMAT: &str = "zword-source-rust-symbols-v1";
const MAX_PARSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_SITES: usize = 131_072;
const MAX_FILE_SITES: usize = 8192;
const MAX_SITE_BYTES: usize = 32 * 1024 * 1024;
const MAX_NAME_BYTES: usize = 256;
const MAX_ROW_BYTES: usize = 4096;
const MAX_FILES: usize = 4096;
const MAX_MANIFEST_BYTES: u64 = 12 * 1024 * 1024;
const ROWS_PER_CHUNK: usize = 128;
const MAX_PAGE_ROWS: usize = 100;
const MAX_PAGE_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RustEdition {
    #[serde(rename = "2015")]
    E2015,
    #[serde(rename = "2018")]
    E2018,
    #[serde(rename = "2021")]
    E2021,
    #[serde(rename = "2024")]
    E2024,
}

impl std::str::FromStr for RustEdition {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "2015" => Ok(Self::E2015),
            "2018" => Ok(Self::E2018),
            "2021" => Ok(Self::E2021),
            "2024" => Ok(Self::E2024),
            _ => Err(anyhow!("Rust edition must be 2015, 2018, 2021, or 2024")),
        }
    }
}

impl From<RustEdition> for ra_ap_syntax::Edition {
    fn from(edition: RustEdition) -> Self {
        match edition {
            RustEdition::E2015 => Self::Edition2015,
            RustEdition::E2018 => Self::Edition2018,
            RustEdition::E2021 => Self::Edition2021,
            RustEdition::E2024 => Self::Edition2024,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SymbolCoverage {
    pub rust_file_count: usize,
    pub parsed_file_count: usize,
    pub parse_error_file_count: usize,
    pub non_utf8_file_count: usize,
    pub files_over_budget: usize,
    pub parse_limited_file_count: usize,
    pub site_limited_file_count: usize,
}

#[derive(Debug, Serialize)]
pub struct SymbolIndex {
    pub snapshot_id: String,
    pub index_id: String,
    pub format: &'static str,
    pub status: &'static str,
    pub edition: RustEdition,
    pub site_count: usize,
    pub snapshot_status: String,
    #[serde(flatten)]
    pub coverage: SymbolCoverage,
}

#[derive(Debug, Serialize)]
pub struct SymbolPage {
    pub index: SymbolIndex,
    pub name: String,
    pub role: Option<Role>,
    pub offset: usize,
    pub next_offset: Option<usize>,
    pub total_matches: usize,
    pub sites: Vec<SymbolHit>,
}

#[derive(Debug, Serialize)]
pub struct SymbolHit {
    pub path: String,
    pub file_sha256: String,
    #[serde(flatten)]
    pub site: RustSite,
}

#[derive(Serialize, Deserialize)]
struct Row {
    file: usize,
    site: RustSite,
}

impl Row {
    fn key(&self) -> (&str, Role) {
        (&self.site.name, self.site.role)
    }

    fn order(&self, other: &Self) -> Ordering {
        (
            self.key(),
            self.file,
            self.site.byte_start,
            self.site.byte_end,
            &self.site.kind,
        )
            .cmp(&(
                other.key(),
                other.file,
                other.site.byte_start,
                other.site.byte_end,
                &other.site.kind,
            ))
    }
}

#[derive(Serialize, Deserialize)]
struct Chunk {
    offset: u64,
    bytes: usize,
    sha256: String,
    first: (String, Role),
    last: (String, Role),
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    format: String,
    snapshot_id: String,
    snapshot_status: String,
    edition: RustEdition,
    coverage: SymbolCoverage,
    site_count: usize,
    files: Vec<SourceFile>,
    chunks: Vec<Chunk>,
}

impl Manifest {
    fn summary(&self, index_id: &str) -> SymbolIndex {
        let coverage = &self.coverage;
        let status = if self.snapshot_status != "complete"
            || coverage.parse_error_file_count != 0
            || coverage.non_utf8_file_count != 0
            || coverage.files_over_budget != 0
            || coverage.parse_limited_file_count != 0
            || coverage.site_limited_file_count != 0
        {
            "partial"
        } else if coverage.rust_file_count == 0 {
            "unsupported"
        } else {
            "complete"
        };
        SymbolIndex {
            snapshot_id: self.snapshot_id.clone(),
            index_id: index_id.to_owned(),
            format: FORMAT,
            status,
            edition: self.edition,
            site_count: self.site_count,
            snapshot_status: self.snapshot_status.clone(),
            coverage: coverage.clone(),
        }
    }

    fn chunk_rows(&self, index: usize) -> usize {
        (self.site_count - index * ROWS_PER_CHUNK).min(ROWS_PER_CHUNK)
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn valid_digest(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME_BYTES && !name.chars().any(char::is_control)
}

fn valid_span(site: &RustSite, file: &SourceFile) -> bool {
    valid_name(&site.name)
        && site.line > 0
        && site.byte_start < site.byte_end
        && site.byte_end <= file.size
}

/// Derive a bounded exact-name index from captured Rust text. References are
/// syntactic occurrences and do not identify their target definitions.
pub fn build(root: &Path, snapshot_id: &str, edition: RustEdition) -> Result<SymbolIndex> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("zword-rust-symbols".to_owned())
            .stack_size(16 * 1024 * 1024)
            .spawn_scoped(scope, || build_index(root, snapshot_id, edition))?
            .join()
            .map_err(|_| anyhow!("Rust symbol index worker panicked"))?
    })
}

fn build_index(root: &Path, snapshot_id: &str, edition: RustEdition) -> Result<SymbolIndex> {
    let mut coverage = SymbolCoverage::default();
    let mut files = Vec::new();
    let mut rows = Vec::new();
    let mut parse_bytes = 0;
    let mut row_bytes = 0;
    let snapshot = source_index::visit_rust_files(root, snapshot_id, |file, content| {
        coverage.rust_file_count += 1;
        let Some(text) = content else {
            coverage.non_utf8_file_count += 1;
            return Ok(());
        };
        if parse_bytes + text.len() > MAX_PARSE_BYTES
            || rows.len() == MAX_SITES
            || row_bytes == MAX_SITE_BYTES
        {
            coverage.files_over_budget += 1;
            return Ok(());
        }
        parse_bytes += text.len();
        let parsed = source_rust::analyze(
            text,
            edition.into(),
            (MAX_SITES - rows.len()).min(MAX_FILE_SITES),
        );
        coverage.parsed_file_count += usize::from(parsed.parsed);
        coverage.parse_error_file_count += usize::from(parsed.parse_failed);
        if !parsed.parsed && parsed.limited {
            coverage.parse_limited_file_count += 1;
            return Ok(());
        }
        let mut limited = parsed.limited;
        let file_index = files.len();
        for site in parsed.sites {
            let spelling = text.get(site.byte_start..site.byte_end);
            ensure!(
                valid_span(&site, file)
                    && spelling.is_some_and(|text| text == site.name
                        || text.strip_prefix("r#") == Some(site.name.as_str())),
                "Rust syntax index emitted an invalid source span"
            );
            let row = Row {
                file: file_index,
                site,
            };
            let bytes = serde_json::to_vec(&row)?.len() + 1;
            if bytes > MAX_ROW_BYTES {
                limited = true;
                continue;
            }
            if row_bytes + bytes > MAX_SITE_BYTES {
                limited = true;
                break;
            }
            row_bytes += bytes;
            rows.push(row);
        }
        if rows.last().is_some_and(|row| row.file == file_index) {
            files.push(file.clone());
        }
        coverage.site_limited_file_count += usize::from(limited);
        Ok(())
    })?;
    rows.sort_unstable_by(Row::order);

    let staging = Materialization::new(root)?;
    let staged = staging.directory().join("rust-symbols");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)?;
    let mut offset = 0;
    let mut chunks = Vec::new();
    for rows in rows.chunks(ROWS_PER_CHUNK) {
        let bytes = serde_json::to_vec(rows)?;
        let (first_name, first_role) = rows[0].key();
        let (last_name, last_role) = rows[rows.len() - 1].key();
        chunks.push(Chunk {
            offset,
            bytes: bytes.len(),
            sha256: digest(&bytes),
            first: (first_name.to_owned(), first_role),
            last: (last_name.to_owned(), last_role),
        });
        file.write_all(&bytes)?;
        offset += bytes.len() as u64;
    }
    let manifest = Manifest {
        format: FORMAT.to_owned(),
        snapshot_id: snapshot.snapshot_id,
        snapshot_status: snapshot.status.to_owned(),
        edition,
        site_count: rows.len(),
        coverage,
        files,
        chunks,
    };
    let encoded = serde_json::to_vec(&manifest)?;
    ensure!(
        encoded.len() as u64 <= MAX_MANIFEST_BYTES,
        "Rust symbol manifest exceeds storage limit"
    );
    let id = digest(&encoded);
    semantic_pack::append_manifest(&mut file, offset, &encoded)?;
    file.sync_all()?;
    drop(file);
    let (directory, handle) = source_index::symbol_directory(root, snapshot_id, true)?;
    let destination = source_index::directory_access(&handle, &directory).join(&id);
    match crate::store::publish_new(&staged, &destination) {
        Ok(()) => {
            let _ = handle.sync_all();
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let (mut existing, existing_manifest) = load(&destination, snapshot_id, &id)?;
            for index in 0..existing_manifest.chunks.len() {
                read_chunk(&mut existing, &existing_manifest, index)?;
            }
        }
        Err(error) => return Err(error).context("publishing Rust symbol index"),
    }
    Ok(manifest.summary(&id))
}

fn load(path: &Path, snapshot_id: &str, index_id: &str) -> Result<(File, Manifest)> {
    let mut file = source_index::open_checked(path, false).context("opening Rust symbol index")?;
    let (payload_bytes, encoded) = semantic_pack::read_manifest(&mut file, MAX_MANIFEST_BYTES)?;
    ensure!(
        digest(&encoded) == index_id,
        "Rust symbol index manifest failed SHA-256 verification"
    );
    let manifest: Manifest = serde_json::from_slice(&encoded)?;
    ensure!(
        manifest.format == FORMAT
            && manifest.snapshot_id == snapshot_id
            && matches!(manifest.snapshot_status.as_str(), "complete" | "partial")
            && manifest.site_count <= MAX_SITES
            && manifest.files.len() <= MAX_FILES
            && manifest.chunks.len() == manifest.site_count.div_ceil(ROWS_PER_CHUNK),
        "invalid Rust symbol index manifest"
    );
    let mut offset = 0;
    let mut previous = None;
    ensure!(
        manifest.files.iter().all(|file| file.searchable
            && file.language.as_deref() == Some("Rust")
            && file.path.len() <= 1024
            && valid_digest(&file.sha256)),
        "invalid Rust symbol file metadata"
    );
    for (index, chunk) in manifest.chunks.iter().enumerate() {
        let first = (chunk.first.0.as_str(), chunk.first.1);
        let last = (chunk.last.0.as_str(), chunk.last.1);
        ensure!(
            chunk.offset == offset
                && (1..=manifest.chunk_rows(index) * MAX_ROW_BYTES + 1).contains(&chunk.bytes)
                && valid_digest(&chunk.sha256)
                && valid_name(first.0)
                && valid_name(last.0)
                && first <= last
                && previous.is_none_or(|key| key <= first),
            "invalid Rust symbol chunk directory"
        );
        offset += chunk.bytes as u64;
        previous = Some(last);
    }
    ensure!(
        payload_bytes == offset && payload_bytes <= (MAX_SITE_BYTES + manifest.chunks.len()) as u64,
        "invalid Rust symbol index payload length"
    );
    Ok((file, manifest))
}

fn read_chunk(file: &mut File, manifest: &Manifest, index: usize) -> Result<Vec<Row>> {
    let chunk = &manifest.chunks[index];
    file.seek(SeekFrom::Start(chunk.offset))?;
    let mut bytes = vec![0; chunk.bytes];
    file.read_exact(&mut bytes)?;
    ensure!(
        digest(&bytes) == chunk.sha256,
        "Rust symbol index chunk failed SHA-256 verification"
    );
    let rows: Vec<Row> = serde_json::from_slice(&bytes)?;
    ensure!(
        rows.len() == manifest.chunk_rows(index)
            && rows.first().map(Row::key) == Some((chunk.first.0.as_str(), chunk.first.1))
            && rows.last().map(Row::key) == Some((chunk.last.0.as_str(), chunk.last.1))
            && rows.windows(2).all(|pair| pair[0].order(&pair[1]).is_le())
            && rows.iter().all(|row| manifest
                .files
                .get(row.file)
                .is_some_and(|file| valid_span(&row.site, file))),
        "Rust symbol index rows differ from manifest"
    );
    Ok(rows)
}

fn compare(key: (&str, Role), name: &str, role: Option<Role>) -> Ordering {
    key.0
        .cmp(name)
        .then_with(|| role.map_or(Ordering::Equal, |role| key.1.cmp(&role)))
}

/// Page exact-name matches, optionally filtered by syntactic role. Offsets apply
/// to the filtered sequence and may be reused against the same index and query.
pub fn page(
    root: &Path,
    snapshot_id: &str,
    index_id: &str,
    name: &str,
    role: Option<Role>,
    offset: usize,
    limit: usize,
) -> Result<SymbolPage> {
    ensure!(
        valid_name(name),
        "Rust symbol query must contain 1 to {MAX_NAME_BYTES} bytes and no control characters"
    );
    ensure!(limit > 0, "Rust symbol page limit must be at least 1");
    ensure!(valid_digest(index_id), "invalid Rust symbol index id");
    let (directory, handle) = source_index::symbol_directory(root, snapshot_id, false)?;
    let path = source_index::directory_access(&handle, &directory).join(index_id);
    let (mut file, manifest) = load(&path, snapshot_id, index_id)?;
    let mut page = SymbolPage {
        index: manifest.summary(index_id),
        name: name.to_owned(),
        role,
        offset,
        next_offset: None,
        total_matches: 0,
        sites: Vec::new(),
    };

    let first = manifest.chunks.partition_point(|chunk| {
        compare((chunk.last.0.as_str(), chunk.last.1), name, role).is_lt()
    });
    let after = manifest.chunks.partition_point(|chunk| {
        compare((chunk.first.0.as_str(), chunk.first.1), name, role).is_le()
    });
    if first >= after {
        return Ok(page);
    }
    let first_rows = read_chunk(&mut file, &manifest, first)?;
    let last_rows = if after - first == 1 {
        None
    } else {
        Some(read_chunk(&mut file, &manifest, after - 1)?)
    };
    let start = first * ROWS_PER_CHUNK
        + first_rows.partition_point(|row| compare(row.key(), name, role).is_lt());
    let end = (after - 1) * ROWS_PER_CHUNK
        + last_rows
            .as_ref()
            .unwrap_or(&first_rows)
            .partition_point(|row| compare(row.key(), name, role).is_le());
    ensure!(start <= end, "invalid Rust symbol range");
    page.total_matches = end - start;
    if offset >= page.total_matches {
        return Ok(page);
    }

    let stop = end.min(start + offset + limit.min(MAX_PAGE_ROWS));
    let mut page_bytes = 0;
    let mut position = start + offset;
    'page: while position < stop {
        let index = position / ROWS_PER_CHUNK;
        let loaded;
        let rows = if index == first {
            &first_rows
        } else if let Some(rows) = last_rows.as_ref().filter(|_| index + 1 == after) {
            rows
        } else {
            loaded = read_chunk(&mut file, &manifest, index)?;
            &loaded
        };
        let chunk_start = index * ROWS_PER_CHUNK;
        let chunk_end = stop.min(chunk_start + rows.len());
        for row in &rows[position - chunk_start..chunk_end - chunk_start] {
            ensure!(
                compare(row.key(), name, role).is_eq(),
                "Rust symbol rows are out of filter order"
            );
            let file = &manifest.files[row.file];
            let hit = SymbolHit {
                path: file.path.clone(),
                file_sha256: file.sha256.clone(),
                site: row.site.clone(),
            };
            page_bytes += serde_json::to_vec(&hit)?.len() + 1;
            if page_bytes > MAX_PAGE_BYTES {
                ensure!(
                    !page.sites.is_empty(),
                    "Rust symbol exceeds page byte limit"
                );
                break 'page;
            }
            page.sites.push(hit);
            position += 1;
        }
    }
    page.next_offset = (position < end).then_some(position - start);
    Ok(page)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[cfg(windows)]
    struct WindowsTestMaterialization {
        root: std::path::PathBuf,
        materialization: Option<Materialization>,
    }

    #[cfg(windows)]
    impl WindowsTestMaterialization {
        fn new() -> Result<Self> {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let base = std::path::PathBuf::from(
                std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA is not set")?,
            );
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let root = base.join(format!(
                "zword-source-symbols-{}-{stamp}-{sequence}",
                std::process::id()
            ));
            fs::create_dir(&root)?;
            let result = crate::windows_path_trust::windows_profile::admit_or_protect_empty_confidential_directory(&root)
                .and_then(|()| Materialization::new(&root));
            match result {
                Ok(materialization) => Ok(Self {
                    root,
                    materialization: Some(materialization),
                }),
                Err(error) => {
                    let _ = fs::remove_dir_all(&root);
                    Err(error)
                }
            }
        }

        fn directory(&self) -> &Path {
            self.materialization
                .as_ref()
                .expect("test materialization remains live")
                .directory()
        }
    }

    #[cfg(windows)]
    impl Drop for WindowsTestMaterialization {
        fn drop(&mut self) {
            drop(self.materialization.take());
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn reopens_exact_name_and_role_pages_across_chunks() -> Result<()> {
        #[cfg(windows)]
        let temp = WindowsTestMaterialization::new()?;
        #[cfg(not(windows))]
        let temp = Materialization::new(&std::env::temp_dir().join("zword-tests"))?;
        let root = temp.directory().join("store");
        let source = temp.directory().join("source");
        fs::create_dir(&source)?;
        let input = format!(
            "fn r#needle() {{}}\nfn call() {{\n{}\n}}",
            "r#needle();\n".repeat(450)
        );
        fs::write(source.join("sample.rs"), &input)?;
        let snapshot = source_index::import_directory(&root, &source)?;
        fs::remove_dir_all(&source)?;
        let index = build(&root, &snapshot.snapshot_id, RustEdition::E2024)?;
        assert_eq!(index.status, "complete");
        assert_eq!(
            build(&root, &snapshot.snapshot_id, RustEdition::E2024)?.index_id,
            index.index_id
        );
        assert_ne!(
            build(&root, &snapshot.snapshot_id, RustEdition::E2021)?.index_id,
            index.index_id
        );
        let query = |name, role, offset| {
            page(
                &root,
                &snapshot.snapshot_id,
                &index.index_id,
                name,
                role,
                offset,
                100,
            )
        };
        let definition = query("needle", Some(Role::Definition), 0)?;
        assert_eq!(definition.total_matches, 1);
        assert!(definition.next_offset.is_none());
        assert_eq!(definition.sites[0].file_sha256, digest(input.as_bytes()));
        assert_eq!(definition.sites[0].path, "sample.rs");
        assert_eq!(query("r#needle", None, 0)?.total_matches, 0);
        assert_eq!(query("need", None, 0)?.total_matches, 0);
        assert_eq!(query("needle", None, 0)?.total_matches, 451);
        let mut offset = 0;
        let mut previous = 0;
        loop {
            let result = query("needle", Some(Role::Reference), offset)?;
            assert_eq!(result.total_matches, 450);
            for hit in &result.sites {
                assert!(hit.site.byte_start > previous);
                assert_eq!(&input[hit.site.byte_start..hit.site.byte_end], "r#needle");
                previous = hit.site.byte_start;
            }
            offset += result.sites.len();
            let Some(next_offset) = result.next_offset else {
                break;
            };
            assert_eq!(next_offset, offset);
        }
        assert_eq!(offset, 450);
        assert!(query("needle", None, usize::MAX)?.sites.is_empty());

        let (directory, handle) =
            source_index::symbol_directory(&root, &snapshot.snapshot_id, false)?;
        let path = source_index::directory_access(&handle, &directory).join(&index.index_id);
        let (file, manifest) = load(&path, &snapshot.snapshot_id, &index.index_id)?;
        drop(file);
        let mut bytes = fs::read(&path)?;
        bytes[manifest.chunks[1].offset as usize] ^= 1;
        fs::write(&path, bytes)?;
        assert_eq!(query("needle", Some(Role::Reference), 0)?.sites.len(), 100);
        assert!(query("needle", Some(Role::Reference), 128).is_err());
        Ok(())
    }

    #[test]
    fn reports_partial_coverage_and_rejects_corrupt_chunks_and_manifest() -> Result<()> {
        #[cfg(windows)]
        let temp = WindowsTestMaterialization::new()?;
        #[cfg(not(windows))]
        let temp = Materialization::new(&std::env::temp_dir().join("zword-tests"))?;
        let root = temp.directory().join("store");
        let source = temp.directory().join("source");
        fs::create_dir(&source)?;
        fs::write(
            source.join("sample.rs"),
            "fn needle() {}\nfn incomplete() {",
        )?;
        fs::write(source.join("invalid.rs"), [0xff])?;
        fs::write(
            source.join("limited.rs"),
            format!("fn deep() {{ {} 0 {} }}", "(".repeat(100), ")".repeat(100)),
        )?;
        let snapshot = source_index::import_directory(&root, &source)?;
        let index = build(&root, &snapshot.snapshot_id, RustEdition::E2024)?;
        assert_eq!(index.status, "partial");
        assert_eq!(index.coverage.rust_file_count, 3);
        assert_eq!(index.coverage.parsed_file_count, 1);
        assert_eq!(index.coverage.parse_error_file_count, 1);
        assert_eq!(index.coverage.non_utf8_file_count, 1);
        assert_eq!(index.coverage.parse_limited_file_count, 1);
        let (directory, handle) =
            source_index::symbol_directory(&root, &snapshot.snapshot_id, false)?;
        let path = source_index::directory_access(&handle, &directory).join(&index.index_id);
        let query = || {
            page(
                &root,
                &snapshot.snapshot_id,
                &index.index_id,
                "needle",
                None,
                0,
                1,
            )
        };
        assert_eq!(query()?.total_matches, 1);
        let original = fs::read(&path)?;
        let mut modified = original.clone();
        modified[0] ^= 1;
        fs::write(&path, &modified)?;
        assert!(
            query()
                .unwrap_err()
                .to_string()
                .contains("chunk failed SHA-256")
        );
        let mut file = File::open(&path)?;
        let (payload, _) = semantic_pack::read_manifest(&mut file, MAX_MANIFEST_BYTES)?;
        drop(file);
        modified = original;
        modified[payload as usize] ^= 1;
        fs::write(&path, &modified)?;
        assert!(
            query()
                .unwrap_err()
                .to_string()
                .contains("manifest failed SHA-256")
        );
        Ok(())
    }
}
