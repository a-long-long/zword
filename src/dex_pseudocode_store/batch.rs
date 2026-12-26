use super::*;
use crate::io_stats::{self, Op};

const MAX_INDEX_BYTES: u64 = 32 * 1024;

const MAX_DATA_BYTES: u64 = 1024 * 1024 * 1024;
// More than eight times the pack count of a full 1,000,000-method sweep.
// Deliberately reject a pathologically fragmented or hostile store.
const MAX_SHARED_PACKS: usize = 65_536;

fn shared_directory_name(profile: Profile) -> String {
    format!("dex-sweep-packs-v{}", profile.schema_version())
}

pub(super) fn shared_directory(
    directory: &Path,
    profile: Profile,
    create: bool,
) -> Result<Option<PathBuf>> {
    match crate::sweep_results::checked_directory(
        directory,
        &shared_directory_name(profile),
        create,
    ) {
        Ok(path) => Ok(Some(path)),
        Err(error) if !create && is_not_found(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

#[derive(Clone)]
pub(super) struct SharedPack {
    first: (usize, u32),
    last: (usize, u32),
    pub(super) path: PathBuf,
}

impl SharedPack {
    fn contains(&self, selector: (usize, u32)) -> bool {
        self.first <= selector && selector <= self.last
    }
}

/// Shared sweep packs are additive to the original per-method aliases. Their
/// own directory keeps fresh-process reads independent of method lock count.
pub(super) fn shared_packs(
    root: &Path,
    directory: &Path,
    profile: Profile,
) -> Result<Vec<SharedPack>> {
    let Some(shared) = shared_directory(directory, profile, false)? else {
        return Ok(Vec::new());
    };
    trust::admit_local_cached_directory(root, &shared)?;
    let prefix = format!("dex-sweep-pack-v{}-", profile.schema_version());
    let mut packs = Vec::new();
    for entry in fs::read_dir(shared)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(fields) = name.strip_prefix(&prefix) else {
            continue;
        };
        let Some(fields) = fields.strip_suffix(".dexpack") else {
            bail!("invalid Dalvik shared-pack filename");
        };
        let mut fields = fields.split('-');
        let (
            Some(first_class),
            Some(first_method),
            Some(last_class),
            Some(last_method),
            Some(id),
            None,
        ) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        )
        else {
            bail!("invalid Dalvik shared-pack filename");
        };
        validate_binary_id(id)?;
        let first = (first_class.parse()?, first_method.parse()?);
        let last = (last_class.parse()?, last_method.parse()?);
        ensure!(first <= last, "invalid Dalvik shared-pack range");
        packs.push(SharedPack {
            first,
            last,
            path: entry.path(),
        });
        ensure!(
            packs.len() <= MAX_SHARED_PACKS,
            "too many Dalvik shared packs"
        );
    }
    packs.sort_unstable_by(|a, b| a.first.cmp(&b.first).then_with(|| a.path.cmp(&b.path)));
    Ok(packs)
}

pub(super) fn open_shared(
    root: &Path,
    packs: &[SharedPack],
    selector: (usize, u32),
    expected_id: Option<&str>,
) -> Result<Option<(File, String, u64, u64, Vec<u8>)>> {
    let mut found: Option<(File, String, u64, u64, Vec<u8>)> = None;
    for pack in packs.iter().filter(|pack| pack.contains(selector)) {
        let candidate = match open_pack(root, &pack.path, selector, expected_id, true) {
            Ok(candidate) => candidate,
            Err(error) if is_not_found(&error) => continue,
            Err(error) => return Err(error),
        };
        ensure!(
            found
                .as_ref()
                .is_none_or(|previous| previous.1 == candidate.1),
            "ambiguous Dalvik shared-pack artifacts for one method"
        );
        if found.is_none() {
            found = Some(candidate);
        }
    }
    Ok(found)
}

#[derive(Serialize, Deserialize)]
struct Entry {
    class_index: usize,
    method_index: u32,
    artifact_id: String,
    start: u64,
    payload_bytes: u64,
    manifest_bytes: u64,
}

impl Entry {
    fn selector(&self) -> (usize, u32) {
        (self.class_index, self.method_index)
    }

    fn manifest_start(&self) -> Option<u64> {
        self.start.checked_add(self.payload_bytes)
    }

    fn end(&self) -> Option<u64> {
        self.manifest_start()?.checked_add(self.manifest_bytes)
    }
}

pub(super) struct Writer {
    output: BufWriter<File>,
    position: u64,
    write_failed: Option<ErrorKind>,
    entries: Vec<Entry>,
    path: PathBuf,
    _staging: Materialization,
}

impl Writer {
    pub(super) fn new(root: &Path) -> Result<Self> {
        let staging = Materialization::new(root)?;
        let path = staging.directory().join("dex-slice");
        let output = BufWriter::with_capacity(
            2 * MAX_PAGE_BYTES,
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)?,
        );
        Ok(Self {
            output,
            position: 0,
            write_failed: None,
            entries: Vec::new(),
            path,
            _staging: staging,
        })
    }

    pub(super) fn append(
        &mut self,
        metadata: DexPseudocodeMetadata,
        lines: &[DalvikPseudocodeLine],
        profile: Profile,
        scratch: &mut EncodeScratch,
    ) -> Result<DexPseudocodeArtifact> {
        let start = self.position;
        let (metadata, payload_bytes) = encode(self, metadata, lines, profile, scratch)?;
        let artifact_id = digest(&scratch.manifest);
        self.write_all(&scratch.manifest)?;
        self.entries.push(Entry {
            class_index: metadata.class_index,
            method_index: metadata.method_index,
            artifact_id: artifact_id.clone(),
            start,
            payload_bytes,
            manifest_bytes: scratch.manifest.len() as u64,
        });
        Ok(DexPseudocodeArtifact {
            artifact_id,
            metadata,
        })
    }

    pub(super) fn can_append(&self, line_count: usize, profile: Profile) -> bool {
        let method_bound = line_count.min(MAX_LINES) as u64 * (profile.max_row_bytes() as u64 + 1)
            + MAX_MANIFEST_BYTES;
        self.entries.len() < MAX_PACK_METHODS && method_bound <= MAX_DATA_BYTES - self.position
    }

    fn seal(&mut self) -> Result<String> {
        if let Some(kind) = self.write_failed {
            return Err(io::Error::new(kind, "discarding an incomplete Dalvik sweep pack").into());
        }
        let encoded = serde_json::to_vec(&self.entries)?;
        ensure!(
            self.entries.len() <= MAX_PACK_METHODS && encoded.len() as u64 <= MAX_INDEX_BYTES,
            "Dalvik sweep pack index exceeds its size bound"
        );
        let index_id = digest(&encoded);
        semantic_pack::append_manifest(&mut self.output, self.position, &encoded)?;
        self.output.flush()?;
        io_stats::timed(Op::FileSync, || self.output.get_ref().sync_all())?;
        Ok(index_id)
    }

    pub(super) fn link(
        mut self,
        directory: &Path,
        profile: Profile,
        aliases: &[usize],
        artifacts: &mut [Result<DexPseudocodeArtifact>],
    ) -> Result<bool> {
        let index_id = self.seal()?;
        #[cfg(windows)]
        {
            let _ = index_id;
            let mut linked = false;
            for (entry, index) in self.entries.iter().zip(aliases) {
                let method = MethodPaths::new(directory, entry.selector(), profile);
                match io_stats::timed(Op::Link, || fs::hard_link(&self.path, &method.pack)) {
                    Ok(()) => linked = true,
                    Err(error) => {
                        artifacts[*index] = Err(error).context("publishing Dalvik sweep artifact");
                    }
                }
            }
            return Ok(linked);
        }
        #[cfg(not(windows))]
        {
            let first = self
                .entries
                .first()
                .context("empty Dalvik shared pack")?
                .selector();
            let last = self
                .entries
                .last()
                .context("empty Dalvik shared pack")?
                .selector();
            let shared = shared_directory(directory, profile, true)?
                .context("Dalvik shared-pack directory is missing")?;
            // The parent must durably name the directory before any pack link can
            // be published inside it. The wave barrier syncs pack links before
            // result rows are committed.
            sync_directory(directory)?;
            let name = format!(
                "dex-sweep-pack-v{}-{}-{}-{}-{}-{index_id}.dexpack",
                profile.schema_version(),
                first.0,
                first.1,
                last.0,
                last.1,
            );
            let destination = shared.join(name);
            match io_stats::timed(Op::Link, || {
                crate::store::publish_new(&self.path, &destination)
            }) {
                Ok(()) => Ok(true),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    let same = file_digest(&self.path)? == file_digest(&destination)?;
                    ensure!(
                        same,
                        "existing Dalvik shared pack differs from staged bytes"
                    );
                    Ok(true)
                }
                Err(error) => {
                    let message = format!("publishing Dalvik shared sweep pack: {error}");
                    for index in aliases {
                        artifacts[*index] =
                            Err(io::Error::new(error.kind(), message.clone()).into());
                    }
                    Ok(false)
                }
            }
        }
    }
}

#[cfg(not(windows))]
fn file_digest(path: &Path) -> Result<String> {
    let mut file = checked_file(path, OpenOptions::new().read(true))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

impl Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(kind) = self.write_failed {
            return Err(io::Error::new(
                kind,
                "Dalvik sweep pack write already failed",
            ));
        }
        if bytes.len() as u64 > MAX_DATA_BYTES - self.position {
            return Err(io::Error::new(
                ErrorKind::FileTooLarge,
                "Dalvik sweep pack is too large",
            ));
        }
        match self.output.write(bytes) {
            Ok(written) => {
                self.position += written as u64;
                Ok(written)
            }
            Err(error) => {
                self.write_failed = Some(error.kind());
                Err(error)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

pub(super) fn open(
    root: &Path,
    path: &Path,
    selector: (usize, u32),
    expected_id: Option<&str>,
) -> Result<(File, String, u64, u64, Vec<u8>)> {
    open_pack(root, path, selector, expected_id, false)
}

fn open_pack(
    root: &Path,
    path: &Path,
    selector: (usize, u32),
    expected_id: Option<&str>,
    shared: bool,
) -> Result<(File, String, u64, u64, Vec<u8>)> {
    let mut input = checked_file(path, OpenOptions::new().read(true))?;
    trust::admit_local_cached_file(root, path, &input)?;
    let (index_start, encoded) = semantic_pack::read_manifest(&mut input, MAX_INDEX_BYTES)?;
    let entries: Vec<Entry> = serde_json::from_slice(&encoded)?;
    ensure!(
        !entries.is_empty()
            && entries.len() <= MAX_PACK_METHODS
            && entries
                .windows(2)
                .all(|pair| pair[0].selector() < pair[1].selector()
                    && pair[0].end().is_some_and(|end| end <= pair[1].start))
            && entries
                .last()
                .and_then(Entry::end)
                .is_some_and(|end| end <= index_start),
        "invalid Dalvik sweep pack index"
    );
    let index = match entries.binary_search_by_key(&selector, Entry::selector) {
        Ok(index) => index,
        Err(_) if shared => {
            return Err(io::Error::new(
                ErrorKind::NotFound,
                "Dalvik shared sweep pack lacks the requested method selector",
            )
            .into());
        }
        Err(_) => bail!("Dalvik sweep pack lacks its linked method selector"),
    };
    let entry = &entries[index];
    validate_binary_id(&entry.artifact_id)?;
    if expected_id.is_some_and(|expected| expected != entry.artifact_id) {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            "Dalvik sweep pack does not contain this artifact ID",
        )
        .into());
    }
    ensure!(
        (1..=MAX_MANIFEST_BYTES).contains(&entry.manifest_bytes),
        "invalid Dalvik sweep artifact manifest length"
    );
    let start = entry
        .manifest_start()
        .context("Dalvik sweep manifest offset overflow")?;
    input.seek(SeekFrom::Start(start))?;
    let mut encoded = vec![0; entry.manifest_bytes as usize];
    input.read_exact(&mut encoded)?;
    Ok((
        input,
        entry.artifact_id.clone(),
        entry.start,
        entry.payload_bytes,
        encoded,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_resident_group_has_independently_addressable_members() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-batch"))?;
        let mut writer = Writer::new(staging.directory())?;
        let profile = Profile::CURRENT;
        let binary_id = digest(b"fixture");
        let mut artifacts = Vec::new();
        let mut scratch = EncodeScratch::default();
        for method in 0..MAX_PACK_METHODS as u32 {
            assert!(writer.can_append(0, profile));
            artifacts.push(writer.append(
                new_metadata(&binary_id, (0, method), profile),
                &[],
                profile,
                &mut scratch,
            )?);
        }
        assert!(!writer.can_append(0, profile));
        writer.seal()?;
        for (method, artifact) in artifacts.into_iter().enumerate() {
            let selector = (0, method as u32);
            let (_, id, _, payload_bytes, encoded) = open(
                staging.directory(),
                &writer.path,
                selector,
                Some(&artifact.artifact_id),
            )?;
            let manifest =
                validate_manifest(&encoded, payload_bytes, &binary_id, selector, &id, profile)?;
            assert_eq!(manifest.metadata.method_index, method as u32);
        }
        Ok(())
    }

    #[test]
    fn a_method_with_a_larger_byte_bound_uses_a_new_pack() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-batch"))?;
        let profile = Profile::CURRENT;
        let mut writer = Writer::new(staging.directory())?;
        assert!(writer.can_append(MAX_LINES, profile));
        writer.position = MAX_DATA_BYTES - MAX_MANIFEST_BYTES;
        assert!(writer.can_append(0, profile));
        assert!(!writer.can_append(1, profile));
        Ok(())
    }

    #[cfg(not(windows))]
    #[test]
    fn shared_pack_overlap_requires_a_pinned_artifact_id() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-batch"))?;
        let directory = staging.directory();
        let profile = Profile::CURRENT;
        let binary_id = digest(b"fixture");
        let mut ids = Vec::new();
        for diagnostic in ["first", "second"] {
            let mut writer = Writer::new(directory)?;
            let mut metadata = new_metadata(&binary_id, (0, 7), profile);
            metadata.diagnostics.push(diagnostic.into());
            let artifact = writer.append(metadata, &[], profile, &mut EncodeScratch::default())?;
            let mut artifacts = vec![Ok(artifact)];
            assert!(writer.link(directory, profile, &[0], &mut artifacts)?);
            ids.push(artifacts.pop().context("missing artifact")??.artifact_id);
        }
        let packs = shared_packs(staging.directory(), directory, profile)?;
        assert_eq!(packs.len(), 2);
        assert!(open_shared(staging.directory(), &packs, (0, 7), None).is_err());
        for id in ids {
            let (_, actual, _, _, _) = open_shared(staging.directory(), &packs, (0, 7), Some(&id))?
                .context("pinned shared artifact not found")?;
            assert_eq!(actual, id);
        }
        Ok(())
    }

    #[cfg(not(windows))]
    #[test]
    fn a_gap_in_one_pack_range_does_not_hide_a_later_method() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-batch"))?;
        let directory = staging.directory();
        let profile = Profile::CURRENT;
        let binary_id = digest(b"fixture");
        let mut first = Writer::new(directory)?;
        let mut staged = Vec::new();
        let mut scratch = EncodeScratch::default();
        for method in [1, 3] {
            staged.push(Ok(first.append(
                new_metadata(&binary_id, (0, method), profile),
                &[],
                profile,
                &mut scratch,
            )?));
        }
        assert!(first.link(directory, profile, &[0, 1], &mut staged)?);
        let mut second = Writer::new(directory)?;
        let middle = second.append(
            new_metadata(&binary_id, (0, 2), profile),
            &[],
            profile,
            &mut scratch,
        )?;
        let middle_id = middle.artifact_id.clone();
        let mut staged = vec![Ok(middle)];
        assert!(second.link(directory, profile, &[0], &mut staged)?);
        let packs = shared_packs(staging.directory(), directory, profile)?;
        assert_eq!(packs.len(), 2);
        let (_, id, _, _, _) = open_shared(staging.directory(), &packs, (0, 2), None)?
            .context("middle method was hidden by a range gap")?;
        assert_eq!(id, middle_id);
        Ok(())
    }

    #[test]
    fn old_per_method_alias_opens_without_a_shared_directory() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-batch"))?;
        let root = staging.directory();
        let input = root.join("sample.dex");
        fs::write(&input, crate::dex_store::tests::fixture(148))?;
        let snapshot = crate::store::snapshot_input(&input, root, default_max_input_bytes())?;
        let binary_id = snapshot.binary_id;
        let profile = Profile::CURRENT;
        let object = object_directory(root, &binary_id, false)?;
        let mut writer = Writer::new(root)?;
        let artifact = writer.append(
            new_metadata(&binary_id, (0, 7), profile),
            &[],
            profile,
            &mut EncodeScratch::default(),
        )?;
        writer.seal()?;
        let legacy = MethodPaths::new(&object, (0, 7), profile).pack;
        fs::hard_link(&writer.path, &legacy)?;
        sync_directory(&object)?;
        let wrong_selector = open(root, &legacy, (0, 8), None).unwrap_err();
        assert!(!is_not_found(&wrong_selector));
        assert!(shared_directory(&object, profile, false)?.is_none());
        assert_eq!(
            page(root, &binary_id, 0, 7, &artifact.artifact_id, 0, 1)?
                .artifact
                .artifact_id,
            artifact.artifact_id
        );
        Ok(())
    }
}
