//! Publication of sweep packs in batch containers: what a process killed at
//! each step leaves behind, and how containers and per-function pack files
//! share one store.
//!
//! A slice stages every pack of its batch in one private file, syncs it,
//! links it to its final name, syncs the directory, and only then publishes
//! the result batch that pins those packs. The crash test stops a child
//! process at each of those steps and checks the store the way the next
//! process finds it.

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use zword::{
    analysis::Limits,
    batch_pack::{FAULT_EXIT_STATUS, PublicationStep, inject_publication_fault},
    decomp_store::{self, SemanticDocument},
    discovery::DiscoveryLimits,
    image::Image,
    store, sweep,
};

const BASE: u64 = 0x1000;
const LEAVES: usize = 5;
const CANDIDATES: usize = LEAVES + 1;
static NEXT: AtomicUsize = AtomicUsize::new(0);

fn complete_sweep(root: &Path, binary: &str, sweep_id: &str) -> Result<sweep::SweepRunReport> {
    // Disable periodic publication for this finite fixture so the crash
    // boundaries do not depend on the host scheduling the worker promptly.
    let options = sweep::SweepRunOptions {
        workers: Some(1),
        progress_interval: Duration::MAX,
        ..Default::default()
    };
    sweep::run_sweep_to_completion(root, binary, sweep_id, &options, &mut |_| {})
}

/// An x86-64 ELF whose entry calls `leaves` functions and returns. The
/// encodings are from the Intel SDM: `E8 rel32` is a near call relative to
/// the next instruction, `B8 imm32` moves into EAX, `C3` returns, and `CC`
/// is the INT3 padding between functions.
fn fixture(leaves: usize) -> Vec<u8> {
    let entry_len = leaves * 5 + 1;
    let mut code = Vec::new();
    for leaf in 0..leaves {
        let next = (leaf * 5 + 5) as i32;
        let target = (entry_len + leaf * 8) as i32;
        code.push(0xe8);
        code.extend_from_slice(&(target - next).to_le_bytes());
    }
    code.push(0xc3);
    for leaf in 0..leaves {
        code.push(0xb8);
        code.extend_from_slice(&(leaf as u32).to_le_bytes());
        code.extend_from_slice(&[0xc3, 0xcc, 0xcc]);
    }
    let mut elf = vec![0; 0x100 + code.len()];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[16..18].copy_from_slice(&2_u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&62_u16.to_le_bytes()); // EM_X86_64
    elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
    elf[24..32].copy_from_slice(&BASE.to_le_bytes());
    elf[32..40].copy_from_slice(&64_u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56_u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1_u16.to_le_bytes());
    elf[64..68].copy_from_slice(&1_u32.to_le_bytes()); // PT_LOAD
    elf[68..72].copy_from_slice(&5_u32.to_le_bytes()); // PF_R | PF_X
    elf[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
    elf[80..88].copy_from_slice(&BASE.to_le_bytes());
    elf[96..104].copy_from_slice(&(code.len() as u64).to_le_bytes());
    elf[104..112].copy_from_slice(&(code.len() as u64).to_le_bytes());
    elf[0x100..].copy_from_slice(&code);
    elf
}

struct Plan {
    root: PathBuf,
    binary: String,
    sweep: String,
    snapshot: PathBuf,
    candidate_count: usize,
}

impl Plan {
    fn create() -> Result<Self> {
        Self::create_with_leaves(LEAVES)
    }

    fn create_with_leaves(leaves: usize) -> Result<Self> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        #[cfg(windows)]
        let parent = PathBuf::from(env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?);
        #[cfg(not(windows))]
        let parent = env::temp_dir();
        let root = parent
            .canonicalize()
            .context("resolving the scratch parent")?
            .join(format!("zword-batch-{}-{now}-{serial}", std::process::id()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&root)?;
        }
        #[cfg(not(unix))]
        fs::create_dir(&root)?;
        #[cfg(windows)]
        {
            zword::windows_path_trust::windows_profile::admit_or_protect_empty_confidential_directory(&root)?;
            zword::windows_path_trust::windows_profile::verify_confidential_directory(&root)?;
        }
        let source = root.join("fixture.elf");
        fs::write(&source, fixture(leaves))?;
        #[cfg(windows)]
        zword::windows_path_trust::windows_profile::verify_private_file(&fs::File::open(&source)?)?;
        let snapshot = store::snapshot_input(&source, &root, 1 << 16)?;
        let prepared =
            sweep::prepare_sweep(&root, &snapshot.binary_id, DiscoveryLimits::default())?;
        // The entry point and each call target are the candidates.
        assert_eq!(prepared.candidate_count, leaves + 1);
        Ok(Self {
            root,
            binary: snapshot.binary_id,
            sweep: prepared.sweep_id,
            snapshot: snapshot.path,
            candidate_count: prepared.candidate_count,
        })
    }

    fn object(&self) -> PathBuf {
        self.root
            .join("objects")
            .join(&self.binary[..2])
            .join(&self.binary)
    }

    fn sweep_dir(&self) -> PathBuf {
        self.root
            .join("sweeps")
            .join(&self.binary)
            .join(&self.sweep)
    }

    /// File names in a directory of this store, sorted. Missing is empty.
    fn names(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(directory)
            .map(|entries| {
                entries
                    .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    fn containers(&self) -> Vec<String> {
        let mut names = Self::names(&self.object().join("packs"));
        names.retain(|name| name.ends_with(".zwb"));
        names
    }

    fn staging_files(&self) -> Vec<String> {
        let mut names = Self::names(&self.object().join("packs"));
        names.retain(|name| name.ends_with(".tmp"));
        names
    }

    fn is_result_staging_file(name: &str) -> bool {
        name.starts_with(".sweep-batch-") && name.ends_with(".tmp")
    }

    fn result_staging_files(&self) -> Vec<String> {
        Self::names(&self.sweep_dir().join("results"))
            .into_iter()
            .filter(|name| Self::is_result_staging_file(name))
            .collect()
    }

    fn result_batches(&self) -> BTreeMap<String, Vec<u8>> {
        let results = self.sweep_dir().join("results");
        Self::names(&results)
            .into_iter()
            .filter(|name| !Self::is_result_staging_file(name))
            .map(|name| {
                assert!(name.ends_with(".cbatch"), "unexpected result file {name}");
                let bytes = fs::read(results.join(&name)).unwrap();
                (name, bytes)
            })
            .collect()
    }

    fn assert_prunes_staging(
        &self,
        step: PublicationStep,
        pack_staging: usize,
        result_staging: usize,
    ) -> Result<()> {
        let packs = self.staging_files();
        let results = self.result_staging_files();
        assert_eq!(packs.len(), pack_staging, "{step:?}");
        assert_eq!(results.len(), result_staging, "{step:?}");
        let packs_dir = self.object().join("packs");
        let results_dir = self.sweep_dir().join("results");
        let mut orphan_bytes = 0;
        for path in packs
            .iter()
            .map(|name| packs_dir.join(name))
            .chain(results.iter().map(|name| results_dir.join(name)))
        {
            orphan_bytes += fs::metadata(&path)?.len();
        }
        let report = store::prune_staging(&self.root, Duration::ZERO)?;
        assert_eq!(
            (
                report.removed_files,
                report.removed_bytes,
                report.kept_recent
            ),
            (pack_staging + result_staging, orphan_bytes, 0),
            "{step:?}"
        );
        assert!(self.staging_files().is_empty(), "{step:?}");
        assert!(self.result_staging_files().is_empty(), "{step:?}");
        Ok(())
    }

    fn slice(&self, limit: usize) -> Result<sweep::SweepProgress> {
        sweep::run_sweep_slice(&self.root, &self.binary, &self.sweep, limit)
    }

    /// One slice that writes per-function pack files, as earlier releases did.
    fn slice_with_pack_files(&self, limit: usize) -> Result<sweep::SweepProgress> {
        let mut runner = sweep::SweepRunner::open(&self.root, &self.binary, &self.sweep)?;
        runner.use_function_files();
        runner.run(limit, || {
            Image::open(&store::open_snapshot(&self.root, &self.binary)?)
        })
    }

    /// Every candidate with its result row, `null` while pending.
    fn rows(&self) -> Result<Vec<Value>> {
        let page = sweep::read_sweep_page(&self.root, &self.binary, &self.sweep, 0, 128)?;
        assert_eq!(page.next_offset, None);
        assert_eq!(page.entries.len(), self.candidate_count);
        page.entries
            .into_iter()
            .map(|entry| Ok(serde_json::to_value(entry.result)?))
            .collect()
    }

    fn published(&self) -> Result<Vec<usize>> {
        Ok(self
            .rows()?
            .iter()
            .enumerate()
            .filter(|(_, row)| !row.is_null())
            .map(|(index, _)| index)
            .collect())
    }

    /// The name and bytes of every graph and semantic pack in the store. A
    /// pack held in a batch container is listed under the name and with the
    /// bytes of its own pack file.
    fn packs(&self) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut packs = BTreeMap::new();
        for pack in store::stored_packs(&self.root, &self.binary, 4096)? {
            let (root, binary, id) = (&self.root, &self.binary, &pack.artifact_id);
            let (kind, bytes) = if pack.graph {
                let bytes = store::export_function_pack(root, binary, pack.address, id, 1 << 24)?;
                ("manifest", bytes)
            } else {
                let bytes = decomp_store::export_decompilation_pack(
                    root,
                    binary,
                    pack.address,
                    id,
                    1 << 24,
                )?;
                ("decompilation", bytes)
            };
            packs.insert(format!("{:016x}/{kind}-{id}.pack", pack.address), bytes);
        }
        Ok(packs)
    }

    /// Everything an agent can read through the pins of the published rows:
    /// the whole graph, every pseudocode line, the IR and SSA documents, and
    /// the diagnostics. Fails if any pinned artifact cannot be read.
    fn read_pinned(&self) -> Result<Value> {
        let (root, binary) = (&self.root, &self.binary);
        let mut answers = Vec::new();
        for row in self.rows()? {
            if row.is_null() {
                answers.push(Value::Null);
                continue;
            }
            let address = row["address"].as_u64().context("row address")?;
            let graph = row["graph_artifact_id"].as_str().context("graph pin")?;
            let semantic = row["decompilation_artifact_id"]
                .as_str()
                .context("semantic pin")?;
            let mut graph_pages = Vec::new();
            let mut offset = Some(0);
            while let Some(start) = offset {
                let page = store::read_function_page_artifact(
                    root,
                    binary,
                    address,
                    start,
                    1,
                    Some(graph),
                )?;
                ensure!(page.artifact_id == graph);
                offset = page.next_offset;
                graph_pages.push(serde_json::to_value(page)?);
            }
            let (loaded, loaded_id) =
                store::load_function_graph(root, binary, address, Some(graph), 100_000, 10_000)?;
            ensure!(loaded_id == graph && loaded.blocks.len() == graph_pages.len());
            let mut lines = Vec::new();
            let mut offset = Some(0);
            while let Some(start) = offset {
                let page = decomp_store::read_decompilation_page(
                    root, binary, address, semantic, start, 3,
                )?;
                ensure!(page.artifact.graph_artifact_id == graph);
                offset = page.next_offset;
                lines.push(serde_json::to_value(page)?);
            }
            let mut documents = Vec::new();
            for document in [SemanticDocument::Ir, SemanticDocument::Ssa] {
                let mut offset = Some(0);
                while let Some(start) = offset {
                    let page = decomp_store::read_semantic_document_page(
                        root, binary, address, semantic, document, start, 4096,
                    )?;
                    offset = page.next_offset;
                    documents.push(serde_json::to_value(page)?);
                }
            }
            let diagnostics =
                decomp_store::read_decompilation_diagnostics(root, binary, address, semantic)?;
            answers.push(json!({
                "graph": graph_pages,
                "lines": lines,
                "documents": documents,
                "diagnostics": diagnostics,
            }));
        }
        Ok(Value::Array(answers))
    }

    /// What an agent reads of every pinned decompilation: every pseudocode
    /// line and the diagnostics. A sweep stores these; the graphs of its
    /// containers and the IR and SSA documents are derived when read.
    fn read_agent_view(&self) -> Result<Value> {
        let (root, binary) = (&self.root, &self.binary);
        let mut answers = Vec::new();
        for row in self.rows()? {
            let address = row["address"].as_u64().context("row address")?;
            let semantic = row["decompilation_artifact_id"]
                .as_str()
                .context("semantic pin")?;
            let mut lines = Vec::new();
            let mut offset = Some(0);
            while let Some(start) = offset {
                let page = decomp_store::read_decompilation_page(
                    root, binary, address, semantic, start, 3,
                )?;
                offset = page.next_offset;
                lines.push(serde_json::to_value(page)?);
            }
            let diagnostics =
                decomp_store::read_decompilation_diagnostics(root, binary, address, semantic)?;
            answers.push(json!({ "lines": lines, "diagnostics": diagnostics }));
        }
        Ok(Value::Array(answers))
    }

    /// Run a whole sweep or a slice in a child process that stops at `step`.
    fn killed_at(&self, step: PublicationStep, limit: Option<usize>) -> Result<Option<i32>> {
        let mut child = Command::new(env::current_exe()?);
        child
            .args(["--ignored", "--exact", "publication_fault_worker"])
            .env("ZWORD_BATCH_TEST_ROOT", &self.root)
            .env("ZWORD_BATCH_TEST_BINARY", &self.binary)
            .env("ZWORD_BATCH_TEST_SWEEP", &self.sweep)
            .env("ZWORD_BATCH_TEST_STEP", (step as u8).to_string());
        if let Some(limit) = limit {
            child.env("ZWORD_BATCH_TEST_LIMIT", limit.to_string());
        } else {
            child.env_remove("ZWORD_BATCH_TEST_LIMIT");
        }
        Ok(child.output()?.status.code())
    }

    /// Every claim file can be locked, so no claim outlived its process.
    fn assert_claims_released(&self) -> Result<()> {
        let claims = self.sweep_dir().join("claims");
        for name in Self::names(&claims) {
            let claim = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(claims.join(&name))?;
            assert!(claim.try_lock().is_ok(), "{name} is still held");
        }
        Ok(())
    }
}

impl Drop for Plan {
    fn drop(&mut self) {
        if let Ok(metadata) = self.snapshot.metadata() {
            let mut permissions = metadata.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            let _ = fs::set_permissions(&self.snapshot, permissions);
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
#[ignore = "spawned by the publication crash tests"]
fn publication_fault_worker() -> Result<()> {
    let Some(root) = env::var_os("ZWORD_BATCH_TEST_ROOT").map(PathBuf::from) else {
        return Ok(());
    };
    let binary = env::var("ZWORD_BATCH_TEST_BINARY")?;
    let sweep = env::var("ZWORD_BATCH_TEST_SWEEP")?;
    let step = match env::var("ZWORD_BATCH_TEST_STEP")?.as_str() {
        "1" => PublicationStep::Staged,
        "2" => PublicationStep::ContainerSynced,
        "3" => PublicationStep::ContainerLinked,
        "4" => PublicationStep::DirectorySynced,
        "5" => PublicationStep::BatchPublished,
        other => anyhow::bail!("unknown publication step {other}"),
    };
    inject_publication_fault(Some(step));
    match env::var("ZWORD_BATCH_TEST_LIMIT") {
        Ok(limit) => {
            sweep::run_sweep_slice(&root, &binary, &sweep, limit.parse()?)?;
        }
        Err(env::VarError::NotPresent) => {
            complete_sweep(&root, &binary, &sweep)?;
        }
        Err(error) => return Err(error.into()),
    }
    // Reaching this line means the fault did not fire.
    Ok(())
}

#[test]
fn a_kill_at_every_publication_step_keeps_published_work_and_loses_nothing() -> Result<()> {
    // The uninterrupted run that every recovered store must equal.
    let reference = Plan::create()?;
    while reference.slice(2)?.pending != 0 {}
    let reference_rows = reference.rows()?;
    let reference_packs = reference.packs()?;
    let reference_answers = reference.read_pinned()?;
    let reference_batches = reference.result_batches();
    assert!(reference_rows.iter().all(|row| !row.is_null()));
    // Six candidates in slices of two: three containers, three result
    // batches, a graph and a decompilation per candidate.
    assert_eq!(reference.containers().len(), 3);
    assert_eq!(reference_batches.len(), 3);
    assert_eq!(reference_packs.len(), 2 * CANDIDATES);

    // (step, containers, pack staging files, result staging files, published rows).
    // The first slice published candidates 0 and 1 in one container. The
    // killed slice works on candidates 2 and 3.
    let expectations = [
        (PublicationStep::Staged, 1, 1, 1, vec![0, 1]),
        (PublicationStep::ContainerSynced, 1, 1, 1, vec![0, 1]),
        (PublicationStep::ContainerLinked, 2, 0, 1, vec![0, 1]),
        (PublicationStep::DirectorySynced, 2, 0, 1, vec![0, 1]),
        (PublicationStep::BatchPublished, 2, 0, 0, vec![0, 1, 2, 3]),
    ];
    for (step, containers, pack_staging, result_staging, published) in expectations {
        let plan = Plan::create()?;
        assert_eq!(
            (&plan.binary, &plan.sweep),
            (&reference.binary, &reference.sweep)
        );
        assert_eq!(plan.slice(2)?.pending, 4);
        let first_container = plan.containers();
        assert_eq!(first_container.len(), 1);
        let container_path = plan.object().join("packs").join(&first_container[0]);
        let container_bytes = fs::read(&container_path)?;
        let first_batches = plan.result_batches();
        assert_eq!(first_batches.len(), 1);
        let first_rows = plan.rows()?;
        let first_packs = plan.packs()?;
        assert_eq!(first_packs.len(), 4);
        // Cache an unpinned miss before the other process links its container.
        let next = reference_rows[2]["address"]
            .as_u64()
            .context("candidate address")?;
        let limits = Limits {
            max_instructions: 8,
            max_blocks: 8,
        };
        assert!(store::cached_function(&plan.root, &plan.binary, next, limits)?.is_none());

        assert_eq!(
            plan.killed_at(step, Some(2))?,
            Some(FAULT_EXIT_STATUS),
            "{step:?}: the child must stop at the injected step"
        );

        // Exactly the files the protocol has created by this step exist.
        assert_eq!(plan.containers().len(), containers, "{step:?}");
        assert_eq!(plan.staging_files().len(), pack_staging, "{step:?}");
        assert_eq!(
            plan.result_staging_files().len(),
            result_staging,
            "{step:?}"
        );
        assert_eq!(plan.published()?, published, "{step:?}");
        // Published work is untouched: same container bytes, same result
        // batch bytes, same rows.
        assert_eq!(fs::read(&container_path)?, container_bytes, "{step:?}");
        let batches = plan.result_batches();
        assert_eq!(batches.len(), published.len() / 2, "{step:?}");
        for (name, bytes) in &first_batches {
            assert_eq!(batches.get(name), Some(bytes), "{step:?}");
        }
        for (name, bytes) in &batches {
            assert_eq!(reference_batches.get(name), Some(bytes), "{step:?}");
        }
        assert_eq!(plan.rows()?[..2], first_rows[..2], "{step:?}");
        // No row is visible before the packs it names: everything a
        // visible row pins reads back, and equals the reference.
        let answers = plan.read_pinned()?;
        for &index in &published {
            assert_eq!(
                answers[index], reference_answers[index],
                "{step:?} row {index}"
            );
        }
        // The killed process released its claims with its exit.
        plan.assert_claims_released()?;

        // Interrupted work is retried by the next caller and the sweep
        // finishes with the rows, packs, and answers of the reference.
        // The next slice takes the two lowest unpublished candidates: the
        // interrupted pair, or the last pair when the kill came after the
        // result batch was published.
        let resumed = plan.slice(2)?;
        assert_eq!(resumed.processed_this_call, Some(2), "{step:?}");
        assert_eq!(resumed.pending, 4 - published.len(), "{step:?}");
        while plan.slice(2)?.pending != 0 {}
        assert_eq!(plan.result_batches(), reference_batches, "{step:?}");
        assert_eq!(plan.rows()?, reference_rows, "{step:?}");
        assert_eq!(plan.packs()?, reference_packs, "{step:?}");
        assert_eq!(plan.read_pinned()?, reference_answers, "{step:?}");
        // A container that was linked before the kill is reused, not
        // written again: three containers and no pack stored twice.
        assert_eq!(plan.containers().len(), 3, "{step:?}");
        let stored = store::stored_packs(&plan.root, &plan.binary, 4096)?;
        let distinct: BTreeSet<_> = stored
            .iter()
            .map(|pack| (pack.address, pack.graph, pack.artifact_id.clone()))
            .collect();
        assert_eq!((stored.len(), distinct.len()), (12, 12), "{step:?}");
        assert!(stored.iter().all(|pack| pack.container));
        // A finished sweep leaves no claim file and no pack file behind,
        // including the claims the killed process never released.
        assert!(Plan::names(&plan.sweep_dir().join("claims")).is_empty());
        assert!(!plan.object().join("functions").exists());

        plan.assert_prunes_staging(step, pack_staging, result_staging)?;
        zword::batch_pack::clear_caches();
        assert_eq!(plan.result_batches(), reference_batches, "{step:?}");
        assert_eq!(plan.rows()?, reference_rows, "{step:?}");
        assert_eq!(plan.packs()?, reference_packs, "{step:?}");
        assert_eq!(plan.read_pinned()?, reference_answers, "{step:?}");
    }
    Ok(())
}

#[test]
fn a_whole_sweep_recovers_four_result_batches_sharing_one_container() -> Result<()> {
    const COUNT: usize = 110;
    const BATCHES: usize = 4;

    let reference = Plan::create_with_leaves(COUNT - 1)?;
    let report = complete_sweep(&reference.root, &reference.binary, &reference.sweep)?;
    assert_eq!(report.published, COUNT);
    assert_eq!(report.progress.pending, 0);
    let reference_rows = reference.rows()?;
    let reference_packs = reference.packs()?;
    let reference_answers = reference.read_pinned()?;
    let reference_batches = reference.result_batches();
    assert_eq!(reference.containers().len(), 1);
    assert_eq!(reference_batches.len(), BATCHES);
    assert_eq!(reference_packs.len(), 2 * COUNT);

    // The private result batches are staged alongside the same container.
    // The result publication checkpoint follows their shared barrier.
    let expectations = [
        (PublicationStep::Staged, 0, 1, BATCHES, 0),
        (PublicationStep::ContainerSynced, 0, 1, BATCHES, 0),
        (PublicationStep::ContainerLinked, 1, 0, BATCHES, 0),
        (PublicationStep::DirectorySynced, 1, 0, BATCHES, 0),
        (PublicationStep::BatchPublished, 1, 0, 0, COUNT),
    ];
    for (step, containers, pack_staging, result_staging, published) in expectations {
        let plan = Plan::create_with_leaves(COUNT - 1)?;
        assert_eq!(
            plan.killed_at(step, None)?,
            Some(FAULT_EXIT_STATUS),
            "{step:?}"
        );
        assert_eq!(plan.containers().len(), containers, "{step:?}");
        assert_eq!(plan.staging_files().len(), pack_staging, "{step:?}");
        assert_eq!(
            plan.result_staging_files().len(),
            result_staging,
            "{step:?}"
        );
        assert_eq!(
            plan.published()?,
            (0..published).collect::<Vec<_>>(),
            "{step:?}"
        );
        let batches = plan.result_batches();
        assert_eq!(
            batches.len(),
            if published == COUNT {
                reference_batches.len()
            } else {
                0
            },
            "{step:?}"
        );
        for (name, bytes) in &batches {
            assert_eq!(reference_batches.get(name), Some(bytes), "{step:?}");
        }
        if containers > 0 {
            assert_eq!(plan.packs()?, reference_packs, "{step:?}");
        }
        let answers = plan.read_pinned()?;
        for index in 0..published {
            assert_eq!(
                answers[index], reference_answers[index],
                "{step:?} row {index}"
            );
        }
        plan.assert_claims_released()?;

        let resumed = complete_sweep(&plan.root, &plan.binary, &plan.sweep)?;
        assert_eq!(resumed.published, COUNT - published, "{step:?}");
        assert_eq!(resumed.progress.pending, 0, "{step:?}");
        assert_eq!(plan.containers().len(), 1, "{step:?}");
        plan.assert_prunes_staging(step, pack_staging, result_staging)?;
        zword::batch_pack::clear_caches();
        assert_eq!(plan.result_batches(), reference_batches, "{step:?}");
        assert_eq!(plan.rows()?, reference_rows, "{step:?}");
        assert_eq!(plan.packs()?, reference_packs, "{step:?}");
        assert_eq!(plan.read_pinned()?, reference_answers, "{step:?}");
    }
    Ok(())
}

#[test]
fn pack_files_and_containers_hold_identical_artifacts_and_share_a_store() -> Result<()> {
    // The layout of earlier releases: one pack file per graph and per
    // decompilation in each function directory.
    let files = Plan::create()?;
    while files.slice_with_pack_files(2)?.pending != 0 {}
    // Containers only.
    let containers = Plan::create()?;
    while containers.slice(2)?.pending != 0 {}
    // One store written in both layouts by alternating slices.
    let mixed = Plan::create()?;
    assert_eq!(mixed.slice_with_pack_files(2)?.pending, 4);
    assert_eq!(mixed.slice(2)?.pending, 2);
    assert_eq!(mixed.slice_with_pack_files(1)?.pending, 1);
    assert_eq!(mixed.slice(1)?.pending, 0);

    // The same result rows, so the same artifact IDs, in every layout.
    let rows = files.rows()?;
    assert!(rows.iter().all(|row| !row.is_null()));
    assert_eq!(containers.rows()?, rows);
    assert_eq!(mixed.rows()?, rows);

    // The pack-file store holds exactly its pack files, and what the export
    // returns for each is the file's own bytes.
    let file_packs = files.packs()?;
    assert_eq!(file_packs.len(), 2 * CANDIDATES);
    assert!(files.containers().is_empty());
    for (name, bytes) in &file_packs {
        let path = files.object().join("functions").join(name);
        assert_eq!(&fs::read(&path)?, bytes, "{name}");
    }
    // Containers hold the same packs, byte for byte, and no pack files.
    assert_eq!(containers.packs()?, file_packs);
    assert!(!containers.object().join("functions").exists());
    assert_eq!(mixed.packs()?, file_packs);
    let stored = store::stored_packs(&mixed.root, &mixed.binary, 4096)?;
    // Slices of 2 and 1 candidates in each layout: 6 packs each.
    assert_eq!(stored.iter().filter(|pack| pack.container).count(), 6);
    assert_eq!(stored.iter().filter(|pack| !pack.container).count(), 6);

    // Every reader returns the same answer from each layout.
    let answers = files.read_pinned()?;
    assert_eq!(containers.read_pinned()?, answers);
    assert_eq!(mixed.read_pinned()?, answers);
    // The integrity audit authenticates every row in the mixed store.
    let audit = sweep::read_sweep_integrity(
        &mixed.root,
        &mixed.binary,
        &mixed.sweep,
        sweep::SweepKind::Native,
        0,
        128,
    )?;
    assert_eq!(audit.entries.len(), CANDIDATES);
    assert!(
        audit
            .entries
            .iter()
            .all(|entry| entry.integrity == sweep::ResultIntegrity::Verified)
    );
    // The catalog counts one saved function per address in every layout.
    for plan in [&files, &containers, &mixed] {
        let (count, truncated) = store::saved_function_count(&plan.root, &plan.binary, 100)?;
        assert_eq!((count, truncated), (CANDIDATES, false));
    }

    // Every stored artifact is read from the store alone. With the input
    // snapshot deleted (and the original input never in the store), each
    // layout still serves every graph page, whole graph, pseudocode line,
    // IR and SSA document, and diagnostic exactly as before, and exports
    // every pack with the bytes of its own pack file. The graphs of a
    // container are decoded from their compact encoding and the IR and SSA
    // documents are derived from the stored graph with the callee answers
    // the pack recorded; nothing is read from the input.
    let agent_view = files.read_agent_view()?;
    for plan in [&files, &containers, &mixed] {
        let mut permissions = fs::metadata(&plan.snapshot)?.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        fs::set_permissions(&plan.snapshot, permissions)?;
        let original = fs::read(&plan.snapshot)?;
        fs::remove_file(&plan.snapshot)?;
        assert!(store::open_snapshot(&plan.root, &plan.binary).is_err());
        zword::batch_pack::clear_caches();
        assert_eq!(plan.read_agent_view()?, agent_view);
        assert_eq!(plan.read_pinned()?, answers);
        assert_eq!(plan.packs()?, file_packs);
        fs::write(&plan.snapshot, &original)?;
        zword::batch_pack::clear_caches();
        assert_eq!(plan.read_pinned()?, answers);
    }
    Ok(())
}

/// Published artifacts do not depend on the input: input bytes that changed
/// under a published container change no answer. Damaged container bytes
/// are reported, never served.
#[test]
fn a_changed_input_changes_no_stored_answer_and_damage_is_reported() -> Result<()> {
    let plan = Plan::create()?;
    while plan.slice(CANDIDATES)?.pending != 0 {}
    let answers = plan.read_pinned()?;
    let stored = store::stored_packs(&plan.root, &plan.binary, 4096)?;
    assert_eq!(stored.len(), 2 * CANDIDATES);
    assert!(stored.iter().all(|pack| pack.container));
    // Change the immediate of the first leaf (`B8 imm32` at entry + 31):
    // the bytes the leaf's pinned graph records.
    let leaf = plan.rows()?[1].clone();
    let address = leaf["address"].as_u64().context("leaf address")?;
    let graph = leaf["graph_artifact_id"].as_str().context("graph pin")?;
    let mut bytes = fs::read(&plan.snapshot)?;
    let offset = 0x100 + (address - BASE) as usize + 1;
    bytes[offset] ^= 0x40;
    let mut permissions = fs::metadata(&plan.snapshot)?.permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    fs::set_permissions(&plan.snapshot, permissions)?;
    fs::write(&plan.snapshot, &bytes)?;
    zword::batch_pack::clear_caches();
    assert_eq!(plan.read_pinned()?, answers);

    // One changed bit in the stored segments of the container: every read
    // that needs them fails instead of answering.
    let containers = plan.containers();
    assert_eq!(containers.len(), 1);
    let path = plan.object().join("packs").join(&containers[0]);
    let mut container = fs::read(&path)?;
    container[0] ^= 1;
    fs::write(&path, &container)?;
    zword::batch_pack::clear_caches();
    let error = store::load_function_graph(
        &plan.root,
        &plan.binary,
        address,
        Some(graph),
        100_000,
        10_000,
    )
    .expect_err("a damaged container must not yield the pinned graph");
    let message = format!("{error:#}");
    assert!(
        message.contains("SHA-256") || message.contains("CRC-32") || message.contains("damaged"),
        "{message}"
    );
    assert!(plan.read_pinned().is_err());
    Ok(())
}

#[test]
fn a_second_sweep_reuses_published_packs_from_either_layout() -> Result<()> {
    let other_limits = DiscoveryLimits {
        max_candidates: DiscoveryLimits::default().max_candidates - 1,
        ..DiscoveryLimits::default()
    };
    for pack_files in [false, true] {
        let mut plan = Plan::create()?;
        loop {
            let progress = if pack_files {
                plan.slice_with_pack_files(4)?
            } else {
                plan.slice(4)?
            };
            if progress.pending == 0 {
                break;
            }
        }
        let rows = plan.rows()?;
        let packs = plan.packs()?;
        let containers = plan.containers();
        assert_eq!(containers.len(), if pack_files { 0 } else { 2 });

        // Another discovery profile of the same binary is a new sweep with
        // the same candidates. It runs in the container layout.
        let second = sweep::prepare_sweep(&plan.root, &plan.binary, other_limits)?;
        assert_ne!(second.sweep_id, plan.sweep);
        assert_eq!(second.pending, CANDIDATES);
        plan.sweep = second.sweep_id;
        let finished = plan.slice(32)?;
        assert_eq!(
            (finished.processed_this_call, finished.pending),
            (Some(CANDIDATES), 0)
        );
        // Its rows pin the packs the first sweep published, and it stored
        // no pack and no container of its own.
        assert_eq!(plan.rows()?, rows, "pack files: {pack_files}");
        assert_eq!(plan.packs()?, packs, "pack files: {pack_files}");
        assert_eq!(plan.containers(), containers, "pack files: {pack_files}");
        assert!(plan.staging_files().is_empty());
        assert_eq!(
            store::stored_packs(&plan.root, &plan.binary, 4096)?.len(),
            2 * CANDIDATES
        );
        plan.read_pinned()?;
    }
    Ok(())
}
