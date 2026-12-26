//! What a store holds about a PE image with large import tables
//! (`large_pe_imports`) from before they were read is not taken for current;
//! every other image keeps what it has.

use super::*;
use crate::native_view::ImageSource;
use fixture::{Body, image, kernel32, libraries};

#[path = "../../tests/pe_import_fixture.rs"]
mod fixture;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("zword-large-imports-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// An input file outside the store, its ID and the function that calls
/// `Sleep`. A store that holds no snapshot of it yet records results as one
/// did before this rule. Each test has inputs of its own size: whether an ID
/// names a large image is remembered for the process.
fn input(scratch: &Scratch, wide: bool, count: usize) -> Result<(PathBuf, String, u64)> {
    let mut all = libraries(count, 3, false, false);
    all.push(kernel32());
    let image = image(wide, &all, &[(Body::Call, count)]);
    let path = scratch.0.join(format!("input-{wide}-{count}.bin"));
    fs::write(&path, &image.bytes)?;
    let binary_id = hash_file(&path)?;
    Ok((path, binary_id, image.functions[0]))
}

#[test]
fn a_graph_from_before_the_import_names_is_not_reused() -> Result<()> {
    let limits = Limits {
        max_instructions: 4096,
        max_blocks: 512,
    };
    for wide in [true, false] {
        for (count, reused) in [(100, true), (9_000, false)] {
            let scratch = Scratch::new(&format!("graph-{wide}-{count}"));
            let root = scratch.0.join("store");
            let (path, binary_id, address) = input(&scratch, wide, count)?;
            let graph = crate::analysis::analyze_function(
                &crate::image::Image::open(&path)?,
                address,
                limits,
            )?;
            let before = save_function(&root, &binary_id, &graph)?.artifact_id;
            assert!(!large_pe_imports(&root, &binary_id));
            snapshot_input(&path, &root, u64::MAX)?;
            assert_eq!(large_pe_imports(&root, &binary_id), !reused);
            let found = cached_function(&root, &binary_id, address, limits)?;
            assert_eq!(found.is_some(), reused, "{wide} {count}");

            let after = save_function(&root, &binary_id, &graph)?.artifact_id;
            assert_eq!(after == before, reused, "{wide} {count}");
            let found = cached_function(&root, &binary_id, address, limits)?.unwrap();
            assert_eq!(found.artifact_id, after);
            // A pin of either is still read.
            for pin in [&before, &after] {
                read_function_page_artifact(&root, &binary_id, address, 0, 16, Some(pin))?;
            }

            // The compact form a sweep writes is rebuilt to the same pin.
            let (batch, staged) = stage_function_in_batch(
                &root,
                &binary_id,
                &graph,
                AnalysisProfile::Current,
                Published::No,
            )?;
            assert_eq!(batch, after);
            assert!(staged.is_some());
        }
    }
    Ok(())
}

/// The input leaves the store, and the process that knew it ends.
fn detach(root: &Path, binary_id: &str) -> Result<()> {
    let object = object_directory(root, binary_id, false)?;
    for name in ["input.bin", "input.bin.verify"] {
        let _ = fs::remove_file(object.join(name));
    }
    forget_large_pe_imports();
    assert_eq!(known_large_pe_imports(root, binary_id), None);
    Ok(())
}

#[test]
fn a_store_without_the_input_prefers_the_graph_with_the_names() -> Result<()> {
    let limits = Limits {
        max_instructions: 4096,
        max_blocks: 512,
    };
    for (wide, in_batch) in [(true, false), (true, true), (false, false), (false, true)] {
        let count = 9_400 + usize::from(in_batch);
        let scratch = Scratch::new(&format!("detached-{wide}-{in_batch}"));
        let root = scratch.0.join("store");
        let (path, binary_id, address) = input(&scratch, wide, count)?;
        let graph =
            crate::analysis::analyze_function(&crate::image::Image::open(&path)?, address, limits)?;
        // As an earlier release left it: no mark and no import name.
        let mut old = graph.clone();
        for block in &mut old.blocks {
            for row in &mut block.instructions {
                row.pe_import = None;
            }
        }
        let site = old.blocks[0]
            .instructions
            .iter()
            .find(|row| row.flow == "indirect_call");
        let warning = format!("unresolved indirect call at 0x{:x}", site.unwrap().address);
        old.warnings = vec![warning];
        let skipped = "PE import attribution skipped: import slot limit reached";
        old.warnings.extend(wide.then(|| skipped.to_owned()));
        old.status = AnalysisStatus::Partial;
        let before = save_function(&root, &binary_id, &old)?.artifact_id;
        let found = |address| -> Result<[String; 4]> {
            let cached = |saved: Option<SavedFunction>| saved.map(|saved| saved.artifact_id);
            let page = read_function_page(&root, &binary_id, address, 0, 16)?;
            let profile = AnalysisProfile::Current;
            let graph = cached_graph_with_profile(&root, &binary_id, address, limits, profile)?;
            let exact =
                cached_graph_with_exact_limits(&root, &binary_id, address, limits, profile)?;
            Ok([
                page.artifact_id,
                cached(cached_function(&root, &binary_id, address, limits)?).unwrap(),
                graph.unwrap().artifact_id()?,
                exact.unwrap().artifact_id()?,
            ])
        };

        // Alone, the old graph is served, and the reply says what the store
        // cannot tell. An x64 graph says itself that no import was read.
        assert_eq!(known_large_pe_imports(&root, &binary_id), None);
        let page = read_function_page(&root, &binary_id, address, 0, 16)?;
        assert_eq!(page.artifact_id, before);
        let statement = if wide { skipped } else { IMPORT_NAMES_UNKNOWN };
        assert_eq!(page.warnings.last().unwrap(), statement);
        let note = import_names_note(&root, &binary_id, address, &before);
        assert_eq!(note.as_deref(), Some(statement));

        snapshot_input(&path, &root, u64::MAX)?;
        let profile = AnalysisProfile::Current;
        let after = if in_batch {
            let (id, staged) =
                stage_function_in_batch(&root, &binary_id, &graph, profile, Published::No)?;
            let mut writer = batch_pack::BatchWriter::new(&root, &binary_id)?;
            writer.append(staged.unwrap())?;
            writer.commit()?;
            batch_pack::forget_binary_listing(&root, &binary_id)?;
            id
        } else {
            save_function(&root, &binary_id, &graph)?.artifact_id
        };
        assert_ne!(after, before);
        let expected = [(); 4].map(|()| after.clone());
        assert_eq!(found(address)?, expected, "{wide} {in_batch}");
        detach(&root, &binary_id)?;
        assert_eq!(found(address)?, expected, "{wide} {in_batch}");
        let containers = batch_pack::directory(&root, &binary_id)?;
        let batch = batch_pack::holds(&containers, address, batch_pack::Kind::Graph, &after)?;
        assert_eq!(batch, in_batch);
        let page = read_function_page(&root, &binary_id, address, 0, 16)?;
        assert!(
            !page
                .warnings
                .iter()
                .any(|text| text == IMPORT_NAMES_UNKNOWN)
        );
        assert!(import_names_note(&root, &binary_id, address, &after).is_none());
        // The old graph is still read by its pin, with the statement.
        let old = read_function_page_artifact(&root, &binary_id, address, 0, 16, Some(&before))?;
        assert_eq!(old.warnings.last().unwrap(), statement);
    }
    Ok(())
}

#[test]
fn a_code_index_from_before_the_import_names_is_built_again() -> Result<()> {
    for (count, reused) in [(100, true), (9_100, false)] {
        let scratch = Scratch::new(&format!("code-index-{count}"));
        let root = scratch.0.join("store");
        let (path, binary_id, _) = input(&scratch, true, count)?;
        object_directory(&root, &binary_id, true)?;
        let before =
            crate::references::code_index::build_or_open_with_source(&root, &binary_id, || {
                Ok(ImageSource::Native(path.clone()))
            })?;
        assert!(before.built);
        snapshot_input(&path, &root, u64::MAX)?;
        let after = crate::references::code_index::build_or_open(&root, &binary_id)?;
        assert_eq!(after.built, !reused, "{count}");
        assert_eq!(after.index_id == before.index_id, reused);
        assert!(!crate::references::code_index::build_or_open(&root, &binary_id)?.built);
        // Without the input the index stays readable.
        detach(&root, &binary_id)?;
        let detached = crate::references::code_index::build_or_open(&root, &binary_id)?;
        assert_eq!(detached.index_id, after.index_id);
    }
    Ok(())
}

#[test]
fn a_function_index_from_before_the_import_names_is_built_again() -> Result<()> {
    const BEFORE: &str = "PE imports were not read: incomplete PE ordinary import index: \
                          import slot limit reached";
    for wide in [true, false] {
        for (count, large) in [(100, false), (9_200, true)] {
            let scratch = Scratch::new(&format!("function-index-{wide}-{count}"));
            let root = scratch.0.join("store");
            let (path, binary_id, _) = input(&scratch, wide, count)?;
            let snapshot = snapshot_input(&path, &root, u64::MAX)?;
            let image = crate::image::Image::open(&snapshot.path)?;
            let index = crate::function_index::build(&root, &binary_id, &snapshot.path, &image)?;
            assert_eq!(index.header.import_count, count + 2);
            assert!(
                matches!(
                    crate::function_index::load(&root, &binary_id)?,
                    crate::function_index::Stored::Ready(_)
                ),
                "{wide} {count}"
            );
            detach(&root, &binary_id)?;
            assert!(matches!(
                crate::function_index::load(&root, &binary_id)?,
                crate::function_index::Stored::Ready(_)
            ));
            snapshot_input(&path, &root, u64::MAX)?;
            let mut header = index.header.clone();
            assert!(!crate::function_index::lacks_large_pe_imports(
                &root, &binary_id, &header
            ));
            header.warnings = vec![BEFORE.to_owned()];
            assert_eq!(
                crate::function_index::lacks_large_pe_imports(&root, &binary_id, &header),
                large
            );
        }
    }
    Ok(())
}
