//! Layout v140 verifies the recorded answers and provenance together. That
//! digest can be identical for different IR documents in the same store.

use super::*;
use crate::analysis::{Limits, analyze_function};
use crate::decompile::{calls::NoCallees, pipeline};
use crate::image::Image;
use crate::strings::{fixtures, import_fixture};

struct Sweep {
    saved: SavedDecompilation,
    documents_sha256: String,
    ir: Vec<u8>,
    ssa: Vec<u8>,
}

fn sweep(root: &Path, code: &[u8], batch: bool) -> Result<Sweep> {
    let binary = import_fixture(root, &fixtures::elf64_code(code));
    let image = Image::open(&crate::store::open_snapshot(root, &binary)?)?;
    let limits = Limits {
        max_instructions: 16,
        max_blocks: 4,
    };
    let graph = analyze_function(&image, 0x1000, limits)?;
    let pin = crate::store::save_function(root, &binary, &graph)?.artifact_id;
    let profile = profile::for_graph_with_callees(profile::current(), &graph, &NoCallees);
    let context = pipeline::Context::for_profile(profile);
    let recording = Recording::for_graph(&NoCallees, profile, &graph);
    let output = pipeline::run_owned_with(graph, &context, &recording);
    let log = recording.into_log();
    let ir = serde_json::to_vec(&output.ir)?;
    let ssa = serde_json::to_vec(
        output
            .provenance
            .as_deref()
            .context("expected provenance")?,
    )?;
    let saved = if batch {
        let (saved, staged) = stage_output_batch(root, &binary, &pin, &output, Some(&log))?;
        let mut writer = batch_pack::BatchWriter::new(root, &binary)?;
        writer.append(staged.context("expected a staged pack")?)?;
        writer.commit()?;
        saved
    } else {
        save_output_for_sweep(root, &binary, &pin, &output, Some(&log))?
    };
    let (_, manifest) = read_manifest(root, &binary, saved.address, &saved.artifact_id)?;
    assert_eq!(manifest.layout, Some(IR_UNRECORDED_LAYOUT));
    assert!(manifest.ir.is_none() && manifest.ssa.derived);
    let mut hash = Sha256::new();
    hash.update(log.encode(saved.address)?);
    hash.update(&ssa);
    let documents_sha256 = format!("{:x}", hash.finalize());
    assert_eq!(manifest.documents_sha256.as_ref(), Some(&documents_sha256));
    Ok(Sweep {
        saved,
        documents_sha256,
        ir,
        ssa,
    })
}

impl Sweep {
    fn check_page(&self, root: &Path, kind: SemanticDocument) -> Result<()> {
        let (expected, schema) = match kind {
            SemanticDocument::Ir => (&self.ir, self.saved.ir_schema_version),
            SemanticDocument::Ssa => (&self.ssa, self.saved.ssa_schema_version),
            _ => unreachable!(),
        };
        let page = read_semantic_document_page(
            root,
            &self.saved.binary_id,
            self.saved.address,
            &self.saved.artifact_id,
            kind,
            0,
            MAX_SEMANTIC_PAGE_BYTES,
        )?;
        assert_eq!(page.next_offset, None);
        assert_eq!(page.schema_version, u128::from(schema));
        assert_eq!(page.document_bytes, expected.len() as u64);
        assert_eq!(
            page.document_sha256,
            format!("{:x}", Sha256::digest(expected))
        );
        assert_eq!(&STANDARD.decode(page.data_base64)?, expected);
        Ok(())
    }
}

fn check_orders(batch: bool) -> Result<()> {
    use SemanticDocument::{Ir, Ssa};

    // Two encodings of mov eax, edi followed by ret. Only the IR keeps
    // the instruction bytes. Reading either document populates both.
    let a = [0x89, 0xf8, 0xc3];
    let b = [0x8b, 0xc7, 0xc3];
    for (one, two) in [(a, b), (b, a)] {
        for prime in [Ir, Ssa] {
            // Each order starts cold without clearing other tests' entries.
            let store = TestStore::new()?;
            let root = &store.0;
            let first = sweep(root, &one, batch)?;
            let second = sweep(root, &two, batch)?;
            assert_ne!(first.saved.binary_id, second.saved.binary_id);
            assert_ne!(first.saved.artifact_id, second.saved.artifact_id);
            assert_ne!(
                first.saved.graph_artifact_id,
                second.saved.graph_artifact_id
            );
            assert_eq!(first.documents_sha256, second.documents_sha256);
            assert_eq!(first.ssa, second.ssa);
            assert_ne!(first.ir, second.ir);

            first.check_page(root, prime)?;
            second.check_page(root, Ir)?;
            first.check_page(root, Ir)?;
            first.check_page(root, Ssa)?;
            second.check_page(root, Ssa)?;
            second.check_page(root, Ir)?;
        }
    }
    Ok(())
}

#[test]
fn v140_ir_cache_keeps_sweep_graphs_distinct() -> Result<()> {
    check_orders(false)
}

#[test]
fn v140_ir_cache_keeps_batched_sweep_graphs_distinct() -> Result<()> {
    check_orders(true)
}
