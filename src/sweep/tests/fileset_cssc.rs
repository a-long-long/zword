//! The selected member keeps its observed arm64e subtype in both fileset views.

use super::*;
use crate::decomp_store::{
    MAX_SEMANTIC_PAGE_BYTES, SemanticDocument, read_decompilation_page, read_semantic_document_page,
};
use crate::discovery::CandidateEvidence;
use crate::image::fileset_starts::tests::cssc_kernel;
use crate::instruction_window::{WindowReason, WindowStatus, instructions_at};
use crate::ir::{
    Aarch64IntrinsicOp, Effect, FunctionIr, LiftStatus, Location, RegisterSlice, Value,
};
use crate::store::Snapshot;
use base64::{Engine, engine::general_purpose::STANDARD};

const ARM64E: u32 = 0xc000_0002;
const X1: u32 = 0xc000_000c;
const UMAX: &str = "umax w9, w9, w10";

// Write the released descriptor independently of today's selector.
fn descriptor(version: &[u8; 8], parent: &str, ordinal: u64) -> Vec<u8> {
    let mut bytes = version.to_vec();
    bytes.extend_from_slice(parent.as_bytes());
    bytes.extend_from_slice(&ordinal.to_le_bytes());
    bytes
}

fn open(root: &Path, view: &Snapshot) -> Result<Image> {
    ImageSource::resolve_in_store(root, &view.path)?.open()
}

fn check_window(image: &Image, pc: u64, extended: bool) -> Result<()> {
    let observed = image.info.architecture_variant.context("member subtype")?;
    assert_eq!(observed.name, "arm64e");
    assert_eq!(observed.cpu_subtype, ARM64E);
    assert!(observed.kernel_abi && !observed.is_arm64e_x1());
    let window = instructions_at(image, pc, 2)?;
    let word = if extended {
        assert_eq!(window.status, WindowStatus::Complete, "{window:?}");
        assert_eq!(window.instructions.len(), 2);
        assert_eq!(window.instructions[0].instruction, UMAX);
        assert_eq!(window.instructions[1].observed.bytes, "c0035fd6");
        assert!(window.undecoded.is_none());
        &window.instructions[0].observed
    } else {
        assert_eq!(window.status, WindowStatus::Partial, "{window:?}");
        assert_eq!(window.reason, Some(WindowReason::UndecodedInstruction));
        assert!(window.instructions.is_empty());
        window.undecoded.as_ref().context("undecoded word")?
    };
    assert_eq!(word.address, format!("0x{pc:x}"));
    assert_eq!(word.file_offset, 0x4000);
    assert_eq!(word.bytes, "2965ca1a");
    Ok(())
}

#[test]
fn cssc_windows_distinguish_parent_and_sibling_without_changing_metadata() -> Result<()> {
    for subtype in [ARM64E, X1] {
        let (bytes, pc) = cssc_kernel(subtype);
        let input = Fixture::build_with_bytes(&bytes);
        let (root, id) = (&input.root, &input.binary_id);
        let parent = open_snapshot(root, id)?;
        let outer = crate::macho_fileset::inspect(&parent, 0, 2)?;
        assert_eq!(outer.header.unwrap().cpu_subtype, subtype);
        assert_eq!(outer.entries[0].id, "com.apple.kernel");
        let mixed = subtype == X1;
        let (view, _) = crate::fileset_view::select(root, &parent, id, 0)?;
        let v1 = descriptor(b"ZWFSV001", id, 0);
        let legacy = crate::native_view::publish(root, &v1)?;
        check_window(&open(root, &legacy)?, pc, false)?;
        check_window(&Image::open_fileset_image(&parent, 0)?, pc, false)?;
        check_window(&Image::open_fileset(&parent, 0, true)?, pc, mixed)?;
        check_window(&open(root, &view)?, pc, mixed)?;
        let expected = if mixed {
            descriptor(b"ZWFSV002", id, 0)
        } else {
            v1
        };
        assert_eq!(fs::read(&view.path)?, expected);
        if !mixed {
            let key = SnapshotCpu::Other.rendering_key(MACHO_AARCH64_OBJC_MESSAGES_SWEEP_PROFILE);
            let limits = DiscoveryLimits::default();
            let plan = prepare_sweep(root, &view.binary_id, limits)?;
            assert_eq!(plan.sweep_id, profile_id_for(limits, &key)?);
            let alias = crate::native_view::publish(root, &descriptor(b"ZWFSV002", id, 0))?;
            assert!(open(root, &alias).is_err());
        }

        let (sibling, _) = crate::fileset_view::select(root, &parent, id, 1)?;
        assert_eq!(fs::read(&sibling.path)?, descriptor(b"ZWFSV001", id, 1));
        let variant = open(root, &sibling)?.info.architecture_variant.unwrap();
        assert_eq!(variant.cpu_subtype, X1);
        assert!(variant.is_arm64e_x1());
        assert_eq!(
            snapshot_sweep_profile(root, &sibling.path)?.0,
            MACHO_ARM64E_X1_SWEEP_PROFILE
        );
        let alias = crate::native_view::publish(root, &descriptor(b"ZWFSV002", id, 1))?;
        assert!(open(root, &alias).is_err());
    }
    Ok(())
}

fn check_ir(ir: &FunctionIr, pc: u64) {
    let register = |name: &str, bits| Location::Register {
        slice: RegisterSlice {
            root: name.into(),
            low_bit: 0,
            bits,
        },
    };
    let read = |name: &str, bits| Value::Read {
        location: Box::new(register(name, bits)),
    };
    let rows = &ir.blocks[0].instructions;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].address, pc);
    assert_eq!(rows[0].status, LiftStatus::Exact);
    assert_eq!(
        rows[0].effects,
        [Effect::Write {
            destination: register("x9", 32),
            value: Value::Aarch64Intrinsic {
                op: Aarch64IntrinsicOp::Maximum {
                    signed: false,
                    bits: 32,
                },
                operands: vec![read("x9", 32), read("x10", 32)],
            },
            zero_extend_upper: true,
        }]
    );
    assert_eq!(rows[1].address, pc + 4);
    assert_eq!(rows[1].status, LiftStatus::Exact);
    assert_eq!(
        rows[1].effects,
        [Effect::RegisterReturn {
            target: read("x30", 64)
        }]
    );
}

fn read_pins(
    root: &Path,
    id: &str,
    sweep: &str,
    pc: u64,
    extended: bool,
    lifted: LiftStatus,
) -> Result<(String, String, Vec<String>)> {
    let done = run_sweep_slice(root, id, sweep, 16)?;
    assert_eq!(done.failed + done.pending + done.unsupported, 0);
    let entry = read_sweep_page(root, id, sweep, 0, 16)?
        .entries
        .into_iter()
        .find(|e| e.candidate.address == pc)
        .context("missing LC_FUNCTION_STARTS seed")?;
    assert!(
        entry
            .candidate
            .evidence
            .contains(&CandidateEvidence::MachoFunctionStarts)
    );
    let result = entry.result.context("missing sweep row")?;
    let graph_id = result.graph_artifact_id.context("graph pin")?;
    let text_id = result.decompilation_artifact_id.context("text pin")?;
    let (graph, saved) = crate::store::load_function_graph(root, id, pc, Some(&graph_id), 8, 8)?;
    assert_eq!(saved, graph_id);
    let instructions = &graph.blocks[0].instructions;
    assert_eq!(instructions[0].bytes, "2965ca1a");
    let page = read_semantic_document_page(
        root,
        id,
        pc,
        &text_id,
        SemanticDocument::Ir,
        0,
        MAX_SEMANTIC_PAGE_BYTES,
    )?;
    assert_eq!(page.next_offset, None);
    let ir: FunctionIr = serde_json::from_slice(&STANDARD.decode(page.data_base64)?)?;
    if extended {
        assert_eq!(graph.status, AnalysisStatus::Complete);
        assert_eq!(graph.instruction_count, 2);
        assert_eq!(instructions[0].text, UMAX);
        assert_eq!(instructions[0].flow, "next");
        assert_eq!(instructions[0].successors.as_slice(), &[pc + 4]);
        assert_eq!(instructions[1].flow, "return");
        check_ir(&ir, pc);
    } else {
        assert_eq!(graph.status, AnalysisStatus::Partial);
        assert_eq!(graph.instruction_count, 1);
        assert_eq!(instructions[0].flow, "opaque");
        assert!(instructions[0].successors.is_empty());
        assert_eq!(ir.blocks[0].instructions[0].status, lifted);
    }
    let text = read_decompilation_page(root, id, pc, &text_id, 0, 128)?;
    assert_eq!(text.artifact.graph_artifact_id, graph_id);
    assert_eq!(text.next_offset, None);
    let lines = text.lines.into_iter().map(|line| line.text).collect();
    Ok((graph_id, text_id, lines))
}

#[test]
fn cssc_sweeps_keep_the_released_view_and_pins_in_either_order() -> Result<()> {
    let limits = DiscoveryLimits::default();
    let (bytes, pc) = cssc_kernel(X1);
    for new_first in [false, true] {
        let input = Fixture::build_with_bytes(&bytes);
        let (root, parent_id) = (&input.root, &input.binary_id);
        let parent = open_snapshot(root, parent_id)?;
        let legacy = crate::native_view::publish(root, &descriptor(b"ZWFSV001", parent_id, 0))?;
        let (selected, _) = crate::fileset_view::select(root, &parent, parent_id, 0)?;
        let (old, new) = (&legacy.binary_id, &selected.binary_id);
        assert_ne!(old, new);
        let base = newest_key(profile(MACHO_AARCH64_OBJC_MESSAGES_SWEEP_PROFILE));
        let released = with_slot_types(with_tail_jumps(with_arm_operands(with_expressions(
            base.clone(),
        ))));
        let old_plan =
            prepare_sweep_profile(root, old, limits, released, Some(&legacy.path), || {
                ImageSource::resolve_in_store(root, &legacy.path).map(SweepPlanImage::Stored)
            })?;
        let earlier = prepare_sweep(root, old, limits)?;
        let shared = SnapshotCpu::Other.rendering_key(&base.name);
        assert_eq!(earlier.sweep_id, profile_id_for(limits, &shared)?);
        let latest = prepare_sweep(root, new, limits)?;
        let (_, manifest) = open_plan(root, new, &latest.sweep_id)?;
        let key = manifest.profile.context("new fileset key")?;
        assert_eq!(key.name, MACHO_AARCH64_OBJC_MESSAGES_SWEEP_PROFILE);
        assert!(
            key.discovery
                .as_deref()
                .unwrap()
                .ends_with("+image-sweep-v200")
        );
        assert_eq!(key, SnapshotCpu::FilesetX1.rendering_key(&key.name));
        assert!(semantic_profile_of(Some(&key)).has_arm64e_x1());
        assert_ne!(latest.sweep_id, earlier.sweep_id);
        let detached = |id: &str| {
            prepare_sweep_without_snapshot(root, id, limits, || panic!("expected a sealed plan"))
        };
        assert_eq!(detached(old)?.sweep_id, earlier.sweep_id);
        assert_eq!(detached(new)?.sweep_id, latest.sweep_id);

        let read_old = || read_pins(root, old, &old_plan.sweep_id, pc, false, LiftStatus::Opaque);
        let read_new = || read_pins(root, new, &latest.sweep_id, pc, true, LiftStatus::Exact);
        let (before, after) = if new_first {
            let current = read_new()?;
            (read_old()?, current)
        } else {
            (read_old()?, read_new()?)
        };
        assert_ne!(before.0, after.0);
        assert_ne!(before.1, after.1);
        // Reading the word as `umax` belongs to the request of one-function
        // commands. The graph of this view still ends at it.
        let exact = LiftStatus::Exact;
        let prior = read_pins(root, old, &earlier.sweep_id, pc, false, exact)?;
        // Another analyzer: the graph is not the released one.
        assert_ne!(prior.0, before.0);
        assert_eq!(read_old()?, before);
        assert_eq!(read_new()?, after);
    }
    Ok(())
}

#[test]
fn ldg_fileset_view_preserves_both_pinned_lifts_in_either_order() -> Result<()> {
    use crate::decompile::pipeline::SsaDocument;
    use crate::decompile::{pipeline, profile};
    let previous = profile::before_aarch64_ldg();
    let request = profile::with_aarch64_ldg(previous);
    for word in [0xd960_0129_u32, 0xd960_01ce, 0xd960_02f7, 0xd97f_f020] {
        let (mut bytes, pc) = cssc_kernel(X1);
        bytes[0x4000..0x4004].copy_from_slice(&word.to_le_bytes());
        for new_first in [false, true] {
            let fixture = Fixture::build_with_bytes(&bytes);
            let root = &fixture.root;
            let parent = open_snapshot(root, &fixture.binary_id)?;
            let (view, _) = crate::fileset_view::select(root, &parent, &fixture.binary_id, 0)?;
            let id = &view.binary_id;
            let image = open(root, &view)?;
            let graph = crate::analysis::analyze_function(
                &image,
                pc,
                crate::analysis::Limits {
                    max_instructions: 8,
                    max_blocks: 8,
                },
            )?;
            assert_eq!(graph.instruction_count, 2);
            let record = &graph.blocks[0].instructions[0];
            assert_eq!(record.address, pc);
            assert_eq!(record.flow, "next");
            assert_eq!(record.successors.as_slice(), &[pc + 4]);
            let pin = crate::store::save_function(root, id, &graph)?.artifact_id;
            let mut records = Vec::new();
            for enabled in [new_first, !new_first] {
                let requested = if enabled { request } else { previous };
                let out = pipeline::run(&graph, &pipeline::Context::for_profile(requested));
                assert_eq!(out.profile.has_aarch64_ldg(), enabled);
                let lifted = &out.ir.blocks[0].instructions[0];
                assert_eq!(
                    lifted.status,
                    if enabled {
                        LiftStatus::Partial
                    } else {
                        LiftStatus::Opaque
                    }
                );
                assert_eq!(crate::ir::aarch64_ldg_partial(lifted), enabled);
                let words = out.decompilation.text();
                assert_eq!(words.contains("__aarch64_ldg"), enabled);
                let saved = crate::decomp_store::save_output_for_sweep(root, id, &pin, &out, None)?;
                let ssa = match &out.ssa {
                    SsaDocument::Pruned(_) if out.provenance.is_some() => {
                        serde_json::to_vec(&out.provenance)?
                    }
                    SsaDocument::Pruned(s) => serde_json::to_vec(s.as_ref())?,
                    SsaDocument::Legacy(_) => panic!("expected native SSA"),
                };
                records.push((saved.artifact_id, serde_json::to_vec(&out.ir)?, ssa, words));
            }
            assert_ne!(records[0].0, records[1].0);
            assert_ne!(records[0].1, records[1].1);
            drop(image);
            for index in [0, 1, 0] {
                let (semantic, ir, ssa, text) = &records[index];
                for (doc, expected) in [(SemanticDocument::Ir, ir), (SemanticDocument::Ssa, ssa)] {
                    let page = read_semantic_document_page(
                        root,
                        id,
                        pc,
                        semantic,
                        doc,
                        0,
                        MAX_SEMANTIC_PAGE_BYTES,
                    )?;
                    assert_eq!(page.next_offset, None);
                    assert_eq!(&STANDARD.decode(page.data_base64)?, expected);
                }
                let back = read_decompilation_page(root, id, pc, semantic, 0, 128)?;
                assert_eq!(back.artifact.graph_artifact_id, pin);
                assert_eq!(back.next_offset, None);
                let lines = back
                    .lines
                    .iter()
                    .map(|line| line.text.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                assert_eq!(lines, *text);
            }
        }
    }
    Ok(())
}
