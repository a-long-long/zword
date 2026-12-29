//! The emitter uses literal evidence both before and after simplification.
//! A fresh sweep must reproduce its recorded documents offline in either case.

use super::*;
use crate::analysis::{FunctionGraph, InstructionDecoder, InstructionSet, RecordBytes};
use crate::decompile::calls::CalleeSource;
use crate::decompile::literals::{ImportPointer, LiteralSource, StringWindow};
use crate::decompile::pipeline;
use iced_x86::FlowControl;

const SLOT: u64 = ENTRY + 0x2000;
const PAGE: u32 = 0xd000_0001; // adrp x1, 0x403000
const LOAD: u32 = 0xf940_0020; // ldr x0, [x1]
const RET: u32 = 0xd65f_03c0;

#[derive(Default)]
struct Table {
    symbols: bool,
    import: Option<ImportPointer>,
    constant: Option<u64>,
}

impl Table {
    fn bound(raw: &str) -> Self {
        Self {
            import: Some(ImportPointer {
                name: raw.strip_prefix('_').unwrap().to_owned(),
                raw: raw.to_owned(),
                library: Some("/usr/lib/libSystem.B.dylib".to_owned()),
            }),
            ..Self::default()
        }
    }
}

impl CalleeSource for Table {
    fn constant_literals(&self) -> Option<&dyn LiteralSource> {
        Some(self)
    }
}

impl LiteralSource for Table {
    fn string_window(&self, _: u64, _: usize) -> Option<StringWindow> {
        None
    }

    fn data_symbol(&self, address: u64) -> Option<(u64, String)> {
        (self.symbols && (SLOT..=SLOT + 1).contains(&address))
            .then(|| (address, format!("counter_{address:x}")))
    }

    fn import_pointer(&self, slot: u64) -> Option<&ImportPointer> {
        self.import.as_ref().filter(|_| slot == SLOT)
    }

    fn read_only_value(&self, address: u64, bits: u16) -> Option<u128> {
        self.constant
            .filter(|_| address == SLOT && bits == 64)
            .map(u128::from)
    }
}

/// Straight-line A64 blocks ending in a conditional branch or return.
/// Keep the decoder's branch target, fallthrough and text with the bytes.
fn arm64(words: &[u32]) -> FunctionGraph {
    let mut graph = crate::ir::arm64e_x1_tests::graph(words[0], ENTRY, "next");
    graph.boundary_confidence = BoundaryConfidence::Verified;
    graph.instruction_count = words.len();
    graph.limits.max_instructions = 64;
    let mut block = graph.blocks.pop().unwrap();
    let template = block.instructions.pop().unwrap();
    for (index, word) in words.iter().enumerate() {
        let bytes = word.to_le_bytes();
        let address = ENTRY + 4 * index as u64;
        let instruction =
            InstructionDecoder::new(InstructionSet::Aarch64, &bytes, address).decode();
        let mut record = template.clone();
        record.address = address;
        record.bytes = RecordBytes::new(&bytes);
        record.text = instruction.text(&mut None);
        let next = address + 4;
        let (flow, successors) = match instruction.flow().unwrap() {
            FlowControl::Next => ("next", smallvec::smallvec![next]),
            FlowControl::Return => ("return", smallvec::smallvec![]),
            FlowControl::ConditionalBranch => (
                "conditional_branch",
                smallvec::smallvec![instruction.direct_target(address).unwrap(), next],
            ),
            other => panic!("unexpected fixture flow {other:?}"),
        };
        record.flow = flow.into();
        record.successors = successors;
        block.instructions.push(record);
        if flow != "next" {
            block.successors = block.instructions.last().unwrap().successors.clone();
            graph.blocks.push(block.clone());
            block.start = next;
            block.instructions.clear();
        }
    }
    assert!(block.instructions.is_empty());
    graph
}

/// Compare against the prior recording of exactly the same render. The log
/// can change its encoding without changing the profile or printed output.
fn recorded(
    graph: &FunctionGraph,
    table: &dyn CalleeSource,
    requested: &'static SemanticProfile,
) -> Result<(Output, CalleeLog, CalleeLog)> {
    let selected = profile::for_graph_with_callees(requested, graph, table);
    let context = pipeline::Context::for_profile(selected);
    let old = Recording::for_profile(table, selected);
    let before = pipeline::run_owned_with(graph.clone(), &context, &old);
    let current = Recording::for_graph(table, selected, graph);
    let output = pipeline::run_owned_with(graph.clone(), &context, &current);
    assert_eq!(output.profile.id, selected.id);
    assert_eq!(before.profile.id, selected.id);
    assert_eq!(
        serde_json::to_vec(&before.decompilation)?,
        serde_json::to_vec(&output.decompilation)?
    );
    assert_eq!(before.provenance, output.provenance);
    assert_eq!(
        serde_json::to_vec(&before.ir)?,
        serde_json::to_vec(&output.ir)?
    );
    Ok((output, current.into_log(), old.into_log()))
}

fn reopen(graph: FunctionGraph, table: Table, shown: &str) -> Result<()> {
    let (mut output, log, old) = recorded(&graph, &table, profile::current())?;
    let printed = output.decompilation.text();
    assert!(printed.contains(shown), "{printed}");
    let bytes = log.encode(ENTRY)?;
    assert_eq!(old.encode(ENTRY)?[0], 4);
    assert_eq!(bytes[0], 6);
    let decode = |profile_id, format: &str| {
        CalleeLog::decode_for_profile(&bytes, ENTRY, profile_id, &graph.architecture, format)
    };
    assert_eq!(decode(output.profile.id, "macho")?, log);
    let earlier =
        profile::for_graph_with_callees(profile::before_aarch64_call_arguments(), &graph, &table);
    assert!(decode(earlier.id, "macho").is_err());
    assert!(decode(output.profile.id, "elf").is_err());
    let expected = serde_json::to_vec(
        output
            .provenance
            .as_deref()
            .context("expected provenance")?,
    )?;
    let ir = serde_json::to_vec(&output.ir)?;
    let mut hash = Sha256::new();
    hash.update(&bytes);
    hash.update(&expected);
    let digest = format!("{:x}", hash.finalize());
    output.release_working_state();

    // Neither store contains the image. Both pack layouts must give the
    // same artifact ID and recover the writer's original tokenized lines.
    let files = TestStore::new()?;
    let batches = TestStore::new()?;
    let pin = crate::store::save_function(&files.0, BINARY_ID, &graph)?.artifact_id;
    assert_eq!(
        crate::store::save_function(&batches.0, BINARY_ID, &graph)?.artifact_id,
        pin
    );
    let saved = save_output_for_sweep(&files.0, BINARY_ID, &pin, &output, Some(&log))?;
    let (batch, staged) = stage_output_batch(&batches.0, BINARY_ID, &pin, &output, Some(&log))?;
    let mut writer = batch_pack::BatchWriter::new(&batches.0, BINARY_ID)?;
    writer.append(staged.context("expected staged pack")?)?;
    writer.commit()?;
    assert_eq!(batch.artifact_id, saved.artifact_id);
    let id = &saved.artifact_id;
    let mut answer_offset = None;
    for root in [&files.0, &batches.0] {
        let (mut storage, manifest) = read_manifest(root, BINARY_ID, ENTRY, id)?;
        assert_eq!(manifest.layout, Some(IR_UNRECORDED_LAYOUT));
        assert!(manifest.ssa.derived);
        assert_eq!(manifest.documents_sha256.as_ref(), Some(&digest));
        let answers = manifest.callees.as_ref().context("missing callee log")?;
        assert_eq!(storage.read_blob(answers)?, bytes);
        answer_offset.get_or_insert(answers.pack_offset + answers.bytes - 1);
        for (kind, want) in [
            (SemanticDocument::Ssa, &expected),
            (SemanticDocument::Ir, &ir),
        ] {
            clear_derived_documents();
            batch_pack::clear_caches();
            let (_, read) = read_whole_document(root, id, kind)?;
            assert_eq!(&read, want);
        }
        let page =
            read_decompilation_page(root, BINARY_ID, ENTRY, id, 0, MAX_DECOMPILATION_PAGE_LINES)?;
        assert_eq!(page.next_offset, None);
        assert_eq!(
            serde_json::to_vec(&page.lines)?,
            serde_json::to_vec(&output.decompilation.lines)?
        );
    }
    let path = pack_path(&function_dir(&files.0, BINARY_ID, ENTRY)?, id);
    let export = || export_decompilation_pack(&files.0, BINARY_ID, ENTRY, id, MAX_BLOB_BYTES);
    let original = export()?;
    change_pack_byte(&path, answer_offset.unwrap())?;
    clear_derived_documents();
    assert!(read_whole_document(&files.0, id, SemanticDocument::Ssa).is_err());
    assert!(read_whole_document(&files.0, id, SemanticDocument::Ir).is_err());
    assert!(export().is_err());
    change_pack_byte(&path, answer_offset.unwrap())?;
    assert_eq!(export()?, original);
    Ok(())
}

#[test]
fn a_decodable_symbol_edit_invalidates_both_documents_and_export() -> Result<()> {
    let graph = arm64(&[PAGE, LOAD, RET]);
    let table = Table {
        symbols: true,
        ..Table::default()
    };
    let (output, log, _) = recorded(&graph, &table, profile::current())?;
    let files = TestStore::new()?;
    let root = &files.0;
    let graph_id = crate::store::save_function(root, BINARY_ID, &graph)?.artifact_id;
    let id = save_output_for_sweep(root, BINARY_ID, &graph_id, &output, Some(&log))?.artifact_id;
    let export = || export_decompilation_pack(root, BINARY_ID, ENTRY, &id, MAX_BLOB_BYTES);
    let original = export()?;
    let (_, manifest) = read_manifest(root, BINARY_ID, ENTRY, &id)?;
    let answers = manifest.callees.as_ref().context("missing callee log")?;
    let digest = manifest
        .documents_sha256
        .as_deref()
        .context("missing digest")?;

    // Change the final digit of the name from 0 to 1 without touching the
    // address or the length. The new name is just as valid as the old one.
    let bytes = log.encode(ENTRY)?;
    assert_eq!(bytes[0], 6);
    let name = b"counter_403000";
    let index = bytes
        .windows(name.len())
        .position(|word| word == name)
        .context("missing recorded data symbol")?
        + name.len()
        - 1;
    let offset = answers.pack_offset + index as u64;
    let path = pack_path(&function_dir(root, BINARY_ID, ENTRY)?, &id);
    change_pack_byte(&path, offset)?;
    let (mut storage, _) = read_manifest(root, BINARY_ID, ENTRY, &id)?;
    let changed = storage.read_blob(answers)?;
    let decoded = CalleeLog::decode_for_profile(
        &changed,
        ENTRY,
        manifest.semantic_profile,
        &graph.architecture,
        &graph.format,
    )?;
    let literals = decoded
        .constant_literals()
        .context("missing replay literals")?;
    assert_eq!(
        literals.data_symbol(SLOT),
        Some((SLOT, "counter_403001".into()))
    );
    // The SSA document itself is unchanged. Only the log's contribution
    // to the combined digest can expose the substitution.
    let context = pipeline::Context::for_profile(output.profile);
    let replay = pipeline::run_owned_with(graph, &context, &decoded);
    assert!(replay.decompilation.text().contains("&counter_403001"));
    assert_eq!(output.provenance, replay.provenance);
    drop(storage);

    let mismatch = format!("do not match their recorded SHA-256 {digest}");
    for kind in [SemanticDocument::Ssa, SemanticDocument::Ir] {
        clear_derived_documents();
        let error = read_whole_document(root, &id, kind).unwrap_err();
        assert!(error.to_string().contains(&mismatch), "{error:#}");
    }
    let error = export().unwrap_err();
    assert!(error.to_string().contains(&mismatch), "{error:#}");
    change_pack_byte(&path, offset)?;
    assert_eq!(export()?, original);
    Ok(())
}

#[test]
fn single_use_symbols_replay_with_the_original_token_count() -> Result<()> {
    let table = || Table {
        symbols: true,
        ..Table::default()
    };
    for load in [0x3940_0020, 0x7940_0020, 0xb940_0020, LOAD] {
        reopen(arm64(&[PAGE, load, RET]), table(), "&counter_403000")?;
    }
    // Two byte loads at distinct addresses, both part of the return value.
    reopen(
        arm64(&[PAGE, 0x3940_0020, 0x3940_0422, 0x8b02_0000, RET]),
        table(),
        "&counter_403001",
    )
}

#[test]
fn a_folded_read_only_value_and_an_import_replay_without_their_image() -> Result<()> {
    let graph = arm64(&[PAGE, LOAD, RET]);
    reopen(
        graph.clone(),
        Table {
            constant: Some(0x1122_3344_0400_0100),
            ..Table::default()
        },
        "0x1122334404000100",
    )?;
    reopen(graph, Table::bound("__os_log_default"), "&_os_log_default")
}

#[test]
fn a_darwin_guard_replays_the_same_pruned_branch_and_origins() -> Result<()> {
    let graph = arm64(&[
        PAGE,
        0xf940_0022, // ldr x2, [x1]
        0xf940_0042, // ldr x2, [x2]
        0xf81f_03e2, // stur x2, [sp, #-16]
        0xf900_0420, // str x0, [x1, #8]
        0xf85f_03e3, // ldur x3, [sp, #-16]
        0xf940_0022, // ldr x2, [x1]
        0xf940_0042, // ldr x2, [x2]
        0xeb02_007f, // cmp x3, x2
        0x5400_0061, // b.ne +12
        0xd280_00a0, // mov x0, #5
        RET,
        0xd280_0000, // mov x0, #0
        RET,
    ]);
    let (plain, _, _) = recorded(&graph, &Table::default(), profile::current())?;
    assert!(!plain.decompilation.text().contains("stack canary"));
    reopen(
        graph,
        Table::bound("___stack_chk_guard"),
        "stack canary __stack_chk_guard is intact",
    )
}

#[test]
fn unchanged_profiles_and_empty_literal_answers_keep_their_pins() -> Result<()> {
    let graph = arm64(&[PAGE, LOAD, RET]);
    let mut elf = graph.clone();
    elf.format = "elf".to_owned();
    // mov rax, [rip + 0x1ff9]; ret. The source also has an answer at SLOT.
    let mut intel = crate::analysis::test_x64_graph(
        &[0x48, 0x8b, 0x05, 0xf9, 0x1f, 0x00, 0x00, 0xc3],
        ENTRY,
        ENTRY,
    );
    let elf_x64 = intel.clone();
    intel.format = "macho".to_owned();
    let symbols = Table {
        symbols: true,
        ..Table::default()
    };
    for (graph, table, requested) in [
        (&graph, &Table::default(), profile::current()),
        (&graph, &symbols, profile::before_aarch64_call_arguments()),
        (&elf, &symbols, profile::before_ssa_provenance()),
        (&elf, &Table::default(), profile::current()),
        (&elf_x64, &Table::default(), profile::current()),
        (&intel, &symbols, profile::current()),
    ] {
        let (output, log, old) = recorded(graph, table, requested)?;
        let legacy = old.encode(ENTRY)?;
        assert_eq!(legacy[0], 4);
        assert_eq!(log.encode(ENTRY)?, legacy);
        let root = TestStore::new()?;
        let pin = crate::store::save_function(&root.0, BINARY_ID, graph)?.artifact_id;
        let save =
            |answers| save_output_for_sweep(&root.0, BINARY_ID, &pin, &output, Some(answers));
        assert_eq!(save(&old)?.artifact_id, save(&log)?.artifact_id);
    }
    Ok(())
}

/// A single named load used five tokens. The old log lost the symbol,
/// and the reader's extra global declaration used a sixth token without
/// changing the document size. The new log must reproduce the writer's
/// original documents without the image, leaving that old pin untouched.
fn named_load(
    graph: FunctionGraph,
    source: &dyn CalleeSource,
    binary: &str,
    symbol: &str,
    version: u8,
    old_digest: &str,
) -> Result<()> {
    let entry = graph.entry;
    let prior = profile::before_ssa_provenance();
    let (old, old_log, plain) = recorded(&graph, source, prior)?;
    let (new, new_log, without_literals) = recorded(&graph, source, profile::current())?;
    assert_eq!(old_log, plain);
    assert_eq!(old_log, without_literals);
    let (status, status_log, status_plain) = recorded(
        &graph,
        source,
        profile::before_individual_frame_declarations(),
    )?;
    assert_eq!(old.profile.id ^ status.profile.id, 1 << 105);
    assert_eq!(
        status.profile.id ^ new.profile.id,
        if version == 7 {
            (1 << 60)
                | (1 << 88)
                | (1 << 89)
                | (1 << 93)
                | (1 << 94)
                | (1 << 96)
                | (1 << 98)
                | (1 << 106)
                | (1 << 107)
                | (1 << 108)
        } else if graph.architecture == "x86_64" {
            (1 << 60) | (1 << 88) | (1 << 89)
        } else {
            (1 << 60) | (1 << 88)
        }
    );
    assert_eq!(status_log, new_log);
    assert_eq!(status_plain, without_literals);
    assert_eq!(status.provenance, new.provenance);
    assert_eq!(
        serde_json::to_vec(&status.ir)?,
        serde_json::to_vec(&new.ir)?
    );
    assert_eq!(
        serde_json::to_vec(&status.decompilation)?,
        serde_json::to_vec(&new.decompilation)?
    );
    assert_eq!(old.provenance, new.provenance);
    assert_eq!(serde_json::to_vec(&old.ir)?, serde_json::to_vec(&new.ir)?);
    assert_eq!(
        serde_json::to_vec(&old.decompilation)?,
        serde_json::to_vec(&new.decompilation)?
    );
    let printed = old.decompilation.text();
    assert!(printed.contains(symbol), "{printed}");
    let original = old.provenance.as_deref().context("writer provenance")?;
    assert_eq!(original.status, old.ssa.status());
    assert_eq!(original.counts.tokens, 5);
    let ssa = serde_json::to_vec(original)?;
    let ir = serde_json::to_vec(&old.ir)?;
    let legacy = old_log.encode(entry)?;
    let bytes = new_log.encode(entry)?;
    assert_eq!(legacy[0], 4);
    assert_eq!(&bytes[..2], &[version, 0]);
    let decode = |id, arch: &str, format: &str| {
        CalleeLog::decode_for_profile(&bytes, entry, id, arch, format)
    };
    let arch = graph.architecture.as_str();
    let format = match version {
        7 | 8 => "elf",
        10 => "pe",
        _ => unreachable!(),
    };
    assert_eq!(graph.format, format);
    assert_eq!(decode(new.profile.id, arch, format)?, new_log);
    assert!(decode(old.profile.id, arch, format).is_err());
    assert!(decode(new.profile.id, arch, "macho").is_err());
    // Check a second graph with a valid profile for a different ABI.
    let mut other = if version == 7 {
        arm64(&[PAGE, LOAD, RET])
    } else {
        crate::analysis::test_x64_graph(&[0xc3], ENTRY, ENTRY)
    };
    other.format = "elf".to_owned();
    let selected = profile::for_graph(profile::current(), &other);
    assert!(selected.has_ssa_provenance());
    assert!(decode(selected.id, &other.architecture, &other.format).is_err());

    let combined = |log: &[u8]| {
        let mut hash = Sha256::new();
        hash.update(log);
        hash.update(&ssa);
        format!("{:x}", hash.finalize())
    };
    assert_eq!(combined(&legacy), old_digest);
    let detached = TestStore::new()?;
    let root = &detached.0;
    let pin = crate::store::save_function(root, binary, &graph)?.artifact_id;
    let save = |output: &Output, log: &CalleeLog, raw: &[u8]| -> Result<_> {
        let id = save_output_for_sweep(root, binary, &pin, output, Some(log))?.artifact_id;
        let (mut storage, manifest) = read_manifest(root, binary, entry, &id)?;
        assert_eq!(manifest.layout, Some(IR_UNRECORDED_LAYOUT));
        assert!(manifest.ssa.derived && manifest.ir.is_none() && manifest.hir.is_none());
        assert_eq!(manifest.ssa.bytes, ssa.len() as u64);
        assert_eq!(manifest.documents_sha256.as_ref(), Some(&combined(raw)));
        assert_eq!(
            storage.read_blob(manifest.callees.as_ref().context("recorded answers")?)?,
            raw
        );
        let page =
            read_decompilation_page(root, binary, entry, &id, 0, MAX_DECOMPILATION_PAGE_LINES)?;
        assert_eq!(page.next_offset, None);
        assert_eq!(
            serde_json::to_vec(&page.lines)?,
            serde_json::to_vec(&old.decompilation.lines)?
        );
        Ok(id)
    };
    let read = |id: &str, kind| {
        read_semantic_document_page(root, binary, entry, id, kind, 0, MAX_SEMANTIC_PAGE_BYTES)
    };
    let export = |id: &str| export_decompilation_pack(root, binary, entry, id, MAX_BLOB_BYTES);
    let before = save(&old, &old_log, &legacy)?;
    let directory = function_dir(root, binary, entry)?;
    let path = pack_path(&directory, &before);
    let original_pack = fs::read(&path)?;
    let reject_prior = || -> Result<()> {
        let mismatch = format!("do not match their recorded SHA-256 {old_digest}");
        for kind in [SemanticDocument::Ssa, SemanticDocument::Ir] {
            let error = read(&before, kind).unwrap_err();
            assert!(error.to_string().contains(&mismatch), "{error:#}");
        }
        let error = export(&before).unwrap_err();
        assert!(error.to_string().contains(&mismatch), "{error:#}");
        assert_eq!(fs::read(&path)?, original_pack);
        Ok(())
    };
    reject_prior()?;
    let intermediate = save(&status, &status_log, &bytes)?;
    let after = save(&new, &new_log, &bytes)?;
    // The graphs whose two profiles differ, as listed above.
    assert_eq!(intermediate != after, status.profile.id != new.profile.id);
    for id in [&intermediate, &after] {
        assert_ne!(&before, id);
        let path = pack_path(&directory, id);
        let fresh_pack = fs::read(&path)?;
        for (kind, want) in [(SemanticDocument::Ssa, &ssa), (SemanticDocument::Ir, &ir)] {
            clear_derived_documents();
            let page = read(id, kind)?;
            assert_eq!(page.next_offset, None);
            assert_eq!(page.document_sha256, format!("{:x}", Sha256::digest(want)));
            assert_eq!(
                STANDARD.decode(page.data_base64)?.as_slice(),
                want.as_slice()
            );
        }
        assert_eq!(export(id)?, fresh_pack);
        assert_eq!(fs::read(path)?, fresh_pack);
    }
    reject_prior()
}

#[test]
fn elf_x64_rip_relative_symbol_replays_without_the_image() -> Result<()> {
    use crate::decompile::callees::CalleeNames;
    use crate::strings::{fixtures, import_fixture};

    // The fixture's main computes the address of a weak object in .rodata.
    // Load the object instead. Give it a plain 12-byte C identifier.
    let mut bytes = fixtures::elf64();
    assert_eq!(bytes[0x101], 0x8d);
    bytes[0x101] = 0x8b;
    assert_eq!(&bytes[0x432..0x43e], b"_ZN3foo3barE");
    bytes[0x432..0x43e].copy_from_slice(b"namedcounter");
    let files = TestStore::new()?;
    let binary = import_fixture(&files.0, &bytes);
    let path = crate::store::open_snapshot(&files.0, &binary)?;
    let image = crate::image::Image::open_snapshot_bytes(&path, bytes.into())?;
    let names = CalleeNames::build(&image, Some((&files.0, &path)));
    assert_eq!(
        names.data_symbol(0x600200),
        Some((0x600200, "namedcounter".to_owned()))
    );
    let graph = crate::analysis::analyze_function(
        &image,
        0x400100,
        crate::analysis::Limits {
            max_instructions: 64,
            max_blocks: 16,
        },
    )?;
    named_load(
        graph,
        &names,
        &binary,
        "&namedcounter",
        7,
        "880e0b5c6a1ffad8f7a85578524ccd773e16149d9776a4667b77c8593a4200a8",
    )
}

#[test]
fn elf_aarch64_named_load_replays_without_the_image() -> Result<()> {
    let mut graph = arm64(&[PAGE, LOAD, RET]);
    graph.format = "elf".to_owned();
    let table = Table {
        symbols: true,
        ..Table::default()
    };
    named_load(
        graph,
        &table,
        BINARY_ID,
        "&counter_403000",
        8,
        "92c1aa6099470e4abf289630ff0458662fe494eb1b0d3e9370ffc1a00e3243b7",
    )
}

#[test]
fn pe_x64_named_load_replays_without_a_call_or_an_image() -> Result<()> {
    // mov rax, [rip + 0x1ff9] loads SLOT. No call supplies a symbol name.
    let bytes = [0x48, 0x8b, 0x05, 0xf9, 0x1f, 0, 0, 0xc3];
    let mut graph = crate::analysis::test_x64_graph(&bytes, ENTRY, ENTRY);
    graph.format = "pe".to_owned();
    assert!(graph.call_targets.is_empty());
    let table = Table {
        symbols: true,
        ..Table::default()
    };
    let profile = profile::for_graph(profile::current(), &graph);
    assert_eq!(
        profile::base_profile_id(profile.id),
        profile::MIPS_O32_PROFILE
    );
    assert!(!profile.has_pe_zeroed_arguments());
    named_load(
        graph,
        &table,
        BINARY_ID,
        "&counter_403000",
        10,
        "6394ec1f60c0be8cd2e67b4b5c020fb7ca27f7a53d9e0f26d5aaaef4b86e1d7d",
    )
}
