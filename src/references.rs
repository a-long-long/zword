//! Pinned, target-sorted references derived from stored sweep graphs.

use std::{
    fs::{self, File, OpenOptions},
    io::{BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use iced_x86::FlowControl;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    analysis::{
        AnalysisStatus, Block, DecodedInstruction, FunctionGraph, InstructionDecoder,
        InstructionRecord, InstructionSet,
    },
    discovery::DiscoveryStatus,
    image::Image,
    ir::decode_hex,
    pe_import_calls,
    store::{
        Materialization, is_redirect, load_function_graph, object_directory,
        read_function_page_artifact, validate_binary_id,
    },
    sweep::{SweepGraphPin, pinned_graphs},
};

#[path = "aarch64_data_references.rs"]
mod arm_data;
#[path = "code_index.rs"]
pub mod code_index;
#[path = "riscv_refs.rs"]
mod riscv_data;
#[path = "x86_data_references.rs"]
mod x86_data;

pub const MAX_REFERENCE_PAGE: usize = 128;
pub const MAX_DATA_REFERENCE_BLOCKS: usize = 16;
/// Instructions, references and graphs one index holds. A build that
/// reaches a bound stops there, and the index is partial and budget-limited.
/// Until batch 9 the bounds were 1,000,000 instructions, 262,144 references
/// and 20,000 graphs, which the sweep of an 8 MiB executable exceeds: its
/// index then ended in the middle of the address space. An index written
/// under the earlier bounds is read as before.
const MAX_INSTRUCTIONS: usize = 16_000_000;
const MAX_REFERENCES: usize = 4_194_304;
const MAX_GRAPHS: usize = 262_144;
/// Rows sorted in memory at a time. A build with more rows writes each
/// sorted run to its staging directory and merges the runs, so its memory
/// does not grow with the index.
const RUN_ROWS: usize = 262_144;
const ROWS_PER_CHUNK: usize = 256;
const ROW_BYTES: usize = 37;
const MAX_TABLE_ENTRIES: usize = 128;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
const TRAILER_MAGIC: &[u8; 8] = b"ZWORDX01";
const TRAILER_BYTES: u64 = 16;
const SETUP_TAG: u8 = 0x80;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ReferenceKind {
    Call = 0,
    Jump = 1,
    ConditionalBranch = 2,
    JumpTable = 3,
    /// A call through a PE or XBE import slot. The indexed target is the slot VA.
    ImportCall = 4,
    /// A jump through a PE or XBE import slot. The indexed target is the slot VA.
    ImportJump = 5,
    DataAddress = 6,
    DataRead = 7,
    DataWrite = 8,
    DataReadWrite = 9,
}

impl ReferenceKind {
    fn is_data(self) -> bool {
        matches!(
            self,
            Self::DataAddress | Self::DataRead | Self::DataWrite | Self::DataReadWrite
        )
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ReferenceCoverage {
    pub candidate_count: usize,
    pub pending_candidates: usize,
    pub missing_graphs: usize,
    pub graphs_indexed: usize,
    pub partial_graphs: usize,
    pub unreadable_graphs: usize,
    pub instructions_indexed: usize,
    pub references: usize,
    /// All indirect branch and call sites, including recovered table dispatches.
    pub indirect_sites: usize,
    /// The subset of indirect sites with fully validated table targets.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub resolved_table_sites: usize,
    /// Indirect sites attributed to an import slot. The runtime destination remains indirect.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub annotated_import_sites: usize,
    /// Encoded address computations and statically located memory operands.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub data_references: usize,
    pub unresolved_direct_sites: usize,
    pub unexplored_bytes: u64,
    pub discovery_status: DiscoveryStatus,
    pub budget_limited: bool,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ReferenceMetadata {
    pub schema_version: u32,
    pub binary_id: String,
    pub sweep_id: String,
    pub status: ReferenceStatus,
    pub coverage: ReferenceCoverage,
}

#[derive(Debug, Serialize)]
pub struct ReferenceIndex {
    pub index_id: String,
    #[serde(flatten)]
    pub metadata: ReferenceMetadata,
}

#[derive(Debug, Serialize)]
pub struct ReferencePage {
    /// The index's status, repeated at the top of the answer: `complete`
    /// only when every candidate's graph is indexed and none is partial.
    pub status: ReferenceStatus,
    /// Why the rows below may not be every reference to the target, one
    /// sentence per cause, with the counts from the index's coverage. Empty
    /// for a complete index.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<String>,
    /// What an incomplete answer does and does not prove, and the call that
    /// does not depend on the sweep.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<&'static str>,
    pub index: ReferenceIndex,
    pub target: u64,
    pub offset: usize,
    pub total: usize,
    pub next_offset: Option<usize>,
    pub references: Vec<Reference>,
}

const NO_ROWS_NOTE: &str = "No reference to this target is in the index, and the index is not \
                            complete (see incomplete), so this is not evidence that nothing \
                            refers to it. The one-call xrefs and callers tools decode the image \
                            itself and do not depend on the sweep's graphs.";
const SOME_ROWS_NOTE: &str = "The rows are valid, but the index is not complete (see \
                              incomplete), so there may be more references than these. The \
                              one-call xrefs and callers tools decode the image itself and do \
                              not depend on the sweep's graphs.";

/// The causes that keep an index from being the whole answer, in words an
/// agent can act on. Every count is the stored coverage's.
fn incomplete_reasons(metadata: &ReferenceMetadata, last_indexed: Option<u64>) -> Vec<String> {
    let coverage = &metadata.coverage;
    let mut reasons = Vec::new();
    match coverage.discovery_status {
        DiscoveryStatus::Unsupported => {
            reasons.push("function discovery does not support this input".to_owned());
        }
        DiscoveryStatus::Failed => reasons.push("function discovery failed".to_owned()),
        DiscoveryStatus::Complete | DiscoveryStatus::Partial => {}
    }
    if coverage.budget_limited {
        let through = last_indexed.map_or_else(String::new, |address| {
            format!(", in the sweep's order through 0x{address:x}")
        });
        reasons.push(format!(
            "the index reached its size bound: {} of {} functions are indexed{through}; \
             references made from the others are missing (an index built by an earlier \
             version had a lower bound: build it again)",
            coverage.graphs_indexed, coverage.candidate_count
        ));
    }
    if coverage.pending_candidates > 0 {
        reasons.push(format!(
            "{} of {} functions were not swept yet when the index was built: run the sweep to \
             the end and build the index again",
            coverage.pending_candidates, coverage.candidate_count
        ));
    }
    if coverage.missing_graphs > 0 {
        reasons.push(format!(
            "{} swept functions have no stored graph (their analysis failed or is unsupported)",
            coverage.missing_graphs
        ));
    }
    if coverage.unreadable_graphs > 0 {
        reasons.push(format!(
            "{} stored graphs could not be read",
            coverage.unreadable_graphs
        ));
    }
    if coverage.partial_graphs > 0 {
        reasons.push(format!(
            "{} of {} indexed function graphs are partial: code their traversal did not reach \
             or decode is not indexed",
            coverage.partial_graphs, coverage.graphs_indexed
        ));
    }
    let unresolved_indirect = coverage
        .indirect_sites
        .saturating_sub(coverage.resolved_table_sites)
        .saturating_sub(coverage.annotated_import_sites);
    if unresolved_indirect > 0 {
        reasons.push(format!(
            "{unresolved_indirect} indirect call and jump sites have no statically known target"
        ));
    }
    if coverage.unresolved_direct_sites > 0 {
        reasons.push(format!(
            "{} direct transfer sites could not be decoded again from their stored bytes",
            coverage.unresolved_direct_sites
        ));
    }
    if coverage.unexplored_bytes > 0 || coverage.discovery_status == DiscoveryStatus::Partial {
        reasons.push(format!(
            "function discovery is partial: {} executable bytes belong to no swept function",
            coverage.unexplored_bytes
        ));
    }
    if reasons.is_empty() && !matches!(metadata.status, ReferenceStatus::Complete) {
        reasons.push("the index does not cover every function of the sweep".to_owned());
    }
    reasons
}

#[derive(Debug, Serialize)]
pub struct Reference {
    pub kind: ReferenceKind,
    pub source: u64,
    pub function_address: u64,
    pub graph_artifact_id: String,
    pub size: u8,
    pub bytes: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup: Option<ReferenceSetup>,
}

#[derive(Debug, Serialize)]
pub struct ReferenceSetup {
    pub address: u64,
    pub bytes: String,
}

#[derive(Debug, Serialize)]
pub struct FunctionDataPage {
    pub binary_id: String,
    pub address: u64,
    pub graph_artifact_id: String,
    pub offset: usize,
    pub next_offset: Option<usize>,
    pub blocks: Vec<DataReferenceBlock>,
}

#[derive(Debug, Serialize)]
pub struct DataReferenceBlock {
    pub address: u64,
    pub references: Vec<FunctionDataReference>,
}

#[derive(Debug, Serialize)]
pub struct FunctionDataReference {
    pub target: u64,
    pub source: u64,
    pub kind: ReferenceKind,
    pub size: u8,
    pub bytes: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup: Option<ReferenceSetup>,
}

struct DataUse {
    target: u64,
    kind: ReferenceKind,
    bytes: [u8; 15],
    setup: Option<[u8; 4]>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Chunk {
    first_target: u64,
    last_target: u64,
    sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    metadata: ReferenceMetadata,
    graphs: Vec<SweepGraphPin>,
    chunks: Vec<Chunk>,
}

#[derive(Clone, Copy)]
struct Row {
    target: u64,
    source: u64,
    graph: u32,
    kind: ReferenceKind,
    size: u8,
    bytes: [u8; 15],
    has_setup: bool,
}

impl Row {
    fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.target.to_le_bytes());
        out.extend_from_slice(&self.source.to_le_bytes());
        out.extend_from_slice(&self.graph.to_le_bytes());
        let tag = self.kind as u8 | if self.has_setup { SETUP_TAG } else { 0 };
        out.extend([tag, self.size]);
        out.extend(self.bytes);
    }

    fn decode(bytes: &[u8], graph_count: usize, schema_version: u32) -> Result<Self> {
        let has_setup = bytes[20] & SETUP_TAG != 0;
        let kind = match bytes[20] & !SETUP_TAG {
            0 => ReferenceKind::Call,
            1 => ReferenceKind::Jump,
            2 => ReferenceKind::ConditionalBranch,
            3 if (2..=4).contains(&schema_version) => ReferenceKind::JumpTable,
            4 if (3..=4).contains(&schema_version) => ReferenceKind::ImportCall,
            5 if (3..=4).contains(&schema_version) => ReferenceKind::ImportJump,
            6 if schema_version == 4 => ReferenceKind::DataAddress,
            7 if schema_version == 4 => ReferenceKind::DataRead,
            8 if schema_version == 4 => ReferenceKind::DataWrite,
            9 if schema_version == 4 => ReferenceKind::DataReadWrite,
            _ => anyhow::bail!("invalid reference tag"),
        };
        let size = bytes[21];
        let graph = u32::from_le_bytes(bytes[16..20].try_into()?);
        let source = u64::from_le_bytes(bytes[8..16].try_into()?);
        ensure!(
            (1..=15).contains(&size)
                && (graph as usize) < graph_count
                && (!has_setup
                    || (schema_version == 4
                        && kind.is_data()
                        && size == 4
                        && source >= 4
                        && source.is_multiple_of(4))),
            "invalid reference source"
        );
        Ok(Self {
            target: u64::from_le_bytes(bytes[..8].try_into()?),
            source,
            graph,
            kind,
            size,
            bytes: bytes[22..].try_into()?,
            has_setup,
        })
    }

    fn key(self) -> (u64, u64, ReferenceKind, u32) {
        (self.target, self.source, self.kind, self.graph)
    }

    fn source_bytes(self) -> String {
        hex_bytes(&self.bytes[..self.size as usize])
    }

    fn setup(self) -> Option<ReferenceSetup> {
        self.has_setup.then(|| ReferenceSetup {
            address: self.source - 4,
            bytes: hex_bytes(&self.bytes[4..8]),
        })
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

#[derive(Default)]
struct DataDetector {
    x86: x86_data::Detector,
}

impl DataDetector {
    fn reference(
        &mut self,
        block: &Block,
        index: usize,
        isa: InstructionSet,
        graph: u32,
    ) -> Option<Row> {
        let record = &block.instructions[index];
        if record.flow != "next" {
            return None;
        }
        let found = match isa {
            InstructionSet::X86 => self.x86.find(record),
            InstructionSet::X86_32
            | InstructionSet::X86_16
            | InstructionSet::Arm32(_)
            | InstructionSet::MipsI
            | InstructionSet::R5900
            | InstructionSet::Cell(_)
            | InstructionSet::Power(_)
            | InstructionSet::Sparc(_)
            | InstructionSet::Avr
            | InstructionSet::Xtensa => None,
            InstructionSet::Mips(_) | InstructionSet::M68k(_) => None,
            InstructionSet::Aarch64 => arm_data::find(block, index),
            InstructionSet::Riscv(xlen) => riscv_data::find(block, index, xlen),
        }?;
        let mut bytes = found.bytes;
        if let Some(setup) = found.setup {
            bytes[4..8].copy_from_slice(&setup);
        }
        Some(Row {
            target: found.target,
            source: record.address,
            graph,
            kind: found.kind,
            size: record.size as u8,
            bytes,
            has_setup: found.setup.is_some(),
        })
    }
}

/// Capture a sweep's currently published pins and index encoded control
/// transfers, recovered table targets, and static uses of PE or XBE import slots.
/// Pending work can produce a different index on a later build.
pub fn build(root: &Path, binary_id: &str, sweep_id: &str) -> Result<ReferenceIndex> {
    build_with_options(root, binary_id, sweep_id, false)
}

pub fn build_with_options(
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    include_data: bool,
) -> Result<ReferenceIndex> {
    build_with_limits(root, binary_id, sweep_id, include_data, IndexLimits::FULL)
}

/// The bounds of one build. Tests lower them to reach each one with a
/// fixture of a few functions.
#[derive(Clone, Copy)]
struct IndexLimits {
    graphs: usize,
    instructions: usize,
    references: usize,
    run_rows: usize,
}

impl IndexLimits {
    const FULL: Self = Self {
        graphs: MAX_GRAPHS,
        instructions: MAX_INSTRUCTIONS,
        references: MAX_REFERENCES,
        run_rows: RUN_ROWS,
    };
}

fn sort_rows(rows: &mut Vec<Row>) {
    rows.sort_unstable_by_key(|row| row.key());
    rows.dedup_by(|a, b| {
        a.key() == b.key() && a.size == b.size && a.bytes == b.bytes && a.has_setup == b.has_setup
    });
}

/// Sorted runs of rows that left memory. A graph's rows are never split
/// between two runs, and a row's key holds its graph, so no key is in two
/// runs and deduplicating each run deduplicates the index.
struct Runs<'a> {
    directory: &'a Path,
    files: Vec<PathBuf>,
    /// Rows handed over, before deduplication: what the reference bound counts.
    received: usize,
    rows: usize,
    data_rows: usize,
}

impl Runs<'_> {
    fn spill(&mut self, rows: &mut Vec<Row>) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        self.received += rows.len();
        sort_rows(rows);
        let path = self.directory.join(format!("run-{}", self.files.len()));
        let mut output = BufWriter::new(
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)?,
        );
        let mut buffer = Vec::with_capacity(ROWS_PER_CHUNK * ROW_BYTES);
        for chunk in rows.chunks(ROWS_PER_CHUNK) {
            buffer.clear();
            for row in chunk {
                row.encode(&mut buffer);
            }
            output.write_all(&buffer)?;
        }
        output.flush()?;
        self.rows += rows.len();
        self.data_rows += rows.iter().filter(|row| row.kind.is_data()).count();
        self.files.push(path);
        rows.clear();
        Ok(())
    }

    /// The rows of every run in index order.
    fn merge(&self) -> Result<Merge> {
        let mut merge = Merge {
            runs: Vec::with_capacity(self.files.len()),
            heads: Vec::with_capacity(self.files.len()),
        };
        for path in &self.files {
            merge.runs.push(BufReader::new(File::open(path)?));
            merge.heads.push(None);
            let last = merge.heads.len() - 1;
            merge.advance(last)?;
        }
        Ok(merge)
    }
}

struct Merge {
    runs: Vec<BufReader<File>>,
    heads: Vec<Option<Row>>,
}

impl Merge {
    fn advance(&mut self, run: usize) -> Result<()> {
        let mut raw = [0; ROW_BYTES];
        self.heads[run] = match self.runs[run].read_exact(&mut raw) {
            // The rows are this build's own, of any kind an index can hold.
            Ok(()) => Some(Row::decode(&raw, usize::MAX, 4)?),
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => None,
            Err(error) => return Err(error).context("reading a sorted reference run"),
        };
        Ok(())
    }
}

impl Iterator for Merge {
    type Item = Result<Row>;

    fn next(&mut self) -> Option<Self::Item> {
        // At most MAX_REFERENCES / RUN_ROWS + 1 runs: a scan finds the least head.
        let (run, row) = self
            .heads
            .iter()
            .enumerate()
            .filter_map(|(run, head)| head.map(|row| (run, row)))
            .min_by_key(|(run, row)| (row.key(), *run))?;
        Some(self.advance(run).map(|()| row))
    }
}

/// As [`build_with_options`], within `limits`. A build that stops at a bound
/// is budget-limited: the reader refuses a manifest that names more than
/// [`MAX_GRAPHS`] graphs or [`MAX_REFERENCES`] rows, so writing one would
/// publish an index nobody can open.
fn build_with_limits(
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    include_data: bool,
    limits: IndexLimits,
) -> Result<ReferenceIndex> {
    validate_binary_id(binary_id)?;
    let (progress, pins) = pinned_graphs(root, binary_id, sweep_id)?;
    let staging = Materialization::new(root)?;
    let mut runs = Runs {
        directory: staging.directory(),
        files: Vec::new(),
        received: 0,
        rows: 0,
        data_rows: 0,
    };
    let mut coverage = ReferenceCoverage {
        candidate_count: progress.candidate_count,
        pending_candidates: progress.pending,
        missing_graphs: progress.candidate_count - progress.pending - pins.len(),
        graphs_indexed: 0,
        partial_graphs: 0,
        unreadable_graphs: 0,
        instructions_indexed: 0,
        references: 0,
        indirect_sites: 0,
        resolved_table_sites: 0,
        annotated_import_sites: 0,
        data_references: 0,
        unresolved_direct_sites: 0,
        unexplored_bytes: progress.unexplored_bytes,
        discovery_status: progress.discovery_status,
        budget_limited: false,
    };
    let mut rows = Vec::new();
    let mut graphs = Vec::new();
    let mut data = include_data.then(DataDetector::default);
    let mut ne_image: Option<Option<Image>> = None;
    for pin in pins {
        if graphs.len() == limits.graphs {
            coverage.budget_limited = true;
            break;
        }
        let Ok((graph, _)) = load_function_graph(
            root,
            binary_id,
            pin.address,
            Some(&pin.artifact_id),
            progress.function_limits.max_instructions,
            progress.function_limits.max_blocks,
        ) else {
            coverage.unreadable_graphs += 1;
            continue;
        };
        let Some(isa) = InstructionSet::for_format(&graph.format, &graph.architecture) else {
            coverage.unreadable_graphs += 1;
            continue;
        };
        let isa = match (isa, graph.arm_mode) {
            (InstructionSet::Arm32(_), Some(mode)) => InstructionSet::Arm32(mode),
            (InstructionSet::Arm32(_), None) => {
                coverage.unreadable_graphs += 1;
                continue;
            }
            _ => isa,
        };
        if graph.instruction_count > limits.instructions - coverage.instructions_indexed {
            coverage.budget_limited = true;
            break;
        }
        let ne_image_ref = if graph.format == crate::ne::FORMAT {
            ne_image
                .get_or_insert_with(|| {
                    let path = crate::store::open_snapshot(root, binary_id).ok()?;
                    Image::open(&path).ok()
                })
                .as_ref()
        } else {
            None
        };
        let start = rows.len();
        let mut indirect = 0;
        let mut resolved_tables = 0;
        let mut annotated_imports = 0;
        let mut unresolved = 0;
        let instructions = graph.all_blocks().flat_map(|block| {
            block
                .instructions
                .iter()
                .enumerate()
                .map(move |(index, instruction)| (block, index, instruction))
        });
        for (block, index, instruction) in instructions {
            let graph_index = graphs.len() as u32;
            let (flow, kind) = match instruction.flow.as_str() {
                crate::analysis::MIPS_BEFORE_SLOT | crate::analysis::MIPS_LOCAL_CALL
                    if isa.is_mips() =>
                {
                    let mut bytes = [0; 4];
                    let decoded = crate::ir::decode_hex_into(&instruction.bytes, &mut bytes)
                        .and_then(|len| isa.decode_mips(instruction.address, &bytes[..len]));
                    match decoded.map(|i| i.flow) {
                        Some(FlowControl::Call) => (FlowControl::Call, ReferenceKind::Call),
                        Some(FlowControl::UnconditionalBranch) => {
                            (FlowControl::UnconditionalBranch, ReferenceKind::Jump)
                        }
                        Some(FlowControl::ConditionalBranch) => (
                            FlowControl::ConditionalBranch,
                            ReferenceKind::ConditionalBranch,
                        ),
                        Some(FlowControl::IndirectBranch | FlowControl::IndirectCall) => {
                            indirect += 1;
                            continue;
                        }
                        _ => continue,
                    }
                }
                crate::analysis::SPARC_BEFORE_SLOT => {
                    let decoded =
                        crate::sparc::record_word(&instruction.bytes.as_str()).and_then(|word| {
                            let InstructionSet::Sparc(variant) = isa else {
                                return None;
                            };
                            crate::sparc::decode_word(variant, instruction.address, word)
                        });
                    match decoded.map(|i| i.flow) {
                        Some(crate::sparc::Flow::Call) => (FlowControl::Call, ReferenceKind::Call),
                        Some(crate::sparc::Flow::Branch) => {
                            (FlowControl::UnconditionalBranch, ReferenceKind::Jump)
                        }
                        Some(crate::sparc::Flow::Conditional) => (
                            FlowControl::ConditionalBranch,
                            ReferenceKind::ConditionalBranch,
                        ),
                        Some(
                            crate::sparc::Flow::IndirectBranch | crate::sparc::Flow::IndirectCall,
                        ) => {
                            indirect += 1;
                            continue;
                        }
                        _ => continue,
                    }
                }
                "call" => (FlowControl::Call, ReferenceKind::Call),
                "branch" => (FlowControl::UnconditionalBranch, ReferenceKind::Jump),
                "conditional_branch" => (
                    FlowControl::ConditionalBranch,
                    ReferenceKind::ConditionalBranch,
                ),
                "indirect_branch" | "indirect_call" => {
                    indirect += 1;
                    if instruction.flow == "indirect_branch"
                        && let Some(table_rows) =
                            table_references(&graph, block, instruction, isa, graph_index)
                    {
                        if table_rows.len() > limits.references - runs.received - rows.len() {
                            coverage.budget_limited = true;
                            break;
                        }
                        rows.extend(table_rows);
                        resolved_tables += 1;
                    } else if let Some((row, is_import)) = ne_image_ref.and_then(|image| {
                        ne_far_reference(
                            image,
                            block,
                            index,
                            instruction,
                            isa,
                            match instruction.flow.as_str() {
                                "indirect_call" => FlowControl::IndirectCall,
                                _ => FlowControl::IndirectBranch,
                            },
                            graph_index,
                        )
                    }) {
                        if runs.received + rows.len() == limits.references {
                            coverage.budget_limited = true;
                            break;
                        }
                        rows.push(row);
                        if is_import {
                            annotated_imports += 1;
                        } else {
                            resolved_tables += 1;
                        }
                    } else if let Some(row) = import_reference(
                        &graph.format,
                        &graph.blocks,
                        block,
                        index,
                        isa,
                        graph_index,
                    ) {
                        if runs.received + rows.len() == limits.references {
                            coverage.budget_limited = true;
                            break;
                        }
                        rows.push(row);
                        annotated_imports += 1;
                    }
                    continue;
                }
                _ => {
                    if let Some(row) = data
                        .as_mut()
                        .and_then(|data| data.reference(block, index, isa, graph_index))
                    {
                        if runs.received + rows.len() == limits.references {
                            coverage.budget_limited = true;
                            break;
                        }
                        rows.push(row);
                    }
                    continue;
                }
            };
            let paired = || match isa {
                InstructionSet::Riscv(xlen) => {
                    riscv_data::paired_transfer(block, index, xlen, kind, graph_index)
                }
                _ => None,
            };
            if let Some(row) = reference(instruction, isa, flow, kind, graph_index).or_else(paired)
            {
                if runs.received + rows.len() == limits.references {
                    coverage.budget_limited = true;
                    break;
                }
                rows.push(row);
            } else {
                unresolved += 1;
            }
        }
        if coverage.budget_limited {
            rows.truncate(start);
            break;
        }
        coverage.instructions_indexed += graph.instruction_count;
        coverage.partial_graphs += usize::from(graph.status != AnalysisStatus::Complete);
        coverage.indirect_sites += indirect;
        coverage.resolved_table_sites += resolved_tables;
        coverage.annotated_import_sites += annotated_imports;
        coverage.unresolved_direct_sites += unresolved;
        graphs.push(pin);
        // Between two graphs, so that a run holds whole graphs.
        if rows.len() >= limits.run_rows {
            runs.spill(&mut rows)?;
        }
    }
    // An index of one run is sorted in memory, as every index was while the
    // reference bound was one run.
    if runs.files.is_empty() {
        sort_rows(&mut rows);
        runs.rows = rows.len();
        runs.data_rows = rows.iter().filter(|row| row.kind.is_data()).count();
    } else {
        runs.spill(&mut rows)?;
    }
    coverage.graphs_indexed = graphs.len();
    coverage.references = runs.rows;
    if include_data {
        coverage.data_references = runs.data_rows;
    }
    let status = match coverage.discovery_status {
        DiscoveryStatus::Unsupported => ReferenceStatus::Unsupported,
        DiscoveryStatus::Failed => ReferenceStatus::Failed,
        DiscoveryStatus::Complete
            if coverage.graphs_indexed == coverage.candidate_count
                && coverage.partial_graphs == 0
                && coverage.unresolved_direct_sites == 0
                && coverage.indirect_sites == coverage.resolved_table_sites =>
        {
            ReferenceStatus::Complete
        }
        _ => ReferenceStatus::Partial,
    };
    let metadata = ReferenceMetadata {
        schema_version: if include_data {
            4
        } else if coverage.annotated_import_sites > 0 {
            3
        } else if coverage.resolved_table_sites == 0 {
            1
        } else {
            2
        },
        binary_id: binary_id.to_owned(),
        sweep_id: sweep_id.to_owned(),
        status,
        coverage,
    };
    let manifest = Manifest {
        metadata,
        graphs,
        chunks: Vec::new(),
    };
    if runs.files.is_empty() {
        publish(root, &staging, manifest, rows.into_iter().map(Ok))
    } else {
        publish(root, &staging, manifest, runs.merge()?)
    }
}

/// Derive references from one authenticated page of a saved function graph.
/// Pagination uses block ordinals even when individual blocks have no matches.
pub fn page_from(
    root: &Path,
    binary_id: &str,
    graph_artifact_id: &str,
    address: u64,
    offset: usize,
    limit: usize,
) -> Result<FunctionDataPage> {
    ensure!(
        (1..=MAX_DATA_REFERENCE_BLOCKS).contains(&limit),
        "data reference page limit must be 1..={MAX_DATA_REFERENCE_BLOCKS}"
    );
    let page = read_function_page_artifact(
        root,
        binary_id,
        address,
        offset,
        limit,
        Some(graph_artifact_id),
    )?;
    ensure!(
        offset <= page.block_count,
        "data reference offset exceeds block count"
    );
    let isa = InstructionSet::for_format(&page.format, &page.architecture)
        .context("data reference architecture is unsupported")?;
    ensure!(
        !matches!(isa, InstructionSet::X86_32 | InstructionSet::Arm32(_)),
        "static data references are unsupported for {}",
        page.architecture
    );
    let mut detector = DataDetector::default();
    let blocks = page
        .blocks
        .iter()
        .map(|block| DataReferenceBlock {
            address: block.start,
            references: (0..block.instructions.len())
                .filter_map(|index| detector.reference(block, index, isa, 0))
                .map(|row| FunctionDataReference {
                    target: row.target,
                    source: row.source,
                    kind: row.kind,
                    size: row.size,
                    bytes: row.source_bytes(),
                    setup: row.setup(),
                })
                .collect(),
        })
        .collect();
    Ok(FunctionDataPage {
        binary_id: page.binary_id,
        address: page.address,
        graph_artifact_id: page.artifact_id,
        offset,
        next_offset: page.next_offset,
        blocks,
    })
}

fn import_reference(
    format: &str,
    blocks: &[Block],
    block: &Block,
    index: usize,
    isa: InstructionSet,
    graph: u32,
) -> Option<Row> {
    let record = block.instructions.get(index)?;
    if record.pe_import.is_none() && record.xbe_kernel_import.is_none() {
        return None;
    }
    let (flow, kind) = match record.flow.as_str() {
        "indirect_call" => (FlowControl::IndirectCall, ReferenceKind::ImportCall),
        "indirect_branch" => (FlowControl::IndirectBranch, ReferenceKind::ImportJump),
        _ => return None,
    };
    let (_, bytes) = decode_source(record, isa, flow)?;
    let slot_address = match format {
        // A PE i386 annotation may come from a register loaded on every
        // path (`crate::x86_32_abi`), so its load is looked up in the graph.
        "pe" if isa == InstructionSet::X86_32 => {
            crate::x86_32_abi::witnessed_import_slot(blocks, record)?
        }
        "pe" => {
            let annotation = record.pe_import.as_ref()?;
            let found = pe_import_calls::find_slot(isa, block, index)?;
            if found.slot_address != annotation.use_site.slot_address
                || found.slot_address != annotation.target.slot_address
                || found.load_address != annotation.use_site.load_address
                || found.setup_address != annotation.use_site.setup_address
            {
                return None;
            }
            found.slot_address
        }
        crate::xbe::FORMAT if isa == InstructionSet::X86_32 => {
            let annotation = record.xbe_kernel_import.as_ref()?;
            let slot = crate::xbe::transfer_slot(&bytes[..record.size as usize])?;
            if slot != annotation.address
                || !(1..0x8000_0000).contains(&annotation.ordinal)
                || annotation.raw != (0x8000_0000 | annotation.ordinal)
            {
                return None;
            }
            slot
        }
        _ => return None,
    };
    Some(Row {
        target: slot_address,
        source: record.address,
        graph,
        kind,
        size: record.size as u8,
        bytes,
        has_setup: false,
    })
}

/// Resolve an NE indirect far transfer (`FF /3` CALL m16:16, `FF /5` JMP
/// m16:16) through its relocated far-pointer slot. Returns `(row, is_import)`
/// so imports can be counted separately from resolved indirect sites.
fn ne_far_reference(
    image: &Image,
    block: &Block,
    index: usize,
    record: &InstructionRecord,
    isa: InstructionSet,
    flow: FlowControl,
    graph: u32,
) -> Option<(Row, bool)> {
    let (_, bytes) = decode_source(record, isa, flow)?;
    let size = usize::try_from(record.size).ok()?;
    let insn = crate::ne_far_refs::decode_instruction(&bytes[..size])?;
    let operand = crate::ne_far_refs::far_operand(&insn)?;
    let mut state = crate::ne_far_refs::ConstantState::default();
    let mut buffer = [0u8; 15];
    for previous in &block.instructions[..index] {
        let previous_bytes = crate::ir::decode_hex_into(&previous.bytes, &mut buffer)?;
        if let Some(previous_insn) =
            crate::ne_far_refs::decode_instruction(&buffer[..previous_bytes])
        {
            crate::ne_far_refs::advance_state(&mut state, &previous_insn);
        } else {
            state = crate::ne_far_refs::ConstantState::default();
        }
    }
    let disp16 = operand.effective_disp(&state.regs)?;
    let slots = crate::ne_far_refs::far_pointer_slots(image);
    let (slot, target) = crate::ne_far_refs::resolve_static_slot(image, &slots, disp16)?;
    let (kind, destination, is_import) = match target {
        crate::ne::NeRelocation::Import { .. } => {
            let annotation = record.pe_import.as_ref()?;
            if annotation.use_site.slot_address != slot {
                return None;
            }
            (
                if operand.is_call {
                    ReferenceKind::ImportCall
                } else {
                    ReferenceKind::ImportJump
                },
                slot,
                true,
            )
        }
        crate::ne::NeRelocation::Internal { address } => (
            if operand.is_call {
                ReferenceKind::Call
            } else {
                ReferenceKind::Jump
            },
            *address,
            false,
        ),
    };
    Some((
        Row {
            target: destination,
            source: record.address,
            graph,
            kind,
            size: operand.length,
            bytes,
            has_setup: false,
        },
        is_import,
    ))
}

fn reference(
    record: &InstructionRecord,
    isa: InstructionSet,
    flow: FlowControl,
    kind: ReferenceKind,
    graph: u32,
) -> Option<Row> {
    let (decoded, bytes) = decode_source(record, isa, flow)?;
    let ne_direct_far = isa == InstructionSet::X86_16
        && matches!(kind, ReferenceKind::Call | ReferenceKind::Jump)
        && matches!(bytes[0], 0x9a | 0xea);
    let target = match decoded.direct_target(record.address) {
        Some(target) => target,
        // An NE direct far transfer (`9a`/`ea`) patches an inline 16:16
        // pointer; the relocation annotation names its internal target.
        None if ne_direct_far => record.pe_import.as_ref()?.target.slot_address,
        None => return None,
    };
    if kind != ReferenceKind::Call
        && !ne_direct_far
        && !record.successors.contains(&target)
    {
        return None;
    }
    Some(Row {
        target,
        source: record.address,
        graph,
        kind,
        size: record.size as u8,
        bytes,
        has_setup: false,
    })
}

fn decode_source(
    record: &InstructionRecord,
    isa: InstructionSet,
    flow: FlowControl,
) -> Option<(DecodedInstruction, [u8; 15])> {
    if !isa.is_aligned(record.address)
        || record.address >= isa.address_space_end()
        || !(1..=15).contains(&record.size)
        || u64::from(record.size) > isa.address_space_end() - record.address
        || record.bytes.byte_len() != record.size as usize
    {
        return None;
    }
    let encoded = decode_hex(&record.bytes)?;
    let mut decoded = InstructionDecoder::new(isa, &encoded, record.address).decode();
    // A recorded transfer the vendored decoder rejects was decoded as
    // arm64e.x1 code (`aarch64::decode_x1`): only an x1 graph records a
    // flow for such a word; every other graph records it as invalid.
    if matches!(decoded, DecodedInstruction::Aarch64(Err(_), _)) {
        decoded = crate::aarch64::decode_x1(&encoded);
    }
    let decoded_flow = decoded.flow();
    let predicated_thumb_branch = isa == InstructionSet::Arm32(crate::arm32::ArmMode::Thumb)
        && flow == FlowControl::ConditionalBranch
        && decoded_flow == Some(FlowControl::UnconditionalBranch)
        && record
            .thumb_it
            .is_some_and(|slot| slot.last && slot.condition < 14);
    if decoded.len() != encoded.len() || (decoded_flow != Some(flow) && !predicated_thumb_branch) {
        return None;
    }
    let mut bytes = [0; 15];
    bytes[..encoded.len()].copy_from_slice(&encoded);
    Some((decoded, bytes))
}

fn table_references(
    graph: &FunctionGraph,
    block: &Block,
    record: &InstructionRecord,
    isa: InstructionSet,
    graph_index: u32,
) -> Option<Vec<Row>> {
    let evidence = record.jump_table.as_ref()?;
    let default_address = evidence.default_address?;
    if evidence.index_remap.is_some()
        || evidence.selector_proof.is_some()
        || !(1..=MAX_TABLE_ENTRIES).contains(&evidence.entries.len())
        || evidence.selector.is_empty()
        || block.instructions.last()?.address != record.address
        || block.successors != record.successors
    {
        return None;
    }
    let (width, base) = match (
        graph.format.as_str(),
        isa,
        evidence.encoding.as_str(),
        evidence.target_base,
    ) {
        ("elf" | "pe", InstructionSet::X86, "x86_64_rip_relative_i32", None) => {
            (4, evidence.table_address)
        }
        (
            "elf" | "macho" | "pe",
            InstructionSet::Aarch64,
            "aarch64_pc_relative_u8_scaled4",
            Some(base),
        ) => (1, base),
        (
            "elf" | "macho" | "pe",
            InstructionSet::Aarch64,
            "aarch64_pc_relative_u16_scaled4",
            Some(base),
        ) => (2, base),
        (
            "elf" | "macho" | "pe",
            InstructionSet::Aarch64,
            "aarch64_pc_relative_i32",
            Some(base),
        ) => (4, base),
        _ => return None,
    };
    if !isa.is_aligned(base)
        || (isa == InstructionSet::Aarch64 && !evidence.table_address.is_multiple_of(width))
    {
        return None;
    }
    let table_size = evidence.entries.len() as u64 * width;
    evidence.table_address.checked_add(table_size)?;
    evidence.table_file_offset.checked_add(table_size)?;
    let (_, bytes) = decode_source(record, isa, FlowControl::IndirectBranch)?;
    let dispatch_end = record.address.checked_add(u64::from(record.size))?;
    let block_at = |address| {
        let index = graph
            .blocks
            .binary_search_by_key(&address, |block| block.start)
            .ok()?;
        let block = &graph.blocks[index];
        (block.instructions.first()?.address == address).then_some(block)
    };
    let guard_block = graph.blocks.iter().find(|block| {
        block
            .instructions
            .last()
            .is_some_and(|last| last.address == evidence.guard_address)
    })?;
    let guard = guard_block.instructions.last()?;
    // No destination lies between the bounds comparison and the end of the
    // dispatch. For a guard in the entry block that range starts at the
    // entry, as it did when no other guard was recovered. Elsewhere it
    // starts at the comparison, the instruction before the guard: a case
    // or the default may sit anywhere earlier in the function.
    let guarded_start = if guard_block.start == graph.entry {
        graph.entry
    } else {
        let [.., compare, _] = guard_block.instructions.as_slice() else {
            return None;
        };
        compare.address
    };
    let is_destination = |address| {
        isa.is_aligned(address)
            && !(guarded_start..dispatch_end).contains(&address)
            && block_at(address).is_some()
    };
    if guard.address != evidence.guard_address
        || guard.address >= record.address
        || !is_destination(default_address)
        || !guard.successors.contains(&default_address)
        || decode_source(guard, isa, FlowControl::ConditionalBranch)?
            .0
            .direct_target(guard.address)?
            != default_address
    {
        return None;
    }

    let mut targets = Vec::with_capacity(evidence.entries.len());
    for (index, entry) in evidence.entries.iter().enumerate() {
        let delta = index as u64 * width;
        if entry.index as usize != index
            || entry.entry_address != evidence.table_address.checked_add(delta)?
            || entry.file_offset != evidence.table_file_offset.checked_add(delta)?
            || entry.bytes.len() != width as usize * 2
        {
            return None;
        }
        let encoded = decode_hex(&entry.bytes)?;
        let offset = match encoded.as_slice() {
            [low] => i64::from(*low) * 4,
            [low, high] => i64::from(u16::from_le_bytes([*low, *high])) * 4,
            [a, b, c, d] => i64::from(i32::from_le_bytes([*a, *b, *c, *d])),
            _ => return None,
        };
        if base.checked_add_signed(offset)? != entry.target_address
            || !is_destination(entry.target_address)
        {
            return None;
        }
        targets.push(entry.target_address);
    }
    targets.sort_unstable();
    targets.dedup();
    if targets[..] != record.successors[..] {
        return None;
    }

    Some(
        targets
            .into_iter()
            .map(|target| Row {
                target,
                source: record.address,
                graph: graph_index,
                kind: ReferenceKind::JumpTable,
                size: record.size as u8,
                bytes,
                has_setup: false,
            })
            .collect(),
    )
}

fn index_path(directory: &Path, index_id: &str) -> PathBuf {
    directory.join(format!("references-{index_id}.bin"))
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn publish(
    root: &Path,
    staging: &Materialization,
    mut manifest: Manifest,
    rows: impl Iterator<Item = Result<Row>>,
) -> Result<ReferenceIndex> {
    let binary_id = &manifest.metadata.binary_id;
    let directory = object_directory(root, binary_id, false)?;
    let temporary = staging.directory().join("index");
    let mut output = BufWriter::new(
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?,
    );
    let mut buffer = Vec::with_capacity(ROWS_PER_CHUNK * ROW_BYTES);
    let mut rows = rows.peekable();
    let mut written = 0;
    while rows.peek().is_some() {
        buffer.clear();
        let mut targets = None;
        for row in rows.by_ref().take(ROWS_PER_CHUNK) {
            let row = row?;
            row.encode(&mut buffer);
            targets = Some((targets.map_or(row.target, |(first, _)| first), row.target));
            written += 1;
        }
        let (first_target, last_target) = targets.context("empty reference chunk")?;
        output.write_all(&buffer)?;
        manifest.chunks.push(Chunk {
            first_target,
            last_target,
            sha256: digest(&buffer),
        });
    }
    ensure!(
        written == manifest.metadata.coverage.references,
        "reference rows disagree with the index coverage"
    );
    let metadata = serde_json::to_vec(&manifest)?;
    ensure!(
        metadata.len() as u64 <= MAX_MANIFEST_BYTES,
        "reference index metadata exceeds limit"
    );
    let index_id = digest(&metadata);
    output.write_all(&metadata)?;
    output.write_all(&(metadata.len() as u64).to_le_bytes())?;
    output.write_all(TRAILER_MAGIC)?;
    output.flush()?;
    output.get_ref().sync_all()?;
    drop(output);
    let path = index_path(&directory, &index_id);
    match fs::hard_link(&temporary, &path) {
        Ok(()) => {
            if let Ok(directory) = File::open(&directory) {
                let _ = directory.sync_all();
            }
        }
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            open_index(root, &path, binary_id, &index_id)?;
        }
        Err(error) => return Err(error).context("publishing reference index"),
    }
    Ok(ReferenceIndex {
        index_id,
        metadata: manifest.metadata,
    })
}

fn open_index(
    root: &Path,
    path: &Path,
    binary_id: &str,
    index_id: &str,
) -> Result<(BufReader<File>, Manifest)> {
    // Issue #39: an ID nothing built here (most often the quick index ID
    // that `xrefs` and `find-string` report) is named as such instead of
    // surfacing the file system's "not found".
    let stat = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => anyhow::bail!(
            "no reference index {index_id} for this binary: reference index IDs come from \
             xref-build (build_reference_index) over a sweep; the quick_decode_scan index ID that \
             xrefs and find-string report is not one, and that index is read with xrefs"
        ),
        stat => stat?,
    };
    ensure!(
        !is_redirect(&stat) && stat.is_file(),
        "invalid reference index file"
    );
    let opened = File::open(path)?;
    crate::store::trust::admit_local_cached_file(root, path, &opened)?;
    let mut file = BufReader::new(opened);
    let length = file.get_ref().metadata()?.len();
    ensure!(length >= TRAILER_BYTES, "truncated reference index");
    file.seek(SeekFrom::Start(length - TRAILER_BYTES))?;
    let mut trailer = [0; TRAILER_BYTES as usize];
    file.read_exact(&mut trailer)?;
    ensure!(
        &trailer[8..] == TRAILER_MAGIC,
        "invalid reference index trailer"
    );
    let manifest_bytes = u64::from_le_bytes(trailer[..8].try_into()?);
    ensure!(
        (1..=MAX_MANIFEST_BYTES).contains(&manifest_bytes)
            && manifest_bytes <= length - TRAILER_BYTES,
        "invalid reference manifest size"
    );
    let manifest_at = length - TRAILER_BYTES - manifest_bytes;
    file.seek(SeekFrom::Start(manifest_at))?;
    let mut bytes = vec![0; manifest_bytes as usize];
    file.read_exact(&mut bytes)?;
    ensure!(
        digest(&bytes) == index_id,
        "reference manifest digest mismatch"
    );
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    let coverage = &manifest.metadata.coverage;
    let total = coverage.references;
    let valid_version = match manifest.metadata.schema_version {
        1 => coverage.resolved_table_sites == 0 && coverage.annotated_import_sites == 0,
        2 => {
            (1..=coverage.indirect_sites).contains(&coverage.resolved_table_sites)
                && coverage.annotated_import_sites == 0
        }
        3 => {
            coverage.annotated_import_sites > 0
                && coverage.annotated_import_sites <= total
                && coverage
                    .resolved_table_sites
                    .checked_add(coverage.annotated_import_sites)
                    .is_some_and(|sites| sites <= coverage.indirect_sites)
        }
        4 => {
            coverage.data_references <= total
                && coverage.annotated_import_sites <= total
                && coverage
                    .resolved_table_sites
                    .checked_add(coverage.annotated_import_sites)
                    .is_some_and(|sites| sites <= coverage.indirect_sites)
        }
        _ => false,
    };
    ensure!(
        valid_version
            && (manifest.metadata.schema_version == 4 || coverage.data_references == 0)
            && manifest.metadata.binary_id == binary_id
            && manifest.graphs.len() == manifest.metadata.coverage.graphs_indexed
            && manifest.graphs.len() <= MAX_GRAPHS
            && total <= MAX_REFERENCES
            && manifest.chunks.len() == total.div_ceil(ROWS_PER_CHUNK)
            && manifest_at == total as u64 * ROW_BYTES as u64
            && manifest
                .chunks
                .iter()
                .all(|chunk| chunk.first_target <= chunk.last_target)
            && manifest
                .chunks
                .windows(2)
                .all(|pair| pair[0].last_target <= pair[1].first_target),
        "invalid reference manifest identity or chunk index"
    );
    Ok((file, manifest))
}

fn read_chunk(
    file: &mut (impl Read + Seek),
    manifest: &Manifest,
    chunk: usize,
) -> Result<Vec<Row>> {
    let row_offset = chunk * ROWS_PER_CHUNK;
    let count = (manifest.metadata.coverage.references - row_offset).min(ROWS_PER_CHUNK);
    let mut bytes = vec![0; count * ROW_BYTES];
    file.seek(SeekFrom::Start((row_offset * ROW_BYTES) as u64))?;
    file.read_exact(&mut bytes)?;
    let index = &manifest.chunks[chunk];
    ensure!(
        digest(&bytes) == index.sha256,
        "reference chunk digest mismatch"
    );
    let rows = bytes
        .chunks_exact(ROW_BYTES)
        .map(|raw| Row::decode(raw, manifest.graphs.len(), manifest.metadata.schema_version))
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        rows.first()
            .is_some_and(|row| row.target == index.first_target)
            && rows
                .last()
                .is_some_and(|row| row.target == index.last_target)
            && rows.windows(2).all(|pair| pair[0].key() <= pair[1].key()),
        "reference chunk order disagrees with index"
    );
    Ok(rows)
}

/// Read a page of references to one exact target without loading the source
/// binary or its graphs. Offsets count rows within this target.
pub fn page(
    root: &Path,
    binary_id: &str,
    index_id: &str,
    target: u64,
    offset: usize,
    limit: usize,
) -> Result<ReferencePage> {
    validate_binary_id(binary_id)?;
    validate_binary_id(index_id)?;
    ensure!(
        (1..=MAX_REFERENCE_PAGE).contains(&limit),
        "reference page limit must be 1..={MAX_REFERENCE_PAGE}"
    );
    let directory = object_directory(root, binary_id, false)?;
    let (mut file, manifest) =
        open_index(root, &index_path(&directory, index_id), binary_id, index_id)?;
    let first = manifest
        .chunks
        .partition_point(|chunk| chunk.last_target < target);
    let after = manifest
        .chunks
        .partition_point(|chunk| chunk.first_target <= target);
    let mut references = Vec::new();
    let total = if first < after {
        let last = after - 1;
        let head = read_chunk(&mut file, &manifest, first)?;
        let tail = if last == first {
            None
        } else {
            Some(read_chunk(&mut file, &manifest, last)?)
        };
        let left = first * ROWS_PER_CHUNK + head.partition_point(|row| row.target < target);
        let right = last * ROWS_PER_CHUNK
            + tail
                .as_deref()
                .unwrap_or(&head)
                .partition_point(|row| row.target <= target);
        ensure!(
            right >= left && offset <= right - left,
            "reference offset exceeds target count"
        );
        let start = left + offset;
        let end = start.saturating_add(limit).min(right);
        let mut at = start;
        while at < end {
            let chunk = at / ROWS_PER_CHUNK;
            let loaded;
            let rows = match (chunk, &tail) {
                (n, _) if n == first => &head,
                (n, Some(tail)) if n == last => tail,
                _ => {
                    loaded = read_chunk(&mut file, &manifest, chunk)?;
                    &loaded
                }
            };
            let chunk_base = chunk * ROWS_PER_CHUNK;
            let stop = end.min(chunk_base + rows.len());
            for row in &rows[at - chunk_base..stop - chunk_base] {
                ensure!(
                    row.target == target,
                    "reference row has an unexpected target"
                );
                let graph = &manifest.graphs[row.graph as usize];
                references.push(Reference {
                    kind: row.kind,
                    source: row.source,
                    function_address: graph.address,
                    graph_artifact_id: graph.artifact_id.clone(),
                    size: row.size,
                    bytes: row.source_bytes(),
                    setup: row.setup(),
                });
            }
            at = stop;
        }
        right - left
    } else {
        ensure!(offset == 0, "reference offset exceeds target count");
        0
    };
    let next = offset + references.len();
    let incomplete = incomplete_reasons(
        &manifest.metadata,
        manifest.graphs.last().map(|graph| graph.address),
    );
    Ok(ReferencePage {
        status: manifest.metadata.status,
        note: (!incomplete.is_empty()).then_some(if total == 0 {
            NO_ROWS_NOTE
        } else {
            SOME_ROWS_NOTE
        }),
        incomplete,
        index: ReferenceIndex {
            index_id: index_id.to_owned(),
            metadata: manifest.metadata,
        },
        target,
        offset,
        total,
        next_offset: (next < total).then_some(next),
        references,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        analysis::{BoundaryConfidence, Limits},
        jump_table::{JumpTableEntry, JumpTableEvidence},
    };

    #[test]
    fn table_rows_deduplicate_cases_and_reject_inconsistent_evidence() {
        let block = |address, bytes: &str, flow: &str, successors: Vec<u64>| Block {
            start: address,
            successors: successors.clone().into(),
            instructions: vec![InstructionRecord {
                address,
                bytes: crate::analysis::RecordBytes::from_hex(&bytes.to_owned()).unwrap(),
                size: (bytes.len() / 2) as u32,
                text: String::new(),
                flow: flow.to_owned().into(),
                successors: successors.into(),
                jump_table: None,
                go_call: None,
                thumb_it: None,
                pe_import: None,
                xbe_kernel_import: None,
            }],
        };
        // GCC fixture addresses and bytes, with one repeated destination.
        let evidence = JumpTableEvidence {
            encoding: "x86_64_rip_relative_i32".to_owned(),
            selector: "edi".to_owned(),
            guard_address: 0x1243,
            alternate_guard_address: None,
            index_remap: None,
            selector_proof: None,
            reentry_guards: Vec::new(),
            default_address: Some(0x1323),
            table_address: 0x2004,
            table_file_offset: 0x2004,
            target_base: None,
            entries: [
                (0x1290, "8cf2ffff"),
                (0x1290, "8cf2ffff"),
                (0x12b0, "acf2ffff"),
            ]
            .into_iter()
            .enumerate()
            .map(|(index, (target_address, bytes))| JumpTableEntry {
                index: index as u32,
                entry_address: 0x2004 + index as u64 * 4,
                file_offset: 0x2004 + index as u64 * 4,
                bytes: bytes.to_owned(),
                target_address,
            })
            .collect(),
            assumptions: Vec::new(),
        };
        let mut dispatch = block(0x1259, "ffe0", "indirect_branch", vec![0x1290, 0x12b0]);
        dispatch.instructions[0].jump_table = Some(Box::new(evidence));
        let mut graph = FunctionGraph {
            schema_version: 2,
            exception_cleanup: None,
            stage: "reachable_disassembly".to_owned(),
            format: "elf".to_owned(),
            architecture: "x86_64".to_owned(),
            arm_mode: None,
            entry: 0x1243,
            limits: Limits {
                max_instructions: 32,
                max_blocks: 16,
            },
            status: AnalysisStatus::Complete,
            boundary_confidence: BoundaryConfidence::Unknown,
            instruction_count: 5,
            blocks: vec![
                block(
                    0x1243,
                    "0f87da000000",
                    "conditional_branch",
                    vec![0x1323, 0x1249],
                ),
                dispatch,
                block(0x1290, "c3", "return", vec![]),
                block(0x12b0, "c3", "return", vec![]),
                block(0x1323, "c3", "return", vec![]),
            ],
            call_targets: vec![],
            warnings: vec![],
        };
        let read = |graph: &FunctionGraph| {
            let block = &graph.blocks[1];
            table_references(graph, block, &block.instructions[0], InstructionSet::X86, 0)
        };
        let rows = read(&graph).unwrap();
        assert_eq!(
            rows.iter().map(|row| row.target).collect::<Vec<_>>(),
            [0x1290, 0x12b0]
        );
        for row in rows {
            assert_eq!(row.kind, ReferenceKind::JumpTable);
            assert_eq!(row.source, 0x1259);
            assert_eq!(&row.bytes[..2], &[0xff, 0xe0]);
            let mut encoded = Vec::new();
            row.encode(&mut encoded);
            assert_eq!(encoded.len(), ROW_BYTES);
            assert!(Row::decode(&encoded, 1, 1).is_err());
            assert_eq!(Row::decode(&encoded, 1, 2).unwrap().key(), row.key());
        }

        graph.blocks[2].start += 1;
        assert!(read(&graph).is_none());
        graph.blocks[2].start -= 1;
        for change in [
            |row: &mut JumpTableEntry| row.index += 1,
            |row: &mut JumpTableEntry| row.entry_address += 1,
            |row: &mut JumpTableEntry| row.file_offset += 1,
            |row: &mut JumpTableEntry| row.target_address += 1,
            |row: &mut JumpTableEntry| row.bytes.replace_range(..2, "30"),
        ] {
            let mut malformed = graph.clone();
            change(
                &mut malformed.blocks[1].instructions[0]
                    .jump_table
                    .as_mut()
                    .unwrap()
                    .entries[1],
            );
            assert!(read(&malformed).is_none());
        }
        let dispatch = &mut graph.blocks[1];
        dispatch.successors.pop();
        dispatch.instructions[0].successors.pop();
        assert!(read(&graph).is_none());
    }

    #[test]
    fn target_query_crosses_chunks_and_rejects_modified_row_bytes() -> Result<()> {
        let root = std::env::temp_dir().join(format!("zword-ref-tests-{}", std::process::id()));
        let staging = Materialization::new(&root)?;
        let root = staging.directory();
        let binary_id = "a".repeat(64);
        let directory = object_directory(root, &binary_id, true)?;
        let graph = SweepGraphPin {
            address: 0x1000,
            artifact_id: "b".repeat(64),
        };
        let rows: Vec<_> = (0..ROWS_PER_CHUNK + 4)
            .map(|row| Row {
                target: 0x2000,
                source: 0x1000 + row as u64,
                graph: 0,
                kind: ReferenceKind::Jump,
                size: 2,
                bytes: [0xeb; 15],
                has_setup: false,
            })
            .collect();
        let index = publish(
            root,
            &Materialization::new(root)?,
            Manifest {
                metadata: ReferenceMetadata {
                    binary_id: binary_id.clone(),
                    sweep_id: "c".repeat(64),
                    schema_version: 1,
                    status: ReferenceStatus::Complete,
                    coverage: ReferenceCoverage {
                        candidate_count: 1,
                        pending_candidates: 0,
                        missing_graphs: 0,
                        graphs_indexed: 1,
                        partial_graphs: 0,
                        unreadable_graphs: 0,
                        instructions_indexed: rows.len(),
                        references: rows.len(),
                        indirect_sites: 0,
                        resolved_table_sites: 0,
                        data_references: 0,
                        annotated_import_sites: 0,
                        unresolved_direct_sites: 0,
                        unexplored_bytes: 0,
                        discovery_status: DiscoveryStatus::Complete,
                        budget_limited: false,
                    },
                },
                graphs: vec![graph],
                chunks: Vec::new(),
            },
            rows.iter().copied().map(Ok),
        )?;
        let start = ROWS_PER_CHUNK - 1;
        let answer = page(root, &binary_id, &index.index_id, 0x2000, start, 3)?;
        assert_eq!(answer.total, rows.len());
        assert_eq!(answer.next_offset, Some(start + 3));
        assert_eq!(
            answer
                .references
                .iter()
                .map(|r| r.source)
                .collect::<Vec<_>>(),
            [
                0x1000 + start as u64,
                0x1001 + start as u64,
                0x1002 + start as u64
            ]
        );
        let mut file = OpenOptions::new()
            .write(true)
            .open(index_path(&directory, &index.index_id))?;
        file.write_all(b"!")?;
        assert!(page(root, &binary_id, &index.index_id, 0x2000, start, 3).is_err());
        // Issue #39: an ID with no index here, such as a quick index ID,
        // says which index it would have to be instead of "not found".
        let error = page(root, &binary_id, &"d".repeat(64), 0x2000, 0, 3).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("no reference index")
                && message.contains("quick_decode_scan")
                && message.contains("xrefs"),
            "{message}"
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn local_reference_index_refuses_public_directory_or_file() -> Result<()> {
        use crate::store::trust::{self, Origin, UnsafeLocalCache};

        for target in ["directory", "file"] {
            let root = trust::tests::scratch(&format!("reference-public-{target}"));
            let staging = Materialization::new(&root)?;
            let binary_id = "a".repeat(64);
            let directory = object_directory(&root, &binary_id, true)?;
            let index = publish(
                &root,
                &staging,
                Manifest {
                    metadata: ReferenceMetadata {
                        schema_version: 1,
                        binary_id: binary_id.clone(),
                        sweep_id: "b".repeat(64),
                        status: ReferenceStatus::Complete,
                        coverage: ReferenceCoverage {
                            candidate_count: 0,
                            pending_candidates: 0,
                            missing_graphs: 0,
                            graphs_indexed: 0,
                            partial_graphs: 0,
                            unreadable_graphs: 0,
                            instructions_indexed: 0,
                            references: 0,
                            indirect_sites: 0,
                            resolved_table_sites: 0,
                            annotated_import_sites: 0,
                            data_references: 0,
                            unresolved_direct_sites: 0,
                            unexplored_bytes: 0,
                            discovery_status: DiscoveryStatus::Complete,
                            budget_limited: false,
                        },
                    },
                    graphs: Vec::new(),
                    chunks: Vec::new(),
                },
                std::iter::empty(),
            )?;
            assert_eq!(trust::origin(&root), Origin::Local);
            assert_eq!(page(&root, &binary_id, &index.index_id, 0, 0, 1)?.total, 0);
            let path = index_path(&directory, &index.index_id);
            let exposed = if target == "directory" {
                &directory
            } else {
                &path
            };
            let grant = std::process::Command::new("icacls")
                .arg(exposed)
                .arg("/grant")
                .arg("*S-1-1-0:(M)")
                .output()?;
            ensure!(
                grant.status.success(),
                "icacls failed: {}",
                String::from_utf8_lossy(&grant.stderr)
            );
            let refused = page(&root, &binary_id, &index.index_id, 0, 0, 1).unwrap_err();
            assert!(
                refused.downcast_ref::<UnsafeLocalCache>().is_some(),
                "{refused:#}"
            );
            trust::declare_scratch(&root, Origin::Received);
            assert_eq!(trust::origin(&root), Origin::Received);
            assert_eq!(page(&root, &binary_id, &index.index_id, 0, 0, 1)?.total, 0);
            drop(staging);
            fs::remove_dir_all(root)?;
        }
        Ok(())
    }

    #[test]
    fn v3_import_rows_page_by_slot_alongside_ordinary_references() -> Result<()> {
        let root =
            std::env::temp_dir().join(format!("zword-ref-import-tests-{}", std::process::id()));
        let staging = Materialization::new(&root)?;
        let root = staging.directory();
        let binary_id = "a".repeat(64);
        object_directory(root, &binary_id, true)?;
        let graph = SweepGraphPin {
            address: 0x140001000,
            artifact_id: "b".repeat(64),
        };
        let slot = 0x140004080;
        let rows = [
            Row {
                target: 0x140002000,
                source: graph.address,
                graph: 0,
                kind: ReferenceKind::JumpTable,
                size: 2,
                bytes: [0; 15],
                has_setup: false,
            },
            Row {
                target: slot,
                source: graph.address + 8,
                graph: 0,
                kind: ReferenceKind::ImportCall,
                size: 6,
                bytes: [0xff, 0x15, 0x72, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                has_setup: false,
            },
            Row {
                target: slot,
                source: graph.address + 16,
                graph: 0,
                kind: ReferenceKind::ImportJump,
                size: 6,
                bytes: [0xff, 0x25, 0x6a, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                has_setup: false,
            },
        ];
        let index = publish(
            root,
            &Materialization::new(root)?,
            Manifest {
                metadata: ReferenceMetadata {
                    binary_id: binary_id.clone(),
                    sweep_id: "c".repeat(64),
                    schema_version: 3,
                    status: ReferenceStatus::Partial,
                    coverage: ReferenceCoverage {
                        candidate_count: 1,
                        pending_candidates: 0,
                        missing_graphs: 0,
                        graphs_indexed: 1,
                        partial_graphs: 0,
                        unreadable_graphs: 0,
                        instructions_indexed: rows.len(),
                        references: rows.len(),
                        indirect_sites: 3,
                        resolved_table_sites: 1,
                        data_references: 0,
                        annotated_import_sites: 2,
                        unresolved_direct_sites: 0,
                        unexplored_bytes: 0,
                        discovery_status: DiscoveryStatus::Complete,
                        budget_limited: false,
                    },
                },
                graphs: vec![graph],
                chunks: Vec::new(),
            },
            rows.iter().copied().map(Ok),
        )?;
        let head = page(root, &binary_id, &index.index_id, slot, 0, 1)?;
        assert_eq!(head.total, 2);
        assert_eq!(head.next_offset, Some(1));
        assert_eq!(head.references[0].bytes, "ff1572300000");
        assert_eq!(head.references[0].kind, ReferenceKind::ImportCall);
        assert_eq!(head.index.metadata.coverage.resolved_table_sites, 1);
        assert_eq!(head.index.metadata.coverage.annotated_import_sites, 2);
        let tail = page(root, &binary_id, &index.index_id, slot, 1, 1)?;
        assert_eq!(tail.next_offset, None);
        assert_eq!(tail.references[0].kind, ReferenceKind::ImportJump);
        let ordinary = page(root, &binary_id, &index.index_id, rows[0].target, 0, 1)?;
        assert_eq!(ordinary.references[0].kind, ReferenceKind::JumpTable);
        for row in &rows[1..] {
            let mut encoded = Vec::new();
            row.encode(&mut encoded);
            assert!(Row::decode(&encoded, 1, 1).is_err());
            assert!(Row::decode(&encoded, 1, 2).is_err());
            assert_eq!(Row::decode(&encoded, 1, 3)?.key(), row.key());
        }
        Ok(())
    }

    #[test]
    fn import_rows_require_matching_slot_annotation_and_decoded_source() {
        use crate::{
            pe_import_calls::{PeImportTransfer, PeImportUse},
            pe_metadata::{PeImportTable, PeImportTarget, PeString},
        };

        let source = 0x140001008;
        let slot = 0x140004080;
        let mut block = Block {
            start: source,
            successors: smallvec::smallvec![],
            instructions: vec![InstructionRecord {
                address: source,
                size: 6,
                bytes: crate::analysis::RecordBytes::from_hex("ff1572300000").unwrap(),
                text: String::new(),
                flow: "indirect_call".into(),
                successors: smallvec::smallvec![],
                jump_table: None,
                go_call: None,
                thumb_it: None,
                xbe_kernel_import: None,
                pe_import: Some(Box::new(PeImportTransfer {
                    use_site: PeImportUse {
                        slot_address: slot,
                        load_address: source,
                        setup_address: None,
                    },
                    target: PeImportTarget {
                        slot_address: slot,
                        iat_file_offset: 0x1080,
                        descriptor_file_offset: 0x800,
                        lookup_file_offset: 0x900,
                        library: PeString {
                            text: "fixture.dll".to_owned(),
                            file_offset: 0xa00,
                        },
                        name: None,
                        ordinal: Some(77),
                        table: PeImportTable::DelayLoad,
                    },
                })),
            }],
        };
        let read = |block: &Block| {
            import_reference(
                "pe",
                std::slice::from_ref(block),
                block,
                0,
                InstructionSet::X86,
                0,
            )
        };
        let row = read(&block).unwrap();
        assert_eq!(
            (row.target, row.source, row.kind),
            (slot, source, ReferenceKind::ImportCall)
        );
        assert_eq!(&row.bytes[..6], &[0xff, 0x15, 0x72, 0x30, 0, 0]);
        block.instructions[0].bytes =
            crate::analysis::RecordBytes::from_hex("ff2572300000").unwrap();
        assert!(read(&block).is_none());
        block.instructions[0].flow = "indirect_branch".into();
        assert_eq!(read(&block).unwrap().kind, ReferenceKind::ImportJump);
        block.instructions[0].bytes =
            crate::analysis::RecordBytes::from_hex("ff2573300000").unwrap();
        assert!(read(&block).is_none());
        block.instructions[0].bytes =
            crate::analysis::RecordBytes::from_hex("ff2572300000").unwrap();
        let annotation = block.instructions[0].pe_import.as_mut().unwrap();
        annotation.target.slot_address += 1;
        assert!(read(&block).is_none());
        let annotation = block.instructions[0].pe_import.as_mut().unwrap();
        annotation.target.slot_address = slot;
        annotation.use_site.load_address += 1;
        assert!(read(&block).is_none());
    }

    #[test]
    fn xbe_import_rows_require_a_matching_absolute_operand_and_ordinal() {
        use crate::xbe::{FORMAT, XbeKernelImport};

        let mut block = Block {
            start: 0x11414,
            successors: smallvec::smallvec![],
            instructions: vec![InstructionRecord {
                address: 0x11414,
                size: 6,
                bytes: crate::analysis::RecordBytes::from_hex("ff15e4401f00").unwrap(),
                text: String::new(),
                flow: "indirect_call".into(),
                successors: smallvec::smallvec![0x1141a],
                jump_table: None,
                go_call: None,
                thumb_it: None,
                pe_import: None,
                xbe_kernel_import: Some(Box::new(XbeKernelImport {
                    address: 0x1f40e4,
                    file_offset: 0x1e40e4,
                    raw: 0x8000_0018,
                    ordinal: 24,
                })),
            }],
        };
        let read = |block: &Block| {
            import_reference(
                FORMAT,
                std::slice::from_ref(block),
                block,
                0,
                InstructionSet::X86_32,
                0,
            )
        };
        let row = read(&block).unwrap();
        assert_eq!(
            (row.target, row.source, row.kind),
            (0x1f40e4, 0x11414, ReferenceKind::ImportCall)
        );
        assert_eq!(&row.bytes[..6], &[0xff, 0x15, 0xe4, 0x40, 0x1f, 0]);
        assert!(
            import_reference(
                "pe",
                std::slice::from_ref(&block),
                &block,
                0,
                InstructionSet::X86_32,
                0
            )
            .is_none()
        );
        assert!(
            import_reference(
                FORMAT,
                std::slice::from_ref(&block),
                &block,
                0,
                InstructionSet::X86,
                0
            )
            .is_none()
        );
        block.instructions[0].bytes =
            crate::analysis::RecordBytes::from_hex("ff25e4401f00").unwrap();
        assert!(read(&block).is_none());
        block.instructions[0].flow = "indirect_branch".into();
        assert_eq!(read(&block).unwrap().kind, ReferenceKind::ImportJump);
        block.instructions[0].bytes =
            crate::analysis::RecordBytes::from_hex("ff25e5401f00").unwrap();
        assert!(read(&block).is_none());
        block.instructions[0].bytes =
            crate::analysis::RecordBytes::from_hex("ff25e4401f00").unwrap();
        block.instructions[0]
            .xbe_kernel_import
            .as_mut()
            .unwrap()
            .ordinal = 25;
        assert!(read(&block).is_none());
    }

    /// A sweep plan can hold more candidates than one index names graphs
    /// (20,000) since profile v46. The build must stop at the bound the
    /// reader enforces and say so, not publish an index that cannot be
    /// opened. Three functions and a bound of two stand in for 20,001:
    ///
    /// ```text
    /// 0x1000: call 0x1010; ret    0x1010: call 0x1020; ret    0x1020: ret
    /// ```
    #[test]
    fn a_plan_with_more_graphs_than_the_index_holds_is_budget_limited() -> Result<()> {
        use crate::{discovery::DiscoveryLimits, store::snapshot_input, sweep};

        #[cfg(windows)]
        let base = PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?);
        #[cfg(not(windows))]
        let base = std::env::temp_dir();
        let root = base.join(format!(
            "zword-ref-graph-limit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        crate::store::private_directory_builder(false).create(&root)?;
        #[cfg(windows)]
        crate::windows_path_trust::windows_profile::admit_or_protect_empty_confidential_directory(
            &root,
        )?;
        let mut code = [0xcc_u8; 0x21];
        code[..6].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]);
        code[0x10..0x16].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]);
        code[0x20] = 0xc3;
        // A sectionless x86-64 ELF: one executable LOAD at 0x1000.
        let mut bytes = vec![0_u8; 0x100 + code.len()];
        bytes[..7].copy_from_slice(b"ELF");
        bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x1000_u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
        bytes[64..68].copy_from_slice(&1_u32.to_le_bytes());
        bytes[68..72].copy_from_slice(&5_u32.to_le_bytes());
        bytes[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
        bytes[80..88].copy_from_slice(&0x1000_u64.to_le_bytes());
        bytes[96..104].copy_from_slice(&(code.len() as u64).to_le_bytes());
        bytes[104..112].copy_from_slice(&(code.len() as u64).to_le_bytes());
        bytes[0x100..].copy_from_slice(&code);
        let source = root.join("fixture.elf");
        fs::write(&source, bytes)?;
        let binary = snapshot_input(&source, &root, 4096)?.binary_id;
        let prepared = sweep::prepare_sweep(&root, &binary, DiscoveryLimits::default())?;
        assert_eq!(prepared.candidate_count, 3);
        while sweep::run_sweep_slice(&root, &binary, &prepared.sweep_id, 8)?.pending != 0 {}

        let two_graphs = IndexLimits {
            graphs: 2,
            ..IndexLimits::FULL
        };
        let limited = build_with_limits(&root, &binary, &prepared.sweep_id, false, two_graphs)?;
        let coverage = &limited.metadata.coverage;
        assert!(coverage.budget_limited);
        assert_eq!(coverage.candidate_count, 3);
        assert_eq!(coverage.graphs_indexed, 2);
        assert!(matches!(limited.metadata.status, ReferenceStatus::Partial));
        // The two graphs it holds are the first two, with one call each.
        assert_eq!(coverage.references, 2);
        for (target, caller) in [(0x1010, 0x1000), (0x1020, 0x1010)] {
            let found = page(&root, &binary, &limited.index_id, target, 0, 8)?;
            assert_eq!(found.total, 1);
            assert_eq!(found.references[0].source, caller);
            assert!(matches!(
                found.index.metadata.status,
                ReferenceStatus::Partial
            ));
        }

        // The answer for a target the index has no row for says, in the
        // answer, that the index stopped at a bound and where.
        let absent = page(&root, &binary, &limited.index_id, 0x1000, 0, 8)?;
        assert_eq!(absent.total, 0);
        assert!(matches!(absent.status, ReferenceStatus::Partial));
        assert!(
            absent.incomplete.iter().any(|reason| reason
                .contains("2 of 3 functions are indexed, in the sweep's order through 0x1010")),
            "{:?}",
            absent.incomplete
        );
        assert_eq!(absent.note, Some(NO_ROWS_NOTE));
        let reply = serde_json::to_value(&absent)?;
        assert_eq!(reply["status"], "partial");
        assert!(reply["incomplete"].is_array() && reply["note"].is_string());

        // At the real bound every graph of this plan fits.
        let whole = build(&root, &binary, &prepared.sweep_id)?;
        assert!(!whole.metadata.coverage.budget_limited);
        assert_eq!(whole.metadata.coverage.graphs_indexed, 3);
        assert_ne!(whole.index_id, limited.index_id);
        assert_eq!(whole.metadata.coverage.references, 2);

        // Rows that leave memory as sorted runs come back merged into the
        // same index, byte for byte: one run per graph here.
        let one_row_runs = IndexLimits {
            run_rows: 1,
            ..IndexLimits::FULL
        };
        let merged = build_with_limits(&root, &binary, &prepared.sweep_id, false, one_row_runs)?;
        assert_eq!(merged.index_id, whole.index_id);

        // The reference bound counts the rows of earlier runs too, and the
        // instruction bound stops before the graph that would exceed it.
        for limits in [
            IndexLimits {
                references: 1,
                ..one_row_runs
            },
            IndexLimits {
                instructions: 3,
                ..IndexLimits::FULL
            },
        ] {
            let short = build_with_limits(&root, &binary, &prepared.sweep_id, false, limits)?;
            let coverage = &short.metadata.coverage;
            assert!(coverage.budget_limited);
            assert_eq!((coverage.graphs_indexed, coverage.references), (1, 1));
            assert_eq!(
                page(&root, &binary, &short.index_id, 0x1010, 0, 8)?.total,
                1
            );
        }
        // Snapshots are stored read-only; clear that so the scratch store
        // can be removed on Windows.
        fn writable(path: &Path) {
            let Ok(entries) = fs::read_dir(path) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    writable(&path);
                } else if let Ok(metadata) = path.metadata() {
                    let mut permissions = metadata.permissions();
                    #[allow(clippy::permissions_set_readonly_false)]
                    permissions.set_readonly(false);
                    let _ = fs::set_permissions(&path, permissions);
                }
            }
        }
        writable(&root);
        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
