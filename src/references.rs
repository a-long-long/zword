//! Pinned, target-sorted references derived from stored sweep graphs.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap, HashSet},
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
    native_view::ImageSource,
    pe_import_calls,
    quick_refs::{RefKind, arm32::GraphReader},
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
/// The most a build may be asked to hold ([`IndexBudget`]); the reader
/// accepts an index up to these. Graphs and references set the size of the
/// manifest, which every query reads whole, so their caps bound a reader's
/// memory: at the caps a manifest is under [`MAX_MANIFEST_BYTES`]
/// (`the_manifest_of_an_index_at_the_hard_caps_fits_its_limit`). A build
/// reads one graph at a time, so the instruction cap bounds its time and
/// not its memory.
const CAP_INSTRUCTIONS: usize = 256_000_000;
const CAP_REFERENCES: usize = 33_554_432;
const CAP_GRAPHS: usize = 1_048_576;
/// Rows sorted in memory at a time. A build with more rows writes each
/// sorted run to its staging directory and merges the runs, so its memory
/// does not grow with the index.
const RUN_ROWS: usize = 262_144;
const ROWS_PER_CHUNK: usize = 256;
const ROW_BYTES: usize = 37;
const MAX_TABLE_ENTRIES: usize = 128;
/// Until 0.2.4 the limit was 64 MiB, which holds the manifest of an index at
/// the default bounds; the manifest of one at the hard caps needs 140 MB.
const MAX_MANIFEST_BYTES: u64 = 160 * 1024 * 1024;
/// The largest manifest a reader allocates before it has verified the
/// digest. The size comes from the file's trailer and is bounded by the
/// file's real length, but a file of that length need not be an index.
const MANIFEST_READ_AT_ONCE: u64 = 1024 * 1024;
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    /// The bound that stopped a budget-limited build, and what raises it.
    /// Absent from an index built before 0.2.4.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_hit: Option<LimitHit>,
}

/// One of the bounds of a reference index build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexBound {
    Graphs,
    Instructions,
    References,
}

impl IndexBound {
    pub const ALL: [Self; 3] = [Self::Graphs, Self::Instructions, Self::References];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Graphs => "graphs",
            Self::Instructions => "instructions",
            Self::References => "references",
        }
    }

    /// The `xref-build` option that sets this bound.
    pub const fn cli_option(self) -> &'static str {
        match self {
            Self::Graphs => "--max-graphs",
            Self::Instructions => "--max-instructions",
            Self::References => "--max-references",
        }
    }

    /// The `build_reference_index` parameter that sets this bound.
    pub const fn mcp_parameter(self) -> &'static str {
        match self {
            Self::Graphs => "max_graphs",
            Self::Instructions => "max_instructions",
            Self::References => "max_references",
        }
    }

    pub const fn default_value(self) -> usize {
        match self {
            Self::Graphs => MAX_GRAPHS,
            Self::Instructions => MAX_INSTRUCTIONS,
            Self::References => MAX_REFERENCES,
        }
    }

    /// The largest value a build accepts for this bound.
    pub const fn hard_cap(self) -> usize {
        match self {
            Self::Graphs => CAP_GRAPHS,
            Self::Instructions => CAP_INSTRUCTIONS,
            Self::References => CAP_REFERENCES,
        }
    }
}

/// Which bound stopped a build, at what value, and how to raise it.
///
/// An index file holds `limit` and `value` only. The other three are what
/// this version says of the bound: they are filled in when an index is built
/// or opened and never read from a file, so a file cannot name an option or
/// a cap of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitHit {
    pub limit: IndexBound,
    /// The bound's value in this build.
    pub value: usize,
    /// The largest value the option accepts. A build stopped at this value
    /// cannot be raised further.
    #[serde(default, skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub hard_cap: Option<usize>,
    /// The `xref-build` option that raises the bound.
    #[serde(default, skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub cli_option: Option<&'static str>,
    /// The `build_reference_index` parameter that raises the bound.
    #[serde(default, skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub mcp_parameter: Option<&'static str>,
}

impl LimitHit {
    fn new(limit: IndexBound, value: usize) -> Self {
        Self {
            limit,
            value,
            hard_cap: Some(limit.hard_cap()),
            cli_option: Some(limit.cli_option()),
            mcp_parameter: Some(limit.mcp_parameter()),
        }
    }

    /// As an index file holds it.
    fn stored(&self) -> Self {
        Self {
            limit: self.limit,
            value: self.value,
            hard_cap: None,
            cli_option: None,
            mcp_parameter: None,
        }
    }
}

impl ReferenceCoverage {
    fn stop_at(&mut self, limit: IndexBound, limits: &IndexLimits) {
        self.budget_limited = true;
        self.limit_hit = Some(LimitHit::new(limit, limits.value(limit)));
    }

    /// Whether a stored `limit_hit` can be what a build recorded: only a
    /// budget-limited build names a bound, the value is one a build accepts,
    /// and the index holds no more of the bounded thing than the value.
    fn limit_hit_is_consistent(&self) -> bool {
        self.limit_hit.as_ref().is_none_or(|hit| {
            self.budget_limited
                && (1..=hit.limit.hard_cap()).contains(&hit.value)
                && match hit.limit {
                    IndexBound::Graphs => self.graphs_indexed == hit.value,
                    IndexBound::Instructions => self.instructions_indexed <= hit.value,
                    IndexBound::References => self.references <= hit.value,
                }
        })
    }
}

/// The bounds of one build, as a caller sets them. Each is at least 1 and at
/// most its hard cap; the default is what every build used before the bounds
/// could be set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IndexBudget {
    max_graphs: usize,
    max_instructions: usize,
    max_references: usize,
}

impl Default for IndexBudget {
    fn default() -> Self {
        Self {
            max_graphs: MAX_GRAPHS,
            max_instructions: MAX_INSTRUCTIONS,
            max_references: MAX_REFERENCES,
        }
    }
}

impl IndexBudget {
    /// The default budget with each given bound in its place. A bound of 0
    /// or above its hard cap is refused with the accepted range.
    pub fn new(
        max_graphs: Option<usize>,
        max_instructions: Option<usize>,
        max_references: Option<usize>,
    ) -> Result<Self> {
        let bound = |limit: IndexBound, value: Option<usize>| {
            let value = value.unwrap_or(limit.default_value());
            ensure!(
                (1..=limit.hard_cap()).contains(&value),
                "{} ({}) must be 1..={}; the default is {}",
                limit.cli_option(),
                limit.mcp_parameter(),
                limit.hard_cap(),
                limit.default_value()
            );
            Ok(value)
        };
        Ok(Self {
            max_graphs: bound(IndexBound::Graphs, max_graphs)?,
            max_instructions: bound(IndexBound::Instructions, max_instructions)?,
            max_references: bound(IndexBound::References, max_references)?,
        })
    }

    pub const fn value(&self, limit: IndexBound) -> usize {
        match limit {
            IndexBound::Graphs => self.max_graphs,
            IndexBound::Instructions => self.max_instructions,
            IndexBound::References => self.max_references,
        }
    }

    /// A ceiling for the budgets a server accepts from its clients: each
    /// bound from its default to its hard cap, so that a request that names
    /// no bound is always within the ceiling.
    pub fn ceiling(
        max_graphs: Option<usize>,
        max_instructions: Option<usize>,
        max_references: Option<usize>,
    ) -> Result<Self> {
        let ceiling = Self::new(max_graphs, max_instructions, max_references)?;
        for limit in IndexBound::ALL {
            ensure!(
                ceiling.value(limit) >= limit.default_value(),
                "the ceiling of {} must be {}..={}",
                limit.mcp_parameter(),
                limit.default_value(),
                limit.hard_cap()
            );
        }
        Ok(ceiling)
    }

    /// The first bound of this budget that is above `ceiling`'s.
    pub fn above(&self, ceiling: &Self) -> Option<IndexBound> {
        IndexBound::ALL
            .into_iter()
            .find(|limit| self.value(*limit) > ceiling.value(*limit))
    }
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReferenceMetadata {
    pub schema_version: u32,
    pub binary_id: String,
    pub sweep_id: String,
    pub status: ReferenceStatus,
    pub coverage: ReferenceCoverage,
    /// Whether the data references are those of 32-bit ARM code. Until 0.2.7
    /// an index had none there, and it does not say so.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub arm32_data: bool,
}

#[derive(Debug, Clone, Serialize)]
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
        reasons.push(match &coverage.limit_hit {
            Some(hit) => {
                let raise = if hit.value < hit.limit.hard_cap() {
                    format!(
                        "build it again with a higher {} (build_reference_index: {}), at most {}",
                        hit.limit.cli_option(),
                        hit.limit.mcp_parameter(),
                        hit.limit.hard_cap()
                    )
                } else {
                    format!("{} is at its hard cap", hit.limit.cli_option())
                };
                format!(
                    "the index reached its bound of {} {}: {} of {} functions are \
                     indexed{through}; references made from the others are missing ({raise})",
                    hit.value,
                    hit.limit.name(),
                    coverage.graphs_indexed,
                    coverage.candidate_count
                )
            }
            None => format!(
                "the index reached its size bound: {} of {} functions are indexed{through}; \
                 references made from the others are missing (an index built by an earlier \
                 version had a lower bound: build it again)",
                coverage.graphs_indexed, coverage.candidate_count
            ),
        });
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

/// Whether an index built with data references has those of this instruction
/// set's code: whether [`DataDetector::reference`] looks for any, or for 32-bit
/// ARM code [`GraphReader`].
pub(crate) fn reads_data_references(isa: InstructionSet) -> bool {
    match isa {
        InstructionSet::X86
        | InstructionSet::Aarch64
        | InstructionSet::Riscv(_)
        | InstructionSet::Arm32(_) => true,
        InstructionSet::X86_32
        | InstructionSet::X86_16
        | InstructionSet::MipsI
        | InstructionSet::R5900
        | InstructionSet::Cell(_)
        | InstructionSet::Power(_)
        | InstructionSet::Sparc(_)
        | InstructionSet::Avr
        | InstructionSet::Xtensa
        | InstructionSet::Mips(_)
        | InstructionSet::M68k(_) => false,
    }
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
        if record.flow != "next" || !reads_data_references(isa) {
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

/// The input of a binary, for the constants of its 32-bit ARM code: the graphs
/// do not have them. `None` when the store has no input, and for the code of a
/// Game Boy Advance.
fn arm32_input(root: &Path, binary_id: &str) -> Option<Image> {
    let snapshot = crate::store::open_snapshot(root, binary_id).ok()?;
    let image = ImageSource::resolve_in_store(root, &snapshot)
        .ok()?
        .open()
        .ok()?;
    let isa = InstructionSet::for_format(&image.info.format, &image.info.architecture);
    (matches!(isa, Some(InstructionSet::Arm32(_))) && image.info.format != crate::gba::FORMAT)
        .then_some(image)
}

/// The rows of the addresses that a graph of 32-bit ARM code builds.
fn arm32_rows(
    reader: &mut GraphReader<'_>,
    graph: &FunctionGraph,
    mode: crate::arm32::ArmMode,
    ordinal: u32,
    pins: &HashSet<u64>,
) -> Vec<Row> {
    reader
        .read(graph, mode, &|address| pins.contains(&address))
        .into_iter()
        .map(|found| {
            let mut bytes = [0; 15];
            bytes[..found.bytes.len()].copy_from_slice(&found.bytes);
            Row {
                target: found.target,
                source: found.source,
                graph: ordinal,
                kind: match found.kind {
                    RefKind::DataRead => ReferenceKind::DataRead,
                    RefKind::DataWrite => ReferenceKind::DataWrite,
                    _ => ReferenceKind::DataAddress,
                },
                size: found.bytes.len() as u8,
                bytes,
                has_setup: false,
            }
        })
        .collect()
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
    build_with_budget(
        root,
        binary_id,
        sweep_id,
        include_data,
        IndexBudget::default(),
    )
}

/// As [`build_with_options`], within `budget`. A build that stops at one of
/// its bounds names it in the coverage's `limit_hit`.
pub fn build_with_budget(
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    include_data: bool,
    budget: IndexBudget,
) -> Result<ReferenceIndex> {
    let limits = IndexLimits {
        graphs: budget.max_graphs,
        instructions: budget.max_instructions,
        references: budget.max_references,
        run_rows: RUN_ROWS,
    };
    build_with_limits(root, binary_id, sweep_id, include_data, limits)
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
    #[cfg(test)]
    const FULL: Self = Self {
        graphs: MAX_GRAPHS,
        instructions: MAX_INSTRUCTIONS,
        references: MAX_REFERENCES,
        run_rows: RUN_ROWS,
    };

    const fn value(&self, limit: IndexBound) -> usize {
        match limit {
            IndexBound::Graphs => self.graphs,
            IndexBound::Instructions => self.instructions,
            IndexBound::References => self.references,
        }
    }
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
            heads: BinaryHeap::with_capacity(self.files.len()),
        };
        for (run, path) in self.files.iter().enumerate() {
            merge.runs.push(BufReader::new(File::open(path)?));
            merge.advance(run)?;
        }
        Ok(merge)
    }
}

/// The next row of each run that has one, least key first; of equal keys,
/// the earlier run's.
struct Merge {
    runs: Vec<BufReader<File>>,
    heads: BinaryHeap<Reverse<Head>>,
}

struct Head {
    row: Row,
    run: usize,
}

impl Head {
    fn order(&self) -> ((u64, u64, ReferenceKind, u32), usize) {
        (self.row.key(), self.run)
    }
}

impl PartialEq for Head {
    fn eq(&self, other: &Self) -> bool {
        self.order() == other.order()
    }
}

impl Eq for Head {}

impl PartialOrd for Head {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Head {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.order().cmp(&other.order())
    }
}

impl Merge {
    fn advance(&mut self, run: usize) -> Result<()> {
        let mut raw = [0; ROW_BYTES];
        match self.runs[run].read_exact(&mut raw) {
            // The rows are this build's own, of any kind an index can hold.
            Ok(()) => self.heads.push(Reverse(Head {
                row: Row::decode(&raw, usize::MAX, 4)?,
                run,
            })),
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => {}
            Err(error) => return Err(error).context("reading a sorted reference run"),
        }
        Ok(())
    }
}

impl Iterator for Merge {
    type Item = Result<Row>;

    fn next(&mut self) -> Option<Self::Item> {
        let Reverse(Head { row, run }) = self.heads.pop()?;
        Some(self.advance(run).map(|()| row))
    }
}

/// As [`build_with_options`], within `limits`. A build that stops at a bound
/// is budget-limited: the reader refuses a manifest that names more than
/// [`CAP_GRAPHS`] graphs or [`CAP_REFERENCES`] rows, so writing one would
/// publish an index nobody can open.
///
/// `partial_graphs` counts the graphs whose own stored analysis is partial
/// (`FunctionGraph::status`), among the graphs the index holds. A bound does
/// not change it: the graph a bound stops at is not indexed and not counted.
fn build_with_limits(
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    include_data: bool,
    limits: IndexLimits,
) -> Result<ReferenceIndex> {
    validate_binary_id(binary_id)?;
    // One build of a binary's reference indexes at a time, in this process
    // or another: builds that differ only in their bounds would otherwise
    // each read every graph at once, and a build removes the indexes it
    // replaces (`remove_replaced`), which must be the ones built before it.
    let building = crate::sweep::open_lock(
        &object_directory(root, binary_id, false)?.join("references-build.lock"),
    )?;
    building.lock()?;
    // Every graph of the sweep is read, most of them from a few containers.
    let _containers = crate::batch_pack::HeldContainers::new(root, binary_id)?;
    let index = build_and_publish(root, binary_id, sweep_id, include_data, limits)?;
    remove_replaced(root, &index);
    let graphs = index.metadata.coverage.graphs_indexed;
    crate::io_stats::flush("reference_index", graphs);
    Ok(index)
}

/// Build and publish one index and remove nothing. The caller holds the
/// binary's build lock. When this returns the index is durable; a process
/// that stops here leaves it next to the indexes it replaces.
fn build_and_publish(
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    include_data: bool,
    limits: IndexLimits,
) -> Result<ReferenceIndex> {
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
        limit_hit: None,
    };
    let mut rows = Vec::new();
    let mut graphs = Vec::new();
    let mut data = include_data.then(DataDetector::default);
    let mut ne_image: Option<Option<Image>> = None;
    let load = |pin: &SweepGraphPin| {
        load_function_graph(
            root,
            binary_id,
            pin.address,
            Some(&pin.artifact_id),
            progress.function_limits.max_instructions,
            progress.function_limits.max_blocks,
        )
    };
    // The input is opened for 32-bit ARM code only, as the first graph says,
    // and where no graph can say it.
    let is_arm32 = include_data
        && pins
            .iter()
            .find_map(|pin| load(pin).ok())
            .is_none_or(|(graph, _)| graph.architecture == "arm");
    let arm32 = is_arm32.then(|| arm32_input(root, binary_id)).flatten();
    let arm32_starts: HashSet<u64> = match arm32 {
        Some(_) => pins.iter().map(|pin| pin.address).collect(),
        None => HashSet::new(),
    };
    let mut arm32 = arm32.as_ref().map(GraphReader::new);
    for pin in pins {
        if graphs.len() == limits.graphs {
            coverage.stop_at(IndexBound::Graphs, &limits);
            break;
        }
        let Ok((graph, _)) = load(&pin) else {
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
            coverage.stop_at(IndexBound::Instructions, &limits);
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
        let slots = delay_slots(&graph, isa);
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
                    if is_any_mips(isa) =>
                {
                    let mut bytes = [0; 4];
                    let decoded = crate::ir::decode_hex_into(&instruction.bytes, &mut bytes)
                        .and_then(|len| {
                            InstructionDecoder::new(isa, &bytes[..len], instruction.address)
                                .decode()
                                .flow()
                        });
                    match decoded {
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
                            coverage.stop_at(IndexBound::References, &limits);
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
                            coverage.stop_at(IndexBound::References, &limits);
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
                            coverage.stop_at(IndexBound::References, &limits);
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
            if let Some(row) =
                reference(instruction, &slots, isa, flow, kind, graph_index).or_else(paired)
            {
                if runs.received + rows.len() == limits.references {
                    coverage.stop_at(IndexBound::References, &limits);
                    break;
                }
                rows.push(row);
            } else {
                unresolved += 1;
            }
        }
        if !coverage.budget_limited
            && let (Some(reader), InstructionSet::Arm32(mode)) = (&mut arm32, isa)
        {
            let found = arm32_rows(reader, &graph, mode, graphs.len() as u32, &arm32_starts);
            if found.len() > limits.references - runs.received - rows.len() {
                coverage.stop_at(IndexBound::References, &limits);
            } else {
                rows.extend(found);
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
                && coverage.indirect_sites == coverage.resolved_table_sites
                // Of ARM32 code only what a straight run builds is read.
                && arm32.is_none() =>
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
        arm32_data: arm32.is_some(),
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

/// Whether the index just built replaces `old`. Of one sweep and one kind of
/// row (with or without data references) a store keeps at most one index
/// that stopped at no bound and at most one that stopped at a bound, the
/// one built last: an index that stopped at no bound replaces every earlier
/// index, and one that stopped at a bound replaces the earlier ones that
/// stopped at a bound, whichever bound and value they stopped at. An index
/// of an earlier version that says only `budget_limited` counts as stopped.
fn replaces(new: &ReferenceMetadata, old: &ReferenceMetadata) -> bool {
    new.sweep_id == old.sweep_id
        && (new.schema_version == 4) == (old.schema_version == 4)
        && (!new.coverage.budget_limited || old.coverage.budget_limited)
}

/// Remove the indexes that the index just published replaces
/// ([`replaces`]), so that building with one bound after another leaves one
/// index and not one per value. The caller holds the binary's build lock.
///
/// The new index is durable before this runs ([`publish`] syncs the file,
/// links it and syncs the directory), so a crash at any point leaves the
/// new index and some of the old ones, and the next build of the sweep
/// removes the rest. A reader that has an old index open keeps reading it;
/// one that opens its ID afterwards is told that the index was replaced.
/// Nothing here fails the build: an index that cannot be read or removed
/// stays. Every index file of the binary is considered, however many there
/// are.
fn remove_replaced(root: &Path, new: &ReferenceIndex) {
    let binary_id = &new.metadata.binary_id;
    let Ok(directory) = object_directory(root, binary_id, false) else {
        return;
    };
    let _ = each_index_id(&directory, |index_id| {
        if index_id == new.index_id {
            return;
        }
        let Ok(old) = describe(root, binary_id, index_id) else {
            return;
        };
        if replaces(&new.metadata, &old.metadata) {
            let _ = fs::remove_file(index_path(&directory, index_id));
        }
    });
}

/// Reference index files one binary's listing reads. A sweep keeps at most
/// four (with and without data references, stopped at a bound or not), so a
/// store reaches this only with a thousand sweeps of one binary. The choice
/// of an index and the removal of replaced ones do not use the listing
/// ([`each_index_id`]).
const MAX_LISTED_INDEXES: usize = 4096;

/// Call `visit` with the ID of every reference index file of a binary, in
/// the file system's order and without a limit: nothing is collected, so a
/// caller's memory does not grow with the directory.
pub(crate) fn each_index_id(directory: &Path, mut visit: impl FnMut(&str)) -> Result<()> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let name = entry?.file_name();
        let Some(id) = name
            .to_str()
            .and_then(|name| name.strip_prefix("references-"))
            .and_then(|name| name.strip_suffix(".bin"))
        else {
            continue;
        };
        if validate_binary_id(id).is_ok() && id.bytes().all(|b| !b.is_ascii_uppercase()) {
            visit(id);
        }
    }
    Ok(())
}

/// The IDs of a binary's reference index files, in ID order, for a listing.
/// Every file of the directory is considered before the list is cut to
/// [`MAX_LISTED_INDEXES`], so which IDs are listed does not depend on the
/// file system's order. A caller that looks for one index among all of them
/// uses [`each_index_id`], which is not cut.
pub(crate) fn index_ids(directory: &Path) -> Result<Vec<String>> {
    let mut ids = Vec::new();
    each_index_id(directory, |id| ids.push(id.to_owned()))?;
    ids.sort_unstable();
    ids.truncate(MAX_LISTED_INDEXES);
    Ok(ids)
}

/// Whether no file holds this index ID: it was never built here, or a later
/// build replaced it.
pub(crate) fn is_absent(root: &Path, binary_id: &str, index_id: &str) -> bool {
    object_directory(root, binary_id, false).is_ok_and(|directory| {
        matches!(
            fs::symlink_metadata(index_path(&directory, index_id)),
            Err(error) if error.kind() == ErrorKind::NotFound
        )
    })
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

/// [`InstructionSet::is_mips`] names only the console sets, MIPS I and R5900.
fn is_any_mips(isa: InstructionSet) -> bool {
    isa.is_mips() || matches!(isa, InstructionSet::Mips(_))
}

/// The delay slots of a graph and the edges that leave them. A delayed
/// transfer leads only to its slot, and the slot has the transfer's edges. The
/// slot of a MIPS likely branch or a SPARC annulled branch is a block of its
/// own, so slots are found by address. Empty for the other architectures.
fn delay_slots(graph: &FunctionGraph, isa: InstructionSet) -> BTreeMap<u64, &[u64]> {
    let end = match isa {
        _ if is_any_mips(isa) => crate::analysis::MIPS_SLOT_END,
        InstructionSet::Sparc(_) => crate::analysis::SPARC_SLOT_END,
        _ => return BTreeMap::new(),
    };
    graph
        .all_blocks()
        .flat_map(|block| &block.instructions)
        .filter(|record| record.flow == end)
        .map(|record| (record.address, record.successors.as_slice()))
        .collect()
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
    slots: &BTreeMap<u64, &[u64]>,
    isa: InstructionSet,
    flow: FlowControl,
    kind: ReferenceKind,
    graph: u32,
) -> Option<Row> {
    let (decoded, bytes) = decode_source(record, isa, flow)?;
    let ne_direct_far = isa == InstructionSet::X86_16
        && matches!(kind, ReferenceKind::Call | ReferenceKind::Jump)
        && matches!(bytes[0], 0x9a | 0xea);
    let target = if ne_direct_far {
        match decoded.direct_target(record.address) {
            Some(target) => target,
            // An NE direct far transfer (`9a`/`ea`) patches an inline 16:16
            // pointer; the relocation annotation names its internal target.
            None => record.pe_import.as_ref()?.target.slot_address,
        }
    } else {
        let dos_program = record
            .pe_import
            .as_ref()
            .and_then(|transfer| transfer.dos_program());
        match dos_program {
            Some(note) if note.reason.is_some() => return None,
            Some(note) if note.facts.named => note.value,
            _ => decoded.direct_target(record.address)?,
        }
    };
    // A conditional call returns to the path after its slot, so its target is
    // no edge of the graph, like that of any other call.
    let kind = if decoded.is_r5900_conditional_call() {
        ReferenceKind::Call
    } else {
        kind
    };
    // The edge to a branch's own slot is not the branch being taken: where
    // there is a slot, only the slot's edges can show the target.
    let edges = record
        .address
        .checked_add(u64::from(record.size))
        .filter(|slot| record.successors.contains(slot))
        .and_then(|slot| slots.get(&slot).copied())
        .unwrap_or(&record.successors);
    if kind != ReferenceKind::Call && !ne_direct_far && !edges.contains(&target) {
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
    // The file holds the bound and its value; the option names and the cap
    // are this version's, added again for the answer.
    let limit_hit = manifest.metadata.coverage.limit_hit.clone();
    manifest.metadata.coverage.limit_hit = limit_hit.as_ref().map(LimitHit::stored);
    let metadata = serde_json::to_vec(&manifest)?;
    manifest.metadata.coverage.limit_hit = limit_hit;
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
    match crate::store::publish_new(&temporary, &path) {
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

/// The verified manifest bytes of an index file and the offset they start at.
fn read_manifest(
    root: &Path,
    path: &Path,
    index_id: &str,
) -> Result<(BufReader<File>, Vec<u8>, u64)> {
    // Issue #39: an ID nothing built here (most often the quick index ID
    // that `xrefs` and `find-string` report) is named as such instead of
    // surfacing the file system's "not found".
    let stat = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => anyhow::bail!(
            "no reference index {index_id} for this binary: reference index IDs come from \
             xref-build (build_reference_index) over a sweep; the quick_decode_scan index ID that \
             xrefs and find-string report is not one, and that index is read with xrefs. A later \
             build of the same sweep replaces an earlier index: repeat the request with the ID \
             that build returned (list_store, CLI catalog, lists the indexes a binary has)"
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
    // The size is the file's claim, and the file is not yet known to be an
    // index. A large manifest is therefore hashed in pieces first, so that
    // memory of its size is allocated only for a file whose bytes have the
    // digest asked for; a small one is read at once, as before.
    if manifest_bytes > MANIFEST_READ_AT_ONCE {
        file.seek(SeekFrom::Start(manifest_at))?;
        let mut hasher = Sha256::new();
        let mut piece = vec![0; MANIFEST_READ_AT_ONCE as usize];
        let mut left = manifest_bytes;
        while left > 0 {
            let step = left.min(MANIFEST_READ_AT_ONCE) as usize;
            file.read_exact(&mut piece[..step])?;
            hasher.update(&piece[..step]);
            left -= step as u64;
        }
        ensure!(
            format!("{:x}", hasher.finalize()) == index_id,
            "reference manifest digest mismatch"
        );
    }
    file.seek(SeekFrom::Start(manifest_at))?;
    #[cfg(test)]
    tests::MANIFEST_ALLOCATIONS.with(|largest| largest.set(largest.get().max(manifest_bytes)));
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(manifest_bytes as usize)
        .context("reference manifest does not fit in memory")?;
    bytes.resize(manifest_bytes as usize, 0);
    file.read_exact(&mut bytes)?;
    // Checked on the bytes that are parsed, whether or not they were hashed
    // above: the file may have changed in between.
    ensure!(
        digest(&bytes) == index_id,
        "reference manifest digest mismatch"
    );
    Ok((file, bytes, manifest_at))
}

/// What every reader checks of a manifest's metadata and of the lengths of
/// its two lists, before it trusts either.
fn check_manifest(
    metadata: &ReferenceMetadata,
    binary_id: &str,
    graphs: usize,
    chunks: usize,
    manifest_at: u64,
) -> Result<()> {
    let coverage = &metadata.coverage;
    let total = coverage.references;
    let valid_version = match metadata.schema_version {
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
            && (metadata.schema_version == 4 || coverage.data_references == 0)
            && metadata.binary_id == binary_id
            && graphs == coverage.graphs_indexed
            && graphs <= CAP_GRAPHS
            && total <= CAP_REFERENCES
            && chunks == total.div_ceil(ROWS_PER_CHUNK)
            && manifest_at == total as u64 * ROW_BYTES as u64
            && coverage.limit_hit_is_consistent(),
        "invalid reference manifest identity or chunk index"
    );
    Ok(())
}

/// Give a stored `limit_hit` this version's names for its bound.
fn describe_limit(metadata: &mut ReferenceMetadata) {
    if let Some(hit) = &mut metadata.coverage.limit_hit {
        *hit = LimitHit::new(hit.limit, hit.value);
    }
}

fn open_index(
    root: &Path,
    path: &Path,
    binary_id: &str,
    index_id: &str,
) -> Result<(BufReader<File>, Manifest)> {
    let (file, bytes, manifest_at) = read_manifest(root, path, index_id)?;
    let mut manifest: Manifest = serde_json::from_slice(&bytes)?;
    drop(bytes);
    check_manifest(
        &manifest.metadata,
        binary_id,
        manifest.graphs.len(),
        manifest.chunks.len(),
        manifest_at,
    )?;
    ensure!(
        manifest
            .chunks
            .iter()
            .all(|chunk| chunk.first_target <= chunk.last_target)
            && manifest
                .chunks
                .windows(2)
                .all(|pair| pair[0].last_target <= pair[1].first_target),
        "invalid reference manifest identity or chunk index"
    );
    describe_limit(&mut manifest.metadata);
    Ok((file, manifest))
}

/// The length of a JSON list whose elements are not kept.
struct Count(usize);

impl<'de> Deserialize<'de> for Count {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Elements;
        impl<'de> serde::de::Visitor<'de> for Elements {
            type Value = Count;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a list")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut list: A,
            ) -> Result<Count, A::Error> {
                let mut count = 0;
                while list.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    count += 1;
                }
                Ok(Count(count))
            }
        }
        deserializer.deserialize_seq(Elements)
    }
}

#[derive(Deserialize)]
struct ManifestSummary {
    metadata: ReferenceMetadata,
    graphs: Count,
    chunks: Count,
}

/// An index's ID and metadata, for a caller that reads no rows: the store
/// catalog, the choice of an index, a build looking for what it replaces.
/// The manifest is verified against the ID as for [`page`], but its graph
/// and chunk lists are counted and not kept, so describing an index
/// allocates its manifest's bytes once and nothing per graph.
pub fn describe(root: &Path, binary_id: &str, index_id: &str) -> Result<ReferenceIndex> {
    validate_binary_id(binary_id)?;
    validate_binary_id(index_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let (_, bytes, manifest_at) = read_manifest(root, &index_path(&directory, index_id), index_id)?;
    let mut summary: ManifestSummary = serde_json::from_slice(&bytes)?;
    check_manifest(
        &summary.metadata,
        binary_id,
        summary.graphs.0,
        summary.chunks.0,
        manifest_at,
    )?;
    describe_limit(&mut summary.metadata);
    Ok(ReferenceIndex {
        index_id: index_id.to_owned(),
        metadata: summary.metadata,
    })
}

/// An index opened once, for a request that reads several targets: each
/// [`OpenIndex::page`] reads row chunks only, where [`page`] reads, hashes
/// and parses the whole manifest every time.
pub struct OpenIndex {
    index_id: String,
    file: BufReader<File>,
    manifest: Manifest,
}

pub fn open(root: &Path, binary_id: &str, index_id: &str) -> Result<OpenIndex> {
    validate_binary_id(binary_id)?;
    validate_binary_id(index_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let (file, manifest) =
        open_index(root, &index_path(&directory, index_id), binary_id, index_id)?;
    Ok(OpenIndex {
        index_id: index_id.to_owned(),
        file,
        manifest,
    })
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
    open(root, binary_id, index_id)?.page(target, offset, limit)
}

impl OpenIndex {
    pub fn index(&self) -> ReferenceIndex {
        ReferenceIndex {
            index_id: self.index_id.clone(),
            metadata: self.manifest.metadata.clone(),
        }
    }

    /// As [`page`], of this index.
    pub fn page(&mut self, target: u64, offset: usize, limit: usize) -> Result<ReferencePage> {
        ensure!(
            (1..=MAX_REFERENCE_PAGE).contains(&limit),
            "reference page limit must be 1..={MAX_REFERENCE_PAGE}"
        );
        let first = self
            .manifest
            .chunks
            .partition_point(|chunk| chunk.last_target < target);
        let after = self
            .manifest
            .chunks
            .partition_point(|chunk| chunk.first_target <= target);
        let mut references = Vec::new();
        let total = if first < after {
            let last = after - 1;
            let head = read_chunk(&mut self.file, &self.manifest, first)?;
            let tail = if last == first {
                None
            } else {
                Some(read_chunk(&mut self.file, &self.manifest, last)?)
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
                        loaded = read_chunk(&mut self.file, &self.manifest, chunk)?;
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
                    let graph = &self.manifest.graphs[row.graph as usize];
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
            &self.manifest.metadata,
            self.manifest.graphs.last().map(|graph| graph.address),
        );
        Ok(ReferencePage {
            status: self.manifest.metadata.status,
            note: (!incomplete.is_empty()).then_some(if total == 0 {
                NO_ROWS_NOTE
            } else {
                SOME_ROWS_NOTE
            }),
            incomplete,
            index: self.index(),
            target,
            offset,
            total,
            next_offset: (next < total).then_some(next),
            references,
        })
    }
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
                        limit_hit: None,
                    },
                    arm32_data: false,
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
                            limit_hit: None,
                        },
                        arm32_data: false,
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
                        limit_hit: None,
                    },
                    arm32_data: false,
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
    /// (the tests of the budget's validation and names follow this one)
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
        // The coverage names the bound, its value and what raises it.
        let hit = coverage.limit_hit.as_ref().context("limit_hit")?;
        assert_eq!((hit.limit, hit.value), (IndexBound::Graphs, 2));
        assert_eq!(hit.hard_cap, Some(CAP_GRAPHS));
        assert_eq!(hit.cli_option, Some("--max-graphs"));
        assert_eq!(hit.mcp_parameter, Some("max_graphs"));
        // The file holds the bound and its value and none of the rest, and
        // the index read back describes the bound as the build did.
        let directory = object_directory(&root, &binary, false)?;
        let file = fs::read(index_path(&directory, &limited.index_id))?;
        let stored = br#""limit_hit":{"limit":"graphs","value":2}}"#;
        assert!(file.windows(stored.len()).any(|window| window == stored));
        assert!(!file.windows(9).any(|window| window == b"hard_cap\""));
        let read_back = describe(&root, &binary, &limited.index_id)?;
        assert_eq!(read_back.metadata.coverage.limit_hit.as_ref(), Some(hit));
        assert_eq!(
            serde_json::to_value(&read_back)?,
            serde_json::to_value(&limited)?
        );
        assert_eq!(
            serde_json::to_value(open(&root, &binary, &limited.index_id)?.index())?,
            serde_json::to_value(&limited)?
        );
        assert_eq!(
            serde_json::to_value(coverage)?["limit_hit"],
            serde_json::json!({
                "limit": "graphs",
                "value": 2,
                "hard_cap": 1_048_576,
                "cli_option": "--max-graphs",
                "mcp_parameter": "max_graphs",
            })
        );
        assert_eq!(coverage.candidate_count, 3);
        assert_eq!(coverage.graphs_indexed, 2);
        // Stopping at a bound marks no graph partial: these three are
        // complete, in the stopped build as in the whole one.
        assert_eq!(coverage.partial_graphs, 0);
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
        assert!(
            absent.incomplete.iter().any(|reason| reason
                .starts_with("the index reached its bound of 2 graphs:")
                && reason.contains(
                    "build it again with a higher --max-graphs (build_reference_index: \
                     max_graphs), at most 1048576"
                )),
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
        assert!(whole.metadata.coverage.limit_hit.is_none());
        assert!(
            serde_json::to_value(&whole)?
                .get("coverage")
                .is_some_and(|coverage| coverage.get("limit_hit").is_none())
        );
        assert_eq!(whole.metadata.coverage.graphs_indexed, 3);
        assert_eq!(whole.metadata.coverage.partial_graphs, 0);
        assert_ne!(whole.index_id, limited.index_id);
        // The public budget: the default is the build above, a bound of two
        // graphs is the limited one, and three graphs hold the whole plan.
        let budget = |graphs| IndexBudget::new(Some(graphs), None, None);
        let sweep = prepared.sweep_id.as_str();
        assert_eq!(
            build_with_budget(&root, &binary, sweep, false, IndexBudget::default())?.index_id,
            whole.index_id
        );
        assert_eq!(
            build_with_budget(&root, &binary, sweep, false, budget(2)?)?.index_id,
            limited.index_id
        );
        assert_eq!(
            build_with_budget(&root, &binary, sweep, false, budget(3)?)?.index_id,
            whole.index_id
        );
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
        for (limits, bound, value) in [
            (
                IndexLimits {
                    references: 1,
                    ..one_row_runs
                },
                IndexBound::References,
                1,
            ),
            (
                IndexLimits {
                    instructions: 3,
                    ..IndexLimits::FULL
                },
                IndexBound::Instructions,
                3,
            ),
        ] {
            let short = build_with_limits(&root, &binary, &prepared.sweep_id, false, limits)?;
            let coverage = &short.metadata.coverage;
            assert!(coverage.budget_limited);
            let hit = coverage.limit_hit.as_ref().context("limit_hit")?;
            assert_eq!((hit.limit, hit.value), (bound, value));
            assert_eq!(hit.cli_option, Some(bound.cli_option()));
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

    #[test]
    fn a_budget_accepts_each_bound_from_one_to_its_hard_cap() {
        assert_eq!(
            IndexBudget::new(None, None, None).unwrap(),
            IndexBudget::default()
        );
        for bound in IndexBound::ALL {
            let with = |value| match bound {
                IndexBound::Graphs => IndexBudget::new(Some(value), None, None),
                IndexBound::Instructions => IndexBudget::new(None, Some(value), None),
                IndexBound::References => IndexBudget::new(None, None, Some(value)),
            };
            assert_eq!(IndexBudget::default().value(bound), bound.default_value());
            assert!(bound.default_value() < bound.hard_cap());
            for accepted in [1, bound.default_value(), bound.hard_cap()] {
                let budget = with(accepted).unwrap();
                assert_eq!(budget.value(bound), accepted);
                // The other two bounds keep their defaults.
                for other in IndexBound::ALL {
                    if other != bound {
                        assert_eq!(budget.value(other), other.default_value());
                    }
                }
            }
            for refused in [0, bound.hard_cap() + 1, usize::MAX] {
                let error = with(refused).unwrap_err().to_string();
                assert_eq!(
                    error,
                    format!(
                        "{} ({}) must be 1..={}; the default is {}",
                        bound.cli_option(),
                        bound.mcp_parameter(),
                        bound.hard_cap(),
                        bound.default_value()
                    )
                );
            }
        }
    }

    #[test]
    fn each_bound_names_itself_its_option_and_its_parameter() {
        let named: Vec<_> = IndexBound::ALL
            .iter()
            .map(|bound| {
                (
                    serde_json::to_value(bound).unwrap(),
                    bound.name(),
                    bound.cli_option(),
                    bound.mcp_parameter(),
                    bound.default_value(),
                    bound.hard_cap(),
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                (
                    "graphs".into(),
                    "graphs",
                    "--max-graphs",
                    "max_graphs",
                    262_144,
                    1_048_576
                ),
                (
                    "instructions".into(),
                    "instructions",
                    "--max-instructions",
                    "max_instructions",
                    16_000_000,
                    256_000_000
                ),
                (
                    "references".into(),
                    "references",
                    "--max-references",
                    "max_references",
                    4_194_304,
                    33_554_432
                ),
            ]
        );
        // A stop records the value of the bound in that build.
        let limits = IndexLimits {
            graphs: 7,
            instructions: 8,
            references: 9,
            run_rows: 1,
        };
        for (bound, value) in IndexBound::ALL.into_iter().zip([7, 8, 9]) {
            let mut coverage: ReferenceCoverage = serde_json::from_value(old_coverage()).unwrap();
            coverage.budget_limited = false;
            coverage.stop_at(bound, &limits);
            assert!(coverage.budget_limited);
            let hit = coverage.limit_hit.unwrap();
            assert_eq!((hit.limit, hit.value), (bound, value));
            assert_eq!(hit.hard_cap, Some(bound.hard_cap()));
            assert_eq!(hit.cli_option, Some(bound.cli_option()));
            assert_eq!(hit.mcp_parameter, Some(bound.mcp_parameter()));
        }
    }

    /// The coverage of a budget-limited index as 0.2.3 wrote it.
    fn old_coverage() -> serde_json::Value {
        serde_json::json!({
            "candidate_count": 3,
            "pending_candidates": 0,
            "missing_graphs": 0,
            "graphs_indexed": 2,
            "partial_graphs": 0,
            "unreadable_graphs": 0,
            "instructions_indexed": 4,
            "references": 2,
            "indirect_sites": 0,
            "unresolved_direct_sites": 0,
            "unexplored_bytes": 0,
            "discovery_status": "complete",
            "budget_limited": true,
        })
    }

    #[test]
    fn an_index_without_a_named_limit_reads_and_writes_as_before() {
        let coverage: ReferenceCoverage = serde_json::from_value(old_coverage()).unwrap();
        assert!(coverage.budget_limited && coverage.limit_hit.is_none());
        assert_eq!(serde_json::to_value(&coverage).unwrap(), old_coverage());
        let metadata = ReferenceMetadata {
            schema_version: 1,
            binary_id: String::new(),
            sweep_id: String::new(),
            status: ReferenceStatus::Partial,
            coverage,
            arm32_data: false,
        };
        let reasons = incomplete_reasons(&metadata, None);
        assert_eq!(
            reasons,
            [
                "the index reached its size bound: 2 of 3 functions are indexed; references made \
              from the others are missing (an index built by an earlier version had a lower \
              bound: build it again)"
            ]
        );
        // A build stopped at a hard cap does not point at an option.
        let mut metadata = metadata;
        metadata.coverage.limit_hit = Some(LimitHit::new(IndexBound::References, CAP_REFERENCES));
        assert_eq!(
            incomplete_reasons(&metadata, None),
            [
                "the index reached its bound of 33554432 references: 2 of 3 functions are \
              indexed; references made from the others are missing (--max-references is at \
              its hard cap)"
            ]
        );
    }

    /// Every query reads the manifest whole, so its size bounds a reader's
    /// memory. The largest manifest names [`CAP_GRAPHS`] graphs and the
    /// chunks of [`CAP_REFERENCES`] rows, each with addresses of 20 digits.
    #[test]
    fn the_manifest_of_an_index_at_the_hard_caps_fits_its_limit() {
        let pin = serde_json::to_vec(&SweepGraphPin {
            address: u64::MAX,
            artifact_id: "f".repeat(64),
        })
        .unwrap();
        let chunk = serde_json::to_vec(&Chunk {
            first_target: u64::MAX,
            last_target: u64::MAX,
            sha256: "f".repeat(64),
        })
        .unwrap();
        let mut coverage: ReferenceCoverage = serde_json::from_value(old_coverage()).unwrap();
        for count in [
            &mut coverage.candidate_count,
            &mut coverage.pending_candidates,
            &mut coverage.missing_graphs,
            &mut coverage.graphs_indexed,
            &mut coverage.partial_graphs,
            &mut coverage.unreadable_graphs,
            &mut coverage.instructions_indexed,
            &mut coverage.references,
            &mut coverage.indirect_sites,
            &mut coverage.resolved_table_sites,
            &mut coverage.annotated_import_sites,
            &mut coverage.data_references,
            &mut coverage.unresolved_direct_sites,
        ] {
            *count = usize::MAX;
        }
        coverage.unexplored_bytes = u64::MAX;
        coverage.stop_at(IndexBound::Instructions, &IndexLimits::FULL);
        let rest = serde_json::to_vec(&Manifest {
            metadata: ReferenceMetadata {
                schema_version: 4,
                binary_id: "f".repeat(64),
                sweep_id: "f".repeat(64),
                status: ReferenceStatus::Partial,
                coverage,
                arm32_data: false,
            },
            graphs: Vec::new(),
            chunks: Vec::new(),
        })
        .unwrap();
        // One separator after each element.
        let largest = rest.len()
            + CAP_GRAPHS * (pin.len() + 1)
            + CAP_REFERENCES.div_ceil(ROWS_PER_CHUNK) * (chunk.len() + 1);
        assert_eq!((pin.len(), chunk.len()), (113, 148));
        assert!(largest as u64 <= MAX_MANIFEST_BYTES, "{largest}");
        // The default bounds fit the limit of every earlier version.
        let default = rest.len()
            + MAX_GRAPHS * (pin.len() + 1)
            + MAX_REFERENCES.div_ceil(ROWS_PER_CHUNK) * (chunk.len() + 1);
        assert!(default <= 64 * 1024 * 1024, "{default}");
        // A run is at least RUN_ROWS rows, so a merge opens this many files.
        assert_eq!(CAP_REFERENCES / RUN_ROWS + 1, 129);
    }

    /// A file names its bound and value only: whatever else it writes under
    /// `limit_hit` is not read, and the reader refuses a bound that no build
    /// can have recorded.
    #[test]
    fn a_stored_limit_is_checked_and_described_by_the_reader() {
        let mut stored = old_coverage();
        stored["limit_hit"] = serde_json::json!({
            "limit": "graphs",
            "value": 2,
            "hard_cap": 7,
            "cli_option": "--run-this",
            "mcp_parameter": "anything",
        });
        let coverage: ReferenceCoverage = serde_json::from_value(stored).unwrap();
        assert_eq!(
            coverage.limit_hit,
            Some(LimitHit::new(IndexBound::Graphs, 2).stored())
        );
        let mut metadata = ReferenceMetadata {
            schema_version: 1,
            binary_id: "b".to_owned(),
            sweep_id: String::new(),
            status: ReferenceStatus::Partial,
            coverage,
            arm32_data: false,
        };
        let check = |metadata: &ReferenceMetadata| {
            let coverage = &metadata.coverage;
            check_manifest(
                metadata,
                "b",
                coverage.graphs_indexed,
                coverage.references.div_ceil(ROWS_PER_CHUNK),
                (coverage.references * ROW_BYTES) as u64,
            )
        };
        check(&metadata).unwrap();
        describe_limit(&mut metadata);
        assert_eq!(
            metadata.coverage.limit_hit,
            Some(LimitHit::new(IndexBound::Graphs, 2))
        );
        assert_eq!(
            serde_json::to_value(&metadata.coverage.limit_hit).unwrap(),
            serde_json::json!({
                "limit": "graphs",
                "value": 2,
                "hard_cap": 1_048_576,
                "cli_option": "--max-graphs",
                "mcp_parameter": "max_graphs",
            })
        );

        let refused = |change: &dyn Fn(&mut ReferenceCoverage)| {
            let mut changed = metadata.clone();
            change(&mut changed.coverage);
            check(&changed).is_err()
        };
        // A bound named by an index that stopped at none.
        assert!(refused(&|coverage| coverage.budget_limited = false));
        // Values no build accepts.
        for value in [0, CAP_GRAPHS + 1, usize::MAX] {
            assert!(refused(&|coverage| {
                coverage.limit_hit = Some(LimitHit::new(IndexBound::Graphs, value));
            }));
        }
        // A bound the index's own counts contradict.
        assert!(refused(&|coverage| {
            coverage.limit_hit = Some(LimitHit::new(IndexBound::Graphs, 3));
        }));
        assert!(refused(&|coverage| {
            coverage.limit_hit = Some(LimitHit::new(IndexBound::Instructions, 3));
        }));
        assert!(refused(&|coverage| {
            coverage.limit_hit = Some(LimitHit::new(IndexBound::References, 1));
        }));
        for bound in [IndexBound::Instructions, IndexBound::References] {
            assert!(!refused(&|coverage| {
                coverage.limit_hit = Some(LimitHit::new(bound, 4));
            }));
        }
    }

    /// The reader takes an index above the bounds of 0.2.3 and refuses one
    /// above the hard caps, whatever the manifest's own counts say.
    #[test]
    fn the_reader_refuses_an_index_above_the_hard_caps() {
        let metadata = |graphs: usize, references: usize| {
            let mut coverage: ReferenceCoverage = serde_json::from_value(old_coverage()).unwrap();
            coverage.budget_limited = false;
            coverage.graphs_indexed = graphs;
            coverage.references = references;
            ReferenceMetadata {
                schema_version: 1,
                binary_id: "b".to_owned(),
                sweep_id: String::new(),
                status: ReferenceStatus::Partial,
                coverage,
                arm32_data: false,
            }
        };
        let check = |graphs: usize, references: usize| {
            check_manifest(
                &metadata(graphs, references),
                "b",
                graphs,
                references.div_ceil(ROWS_PER_CHUNK),
                (references * ROW_BYTES) as u64,
            )
        };
        check(MAX_GRAPHS, MAX_REFERENCES).unwrap();
        check(MAX_GRAPHS + 1, MAX_REFERENCES + 1).unwrap();
        check(CAP_GRAPHS, CAP_REFERENCES).unwrap();
        assert!(check(CAP_GRAPHS + 1, CAP_REFERENCES).is_err());
        assert!(check(CAP_GRAPHS, CAP_REFERENCES + 1).is_err());
        // The lists must be as long as the coverage says.
        let whole = metadata(3, 2);
        assert!(check_manifest(&whole, "b", 2, 1, 74).is_err());
        assert!(check_manifest(&whole, "b", 3, 2, 74).is_err());
        assert!(check_manifest(&whole, "b", 3, 1, 37).is_err());
        assert!(check_manifest(&whole, "c", 3, 1, 74).is_err());
        check_manifest(&whole, "b", 3, 1, 74).unwrap();
    }

    /// Runs come back in key order, and rows of one key in run order.
    #[test]
    fn a_merge_of_many_runs_is_in_key_order() -> Result<()> {
        let directory = std::env::temp_dir().join(format!(
            "zword-ref-merge-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        fs::create_dir(&directory)?;
        let mut runs = Runs {
            directory: &directory,
            files: Vec::new(),
            received: 0,
            rows: 0,
            data_rows: 0,
        };
        let row = |target: u64, graph: u32| Row {
            target,
            source: target ^ 0x5555,
            graph,
            kind: ReferenceKind::Call,
            size: 5,
            bytes: [0xe8; 15],
            has_setup: false,
        };
        // 300 runs, more than a build at the hard caps opens (129), whose
        // targets interleave: run r holds targets r, r + 300, r + 600, ...
        let mut expected = Vec::new();
        for run in 0..300_u32 {
            let mut rows: Vec<Row> = (0..7)
                .rev()
                .map(|step| row(u64::from(run) + step * 300, run))
                .collect();
            expected.extend(rows.iter().map(|row| row.key()));
            runs.spill(&mut rows)?;
        }
        expected.sort_unstable();
        let merged = runs
            .merge()?
            .map(|row| row.map(|row| row.key()))
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(merged.len(), 2100);
        assert_eq!(merged, expected);
        let _ = fs::remove_dir_all(&directory);
        Ok(())
    }

    /// An x86-64 ELF of `functions` functions 16 bytes apart from 0x1000,
    /// each calling the next and the last only returning, in a new store.
    fn call_chain(functions: usize, name: &str) -> Result<(PathBuf, String, String)> {
        use crate::{discovery::DiscoveryLimits, store::snapshot_input, sweep};

        #[cfg(windows)]
        let base = PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?);
        #[cfg(not(windows))]
        let base = std::env::temp_dir();
        let root = base.join(format!(
            "zword-ref-{name}-{}-{}",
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
        let mut code = vec![0xcc_u8; functions * 16];
        for function in 0..functions - 1 {
            code[function * 16..function * 16 + 6].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]);
        }
        code[(functions - 1) * 16] = 0xc3;
        let mut bytes = vec![0_u8; 0x100 + code.len()];
        bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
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
        ensure!(prepared.candidate_count == functions, "{prepared:?}");
        while sweep::run_sweep_slice(&root, &binary, &prepared.sweep_id, 32)?.pending != 0 {}
        Ok((root, binary, prepared.sweep_id))
    }

    /// Clear the read-only flag of stored snapshots, then remove the store.
    fn remove_store(root: &Path) {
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
        writable(root);
        let _ = fs::remove_dir_all(root);
    }

    thread_local! {
        /// The largest manifest this thread allocated memory for.
        pub(super) static MANIFEST_ALLOCATIONS: std::cell::Cell<u64> =
            const { std::cell::Cell::new(0) };
    }

    fn listed(root: &Path, binary: &str) -> Result<Vec<String>> {
        index_ids(&object_directory(root, binary, false)?)
    }

    fn chosen(root: &Path, binary: &str) -> Result<ReferenceIndex> {
        crate::strings::find_data_reference_index(root, binary, false)?
            .index
            .context("an index")
    }

    /// Issue #89 follow-up: `xref-build --max-graphs 9`, then 8, 7 and 6,
    /// left one more index file each time. One sweep keeps one limited
    /// index of a kind, the one built last, whatever the order of values.
    #[test]
    fn graph_bounds_of_nine_eight_seven_six_leave_one_limited_index() -> Result<()> {
        let (root, binary, sweep) = call_chain(12, "nine-to-six")?;
        let build = |graphs| {
            let budget = IndexBudget::new(Some(graphs), None, None)?;
            build_with_budget(&root, &binary, &sweep, true, budget)
        };
        let mut earlier: Vec<String> = Vec::new();
        for graphs in [9, 8, 7, 6, 8, 3, 11] {
            let index = build(graphs)?;
            assert!(index.metadata.coverage.budget_limited);
            assert_eq!(index.metadata.coverage.graphs_indexed, graphs);
            assert_eq!(
                listed(&root, &binary)?,
                [index.index_id.clone()],
                "{graphs}"
            );
            assert_eq!(chosen(&root, &binary)?.index_id, index.index_id);
            // Every earlier ID is refused, and the refusal says why and
            // what to do.
            for old in earlier.iter().filter(|old| **old != index.index_id) {
                let old = old.as_str();
                let error = page(&root, &binary, old, 0x1010, 0, 8).unwrap_err();
                let message = format!("{error:#}");
                assert!(
                    message.contains("no reference index")
                        && message.contains("A later build of the same sweep replaces"),
                    "{message}"
                );
                assert!(is_absent(&root, &binary, old));
            }
            assert_eq!(
                page(&root, &binary, &index.index_id, 0x1010, 0, 8)?.total,
                1
            );
            earlier.push(index.index_id);
        }
        // The same bound again is the same index, and it stays.
        let again = build(11)?;
        assert_eq!(listed(&root, &binary)?, [again.index_id]);
        remove_store(&root);
        Ok(())
    }

    /// A build reads every graph of a sweep but opens and admits each batch
    /// container once.
    #[test]
    fn a_build_opens_each_container_once() -> Result<()> {
        use crate::io_stats::{Event, Op, counted};
        const FUNCTIONS: usize = 48;
        let (root, binary, sweep) = call_chain(FUNCTIONS, "container-opens")?;
        // On Windows only the files of a store known as this installation's
        // are checked and held.
        crate::store::trust::adopt_store(&root)?;
        let containers = fs::read_dir(crate::batch_pack::directory(&root, &binary)?)?
            .flatten()
            .filter(|entry| entry.path().extension().is_some_and(|end| end == "zwb"))
            .count() as u64;
        let counts = || {
            [
                counted::event(Event::ContainerOpen),
                counted::op(Op::TrustCheck),
            ]
        };
        let before = counts();
        let index = build_with_options(&root, &binary, &sweep, true)?;
        let after = counts();
        assert_eq!(index.metadata.coverage.graphs_indexed, FUNCTIONS);
        let opened = after[0] - before[0];
        assert!((1..=containers).contains(&opened), "{opened}, {containers}");
        assert!(containers < FUNCTIONS as u64 / 4, "{containers}");
        // The containers, and the few files of the sweep itself.
        let checked = after[1] - before[1];
        assert!(checked < FUNCTIONS as u64 / 2, "{checked} trust checks");
        remove_store(&root);
        Ok(())
    }

    /// A limited build replaces the limited index before it whichever bound
    /// either stopped at; indexes of the other kind (without data
    /// references) and of another sweep are not its to remove.
    #[test]
    fn a_limited_build_replaces_one_stopped_at_another_bound() -> Result<()> {
        use crate::{discovery::DiscoveryLimits, sweep};

        const FUNCTIONS: usize = 12;
        let (root, binary, sweep) = call_chain(FUNCTIONS, "mixed-bounds")?;
        let build = |sweep: &str, include_data, graphs, instructions, references| {
            let budget = IndexBudget::new(graphs, instructions, references)?;
            build_with_budget(&root, &binary, sweep, include_data, budget)
        };
        let stopped_at = |index: &ReferenceIndex| {
            index
                .metadata
                .coverage
                .limit_hit
                .as_ref()
                .map(|hit| hit.limit)
        };
        // The other kind, limited and whole, stays throughout.
        let control = build(&sweep, false, Some(4), None, None)?;
        assert_eq!(stopped_at(&control), Some(IndexBound::Graphs));

        let by_graphs = build(&sweep, true, Some(9), None, None)?;
        assert_eq!(stopped_at(&by_graphs), Some(IndexBound::Graphs));
        let by_references = build(&sweep, true, None, None, Some(5))?;
        assert_eq!(stopped_at(&by_references), Some(IndexBound::References));
        let mut expected = vec![control.index_id.clone(), by_references.index_id.clone()];
        expected.sort_unstable();
        assert_eq!(listed(&root, &binary)?, expected);
        let by_instructions = build(&sweep, true, None, Some(7), None)?;
        assert_eq!(stopped_at(&by_instructions), Some(IndexBound::Instructions));
        let by_graphs = build(&sweep, true, Some(2), None, None)?;
        assert_eq!(stopped_at(&by_graphs), Some(IndexBound::Graphs));
        let mut expected = vec![control.index_id.clone(), by_graphs.index_id.clone()];
        expected.sort_unstable();
        assert_eq!(listed(&root, &binary)?, expected);

        // An index of an earlier version that stopped at a bound says only
        // `budget_limited`; it is limited all the same.
        let mut unnamed = by_graphs.metadata.clone();
        unnamed.coverage.limit_hit = None;
        assert!(unnamed.coverage.budget_limited);
        assert!(replaces(&by_instructions.metadata, &unnamed));
        assert!(replaces(&unnamed, &by_instructions.metadata));
        // Kind and sweep both have to agree.
        assert!(!replaces(&by_graphs.metadata, &control.metadata));
        assert!(!replaces(&control.metadata, &by_graphs.metadata));
        let mut elsewhere = by_graphs.metadata.clone();
        elsewhere.sweep_id = "another".to_owned();
        assert!(!replaces(&by_instructions.metadata, &elsewhere));

        // A second sweep of the binary has its own pair.
        let limits = DiscoveryLimits {
            max_candidates: DiscoveryLimits::default().max_candidates - 1,
            ..DiscoveryLimits::default()
        };
        let second = sweep::prepare_sweep(&root, &binary, limits)?;
        assert_ne!(second.sweep_id, sweep);
        while sweep::run_sweep_slice(&root, &binary, &second.sweep_id, 32)?.pending != 0 {}
        let other = build(&second.sweep_id, true, Some(3), None, None)?;
        let other_whole = build(&second.sweep_id, true, None, None, None)?;
        assert!(!other_whole.metadata.coverage.budget_limited);
        let mut expected = vec![
            control.index_id.clone(),
            by_graphs.index_id.clone(),
            other_whole.index_id.clone(),
        ];
        expected.sort_unstable();
        assert_eq!(listed(&root, &binary)?, expected);
        assert!(is_absent(&root, &binary, &other.index_id));
        remove_store(&root);
        Ok(())
    }

    /// A whole index removes every limited index of its sweep and kind and
    /// the whole index of an earlier state; a limited build after it stays
    /// next to it, and the whole one is still the one chosen.
    #[test]
    fn a_whole_index_removes_the_limited_ones_and_is_kept_by_later_builds() -> Result<()> {
        const FUNCTIONS: usize = 80;
        let (root, binary, sweep) = call_chain(FUNCTIONS, "many-limited")?;
        let build = |include_data, graphs| {
            let budget = IndexBudget::new(Some(graphs), None, None)?;
            build_with_budget(&root, &binary, &sweep, include_data, budget)
        };

        // From the highest bound down or up, one limited index at a time.
        let mut built = Vec::new();
        for graphs in (1..FUNCTIONS).rev().chain(1..FUNCTIONS) {
            let index = build(true, graphs)?;
            assert_eq!(index.metadata.coverage.graphs_indexed, graphs);
            assert_eq!(listed(&root, &binary)?, [index.index_id.clone()]);
            built.push(index.index_id);
        }
        let last = built.last().context("built")?;
        let best = chosen(&root, &binary)?;
        assert_eq!(&best.index_id, last);
        assert_eq!(best.metadata.coverage.graphs_indexed, FUNCTIONS - 1);
        let catalog = serde_json::to_value(crate::catalog::list(&root, None, 0, 8)?)?;
        assert_eq!(catalog["binaries"][0]["indexes_total"], 1);

        // An index without data references of the same sweep is another
        // kind: whole or not, it removes none of the first kind.
        let control_limited = build(false, 7)?;
        assert!(control_limited.metadata.coverage.budget_limited);
        assert_eq!(listed(&root, &binary)?.len(), 2);
        let control = build(false, FUNCTIONS)?;
        assert!(!control.metadata.coverage.budget_limited);
        let mut expected = vec![control.index_id.clone(), last.clone()];
        expected.sort_unstable();
        assert_eq!(listed(&root, &binary)?, expected);

        // The whole index removes the limited one of its kind, and the
        // index of the other kind stays.
        let whole = build(true, FUNCTIONS)?;
        assert!(!whole.metadata.coverage.budget_limited);
        let mut expected = vec![control.index_id.clone(), whole.index_id.clone()];
        expected.sort_unstable();
        assert_eq!(listed(&root, &binary)?, expected);
        assert_eq!(chosen(&root, &binary)?.index_id, whole.index_id);
        assert!(page(&root, &binary, last, 0x1010, 0, 8).is_err());

        // Limited builds after the whole one: the last is kept, it is what
        // the caller asked for, and the whole one is still chosen.
        for graphs in [9, 8, 7, 6] {
            let later = build(true, graphs)?;
            let mut expected = vec![
                control.index_id.clone(),
                whole.index_id.clone(),
                later.index_id.clone(),
            ];
            expected.sort_unstable();
            assert_eq!(listed(&root, &binary)?, expected);
            assert_eq!(
                page(&root, &binary, &later.index_id, 0x1010, 0, 8)?.total,
                1
            );
            assert_eq!(chosen(&root, &binary)?.index_id, whole.index_id);
        }
        // Built again, the whole index is the same file; the limited one
        // goes and nothing else does.
        assert_eq!(build(true, FUNCTIONS)?.index_id, whole.index_id);
        let mut expected = vec![control.index_id.clone(), whole.index_id.clone()];
        expected.sort_unstable();
        assert_eq!(listed(&root, &binary)?, expected);

        // A whole index of an earlier state of the sweep is replaced by the
        // whole index of the present state.
        let mut earlier = whole.metadata.clone();
        earlier.coverage.pending_candidates = 3;
        earlier.coverage.graphs_indexed -= 3;
        assert!(replaces(&whole.metadata, &earlier));
        // A limited index never replaces a whole one.
        let mut limited = whole.metadata.clone();
        limited.coverage.budget_limited = true;
        assert!(!replaces(&limited, &whole.metadata));
        remove_store(&root);
        Ok(())
    }

    /// A process that stops between publishing an index and removing the
    /// ones it replaces leaves all of them readable; the next build of the
    /// sweep removes what is left. A build that fails removes nothing.
    #[test]
    fn a_build_interrupted_before_removal_is_finished_by_the_next() -> Result<()> {
        let (root, binary, sweep) = call_chain(12, "interrupted")?;
        let limits = |graphs| IndexLimits {
            graphs,
            ..IndexLimits::FULL
        };
        let first = build_with_limits(&root, &binary, &sweep, true, limits(9))?;
        // Published, and the process stops: nothing was removed.
        let second = build_and_publish(&root, &binary, &sweep, true, limits(5))?;
        let whole = build_and_publish(&root, &binary, &sweep, true, IndexLimits::FULL)?;
        let mut all = vec![
            first.index_id.clone(),
            second.index_id.clone(),
            whole.index_id.clone(),
        ];
        all.sort_unstable();
        assert_eq!(listed(&root, &binary)?, all);
        for index_id in &all {
            assert_eq!(page(&root, &binary, index_id, 0x1010, 0, 8)?.total, 1);
        }
        // The whole index is chosen whatever else is left.
        assert_eq!(chosen(&root, &binary)?.index_id, whole.index_id);

        // A build that fails before it publishes leaves every index.
        assert!(build_with_limits(&root, &binary, &"0".repeat(64), true, limits(4)).is_err());
        assert_eq!(listed(&root, &binary)?, all);

        // The next limited build leaves the whole index and itself.
        let third = build_with_limits(&root, &binary, &sweep, true, limits(4))?;
        let mut expected = vec![whole.index_id.clone(), third.index_id.clone()];
        expected.sort_unstable();
        assert_eq!(listed(&root, &binary)?, expected);
        remove_store(&root);
        Ok(())
    }

    /// A reader that opened an index before a build replaced it reads it to
    /// the end; a reader that opens the ID afterwards is refused with what
    /// to do, and the choice of an index finds the new one.
    #[test]
    fn a_reader_of_a_replaced_index_finishes_or_is_told_to_ask_again() -> Result<()> {
        let (root, binary, sweep) = call_chain(12, "reader")?;
        let build = |graphs| {
            let budget = IndexBudget::new(Some(graphs), None, None)?;
            build_with_budget(&root, &binary, &sweep, true, budget)
        };
        let old = build(9)?;
        let mut reader = open(&root, &binary, &old.index_id)?;
        assert_eq!(reader.page(0x1010, 0, 8)?.total, 1);
        let new = build(6)?;
        assert_ne!(new.index_id, old.index_id);
        // The open reader still has every row of the index it opened.
        for function in 1..9_u64 {
            let found = reader.page(0x1000 + function * 16, 0, 8)?;
            assert_eq!(found.total, 1, "{function}");
            assert_eq!(found.index.index_id, old.index_id);
        }
        drop(reader);
        // Its ID is gone for everyone else, here and on Windows.
        assert!(is_absent(&root, &binary, &old.index_id));
        assert_eq!(listed(&root, &binary)?, [new.index_id.clone()]);
        let error = match open(&root, &binary, &old.index_id) {
            Ok(_) => anyhow::bail!("the replaced index opened"),
            Err(error) => format!("{error:#}"),
        };
        assert!(error.contains("repeat the request with the ID"), "{error}");
        assert_eq!(chosen(&root, &binary)?.index_id, new.index_id);
        // The same content built again after its removal is published anew.
        let again = build(9)?;
        assert_eq!(again.index_id, old.index_id);
        assert_eq!(
            page(&root, &binary, &again.index_id, 0x1010, 0, 8)?.total,
            1
        );
        remove_store(&root);
        Ok(())
    }

    /// The listing of a binary's indexes is cut at `MAX_LISTED_INDEXES` in
    /// ID order. Neither the choice of an index nor the removal of replaced
    /// ones reads the listing, so files beyond the cut are found.
    #[test]
    fn index_files_beyond_the_listing_are_still_chosen_and_removed() -> Result<()> {
        let (root, binary, sweep) = call_chain(12, "beyond-listing")?;
        let directory = object_directory(&root, &binary, false)?;
        let build = |graphs| {
            let budget = IndexBudget::new(graphs, None, None)?;
            build_with_budget(&root, &binary, &sweep, true, budget)
        };
        let limited = build(Some(5))?;
        // More files than the listing holds, every one before the real
        // indexes in ID order (an index ID is a SHA-256; none is this low).
        for file in 0..MAX_LISTED_INDEXES + 1 {
            fs::write(index_path(&directory, &format!("{file:064x}")), b"")?;
        }
        let cut = index_ids(&directory)?;
        assert_eq!(cut.len(), MAX_LISTED_INDEXES);
        assert!(!cut.contains(&limited.index_id));
        assert_eq!(chosen(&root, &binary)?.index_id, limited.index_id);

        // The next limited build removes the one beyond the cut.
        let next = build(Some(7))?;
        assert!(is_absent(&root, &binary, &limited.index_id));
        assert!(!index_ids(&directory)?.contains(&next.index_id));
        assert_eq!(chosen(&root, &binary)?.index_id, next.index_id);
        // The whole index is found beyond the cut, next to a limited one
        // built after it, and removes the limited one built before it.
        let whole = build(None)?;
        assert!(!whole.metadata.coverage.budget_limited);
        assert!(is_absent(&root, &binary, &next.index_id));
        let later = build(Some(11))?;
        assert!(!index_ids(&directory)?.contains(&whole.index_id));
        assert!(!is_absent(&root, &binary, &later.index_id));
        assert_eq!(chosen(&root, &binary)?.index_id, whole.index_id);
        let mut real = Vec::new();
        each_index_id(&directory, |id| {
            if !id.starts_with("00000000") {
                real.push(id.to_owned());
            }
        })?;
        real.sort_unstable();
        let mut expected = vec![whole.index_id, later.index_id];
        expected.sort_unstable();
        assert_eq!(real, expected);
        remove_store(&root);
        Ok(())
    }

    /// The manifest size is read from the file. A size the file cannot hold
    /// is refused before anything is read, and a size the file does hold is
    /// not allocated until the bytes have the digest asked for.
    #[test]
    fn a_claimed_manifest_size_is_not_allocated_before_it_is_verified() -> Result<()> {
        let (root, binary, sweep) = call_chain(4, "manifest-claim")?;
        let directory = object_directory(&root, &binary, false)?;
        let real = build(&root, &binary, &sweep)?;
        let real_bytes = fs::metadata(index_path(&directory, &real.index_id))?.len();
        let write = |index_id: &str, body: u64, claim: u64| -> Result<()> {
            let file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(index_path(&directory, index_id))?;
            file.set_len(body)?;
            let mut file = file;
            file.seek(SeekFrom::Start(body))?;
            file.write_all(&claim.to_le_bytes())?;
            file.write_all(TRAILER_MAGIC)?;
            Ok(())
        };
        let refusal = |index_id: &str| {
            MANIFEST_ALLOCATIONS.with(|largest| largest.set(0));
            let error = describe(&root, &binary, index_id).unwrap_err();
            let allocated = MANIFEST_ALLOCATIONS.with(std::cell::Cell::get);
            (format!("{error:#}"), allocated)
        };
        let forged = "e".repeat(64);
        // Sizes no file here holds: the largest number, one above the
        // limit, the limit itself, and one byte more than the file has.
        for claim in [u64::MAX, MAX_MANIFEST_BYTES + 1, MAX_MANIFEST_BYTES, 4097] {
            write(&forged, 4096, claim)?;
            let (message, allocated) = refusal(&forged);
            assert!(
                message.contains("invalid reference manifest size"),
                "{message}"
            );
            assert_eq!(allocated, 0, "{claim}");
        }
        // A size the file does hold, above what is read at once: every
        // byte is hashed and none is kept.
        let body = 6 * MANIFEST_READ_AT_ONCE + 5;
        for claim in [body, MANIFEST_READ_AT_ONCE + 1] {
            write(&forged, body, claim)?;
            let (message, allocated) = refusal(&forged);
            assert!(
                message.contains("reference manifest digest mismatch"),
                "{message}"
            );
            assert_eq!(allocated, 0, "{claim}");
        }
        // At most what is read at once is allocated unverified.
        write(&forged, body, MANIFEST_READ_AT_ONCE)?;
        let (message, allocated) = refusal(&forged);
        assert!(
            message.contains("reference manifest digest mismatch"),
            "{message}"
        );
        assert_eq!(allocated, MANIFEST_READ_AT_ONCE);
        // The forged file is in nobody's way: the real index reads, and its
        // manifest is allocated once at its own size.
        MANIFEST_ALLOCATIONS.with(|largest| largest.set(0));
        assert_eq!(
            describe(&root, &binary, &real.index_id)?.index_id,
            real.index_id
        );
        let allocated = MANIFEST_ALLOCATIONS.with(std::cell::Cell::get);
        assert!(allocated > 0 && allocated < real_bytes, "{allocated}");

        // A large manifest with the right digest is read: hashed in pieces,
        // then allocated.
        let mut large = vec![b' '; (2 * MANIFEST_READ_AT_ONCE + 3) as usize];
        large[..2].copy_from_slice(b"{}");
        let large_id = digest(&large);
        let path = index_path(&directory, &large_id);
        let mut file = File::create(&path)?;
        file.write_all(&large)?;
        file.write_all(&(large.len() as u64).to_le_bytes())?;
        file.write_all(TRAILER_MAGIC)?;
        drop(file);
        MANIFEST_ALLOCATIONS.with(|largest| largest.set(0));
        let (_, bytes, manifest_at) = read_manifest(&root, &path, &large_id)?;
        assert_eq!((bytes.len(), manifest_at), (large.len(), 0));
        assert_eq!(
            MANIFEST_ALLOCATIONS.with(std::cell::Cell::get),
            large.len() as u64
        );
        remove_store(&root);
        Ok(())
    }
}
